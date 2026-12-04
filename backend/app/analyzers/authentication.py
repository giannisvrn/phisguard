"""SPF / DKIM / DMARC analysis.

PhishGuard reads the verdicts recorded by the receiving infrastructure
(`Authentication-Results`, `Received-SPF`, `ARC-Authentication-Results`) rather than
re-evaluating SPF or DKIM itself: re-evaluation after the fact is unreliable (the DNS and
key material may have changed) and cryptographic verification of an untrusted body is a
liability we do not need. Where no verdict exists we say so, rather than inventing one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.analyzers.base import AnalyzerOutput, Evidence, ParsedEmail, Signal
from app.analyzers.netutils import registered_domain, same_registered_domain
from app.models.enums import AuthMechanism, AuthResult

_TOKEN_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE
)
_PROPERTY_RE = re.compile(
    r"\b(header\.d|header\.i|header\.from|header\.s|smtp\.mailfrom|smtp\.helo|envelope-from|policy\.dmarc)"
    r"\s*=\s*([^\s;,()]+)",
    re.IGNORECASE,
)
_RECEIVED_SPF_RE = re.compile(r"^\s*([a-z]+)", re.IGNORECASE)

_RESULT_MAP = {
    "pass": AuthResult.PASS,
    "fail": AuthResult.FAIL,
    "hardfail": AuthResult.FAIL,
    "softfail": AuthResult.SOFTFAIL,
    "neutral": AuthResult.NEUTRAL,
    "none": AuthResult.NONE,
    "temperror": AuthResult.TEMPERROR,
    "permerror": AuthResult.PERMERROR,
    "bestguesspass": AuthResult.NEUTRAL,
    "policy": AuthResult.POLICY,
    "quarantine": AuthResult.POLICY,
    "reject": AuthResult.POLICY,
}

_EXPLANATIONS: dict[tuple[AuthMechanism, AuthResult], str] = {
    (AuthMechanism.SPF, AuthResult.PASS): "The sending server is authorised to send mail for this domain.",
    (AuthMechanism.SPF, AuthResult.FAIL): "The domain owner's SPF policy explicitly excludes the sending server.",
    (AuthMechanism.SPF, AuthResult.SOFTFAIL): "The sending server is not listed in the domain's SPF policy, which asks receivers to accept but mark the message.",
    (AuthMechanism.SPF, AuthResult.NEUTRAL): "The domain's SPF policy makes no assertion about this sending server.",
    (AuthMechanism.SPF, AuthResult.NONE): "The sending domain publishes no SPF policy, so the server could not be checked.",
    (AuthMechanism.SPF, AuthResult.TEMPERROR): "SPF evaluation hit a temporary DNS error and reached no verdict.",
    (AuthMechanism.SPF, AuthResult.PERMERROR): "The domain's SPF record is malformed and could not be evaluated.",
    (AuthMechanism.SPF, AuthResult.UNKNOWN): "No SPF verdict was recorded for this message.",
    (AuthMechanism.DKIM, AuthResult.PASS): "The signature verified: the signed headers and body are unmodified since signing.",
    (AuthMechanism.DKIM, AuthResult.FAIL): "The signature did not verify. The message was altered after signing, or the signature is forged.",
    (AuthMechanism.DKIM, AuthResult.NONE): "The message carries no DKIM signature, so its integrity cannot be verified.",
    (AuthMechanism.DKIM, AuthResult.NEUTRAL): "A signature is present but the receiver reached no verdict on it.",
    (AuthMechanism.DKIM, AuthResult.TEMPERROR): "DKIM verification hit a temporary error fetching the public key.",
    (AuthMechanism.DKIM, AuthResult.PERMERROR): "The DKIM signature or its published key is malformed.",
    (AuthMechanism.DKIM, AuthResult.UNKNOWN): "No DKIM verdict was recorded for this message.",
    (AuthMechanism.DMARC, AuthResult.PASS): "The visible From domain is backed by an aligned, authenticated identity.",
    (AuthMechanism.DMARC, AuthResult.FAIL): "Neither SPF nor DKIM produced a pass aligned with the visible From domain, so the sender address is not verified.",
    (AuthMechanism.DMARC, AuthResult.NONE): "The From domain publishes no DMARC policy, so spoofing of it cannot be detected.",
    (AuthMechanism.DMARC, AuthResult.POLICY): "DMARC failed and the domain's policy directed the receiver to quarantine or reject.",
    (AuthMechanism.DMARC, AuthResult.TEMPERROR): "DMARC evaluation hit a temporary error.",
    (AuthMechanism.DMARC, AuthResult.PERMERROR): "The domain's DMARC record is malformed.",
    (AuthMechanism.DMARC, AuthResult.UNKNOWN): "No DMARC verdict was recorded for this message.",
}


@dataclass(slots=True)
class AuthVerdict:
    mechanism: AuthMechanism
    result: AuthResult = AuthResult.UNKNOWN
    domain: str | None = None
    selector: str | None = None
    policy: str | None = None
    aligned: bool | None = None
    detail: str | None = None
    source: str = "none"

    @property
    def explanation(self) -> str:
        return _EXPLANATIONS.get(
            (self.mechanism, self.result),
            _EXPLANATIONS[(self.mechanism, AuthResult.UNKNOWN)],
        )

    def as_dict(self) -> dict:
        return {
            "mechanism": self.mechanism.value,
            "result": self.result.value,
            "domain": self.domain,
            "selector": self.selector,
            "policy": self.policy,
            "aligned": self.aligned,
            "detail": self.detail,
            "explanation": self.explanation,
            "source": self.source,
        }


@dataclass(slots=True)
class AuthenticationReport:
    spf: AuthVerdict
    dkim: AuthVerdict
    dmarc: AuthVerdict
    header_present: bool
    raw_headers: list[str] = field(default_factory=list)

    @property
    def verdicts(self) -> list[AuthVerdict]:
        return [self.spf, self.dkim, self.dmarc]

    def as_dict(self) -> dict:
        return {
            "spf": self.spf.as_dict(),
            "dkim": self.dkim.as_dict(),
            "dmarc": self.dmarc.as_dict(),
            "header_present": self.header_present,
            "raw_headers": self.raw_headers,
        }


def _map_result(token: str) -> AuthResult:
    return _RESULT_MAP.get(token.strip().lower(), AuthResult.UNKNOWN)


def _parse_dkim_signature(email: ParsedEmail) -> tuple[str | None, str | None]:
    """Return (signing domain, selector) from the first DKIM-Signature header."""
    header = email.header("dkim-signature")
    if not header:
        return None, None
    domain = selector = None
    for chunk in header.split(";"):
        key, _, value = chunk.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key == "d":
            domain = value.lower() or None
        elif key == "s":
            selector = value or None
    return domain, selector


def parse_authentication(email: ParsedEmail) -> AuthenticationReport:
    from_domain = email.from_addr.domain

    spf = AuthVerdict(AuthMechanism.SPF)
    dkim = AuthVerdict(AuthMechanism.DKIM)
    dmarc = AuthVerdict(AuthMechanism.DMARC)

    ar_headers = email.header_all("authentication-results") + email.header_all(
        "arc-authentication-results"
    )
    ms_headers = email.header_all("x-ms-exchange-authentication-results")
    all_ar = ar_headers + ms_headers

    for raw in all_ar:
        properties = {m.group(1).lower(): m.group(2).strip('"') for m in _PROPERTY_RE.finditer(raw)}
        for match in _TOKEN_RE.finditer(raw):
            mechanism_token, result_token = match.group(1).lower(), match.group(2)
            result = _map_result(result_token)
            if result is AuthResult.UNKNOWN:
                continue
            # Text after the token holds this mechanism's own properties.
            tail = raw[match.end() : match.end() + 300]
            tail_props = {
                m.group(1).lower(): m.group(2).strip('"') for m in _PROPERTY_RE.finditer(tail)
            }
            merged = {**properties, **tail_props}

            if mechanism_token == "spf" and spf.result is AuthResult.UNKNOWN:
                spf.result = result
                spf.domain = registered_domain(
                    (merged.get("smtp.mailfrom") or merged.get("envelope-from") or "").rsplit("@", 1)[-1]
                    or None
                )
                spf.source = "authentication-results"
                spf.detail = raw[:400]
            elif mechanism_token == "dkim" and dkim.result is AuthResult.UNKNOWN:
                dkim.result = result
                dkim.domain = (merged.get("header.d") or "").lower() or None
                dkim.selector = merged.get("header.s") or None
                dkim.source = "authentication-results"
                dkim.detail = raw[:400]
            elif mechanism_token == "dmarc" and dmarc.result is AuthResult.UNKNOWN:
                dmarc.result = result
                dmarc.domain = (merged.get("header.from") or from_domain or "").lower() or None
                dmarc.policy = merged.get("policy.dmarc")
                dmarc.source = "authentication-results"
                dmarc.detail = raw[:400]

    # Received-SPF is an independent, older record of the same check.
    if spf.result is AuthResult.UNKNOWN:
        received_spf = email.header("received-spf")
        if received_spf:
            match = _RECEIVED_SPF_RE.match(received_spf)
            if match:
                spf.result = _map_result(match.group(1))
                spf.source = "received-spf"
                spf.detail = received_spf[:400]

    sig_domain, sig_selector = _parse_dkim_signature(email)
    if sig_domain:
        dkim.domain = dkim.domain or sig_domain
        dkim.selector = dkim.selector or sig_selector
        if dkim.result is AuthResult.UNKNOWN:
            # A signature exists but nobody recorded a verdict — say exactly that.
            dkim.result = AuthResult.NEUTRAL
            dkim.source = "dkim-signature"
            dkim.detail = "Signature present; no receiving gateway recorded a verification result."
    elif dkim.result is AuthResult.UNKNOWN:
        dkim.result = AuthResult.NONE
        dkim.source = "absent"

    if spf.result is AuthResult.UNKNOWN and not all_ar:
        spf.source = "absent"
    if dmarc.result is AuthResult.UNKNOWN and not all_ar:
        dmarc.source = "absent"

    # Alignment: does the authenticated identity match what the recipient sees?
    if from_domain:
        if dkim.domain and dkim.result is AuthResult.PASS:
            dkim.aligned = same_registered_domain(dkim.domain, from_domain)
        if spf.domain and spf.result is AuthResult.PASS:
            spf.aligned = same_registered_domain(spf.domain, from_domain)
        dmarc.domain = dmarc.domain or from_domain
        if dmarc.result is AuthResult.UNKNOWN:
            # Derive DMARC from alignment when the gateway did not record it.
            dkim_aligned = dkim.result is AuthResult.PASS and dkim.aligned is True
            spf_aligned = spf.result is AuthResult.PASS and spf.aligned is True
            if dkim_aligned or spf_aligned:
                dmarc.result = AuthResult.PASS
                dmarc.aligned = True
                dmarc.source = "derived"
                dmarc.detail = "Derived from an aligned SPF or DKIM pass."
            elif spf.result in (AuthResult.FAIL, AuthResult.SOFTFAIL) or dkim.result is AuthResult.FAIL:
                dmarc.result = AuthResult.FAIL
                dmarc.aligned = False
                dmarc.source = "derived"
                dmarc.detail = "Derived: no domain-aligned SPF or DKIM pass is present."
        elif dmarc.result is AuthResult.PASS:
            dmarc.aligned = True
        elif dmarc.result in (AuthResult.FAIL, AuthResult.POLICY):
            dmarc.aligned = False

    return AuthenticationReport(
        spf=spf, dkim=dkim, dmarc=dmarc, header_present=bool(all_ar), raw_headers=all_ar[:5]
    )


def analyze_authentication(email: ParsedEmail) -> AnalyzerOutput:
    report = parse_authentication(email)
    out = AnalyzerOutput(observations={"authentication": report.as_dict()})
    from_domain = email.from_addr.domain or "unknown"

    def ev(verdict: AuthVerdict) -> list[Evidence]:
        items = [
            Evidence("From domain", from_domain, "mono"),
            Evidence(f"{verdict.mechanism.value.upper()} result", verdict.result.value.upper(), "mono"),
        ]
        if verdict.domain:
            items.append(Evidence("Authenticated domain", verdict.domain, "mono"))
        if verdict.selector:
            items.append(Evidence("Selector", verdict.selector, "mono"))
        if verdict.policy:
            items.append(Evidence("DMARC policy", verdict.policy, "mono"))
        if verdict.detail:
            items.append(Evidence("Source header", verdict.detail, "header"))
        return items

    if report.spf.result is AuthResult.FAIL:
        out.signals.append(Signal("auth.spf_fail", ev(report.spf), confidence=0.9, source="header-analysis"))
    elif report.spf.result is AuthResult.SOFTFAIL:
        out.signals.append(Signal("auth.spf_softfail", ev(report.spf), confidence=0.7, source="header-analysis"))
    elif report.spf.result in (AuthResult.NONE, AuthResult.UNKNOWN):
        out.signals.append(Signal("auth.spf_missing", ev(report.spf), confidence=0.6, source="header-analysis"))

    if report.dkim.result is AuthResult.FAIL:
        out.signals.append(Signal("auth.dkim_fail", ev(report.dkim), confidence=0.9, source="header-analysis"))
    elif report.dkim.result in (AuthResult.NONE, AuthResult.UNKNOWN):
        out.signals.append(Signal("auth.dkim_missing", ev(report.dkim), confidence=0.6, source="header-analysis"))

    if report.dmarc.result in (AuthResult.FAIL, AuthResult.POLICY):
        out.signals.append(Signal("auth.dmarc_fail", ev(report.dmarc), confidence=0.95, source="header-analysis"))
    elif report.dmarc.result in (AuthResult.NONE, AuthResult.UNKNOWN):
        out.signals.append(Signal("auth.dmarc_missing", ev(report.dmarc), confidence=0.6, source="header-analysis"))

    # A pass for the wrong domain is worse than no pass, because it looks reassuring.
    misaligned = [
        v for v in (report.spf, report.dkim)
        if v.result is AuthResult.PASS and v.aligned is False
    ]
    if misaligned:
        evidence = [Evidence("Visible From domain", from_domain, "mono")]
        for verdict in misaligned:
            evidence.append(
                Evidence(
                    f"{verdict.mechanism.value.upper()} authenticated domain",
                    verdict.domain or "unknown",
                    "mono",
                )
            )
        out.signals.append(
            Signal("auth.alignment_fail", evidence, confidence=0.8, source="header-analysis")
        )

    if not report.header_present:
        out.signals.append(
            Signal(
                "auth.results_absent",
                [Evidence("Authentication-Results", "Header not present", "mono")],
                confidence=0.9,
                source="header-analysis",
            )
        )

    return out

"""Passive DNS analysis of the sender domain.

DNS lookups are the only network traffic the analysis pipeline generates, and they are
read-only queries against a resolver — never a connection to the domain itself. Lookups are
bounded by a short timeout and skipped entirely when `ENABLE_DNS_LOOKUPS` is false, in which
case the DNS-dependent rules simply do not fire and the UI reports the component as skipped.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from app.analyzers.base import AnalyzerOutput, Evidence, Signal
from app.analyzers.netutils import is_ip_literal, is_valid_hostname, registered_domain
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


@dataclass(slots=True)
class DnsProfile:
    domain: str
    resolves: bool | None = None
    has_mx: bool | None = None
    mx_records: list[str] = field(default_factory=list)
    a_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    spf_record: str | None = None
    dmarc_record: str | None = None
    error: str | None = None
    skipped: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


def _resolver():
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.timeout = settings.DNS_TIMEOUT_SECONDS
    resolver.lifetime = settings.DNS_TIMEOUT_SECONDS
    return resolver


def lookup_domain(domain: str | None) -> DnsProfile:
    """Resolve MX/A/NS/TXT for a domain. Never raises."""
    normalized = registered_domain(domain) if domain else None
    if not normalized or is_ip_literal(normalized) or not is_valid_hostname(normalized):
        return DnsProfile(domain=domain or "", skipped=True, error="Not a resolvable domain name.")
    if not settings.ENABLE_DNS_LOOKUPS:
        return DnsProfile(domain=normalized, skipped=True, error="DNS lookups are disabled by configuration.")

    profile = DnsProfile(domain=normalized)
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # pragma: no cover - dependency is declared
        profile.skipped = True
        profile.error = "DNS library is unavailable."
        return profile

    resolver = _resolver()

    def query(name: str, rdtype: str) -> list[str]:
        try:
            answers = resolver.resolve(name, rdtype)
            return [r.to_text().strip() for r in answers][:10]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            return []
        except (dns.exception.Timeout, dns.exception.DNSException) as exc:
            raise RuntimeError(str(exc) or type(exc).__name__) from exc

    try:
        profile.mx_records = query(normalized, "MX")
        profile.a_records = query(normalized, "A")
        profile.ns_records = query(normalized, "NS")
        txt_records = query(normalized, "TXT")
        for record in txt_records:
            unquoted = record.strip('"').replace('" "', "")
            if unquoted.lower().startswith("v=spf1"):
                profile.spf_record = unquoted[:500]
        dmarc = query(f"_dmarc.{normalized}", "TXT")
        for record in dmarc:
            unquoted = record.strip('"').replace('" "', "")
            if unquoted.lower().startswith("v=dmarc1"):
                profile.dmarc_record = unquoted[:500]
        profile.has_mx = bool(profile.mx_records)
        profile.resolves = bool(profile.mx_records or profile.a_records or profile.ns_records)
    except RuntimeError as exc:
        profile.error = f"DNS lookup failed: {exc}"
        logger.warning("DNS lookup failed for domain=%s: %s", normalized, exc)
    except Exception as exc:  # defensive: resolver internals vary by platform
        profile.error = f"DNS lookup failed: {type(exc).__name__}"
        logger.warning("DNS lookup error for domain=%s: %s", normalized, type(exc).__name__)
    return profile


def analyze_domain(sender_domain: str | None) -> AnalyzerOutput:
    profile = lookup_domain(sender_domain)
    out = AnalyzerOutput(observations={"dns": profile.as_dict()})

    if profile.skipped or profile.error:
        out.degraded.append(
            {
                "component": "DNS resolution",
                "reason": profile.error or "DNS lookups are disabled.",
                "impact": "Domain-infrastructure rules did not run. Analysis continued with local detection rules.",
            }
        )
        return out

    domain_evidence = [Evidence("Sender domain", profile.domain, "mono")]

    if profile.resolves is False:
        out.signals.append(
            Signal(
                "domain.unresolvable",
                domain_evidence + [Evidence("DNS records found", "None", "mono")],
                confidence=0.85,
                source="dns",
            )
        )
        return out

    if profile.has_mx is False:
        out.signals.append(
            Signal(
                "domain.no_mx",
                domain_evidence
                + [
                    Evidence("MX records", "None published", "mono"),
                    Evidence("A records", ", ".join(profile.a_records) or "none", "mono"),
                ],
                confidence=0.8,
                source="dns",
            )
        )

    if not profile.dmarc_record:
        out.signals.append(
            Signal(
                "domain.no_dmarc_policy",
                domain_evidence + [Evidence("_dmarc TXT record", "Not published", "mono")],
                confidence=0.85,
                source="dns",
            )
        )

    return out

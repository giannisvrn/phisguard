"""URL extraction and heuristic analysis.

Nothing here dereferences a URL. Extraction and inspection are entirely local; network
reputation is a separate, optional layer (`app.integrations.threatintel`). Multiple weak
signals are required before a URL is called suspicious — a single heuristic never is.
"""

from __future__ import annotations

import html as html_module
import re
from collections import OrderedDict
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

from app.analyzers.base import AnalyzerOutput, Evidence, ParsedEmail, ParsedUrl, Signal
from app.analyzers.netutils import (
    HIGH_RISK_TLDS,
    IMPERSONATED_BRANDS,
    URL_SHORTENERS,
    is_ip_literal,
    normalize_hostname,
    registered_domain,
    same_registered_domain,
    subdomain_depth,
    tld_of,
)

MAX_URLS = 300

_HREF_RE = re.compile(
    r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a\s*>""",
    re.IGNORECASE | re.DOTALL,
)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_SRC_RE = re.compile(
    r"""<(?:img|iframe|form|script|link)\b[^>]*?\b(?:src|action|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
    re.IGNORECASE,
)
_BARE_URL_RE = re.compile(
    r"""(?<![\w@.])((?:https?|ftp)://[^\s<>"'\)\]\},]{3,2048}|www\.[^\s<>"'\)\]\},]{3,2048})""",
    re.IGNORECASE,
)
_EMAIL_IN_URL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_HEX_HOST_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_DEC_HOST_RE = re.compile(r"^\d{7,12}$")

_CREDENTIAL_PATH_TOKENS = (
    "login", "signin", "sign-in", "logon", "auth", "authenticate", "verify", "verification",
    "account", "password", "passwd", "credential", "secure", "session", "recover", "reset",
    "unlock", "confirm", "validate", "update-info", "billing", "wallet", "webmail", "owa",
    "sso", "mfa", "2fa", "otp",
)
_TRACKING_KEYS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "mc_cid", "mc_eid"}

# Redirect wrappers used by legitimate mail security products — the interesting URL is inside.
_REDIRECT_PARAMS = ("url", "u", "redirect", "redirect_uri", "target", "dest", "destination", "next", "r", "q")


def _clean_url(raw: str) -> str:
    value = html_module.unescape((raw or "").strip())
    value = value.strip("\"'<>")
    # Trailing punctuation is almost always sentence punctuation, not part of the URL.
    while value and value[-1] in ".,;:!?)]}»":
        value = value[:-1]
    return value


def normalize_url(raw: str) -> tuple[str, str | None, str | None]:
    """Return `(normalized_url, hostname, unicode_hostname)`.

    Normalisation lowercases the scheme and host, drops the default port, resolves the
    userinfo section away from the host, and strips a bare trailing dot. The path, query
    and fragment are preserved byte-for-byte: they are evidence.
    """
    value = _clean_url(raw)
    if not value:
        return "", None, None
    if value.lower().startswith("www."):
        value = "http://" + value
    try:
        parts = urlsplit(value)
    except ValueError:
        return value, None, None

    scheme = (parts.scheme or "").lower()
    host = normalize_hostname(parts.hostname)
    unicode_host = host
    if host:
        try:
            if host.startswith("xn--") or ".xn--" in host:
                unicode_host = host.encode("ascii").decode("idna")
            elif any(ord(ch) > 127 for ch in host):
                unicode_host = host
                host = host.encode("idna").decode("ascii")
        except (UnicodeError, UnicodeDecodeError, ValueError):
            unicode_host = host

    netloc = host or ""
    port = None
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"

    normalized = urlunsplit((scheme, netloc, parts.path or "", parts.query or "", parts.fragment or ""))
    return normalized or value, host, unicode_host


def _unwrap_redirect(url: str) -> str | None:
    """If `url` is a redirect wrapper, return the inner URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if not parts.query:
        return None
    params = parse_qs(parts.query, keep_blank_values=False)
    for key in _REDIRECT_PARAMS:
        for candidate in params.get(key, []):
            decoded = unquote(candidate)
            if decoded.lower().startswith(("http://", "https://")) and len(decoded) > 10:
                return decoded
    return None


def extract_urls(email: ParsedEmail) -> list[ParsedUrl]:
    """Collect every URL from HTML anchors, HTML resource attributes and plain text."""
    collected: "OrderedDict[str, ParsedUrl]" = OrderedDict()

    def add(raw: str, source_part: str, anchor_text: str | None = None) -> None:
        if len(collected) >= MAX_URLS:
            return
        cleaned = _clean_url(raw)
        if not cleaned or cleaned.lower().startswith(("mailto:", "tel:", "javascript:", "data:", "cid:", "#")):
            return
        normalized, host, unicode_host = normalize_url(cleaned)
        if not normalized or not host:
            return
        key = normalized.lower()
        if key in collected:
            existing = collected[key]
            existing.occurrences += 1
            if anchor_text and not existing.anchor_text:
                existing.anchor_text = anchor_text
            return
        try:
            parts = urlsplit(normalized)
            port = parts.port
        except ValueError:
            parts = urlsplit(cleaned)
            port = None
        collected[key] = ParsedUrl(
            original_url=cleaned[:2048],
            normalized_url=normalized[:2048],
            scheme=(parts.scheme or None),
            hostname=host,
            unicode_hostname=unicode_host,
            registered_domain=registered_domain(host),
            port=port,
            path=parts.path or None,
            query=parts.query or None,
            fragment=parts.fragment or None,
            anchor_text=(anchor_text or None),
            source_part=source_part,
            is_ip_literal=is_ip_literal(host),
            is_shortener=(registered_domain(host) or "") in URL_SHORTENERS,
            is_punycode=bool(host and (host.startswith("xn--") or ".xn--" in host)),
        )

    html = email.html_body
    if html:
        for match in _HREF_RE.finditer(html):
            href = match.group(1) or match.group(2) or match.group(3) or ""
            text = html_module.unescape(_TAG_STRIP_RE.sub(" ", match.group(4) or "")).strip()
            add(href, "html", " ".join(text.split())[:300] or None)
        for match in _SRC_RE.finditer(html):
            add(match.group(1) or match.group(2) or match.group(3) or "", "html")

    for match in _BARE_URL_RE.finditer(email.text_body or ""):
        add(match.group(1), "text")

    for header_name in ("list-unsubscribe", "x-originating-url"):
        for value in email.header_all(header_name):
            for match in _BARE_URL_RE.finditer(value):
                add(match.group(1), "header")

    # Follow one level of redirect wrapping so the real destination is analysed too.
    for url in list(collected.values())[:MAX_URLS]:
        inner = _unwrap_redirect(url.normalized_url)
        if inner:
            add(inner, url.source_part, url.anchor_text)

    return list(collected.values())


def _host_from_text(text: str | None) -> str | None:
    """Extract a hostname that anchor text is presenting to the reader."""
    if not text:
        return None
    stripped = text.strip()
    match = _BARE_URL_RE.search(stripped)
    if match:
        _, host, _ = normalize_url(match.group(1))
        return host
    # Bare domain as link text, e.g. "paypal.com" or "Sign in at account.google.com".
    bare = re.search(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,24})\b", stripped, re.IGNORECASE)
    if bare and not stripped.lower().startswith(("click", "here")):
        candidate = normalize_hostname(bare.group(1))
        if candidate and tld_of(candidate):
            return candidate
    return None


def _brand_in_subdomain(hostname: str | None) -> tuple[str, str] | None:
    """Detect `paypal.com.attacker.tk` style prefixes."""
    host = normalize_hostname(hostname)
    if not host or is_ip_literal(host):
        return None
    reg = registered_domain(host)
    if not reg or host == reg:
        return None
    prefix = host[: -(len(reg) + 1)]
    flat = re.sub(r"[^a-z0-9]", "", prefix.lower())
    for brand, legit in IMPERSONATED_BRANDS.items():
        if brand in flat and not any(reg == d or reg.endswith("." + d) for d in legit):
            return brand, legit[0]
    return None


def _is_obfuscated(url: ParsedUrl) -> str | None:
    original = url.original_url
    host = url.hostname or ""
    # userinfo@host is the classic "looks like one site, goes to another" trick
    scheme_split = original.split("://", 1)
    if len(scheme_split) == 2:
        authority = scheme_split[1].split("/", 1)[0]
        if "@" in authority:
            return f"Userinfo section before the host: {authority}"
    if _HEX_HOST_RE.match(host) or _DEC_HOST_RE.match(host):
        return f"Host written in non-dotted numeric notation: {host}"
    decoded_once = unquote(original)
    if decoded_once != original and unquote(decoded_once) != decoded_once:
        return "URL is percent-encoded more than once"
    encoded_count = original.count("%")
    if encoded_count >= 8:
        return f"URL contains {encoded_count} percent-encoded sequences"
    if re.search(r"%(?:25|3a|2f|40)", original, re.IGNORECASE) and "%25" in original:
        return "Double-encoded reserved characters in URL"
    if any(ord(ch) in (0x200B, 0x200C, 0x200D, 0xFEFF) for ch in original):
        return "URL contains zero-width characters"
    return None


def _credential_path_hit(url: ParsedUrl) -> str | None:
    haystack = f"{(url.path or '')}{(url.query or '')}".lower()
    for token in _CREDENTIAL_PATH_TOKENS:
        if token in haystack:
            return token
    return None


def analyze_urls(email: ParsedEmail, recipient_addresses: list[str] | None = None) -> AnalyzerOutput:
    urls = extract_urls(email)
    out = AnalyzerOutput()
    sender_domain = email.from_addr.domain
    recipients = {a.lower() for a in (recipient_addresses or []) if a}

    if not urls:
        out.observations["urls"] = []
        return out

    # A per-URL score so the UI can rank links; separate from the message risk score.
    def bump(url: ParsedUrl, rule_id: str, points: int, detail: str) -> None:
        url.signals.append({"rule_id": rule_id, "detail": detail})
        url.risk_score = min(100, url.risk_score + points)

    ip_urls: list[ParsedUrl] = []
    http_urls: list[ParsedUrl] = []
    puny_urls: list[ParsedUrl] = []
    shortener_urls: list[ParsedUrl] = []
    deep_urls: list[ParsedUrl] = []
    brand_sub_urls: list[tuple[ParsedUrl, str, str]] = []
    mismatch_urls: list[tuple[ParsedUrl, str]] = []
    credential_urls: list[tuple[ParsedUrl, str]] = []
    obfuscated_urls: list[tuple[ParsedUrl, str]] = []
    risky_tld_urls: list[ParsedUrl] = []
    embedded_email_urls: list[ParsedUrl] = []

    for url in urls:
        if url.is_ip_literal:
            ip_urls.append(url)
            bump(url, "url.ip_literal", 35, f"Host is a bare IP address ({url.hostname})")
        if url.scheme == "http" and not url.is_ip_literal:
            http_urls.append(url)
            bump(url, "url.insecure_scheme", 15, "Link uses unencrypted HTTP")
        if url.is_punycode:
            puny_urls.append(url)
            bump(url, "url.punycode", 30, f"Punycode hostname decodes to {url.unicode_hostname}")
        if url.is_shortener:
            shortener_urls.append(url)
            bump(url, "url.shortener", 20, f"{url.registered_domain} is a URL shortening service")

        depth = subdomain_depth(url.hostname)
        if depth >= 4:
            deep_urls.append(url)
            bump(url, "url.excessive_subdomains", 15, f"{depth} levels of subdomain nesting")

        brand_hit = _brand_in_subdomain(url.hostname)
        if brand_hit:
            brand, legit = brand_hit
            brand_sub_urls.append((url, brand, legit))
            bump(url, "url.brand_in_subdomain", 45, f"'{brand}' appears in the subdomain of {url.registered_domain}")

        text_host = _host_from_text(url.anchor_text)
        if text_host and url.hostname and not same_registered_domain(text_host, url.hostname):
            mismatch_urls.append((url, text_host))
            bump(url, "url.anchor_mismatch", 40, f"Link text shows {text_host}, destination is {url.hostname}")

        token = _credential_path_hit(url)
        if token and not (sender_domain and same_registered_domain(url.hostname, sender_domain)):
            credential_urls.append((url, token))
            bump(url, "url.credential_path", 20, f"Path or query contains '{token}'")

        obfuscation = _is_obfuscated(url)
        if obfuscation:
            obfuscated_urls.append((url, obfuscation))
            bump(url, "url.obfuscation", 25, obfuscation)

        url_tld = tld_of(url.hostname)
        if url_tld and url_tld in HIGH_RISK_TLDS:
            risky_tld_urls.append(url)
            bump(url, "url.suspicious_tld", 12, f".{url_tld} is a high-abuse top-level domain")

        haystack = f"{url.path or ''}?{url.query or ''}"
        found_email = _EMAIL_IN_URL_RE.search(unquote(haystack))
        if found_email and (not recipients or found_email.group(0).lower() in recipients):
            embedded_email_urls.append(url)
            bump(url, "url.embedded_email", 8, f"Recipient address embedded: {found_email.group(0)}")

    def url_evidence(items: list[ParsedUrl], limit: int = 5) -> list[Evidence]:
        return [Evidence("URL", u.normalized_url[:400], "url") for u in items[:limit]]

    if ip_urls:
        out.signals.append(
            Signal(
                "url.ip_literal",
                url_evidence(ip_urls) + [Evidence("Host", ip_urls[0].hostname or "", "mono")],
                confidence=0.9,
                intensity=min(2.0, 1.0 + 0.25 * (len(ip_urls) - 1)),
                target=ip_urls[0].normalized_url,
            )
        )
    if puny_urls:
        out.signals.append(
            Signal(
                "url.punycode",
                url_evidence(puny_urls)
                + [
                    Evidence("Punycode host", puny_urls[0].hostname or "", "mono"),
                    Evidence("Decodes to", puny_urls[0].unicode_hostname or "", "mono"),
                ],
                confidence=0.85,
                target=puny_urls[0].normalized_url,
            )
        )
    if brand_sub_urls:
        url, brand, legit = brand_sub_urls[0]
        out.signals.append(
            Signal(
                "url.brand_in_subdomain",
                [
                    Evidence("Link", url.normalized_url[:400], "url"),
                    Evidence("Brand referenced", brand, "text"),
                    Evidence("Actual registrable domain", url.registered_domain or "", "mono"),
                    Evidence("Legitimate domain", legit, "mono"),
                ],
                confidence=0.92,
                intensity=min(1.6, 1.0 + 0.2 * (len(brand_sub_urls) - 1)),
                target=url.normalized_url,
            )
        )
    if mismatch_urls:
        url, text_host = mismatch_urls[0]
        out.signals.append(
            Signal(
                "url.anchor_mismatch",
                [
                    Evidence("Displayed link text", url.anchor_text or "", "text"),
                    Evidence("Domain shown to the reader", text_host, "mono"),
                    Evidence("Actual destination", url.normalized_url[:400], "url"),
                    Evidence("Actual host", url.hostname or "", "mono"),
                ],
                confidence=0.9,
                intensity=min(1.8, 1.0 + 0.2 * (len(mismatch_urls) - 1)),
                target=url.normalized_url,
            )
        )
    if obfuscated_urls:
        url, reason = obfuscated_urls[0]
        out.signals.append(
            Signal(
                "url.obfuscation",
                [
                    Evidence("Link", url.original_url[:400], "url"),
                    Evidence("Technique", reason, "text"),
                ],
                confidence=0.8,
                target=url.normalized_url,
            )
        )
    if shortener_urls:
        out.signals.append(
            Signal(
                "url.shortener",
                url_evidence(shortener_urls)
                + [Evidence("Service", shortener_urls[0].registered_domain or "", "mono")],
                confidence=0.75,
                target=shortener_urls[0].normalized_url,
            )
        )
    if credential_urls:
        url, token = credential_urls[0]
        out.signals.append(
            Signal(
                "url.credential_path",
                [
                    Evidence("Link", url.normalized_url[:400], "url"),
                    Evidence("Matched path token", token, "mono"),
                    Evidence("Sender domain", sender_domain or "unknown", "mono"),
                    Evidence("Link domain", url.registered_domain or "", "mono"),
                ],
                confidence=0.7,
                intensity=min(1.5, 1.0 + 0.15 * (len(credential_urls) - 1)),
                target=url.normalized_url,
            )
        )
    if http_urls:
        out.signals.append(
            Signal("url.insecure_scheme", url_evidence(http_urls), confidence=0.7, target=http_urls[0].normalized_url)
        )
    if deep_urls:
        out.signals.append(
            Signal(
                "url.excessive_subdomains",
                [
                    Evidence("Link", deep_urls[0].normalized_url[:400], "url"),
                    Evidence("Subdomain levels", str(subdomain_depth(deep_urls[0].hostname)), "mono"),
                    Evidence("Registrable domain", deep_urls[0].registered_domain or "", "mono"),
                ],
                confidence=0.6,
                target=deep_urls[0].normalized_url,
            )
        )
    if risky_tld_urls:
        out.signals.append(
            Signal(
                "url.suspicious_tld",
                url_evidence(risky_tld_urls)
                + [Evidence("Top-level domain", f".{tld_of(risky_tld_urls[0].hostname)}", "mono")],
                confidence=0.6,
                target=risky_tld_urls[0].normalized_url,
            )
        )
    if embedded_email_urls:
        out.signals.append(
            Signal("url.embedded_email", url_evidence(embedded_email_urls), confidence=0.7)
        )

    external = [u for u in urls if u.registered_domain]
    if sender_domain and external and not any(
        same_registered_domain(u.hostname, sender_domain) for u in external
    ):
        out.signals.append(
            Signal(
                "url.mismatched_sender_domain",
                [
                    Evidence("Sender domain", sender_domain, "mono"),
                    Evidence(
                        "Link domains",
                        ", ".join(sorted({u.registered_domain or "" for u in external}))[:400],
                        "mono",
                    ),
                ],
                confidence=0.5,
            )
        )

    for url in urls:
        url.risk_score = min(100, url.risk_score)
    out.observations["urls"] = urls
    return out

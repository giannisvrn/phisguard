"""Domain/host helpers used by several analyzers.

Registered-domain extraction uses a curated list of multi-label public suffixes rather
than the full Public Suffix List: it covers the suffixes that actually show up in mail
triage, keeps the container dependency-free, and degrades to "last two labels" — which is
correct for the overwhelming majority of domains.
"""

from __future__ import annotations

import ipaddress
import re

# Multi-label public suffixes. Anything not listed falls back to the last two labels.
MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk", "police.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
        "co.za", "org.za", "net.za", "gov.za", "ac.za",
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.mx", "org.mx", "gob.mx",
        "com.ar", "gob.ar", "org.ar",
        "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "lg.jp",
        "co.kr", "or.kr", "go.kr", "re.kr",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.hk", "org.hk", "gov.hk", "edu.hk",
        "com.sg", "edu.sg", "gov.sg", "org.sg",
        "com.tw", "org.tw", "gov.tw", "edu.tw",
        "com.tr", "gov.tr", "org.tr", "edu.tr",
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in",
        "com.my", "org.my", "gov.my", "edu.my",
        "com.ph", "gov.ph", "edu.ph",
        "com.vn", "gov.vn", "edu.vn",
        "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
        "com.ua", "gov.ua", "org.ua",
        "com.ru", "org.ru", "net.ru",
        "gr.com", "com.gr", "edu.gr", "gov.gr", "org.gr", "net.gr",
        "com.es", "org.es", "gob.es", "edu.es",
        "com.pt", "gov.pt", "edu.pt",
        "co.il", "org.il", "gov.il", "ac.il",
        "com.sa", "gov.sa", "edu.sa",
        "com.eg", "gov.eg", "edu.eg",
        "com.ng", "gov.ng", "edu.ng",
        "co.ke", "go.ke", "ac.ke",
        "com.co", "gov.co", "edu.co",
        "com.pe", "gob.pe",
        "com.uy", "gub.uy",
        "com.ec", "gob.ec",
        "co.id", "web.id", "go.id", "ac.id",
        "com.pk", "gov.pk", "edu.pk",
        "com.bd", "gov.bd",
        "co.th", "in.th", "go.th", "ac.th",
        "github.io", "gitlab.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
        "netlify.app", "vercel.app", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
        "s3.amazonaws.com", "blob.core.windows.net", "appspot.com", "glitch.me", "repl.co",
        "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com", "sharepoint.com",
        "r2.dev", "onrender.com", "surge.sh", "000webhostapp.com", "duckdns.org",
    }
)

# TLDs disproportionately abused in phishing (Spamhaus / Interisle "most abused" cohorts).
HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "zip", "mov", "top", "xyz", "click", "link", "live", "gq", "cf", "ml", "ga", "tk",
        "work", "rest", "fit", "buzz", "cyou", "sbs", "cfd", "icu", "quest", "monster",
        "bar", "casa", "beauty", "hair", "skin", "makeup", "mom", "lol", "autos", "bond",
        "loan", "date", "download", "review", "country", "stream", "gdn", "racing", "win",
        "party", "science", "accountant", "cricket", "faith", "men", "trade", "webcam",
        "su", "cn", "ru", "pw", "wang", "shop", "info", "vip", "online", "site", "space",
        "store", "tech", "website", "fun", "life", "world", "today", "help", "support",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly",
        "bl.ink", "lnkd.in", "shorturl.at", "rebrand.ly", "cutt.ly", "rb.gy", "tiny.cc",
        "shorte.st", "bc.vc", "soo.gd", "s2r.co", "clicky.me", "budurl.com", "qr.ae",
        "v.gd", "x.co", "u.to", "j.mp", "trib.al", "mcaf.ee", "db.tt", "po.st", "urlz.fr",
        "1url.com", "linktr.ee", "shrtco.de", "t.ly", "shorturl.com", "short.io", "chl.li",
    }
)

# Brands most frequently impersonated. Used only to look for *lookalikes* of these names
# in hostnames — never to whitelist or blacklist an actual domain.
IMPERSONATED_BRANDS: dict[str, tuple[str, ...]] = {
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com"),
    "office365": ("microsoft.com", "office.com", "office365.com"),
    "outlook": ("microsoft.com", "outlook.com", "live.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("apple.com", "icloud.com"),
    "google": ("google.com", "gmail.com", "googlemail.com"),
    "gmail": ("google.com", "gmail.com", "googlemail.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "barclays": ("barclays.co.uk", "barclays.com"),
    "santander": ("santander.com", "santander.co.uk"),
    "revolut": ("revolut.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "dhl": ("dhl.com", "dhl.de"),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "usps": ("usps.com",),
    "netsuite": ("netsuite.com",),
    "salesforce": ("salesforce.com",),
    "okta": ("okta.com",),
    "zoom": ("zoom.us", "zoom.com"),
    "slack": ("slack.com",),
    "stripe": ("stripe.com",),
    "shopify": ("shopify.com",),
    "steam": ("steampowered.com", "valvesoftware.com"),
}

# Free/consumer mail providers — a business-looking sender using one is a weak signal.
FREEMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "hotmail.com", "outlook.com",
        "live.com", "aol.com", "icloud.com", "me.com", "mail.com", "gmx.com", "gmx.de",
        "yandex.com", "yandex.ru", "protonmail.com", "proton.me", "zoho.com", "tutanota.com",
        "mail.ru", "inbox.lv", "hotmail.co.uk", "web.de", "free.fr", "libero.it",
    }
)

_HOMOGLYPHS = str.maketrans(
    {
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
        "$": "s", "@": "a", "!": "i", "|": "l",
    }
)

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def normalize_hostname(hostname: str | None) -> str | None:
    if not hostname:
        return None
    host = hostname.strip().strip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host or None


def is_ip_literal(hostname: str | None) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def registered_domain(hostname: str | None) -> str | None:
    """The registrable domain (eTLD+1) for a hostname."""
    host = normalize_hostname(hostname)
    if not host or is_ip_literal(host):
        return host
    labels = host.split(".")
    if len(labels) < 2:
        return host
    last_two = ".".join(labels[-2:])
    last_three = ".".join(labels[-3:]) if len(labels) >= 3 else None
    if last_three and last_three in MULTI_LABEL_SUFFIXES and len(labels) >= 4:
        return ".".join(labels[-4:])
    if last_two in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def tld_of(hostname: str | None) -> str | None:
    host = normalize_hostname(hostname)
    if not host or is_ip_literal(host) or "." not in host:
        return None
    return host.rsplit(".", 1)[-1]


def subdomain_depth(hostname: str | None) -> int:
    host = normalize_hostname(hostname)
    if not host or is_ip_literal(host):
        return 0
    reg = registered_domain(host) or host
    if host == reg:
        return 0
    prefix = host[: -(len(reg) + 1)]
    return len([label for label in prefix.split(".") if label])


def same_registered_domain(a: str | None, b: str | None) -> bool:
    ra, rb = registered_domain(a), registered_domain(b)
    return bool(ra and rb and ra == rb)


# RFC 5737 / 3849 documentation ranges. They are never routable, but they are also not
# "inside the network", so mail-path analysis must not read them as an internal origin.
_DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def is_documentation_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in net for net in _DOCUMENTATION_NETWORKS)


def is_internal_ip(value: str | None) -> bool:
    """True only for addresses that genuinely denote the local network.

    Narrower than `is_private_host`, which is the SSRF guard and errs toward blocking.
    """
    if not value:
        return False
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if is_documentation_ip(value):
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def is_private_host(hostname: str | None) -> bool:
    """True for anything that must never be fetched from the server (SSRF guard)."""
    host = normalize_hostname(hostname)
    if not host:
        return True
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
        return True
    if host.endswith((".internal", ".local", ".lan", ".home", ".corp", ".intranet")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def levenshtein(a: str, b: str, cap: int = 4) -> int:
    """Bounded edit distance — returns `cap + 1` once the distance provably exceeds cap."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            current.append(
                min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb))
            )
        if min(current) > cap:
            return cap + 1
        previous = current
    return previous[-1]


def deskeleton(value: str) -> str:
    """Collapse common homoglyph substitutions so `paypa1` matches `paypal`."""
    return value.translate(_HOMOGLYPHS)


def brand_lookalike(hostname: str | None) -> tuple[str, str] | None:
    """Return `(brand, legitimate_domain)` when a hostname imitates a known brand
    without belonging to it. Returns None for the brand's real domains."""
    host = normalize_hostname(hostname)
    if not host or is_ip_literal(host):
        return None
    reg = registered_domain(host) or host
    sld = reg.split(".")[0]
    flat = deskeleton(re.sub(r"[^a-z0-9]", "", host))
    sld_flat = deskeleton(re.sub(r"[^a-z0-9]", "", sld))

    for brand, legit_domains in IMPERSONATED_BRANDS.items():
        if any(reg == d or reg.endswith("." + d) for d in legit_domains):
            return None
    for brand, legit_domains in IMPERSONATED_BRANDS.items():
        if brand in flat:
            return brand, legit_domains[0]
        if len(sld_flat) >= 5 and levenshtein(sld_flat, brand, cap=2) <= 2:
            return brand, legit_domains[0]
    return None


def is_valid_hostname(hostname: str | None) -> bool:
    host = normalize_hostname(hostname)
    if not host or len(host) > 253:
        return False
    if is_ip_literal(host):
        return True
    labels = host.split(".")
    return len(labels) >= 2 and all(_LABEL_RE.match(label) for label in labels)

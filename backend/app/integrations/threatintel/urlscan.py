"""urlscan.io search-API lookups.

Only the *search* API is used. Submitting a scan would cause urlscan to visit the URL on
our behalf, which is a live interaction with attacker infrastructure and can tip off a
campaign; PhishGuard reads existing public scan results instead.
"""

from __future__ import annotations

import httpx

from app.core.config import settings
from app.core.logging import get_logger
from app.integrations.threatintel.base import IntelVerdict, ProviderNotConfigured, ThreatIntelProvider
from app.models.enums import IndicatorType, Reputation

logger = get_logger(__name__)

SEARCH_ENDPOINT = "https://urlscan.io/api/v1/search/"


class UrlscanProvider(ThreatIntelProvider):
    name = "urlscan"
    display_name = "urlscan.io"
    documentation_url = "https://urlscan.io/docs/api/"
    supported_types = frozenset({IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.IP})
    rate_limit_per_minute = 30

    def __init__(self) -> None:
        if not self.is_configured():
            raise ProviderNotConfigured("URLSCAN_API_KEY is not set.")
        self._api_key = settings.URLSCAN_API_KEY

    @classmethod
    def is_configured(cls) -> bool:
        return bool(settings.URLSCAN_API_KEY)

    def _query(self, indicator_type: IndicatorType, value: str) -> str:
        escaped = value.replace('"', "")
        if indicator_type is IndicatorType.DOMAIN:
            return f'page.domain:"{escaped}"'
        if indicator_type is IndicatorType.IP:
            return f'page.ip:"{escaped}"'
        return f'page.url:"{escaped}"'

    def lookup(self, indicator_type: IndicatorType, value: str) -> IntelVerdict:
        if not self.supports(indicator_type):
            return self._failure(indicator_type, value, "Indicator type not supported by this provider.")
        try:
            response = httpx.get(
                SEARCH_ENDPOINT,
                params={"q": self._query(indicator_type, value), "size": 10},
                headers={"API-Key": self._api_key, "accept": "application/json"},
                timeout=settings.THREAT_INTEL_TIMEOUT_SECONDS,
                follow_redirects=False,
            )
        except httpx.TimeoutException:
            return self._failure(indicator_type, value, "urlscan.io request timed out.")
        except httpx.HTTPError as exc:
            return self._failure(indicator_type, value, f"urlscan.io request failed: {type(exc).__name__}")

        if response.status_code == 401:
            return self._failure(indicator_type, value, "urlscan.io rejected the API key.")
        if response.status_code == 429:
            return self._failure(indicator_type, value, "urlscan.io rate limit reached.")
        if response.status_code >= 400:
            return self._failure(indicator_type, value, f"urlscan.io returned HTTP {response.status_code}.")

        try:
            results = (response.json() or {}).get("results") or []
        except ValueError:
            return self._failure(indicator_type, value, "urlscan.io returned an unexpected response.")

        if not results:
            return IntelVerdict(
                provider=self.name,
                indicator_type=indicator_type,
                indicator_value=value,
                reputation=Reputation.UNKNOWN,
                detail={"note": "No public scans found for this indicator."},
            )

        malicious = 0
        categories: set[str] = set()
        for result in results:
            verdicts = result.get("verdicts") or {}
            overall = verdicts.get("overall") or {}
            if overall.get("malicious"):
                malicious += 1
            for tag in (overall.get("categories") or [])[:4]:
                categories.add(str(tag))
            for brand in (overall.get("brands") or [])[:4]:
                name = brand.get("name") if isinstance(brand, dict) else brand
                if name:
                    categories.add(f"Impersonates {name}")

        if malicious >= 2:
            reputation = Reputation.MALICIOUS
        elif malicious == 1:
            reputation = Reputation.SUSPICIOUS
        else:
            reputation = Reputation.UNKNOWN

        first = results[0]
        return IntelVerdict(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=value,
            reputation=reputation,
            malicious_count=malicious,
            harmless_count=max(0, len(results) - malicious),
            categories=sorted(categories)[:8],
            score=round(malicious / len(results), 4),
            permalink=first.get("result"),
            detail={"scans_found": len(results), "last_seen": first.get("task", {}).get("time")},
        )

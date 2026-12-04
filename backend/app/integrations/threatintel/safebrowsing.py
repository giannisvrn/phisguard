"""Google Safe Browsing v4 lookups."""

from __future__ import annotations

import httpx

from app.core.config import settings
from app.core.logging import get_logger
from app.integrations.threatintel.base import IntelVerdict, ProviderNotConfigured, ThreatIntelProvider
from app.models.enums import IndicatorType, Reputation

logger = get_logger(__name__)

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

_THREAT_LABELS = {
    "MALWARE": "Malware distribution",
    "SOCIAL_ENGINEERING": "Phishing / social engineering",
    "UNWANTED_SOFTWARE": "Unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "Potentially harmful application",
}


class SafeBrowsingProvider(ThreatIntelProvider):
    name = "google_safe_browsing"
    display_name = "Google Safe Browsing"
    documentation_url = "https://developers.google.com/safe-browsing/v4"
    supported_types = frozenset({IndicatorType.URL, IndicatorType.DOMAIN})
    rate_limit_per_minute = 60

    def __init__(self) -> None:
        if not self.is_configured():
            raise ProviderNotConfigured("GOOGLE_SAFE_BROWSING_API_KEY is not set.")
        self._api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY

    @classmethod
    def is_configured(cls) -> bool:
        return bool(settings.GOOGLE_SAFE_BROWSING_API_KEY)

    def lookup(self, indicator_type: IndicatorType, value: str) -> IntelVerdict:
        if not self.supports(indicator_type):
            return self._failure(indicator_type, value, "Indicator type not supported by this provider.")

        target = value if "://" in value else f"http://{value}"
        body = {
            "client": {"clientId": "phishguard", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": list(_THREAT_LABELS.keys()),
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": target}],
            },
        }
        try:
            response = httpx.post(
                ENDPOINT,
                params={"key": self._api_key},
                json=body,
                timeout=settings.THREAT_INTEL_TIMEOUT_SECONDS,
                follow_redirects=False,
            )
        except httpx.TimeoutException:
            return self._failure(indicator_type, value, "Safe Browsing request timed out.")
        except httpx.HTTPError as exc:
            return self._failure(indicator_type, value, f"Safe Browsing request failed: {type(exc).__name__}")

        if response.status_code in (400, 403):
            return self._failure(indicator_type, value, "Safe Browsing rejected the API key or request.")
        if response.status_code == 429:
            return self._failure(indicator_type, value, "Safe Browsing rate limit reached.")
        if response.status_code >= 400:
            return self._failure(indicator_type, value, f"Safe Browsing returned HTTP {response.status_code}.")

        try:
            payload = response.json()
        except ValueError:
            return self._failure(indicator_type, value, "Safe Browsing returned an unexpected response.")

        matches = payload.get("matches") or []
        if not matches:
            # Safe Browsing only answers about known-bad entries; silence is not a clean bill
            # of health, so we report harmless rather than asserting safety.
            return IntelVerdict(
                provider=self.name,
                indicator_type=indicator_type,
                indicator_value=value,
                reputation=Reputation.HARMLESS,
                harmless_count=1,
                detail={"note": "Not present on any Safe Browsing threat list."},
            )

        categories = sorted({_THREAT_LABELS.get(m.get("threatType", ""), m.get("threatType", "")) for m in matches})
        return IntelVerdict(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=value,
            reputation=Reputation.MALICIOUS,
            malicious_count=len(matches),
            categories=[c for c in categories if c],
            score=1.0,
            detail={"platform_types": sorted({m.get("platformType", "") for m in matches})},
        )

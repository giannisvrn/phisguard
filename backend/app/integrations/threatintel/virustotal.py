"""VirusTotal v3 reputation lookups."""

from __future__ import annotations

import base64
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import settings
from app.core.logging import get_logger
from app.integrations.threatintel.base import IntelVerdict, ProviderNotConfigured, ThreatIntelProvider
from app.models.enums import IndicatorType, Reputation

logger = get_logger(__name__)

API_ROOT = "https://www.virustotal.com/api/v3"


class VirusTotalProvider(ThreatIntelProvider):
    name = "virustotal"
    display_name = "VirusTotal"
    documentation_url = "https://docs.virustotal.com/reference/overview"
    supported_types = frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.HASH}
    )
    rate_limit_per_minute = 4  # public API tier

    def __init__(self) -> None:
        if not self.is_configured():
            raise ProviderNotConfigured("VIRUSTOTAL_API_KEY is not set.")
        self._api_key = settings.VIRUSTOTAL_API_KEY

    @classmethod
    def is_configured(cls) -> bool:
        return bool(settings.VIRUSTOTAL_API_KEY)

    def _path(self, indicator_type: IndicatorType, value: str) -> str:
        # The indicator is attacker-influenced (it came out of an analysed message), so it
        # is percent-encoded with an empty `safe` set: it can only ever be one path
        # segment, never a traversal into a different endpoint.
        if indicator_type is IndicatorType.URL:
            # VT identifies URLs by their unpadded base64url encoding.
            encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            return f"/urls/{quote(encoded, safe='')}"
        if indicator_type is IndicatorType.DOMAIN:
            return f"/domains/{quote(value, safe='')}"
        if indicator_type is IndicatorType.IP:
            return f"/ip_addresses/{quote(value, safe='')}"
        return f"/files/{quote(value, safe='')}"

    def lookup(self, indicator_type: IndicatorType, value: str) -> IntelVerdict:
        if not self.supports(indicator_type):
            return self._failure(indicator_type, value, "Indicator type not supported by this provider.")
        url = f"{API_ROOT}{self._path(indicator_type, value)}"
        try:
            response = httpx.get(
                url,
                headers={"x-apikey": self._api_key, "accept": "application/json"},
                timeout=settings.THREAT_INTEL_TIMEOUT_SECONDS,
                # Never follow a redirect: the request must reach the provider's own API
                # and nowhere else, even if the response tries to send it elsewhere.
                follow_redirects=False,
            )
        except httpx.TimeoutException:
            return self._failure(indicator_type, value, "VirusTotal request timed out.")
        except httpx.HTTPError as exc:
            return self._failure(indicator_type, value, f"VirusTotal request failed: {type(exc).__name__}")

        if response.status_code == 404:
            # Not an error: VT simply has no record of this observable.
            return IntelVerdict(
                provider=self.name,
                indicator_type=indicator_type,
                indicator_value=value,
                reputation=Reputation.UNKNOWN,
                detail={"note": "No record in VirusTotal."},
            )
        if response.status_code == 401:
            return self._failure(indicator_type, value, "VirusTotal rejected the API key.")
        if response.status_code == 429:
            return self._failure(indicator_type, value, "VirusTotal rate limit reached.")
        if response.status_code >= 400:
            return self._failure(indicator_type, value, f"VirusTotal returned HTTP {response.status_code}.")

        try:
            payload: dict[str, Any] = response.json()
            attributes = payload["data"]["attributes"]
        except (ValueError, KeyError, TypeError):
            return self._failure(indicator_type, value, "VirusTotal returned an unexpected response.")

        stats = attributes.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total = malicious + suspicious + harmless + undetected

        # A single vendor detection is noise; require corroboration before "malicious".
        if malicious >= 3:
            reputation = Reputation.MALICIOUS
        elif malicious >= 1 or suspicious >= 2:
            reputation = Reputation.SUSPICIOUS
        elif total > 0:
            reputation = Reputation.HARMLESS
        else:
            reputation = Reputation.UNKNOWN

        categories = sorted({str(v) for v in (attributes.get("categories") or {}).values()})[:8]
        return IntelVerdict(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=value,
            reputation=reputation,
            score=round(malicious / total, 4) if total else None,
            malicious_count=malicious,
            suspicious_count=suspicious,
            harmless_count=harmless,
            categories=categories,
            permalink=self._permalink(indicator_type, value),
            detail={
                "engines_total": total,
                "reputation_score": attributes.get("reputation"),
                "creation_date": attributes.get("creation_date"),
                "registrar": attributes.get("registrar"),
                "type_description": attributes.get("type_description"),
            },
        )

    def _permalink(self, indicator_type: IndicatorType, value: str) -> str:
        if indicator_type is IndicatorType.URL:
            encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            return f"https://www.virustotal.com/gui/url/{encoded}"
        if indicator_type is IndicatorType.DOMAIN:
            return f"https://www.virustotal.com/gui/domain/{value}"
        if indicator_type is IndicatorType.IP:
            return f"https://www.virustotal.com/gui/ip-address/{value}"
        return f"https://www.virustotal.com/gui/file/{value}"

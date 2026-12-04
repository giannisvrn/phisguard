"""Threat intelligence provider contract.

Providers are optional and interchangeable. Nothing outside this package names a specific
vendor: callers ask the registry for whatever is configured, and the system produces a
complete analysis when the answer is "nothing".
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any

from app.models.enums import IndicatorType, Reputation


@dataclass(slots=True)
class IntelVerdict:
    """One provider's opinion about one observable."""

    provider: str
    indicator_type: IndicatorType
    indicator_value: str
    reputation: Reputation = Reputation.UNKNOWN
    score: float | None = None
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    categories: list[str] = field(default_factory=list)
    permalink: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    succeeded: bool = True
    error: str | None = None
    from_cache: bool = False

    @property
    def is_actionable(self) -> bool:
        return self.succeeded and self.reputation in (Reputation.MALICIOUS, Reputation.SUSPICIOUS)

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "indicator_type": self.indicator_type.value,
            "indicator_value": self.indicator_value,
            "reputation": self.reputation.value,
            "score": self.score,
            "malicious_count": self.malicious_count,
            "suspicious_count": self.suspicious_count,
            "harmless_count": self.harmless_count,
            "categories": self.categories,
            "permalink": self.permalink,
            "succeeded": self.succeeded,
            "error": self.error,
            "from_cache": self.from_cache,
        }


class ProviderNotConfigured(Exception):
    """Raised at construction when required credentials are absent."""


class ThreatIntelProvider(abc.ABC):
    """Base class for reputation providers.

    Implementations must be side-effect free with respect to the analysed message: they may
    submit an *indicator* (a URL string, a domain, a hash) to a reputation service, but must
    never upload message content or attachment bytes, and must never fetch a suspicious URL
    themselves.
    """

    name: str = "provider"
    display_name: str = "Provider"
    documentation_url: str = ""
    supported_types: frozenset[IndicatorType] = frozenset()
    # Requests per minute the free tier allows; the registry paces lookups to stay under it.
    rate_limit_per_minute: int = 60

    @classmethod
    @abc.abstractmethod
    def is_configured(cls) -> bool:
        """True when the credentials this provider needs are present."""

    def supports(self, indicator_type: IndicatorType) -> bool:
        return indicator_type in self.supported_types

    @abc.abstractmethod
    def lookup(self, indicator_type: IndicatorType, value: str) -> IntelVerdict:
        """Look one indicator up. Must never raise: return a failed verdict instead."""

    def _failure(self, indicator_type: IndicatorType, value: str, message: str) -> IntelVerdict:
        return IntelVerdict(
            provider=self.name,
            indicator_type=indicator_type,
            indicator_value=value,
            succeeded=False,
            error=message,
        )

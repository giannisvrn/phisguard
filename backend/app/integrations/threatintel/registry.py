"""Provider registry, cache and rate limiting.

This is the only module the analysis pipeline talks to. It:

* discovers which providers have credentials, and reports honestly when none do;
* serves verdicts from the database cache before making any network call;
* paces requests to stay inside each provider's documented rate limit;
* isolates failures, so one dead provider degrades a component rather than the analysis.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.integrations.threatintel.base import IntelVerdict, ProviderNotConfigured, ThreatIntelProvider
from app.integrations.threatintel.safebrowsing import SafeBrowsingProvider
from app.integrations.threatintel.urlscan import UrlscanProvider
from app.integrations.threatintel.virustotal import VirusTotalProvider
from app.models.enums import IndicatorType, Reputation
from app.models.intel import ThreatIntelResult

logger = get_logger(__name__)

# Registration order is lookup order. Add a provider by adding its class here.
PROVIDER_CLASSES: tuple[type[ThreatIntelProvider], ...] = (
    VirusTotalProvider,
    SafeBrowsingProvider,
    UrlscanProvider,
)

# Per-indicator budget so one message with 200 links cannot exhaust a rate limit.
MAX_LOOKUPS_PER_ANALYSIS = 12


@dataclass(slots=True)
class ProviderStatus:
    name: str
    display_name: str
    configured: bool
    documentation_url: str
    supported_types: list[str]
    env_var: str


_ENV_VARS = {
    "virustotal": "VIRUSTOTAL_API_KEY",
    "google_safe_browsing": "GOOGLE_SAFE_BROWSING_API_KEY",
    "urlscan": "URLSCAN_API_KEY",
}


class _RateLimiter:
    """Sliding-window limiter, shared per provider across worker threads."""

    def __init__(self) -> None:
        self._windows: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def acquire(self, provider: str, per_minute: int, max_wait: float = 5.0) -> bool:
        deadline = time.monotonic() + max_wait
        while True:
            with self._lock:
                window = self._windows.setdefault(provider, deque())
                now = time.monotonic()
                while window and now - window[0] > 60.0:
                    window.popleft()
                if len(window) < per_minute:
                    window.append(now)
                    return True
                wait_for = 60.0 - (now - window[0])
            if time.monotonic() + wait_for > deadline:
                return False
            time.sleep(min(wait_for, 0.5))


_rate_limiter = _RateLimiter()


def provider_statuses() -> list[ProviderStatus]:
    return [
        ProviderStatus(
            name=cls.name,
            display_name=cls.display_name,
            configured=cls.is_configured(),
            documentation_url=cls.documentation_url,
            supported_types=sorted(t.value for t in cls.supported_types),
            env_var=_ENV_VARS.get(cls.name, ""),
        )
        for cls in PROVIDER_CLASSES
    ]


def active_providers() -> list[ThreatIntelProvider]:
    providers: list[ThreatIntelProvider] = []
    for cls in PROVIDER_CLASSES:
        if not cls.is_configured():
            continue
        try:
            providers.append(cls())
        except ProviderNotConfigured:
            continue
        except Exception as exc:  # never let a provider break startup
            logger.warning("Threat intel provider %s failed to initialise: %s", cls.name, type(exc).__name__)
    return providers


def any_provider_configured() -> bool:
    return any(cls.is_configured() for cls in PROVIDER_CLASSES)


# --------------------------------------------------------------------------- cache
def _cache_get(db: Session, provider: str, indicator_type: IndicatorType, value: str) -> IntelVerdict | None:
    try:
        row = db.execute(
            select(ThreatIntelResult).where(
                ThreatIntelResult.provider == provider,
                ThreatIntelResult.indicator_type == indicator_type,
                ThreatIntelResult.indicator_value == value,
            )
        ).scalar_one_or_none()
    except SQLAlchemyError:
        return None
    if row is None:
        return None
    expires = row.expires_at
    if expires and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires and expires < datetime.now(timezone.utc):
        return None
    return IntelVerdict(
        provider=row.provider,
        indicator_type=IndicatorType(row.indicator_type),
        indicator_value=row.indicator_value,
        reputation=Reputation(row.reputation),
        score=row.score,
        malicious_count=row.malicious_count,
        suspicious_count=row.suspicious_count,
        harmless_count=row.harmless_count,
        categories=list(row.categories or []),
        permalink=row.permalink,
        detail=dict(row.detail or {}),
        succeeded=row.succeeded,
        error=row.error,
        from_cache=True,
    )


def _cache_put(db: Session, verdict: IntelVerdict) -> None:
    # Failures are cached briefly so a dead provider is not retried on every URL.
    ttl_hours = settings.THREAT_INTEL_CACHE_TTL_HOURS if verdict.succeeded else 1
    expires = datetime.now(timezone.utc) + timedelta(hours=max(1, ttl_hours))
    try:
        row = db.execute(
            select(ThreatIntelResult).where(
                ThreatIntelResult.provider == verdict.provider,
                ThreatIntelResult.indicator_type == verdict.indicator_type,
                ThreatIntelResult.indicator_value == verdict.indicator_value,
            )
        ).scalar_one_or_none()
        if row is None:
            row = ThreatIntelResult(
                provider=verdict.provider,
                indicator_type=verdict.indicator_type,
                indicator_value=verdict.indicator_value,
            )
            db.add(row)
        row.reputation = verdict.reputation
        row.score = verdict.score
        row.malicious_count = verdict.malicious_count
        row.suspicious_count = verdict.suspicious_count
        row.harmless_count = verdict.harmless_count
        row.categories = verdict.categories
        row.detail = verdict.detail
        row.permalink = verdict.permalink
        row.succeeded = verdict.succeeded
        row.error = verdict.error
        row.expires_at = expires
        db.flush()
    except SQLAlchemyError as exc:
        logger.warning("Could not cache threat intel verdict: %s", type(exc).__name__)
        db.rollback()


def lookup(
    db: Session,
    indicator_type: IndicatorType,
    value: str,
    providers: list[ThreatIntelProvider] | None = None,
) -> list[IntelVerdict]:
    """Query every configured provider that supports this indicator type."""
    providers = providers if providers is not None else active_providers()
    verdicts: list[IntelVerdict] = []
    for provider in providers:
        if not provider.supports(indicator_type):
            continue
        cached = _cache_get(db, provider.name, indicator_type, value)
        if cached is not None:
            verdicts.append(cached)
            continue
        if not _rate_limiter.acquire(provider.name, provider.rate_limit_per_minute):
            verdicts.append(
                IntelVerdict(
                    provider=provider.name,
                    indicator_type=indicator_type,
                    indicator_value=value,
                    succeeded=False,
                    error=f"Skipped: {provider.display_name} rate limit reached.",
                )
            )
            continue
        try:
            verdict = provider.lookup(indicator_type, value)
        except Exception as exc:  # a provider must never break an analysis
            logger.warning("Provider %s raised %s", provider.name, type(exc).__name__)
            verdict = IntelVerdict(
                provider=provider.name,
                indicator_type=indicator_type,
                indicator_value=value,
                succeeded=False,
                error=f"{provider.display_name} lookup failed unexpectedly.",
            )
        _cache_put(db, verdict)
        verdicts.append(verdict)
    return verdicts


def worst_reputation(verdicts: list[IntelVerdict]) -> Reputation:
    order = [Reputation.MALICIOUS, Reputation.SUSPICIOUS, Reputation.HARMLESS, Reputation.UNKNOWN]
    for level in order:
        if any(v.succeeded and v.reputation is level for v in verdicts):
            return level
    return Reputation.UNKNOWN

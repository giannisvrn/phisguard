"""The analysis pipeline.

Ordering matters and is deliberate:

    parse → headers → authentication → urls → content → attachments
          → domain (DNS) → threat intelligence → SCORING → AI → persist

Everything up to and including scoring is deterministic and local (DNS and reputation are
optional enrichments that only *add* signals). The AI layer runs last, reads the finished
verdict, and can never change it.

Every stage is individually fault-isolated: a stage that raises records a degraded component
and the pipeline continues, because a malformed attachment must not cost the analyst the
authentication verdict.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy.orm import Session

from app.analyzers import attachments as attachment_analyzer
from app.analyzers import authentication as auth_analyzer
from app.analyzers import content as content_analyzer
from app.analyzers import domains as domain_analyzer
from app.analyzers import headers as header_analyzer
from app.analyzers import sender as sender_analyzer
from app.analyzers import urls as url_analyzer
from app.analyzers.base import AnalyzerOutput, Evidence, ParsedEmail, ParsedUrl, Signal
from app.analyzers.netutils import registered_domain
from app.analyzers.parser import parse_email
from app.core.logging import get_logger
from app.engine.rules import get_rule
from app.engine.scoring import ENGINE_VERSION, RuleConfig, ScoreResult, score_signals
from app.integrations.threatintel import registry as ti_registry
from app.models.enums import AnalysisStage, IndicatorType, Reputation, Severity

logger = get_logger(__name__)

ProgressCallback = Callable[[AnalysisStage, int], None]


@dataclass(slots=True)
class PipelineResult:
    parsed: ParsedEmail
    score: ScoreResult
    observations: dict[str, Any]
    degraded: list[dict[str, str]] = field(default_factory=list)
    stage_log: list[dict[str, Any]] = field(default_factory=list)
    intel_verdicts: list[dict[str, Any]] = field(default_factory=list)
    urls: list[ParsedUrl] = field(default_factory=list)

    @property
    def authentication(self) -> dict[str, Any]:
        return self.observations.get("authentication", {})


def _percent(stage: AnalysisStage) -> int:
    from app.models.enums import STAGE_ORDER

    try:
        index = STAGE_ORDER.index(stage)
    except ValueError:
        return 0
    return int(round(100 * index / (len(STAGE_ORDER) - 1)))


def run_pipeline(
    raw_bytes: bytes,
    *,
    db: Session | None = None,
    rule_configs: dict[str, RuleConfig] | None = None,
    on_progress: ProgressCallback | None = None,
    enable_threat_intel: bool = True,
    enable_dns: bool = True,
) -> PipelineResult:
    """Run every analyzer over `raw_bytes` and produce a scored result."""
    stage_log: list[dict[str, Any]] = []
    degraded: list[dict[str, str]] = []
    observations: dict[str, Any] = {}
    signals: list[Signal] = []

    def announce(stage: AnalysisStage, label: str | None = None) -> None:
        from app.models.enums import STAGE_LABELS

        stage_log.append(
            {
                "stage": stage.value,
                "label": label or STAGE_LABELS.get(stage, stage.value),
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        if on_progress:
            try:
                on_progress(stage, _percent(stage))
            except Exception:
                pass  # progress reporting must never break analysis

    def run_stage(stage: AnalysisStage, label: str, fn: Callable[[], AnalyzerOutput]) -> None:
        announce(stage, label)
        started = time.perf_counter()
        try:
            output = fn()
            signals.extend(output.signals)
            observations.update(output.observations)
            degraded.extend(output.degraded)
        except Exception as exc:
            logger.exception("Analyzer stage %s failed", stage.value)
            degraded.append(
                {
                    "component": label,
                    "reason": f"{type(exc).__name__} while analysing this message.",
                    "impact": "This component was skipped. Analysis continued with the remaining detection rules.",
                }
            )
        finally:
            stage_log[-1]["duration_ms"] = int((time.perf_counter() - started) * 1000)

    # ------------------------------------------------------------------ parse
    announce(AnalysisStage.PARSING)
    parsed = parse_email(raw_bytes)
    if parsed.parse_warnings:
        degraded.append(
            {
                "component": "Message parsing",
                "reason": "; ".join(parsed.parse_warnings[:3]),
                "impact": "The message was parsed in tolerant mode; some parts may be incomplete.",
            }
        )

    recipients = [a.address for a in parsed.to_addrs + parsed.cc_addrs if a.address]

    run_stage(AnalysisStage.HEADERS, "Header analysis", lambda: header_analyzer.analyze_headers(parsed))
    run_stage(
        AnalysisStage.AUTHENTICATION,
        "Authentication analysis",
        lambda: auth_analyzer.analyze_authentication(parsed),
    )
    run_stage(AnalysisStage.HEADERS, "Sender identity analysis", lambda: sender_analyzer.analyze_sender(parsed))
    run_stage(AnalysisStage.URLS, "URL analysis", lambda: url_analyzer.analyze_urls(parsed, recipients))

    urls: list[ParsedUrl] = observations.get("urls") or []
    run_stage(
        AnalysisStage.CONTENT,
        "Content analysis",
        lambda: content_analyzer.analyze_content(parsed, has_links=bool(urls)),
    )
    run_stage(
        AnalysisStage.ATTACHMENTS,
        "Attachment analysis",
        lambda: attachment_analyzer.analyze_attachments(parsed),
    )

    # ------------------------------------------------------------------ dns
    if enable_dns:
        run_stage(
            AnalysisStage.THREAT_INTEL,
            "Domain infrastructure",
            lambda: domain_analyzer.analyze_domain(parsed.from_addr.domain),
        )
    else:
        degraded.append(
            {
                "component": "DNS resolution",
                "reason": "DNS lookups are disabled for this analysis.",
                "impact": "Domain-infrastructure rules did not run.",
            }
        )

    # ------------------------------------------------------------------ threat intel
    intel_verdicts: list[dict[str, Any]] = []
    announce(AnalysisStage.THREAT_INTEL)
    if enable_threat_intel and db is not None:
        try:
            intel_output, intel_verdicts = _threat_intel_stage(db, parsed, urls)
            signals.extend(intel_output.signals)
            observations.update(intel_output.observations)
            degraded.extend(intel_output.degraded)
        except Exception as exc:
            logger.exception("Threat intelligence stage failed")
            degraded.append(
                {
                    "component": "Threat intelligence",
                    "reason": f"Lookup failed: {type(exc).__name__}.",
                    "impact": "Analysis continued using local detection rules.",
                }
            )
    else:
        degraded.append(
            {
                "component": "Threat intelligence",
                "reason": "No provider configured."
                if not ti_registry.any_provider_configured()
                else "Threat intelligence lookups were skipped for this analysis.",
                "impact": "Local heuristic analysis completed.",
            }
        )

    # ------------------------------------------------------------------ scoring
    announce(AnalysisStage.SCORING)
    result = score_signals(signals, rule_configs)

    observations["engine_version"] = ENGINE_VERSION
    return PipelineResult(
        parsed=parsed,
        score=result,
        observations=observations,
        degraded=degraded,
        stage_log=stage_log,
        intel_verdicts=intel_verdicts,
        urls=urls,
    )


def _threat_intel_stage(
    db: Session, parsed: ParsedEmail, urls: list[ParsedUrl]
) -> tuple[AnalyzerOutput, list[dict[str, Any]]]:
    """Look up the highest-value indicators with the configured providers."""
    out = AnalyzerOutput()
    providers = ti_registry.active_providers()
    if not providers:
        out.degraded.append(
            {
                "component": "Threat intelligence",
                "reason": "No provider configured.",
                "impact": "Local heuristic analysis completed.",
            }
        )
        out.observations["threat_intel"] = {"configured": False, "verdicts": []}
        return out, []

    # Budget the lookups: riskiest URLs first, then the sender domain, then attachments.
    ranked_urls = sorted(urls, key=lambda u: u.risk_score, reverse=True)
    targets: list[tuple[IndicatorType, str]] = []
    seen: set[tuple[IndicatorType, str]] = set()

    def add_target(kind: IndicatorType, value: str | None) -> None:
        if not value:
            return
        key = (kind, value)
        if key in seen or len(targets) >= ti_registry.MAX_LOOKUPS_PER_ANALYSIS:
            return
        seen.add(key)
        targets.append(key)

    for url in ranked_urls[:6]:
        add_target(IndicatorType.URL, url.normalized_url)
    for url in ranked_urls[:4]:
        add_target(IndicatorType.DOMAIN, url.registered_domain)
    add_target(IndicatorType.DOMAIN, registered_domain(parsed.from_addr.domain))
    for attachment in parsed.attachments[:3]:
        add_target(IndicatorType.HASH, attachment.sha256)

    verdict_dicts: list[dict[str, Any]] = []
    malicious_urls: list[tuple[str, Any]] = []
    suspicious_urls: list[tuple[str, Any]] = []
    malicious_domains: list[tuple[str, Any]] = []
    malicious_hashes: list[tuple[str, Any]] = []
    failures: list[str] = []

    for indicator_type, value in targets:
        for verdict in ti_registry.lookup(db, indicator_type, value, providers):
            verdict_dicts.append(verdict.as_dict())
            if not verdict.succeeded:
                if verdict.error:
                    failures.append(f"{verdict.provider}: {verdict.error}")
                continue
            if verdict.reputation is Reputation.MALICIOUS:
                if indicator_type is IndicatorType.URL:
                    malicious_urls.append((value, verdict))
                elif indicator_type is IndicatorType.DOMAIN:
                    malicious_domains.append((value, verdict))
                elif indicator_type is IndicatorType.HASH:
                    malicious_hashes.append((value, verdict))
            elif verdict.reputation is Reputation.SUSPICIOUS and indicator_type is IndicatorType.URL:
                suspicious_urls.append((value, verdict))

    def intel_evidence(value: str, verdict) -> list[Evidence]:
        items = [
            Evidence("Indicator", value[:400], "url" if value.startswith("http") else "mono"),
            Evidence("Provider", verdict.provider, "text"),
            Evidence(
                "Provider verdict",
                f"{verdict.malicious_count} malicious / {verdict.suspicious_count} suspicious detections",
                "mono",
            ),
        ]
        if verdict.categories:
            items.append(Evidence("Categories", ", ".join(verdict.categories[:6]), "text"))
        if verdict.permalink:
            items.append(Evidence("Provider report", verdict.permalink, "url"))
        return items

    if malicious_urls:
        value, verdict = malicious_urls[0]
        out.signals.append(
            Signal(
                "reputation.malicious_url",
                intel_evidence(value, verdict),
                confidence=0.97,
                source=verdict.provider,
                target=value,
                intensity=min(1.5, 1.0 + 0.25 * (len(malicious_urls) - 1)),
            )
        )
    elif suspicious_urls:
        value, verdict = suspicious_urls[0]
        out.signals.append(
            Signal(
                "reputation.suspicious_url",
                intel_evidence(value, verdict),
                confidence=0.8,
                source=verdict.provider,
                target=value,
            )
        )
    if malicious_domains:
        value, verdict = malicious_domains[0]
        out.signals.append(
            Signal(
                "reputation.malicious_domain",
                intel_evidence(value, verdict),
                confidence=0.95,
                source=verdict.provider,
                target=value,
            )
        )
    if malicious_hashes:
        value, verdict = malicious_hashes[0]
        out.signals.append(
            Signal(
                "reputation.malicious_attachment",
                intel_evidence(value, verdict),
                confidence=0.98,
                source=verdict.provider,
                target=value,
            )
        )

    if failures:
        out.degraded.append(
            {
                "component": "Threat intelligence",
                "reason": "; ".join(sorted(set(failures))[:3]),
                "impact": "Some reputation lookups did not complete. Analysis continued using local detection rules.",
            }
        )

    out.observations["threat_intel"] = {
        "configured": True,
        "providers": [p.display_name for p in providers],
        "lookups": len(targets),
        "verdicts": verdict_dicts,
    }
    return out, verdict_dicts


def url_severity(risk: int) -> Severity:
    if risk >= 60:
        return Severity.CRITICAL
    if risk >= 40:
        return Severity.HIGH
    if risk >= 20:
        return Severity.MEDIUM
    if risk > 0:
        return Severity.LOW
    return Severity.INFO


def finding_payload(scored) -> dict[str, Any]:
    """Shape a scored finding for persistence."""
    definition = get_rule(scored.rule_id)
    return {
        "rule_id": scored.rule_id,
        "category": definition.category if definition else None,
        "severity": scored.severity,
        "title": definition.name if definition else scored.rule_id,
        "description": definition.description if definition else "",
        "recommendation": definition.recommendation if definition else "",
        "confidence": scored.confidence,
        "weight": scored.weight,
        "score_contribution": scored.score_contribution,
        "source": scored.signal.source,
        "evidence": scored.signal.evidence_dicts(),
    }

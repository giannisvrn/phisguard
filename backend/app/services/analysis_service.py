"""Runs the pipeline and persists everything it produced.

This is the seam between the pure analysis engine (which knows nothing about the database)
and the application. It owns: creating an `Analysis` row, streaming progress into it,
writing the parsed detail tables, invoking the AI layer, and mirroring the verdict onto the
`Email` row so list views stay cheap.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.analyzers.base import Evidence, ParsedEmail, Signal
from app.analyzers.sanitizer import sanitize_html
from app.core.config import settings
from app.core.logging import get_logger
from app.engine.pipeline import PipelineResult, finding_payload, run_pipeline, url_severity
from app.engine.scoring import ENGINE_VERSION, recommended_actions, score_signals
from app.integrations.ai import registry as ai_registry
from app.models.email import (
    Analysis,
    Attachment,
    Email,
    EmailAuthentication,
    EmailBody,
    EmailHeader,
    EmailHop,
    EmailUrl,
    Finding,
)
from app.models.user import User
from app.models.enums import (
    AnalysisStage,
    AnalysisStatus,
    AuthMechanism,
    AuthResult,
    Classification,
    IndicatorType,
    Reputation,
    Severity,
)
from app.services import indicator_service, storage
from app.services.rules_service import load_rule_configs

logger = get_logger(__name__)

MAX_STORED_HEADERS = 300
MAX_STORED_URLS = 250
MAX_BODY_STORE_CHARS = 500_000


def create_analysis(db: Session, email: Email) -> Analysis:
    analysis = Analysis(
        email_id=email.id,
        status=AnalysisStatus.QUEUED,
        stage=AnalysisStage.QUEUED,
        progress=0,
        engine_version=ENGINE_VERSION,
    )
    db.add(analysis)
    db.flush()
    return analysis


def run_and_persist(db: Session, analysis_id: str) -> Analysis:
    """Execute the full pipeline for one queued analysis and store the result."""
    analysis = db.get(Analysis, analysis_id)
    if analysis is None:
        raise ValueError(f"Analysis {analysis_id} not found")
    email = db.get(Email, analysis.email_id)
    if email is None:
        raise ValueError(f"Email {analysis.email_id} not found")

    analysis.status = AnalysisStatus.RUNNING
    analysis.started_at = datetime.now(timezone.utc)
    db.commit()

    started = time.perf_counter()

    def on_progress(stage: AnalysisStage, percent: int) -> None:
        # Committed as we go so the UI's progress poll shows real stages, not a fake bar.
        analysis.stage = stage
        analysis.progress = percent
        db.commit()

    try:
        raw = storage.read(email.storage_key) if email.storage_key else b""
    except FileNotFoundError:
        analysis.status = AnalysisStatus.FAILED
        analysis.error = "The stored message file is missing."
        analysis.completed_at = datetime.now(timezone.utc)
        db.commit()
        return analysis

    try:
        result = run_pipeline(
            raw,
            db=db,
            rule_configs=load_rule_configs(db),
            on_progress=on_progress,
            enable_threat_intel=True,
            enable_dns=settings.ENABLE_DNS_LOOKUPS,
        )
    except Exception as exc:
        logger.exception("Analysis pipeline failed for analysis=%s", analysis_id)
        analysis.status = AnalysisStatus.FAILED
        analysis.stage = AnalysisStage.DONE
        analysis.progress = 100
        analysis.error = f"Analysis failed while processing this message ({type(exc).__name__})."
        analysis.completed_at = datetime.now(timezone.utc)
        analysis.duration_ms = int((time.perf_counter() - started) * 1000)
        db.commit()
        return analysis

    # A second scoring pass adds the campaign-correlation rule, which needs the database.
    result = _apply_campaign_correlation(db, email, result)

    _persist(db, email=email, analysis=analysis, result=result)

    # --- AI layer: runs last, reads the finished verdict, cannot change it ------
    on_progress(AnalysisStage.AI, 92)
    _run_ai(db, email=email, analysis=analysis, result=result)

    on_progress(AnalysisStage.REPORT, 96)
    analysis.status = AnalysisStatus.COMPLETED
    analysis.stage = AnalysisStage.DONE
    analysis.progress = 100
    analysis.completed_at = datetime.now(timezone.utc)
    analysis.duration_ms = int((time.perf_counter() - started) * 1000)
    db.commit()
    return analysis


def _apply_campaign_correlation(db: Session, email: Email, result: PipelineResult) -> PipelineResult:
    """Re-score with the 'seen in confirmed phishing' rule, which needs prior verdicts."""
    candidates = [u.registered_domain for u in result.urls if u.registered_domain]
    candidates += [u.normalized_url for u in result.urls]
    if email.sender_domain:
        candidates.append(email.sender_domain)
    candidates += [a.sha256 for a in result.parsed.attachments]

    known = indicator_service.known_bad_values(db, [c for c in candidates if c])
    if not known:
        return result

    signal = Signal(
        "reputation.known_bad_indicator",
        [
            Evidence("Indicator", value[:400], "url" if value.startswith("http") else "mono")
            for value in sorted(known)[:5]
        ],
        confidence=0.85,
        source="phishguard-history",
        intensity=min(1.5, 1.0 + 0.15 * (len(known) - 1)),
    )
    existing_signals = [f.signal for f in result.score.findings] + [signal]
    result.score = score_signals(existing_signals, load_rule_configs(db))
    return result


def _persist(db: Session, *, email: Email, analysis: Analysis, result: PipelineResult) -> None:
    parsed = result.parsed
    score = result.score

    # Re-analysis replaces the previous detail rows for this message.
    for table in (EmailHeader, EmailBody, EmailUrl, Attachment, EmailAuthentication, EmailHop):
        db.execute(delete(table).where(table.email_id == email.id))
    db.execute(delete(Finding).where(Finding.analysis_id == analysis.id))
    db.flush()

    _persist_envelope(email, parsed)
    _persist_headers(db, email, parsed)
    _persist_bodies(db, email, parsed)
    _persist_hops(db, email, parsed)
    _persist_authentication(db, email, result)
    url_reputations, url_severities = _persist_urls(db, email, result)
    _persist_attachments(db, email, result)
    _persist_findings(db, email, analysis, result)

    analysis.risk_score = score.risk_score
    analysis.raw_score = score.raw_score
    analysis.severity = score.severity
    analysis.classification = score.classification
    analysis.confidence = score.confidence
    analysis.engine_version = ENGINE_VERSION
    analysis.score_breakdown = score.breakdown
    analysis.stage_log = result.stage_log
    analysis.degraded_components = result.degraded

    email.risk_score = score.risk_score
    email.severity = score.severity
    email.classification = score.classification
    email.confidence = score.confidence
    db.flush()

    indicator_service.record_from_analysis(
        db,
        email=email,
        parsed=parsed,
        urls=result.urls,
        url_reputations=url_reputations,
        url_severities=url_severities,
    )
    db.commit()


def _persist_envelope(email: Email, parsed: ParsedEmail) -> None:
    email.subject = (parsed.subject or "")[:998] or None
    email.from_display_name = (parsed.from_addr.display_name or "")[:320] or None
    email.from_address = (parsed.from_addr.address or "")[:320] or None
    email.sender_domain = (parsed.from_addr.domain or "")[:255] or None
    email.reply_to_address = (parsed.reply_to.address or "")[:320] or None
    email.return_path_address = (parsed.return_path.address or "")[:320] or None
    email.to_addresses = [a.address for a in parsed.to_addrs if a.address][:50]
    email.cc_addresses = [a.address for a in parsed.cc_addrs if a.address][:50]
    email.message_id = (parsed.message_id or "")[:512] or None
    email.sent_at = parsed.date
    email.has_attachments = bool(parsed.attachments)
    email.has_html = bool(parsed.html_body.strip())
    email.size_bytes = parsed.size_bytes
    email.sha256 = parsed.sha256


def _persist_headers(db: Session, email: Email, parsed: ParsedEmail) -> None:
    for position, (name, value) in enumerate(parsed.headers[:MAX_STORED_HEADERS]):
        db.add(
            EmailHeader(
                email_id=email.id, position=position, name=name[:128], value=value[:8000]
            )
        )
    db.flush()


def _persist_bodies(db: Session, email: Email, parsed: ParsedEmail) -> None:
    if parsed.text_body.strip():
        db.add(
            EmailBody(
                email_id=email.id,
                content_type="text/plain",
                content=parsed.text_body[:MAX_BODY_STORE_CHARS],
            )
        )
    if parsed.html_body.strip():
        safe_html, _stats = sanitize_html(parsed.html_body)
        db.add(
            EmailBody(
                email_id=email.id,
                content_type="text/html",
                content=parsed.html_body[:MAX_BODY_STORE_CHARS],
                sanitized_html=safe_html,
            )
        )
    db.flush()


def _persist_hops(db: Session, email: Email, parsed: ParsedEmail) -> None:
    for hop in parsed.hops[:40]:
        db.add(
            EmailHop(
                email_id=email.id,
                position=hop.position,
                from_host=(hop.from_host or "")[:255] or None,
                from_ip=(hop.from_ip or "")[:64] or None,
                by_host=(hop.by_host or "")[:255] or None,
                protocol=(hop.protocol or "")[:32] or None,
                timestamp=hop.timestamp,
                delay_seconds=hop.delay_seconds,
                is_private_ip=hop.is_private_ip,
                anomalies=hop.anomalies,
                raw=hop.raw,
            )
        )
    db.flush()


def _persist_authentication(db: Session, email: Email, result: PipelineResult) -> None:
    auth = result.observations.get("authentication") or {}
    for key in ("spf", "dkim", "dmarc"):
        entry = auth.get(key)
        if not entry:
            continue
        db.add(
            EmailAuthentication(
                email_id=email.id,
                mechanism=AuthMechanism(entry["mechanism"]),
                result=AuthResult(entry["result"]),
                domain=(entry.get("domain") or "")[:255] or None,
                selector=(entry.get("selector") or "")[:128] or None,
                policy=(entry.get("policy") or "")[:32] or None,
                aligned=entry.get("aligned"),
                detail=entry.get("detail"),
                explanation=entry.get("explanation"),
                source=entry.get("source", "unknown")[:48],
            )
        )
    db.flush()


def _persist_urls(
    db: Session, email: Email, result: PipelineResult
) -> tuple[dict[str, Reputation], dict[str, Severity]]:
    reputations: dict[str, Reputation] = {}
    severities: dict[str, Severity] = {}

    intel_by_value: dict[str, Reputation] = {}
    for verdict in result.intel_verdicts:
        if verdict.get("indicator_type") != IndicatorType.URL.value or not verdict.get("succeeded"):
            continue
        value = verdict.get("indicator_value") or ""
        candidate = Reputation(verdict.get("reputation", "unknown"))
        current = intel_by_value.get(value, Reputation.UNKNOWN)
        if indicator_service._rep_rank(candidate) > indicator_service._rep_rank(current):
            intel_by_value[value] = candidate

    for url in result.urls[:MAX_STORED_URLS]:
        reputation = intel_by_value.get(url.normalized_url, Reputation.UNKNOWN)
        severity = url_severity(url.risk_score)
        if reputation is Reputation.MALICIOUS:
            severity = Severity.CRITICAL
        elif reputation is Reputation.SUSPICIOUS and severity.rank < Severity.HIGH.rank:
            severity = Severity.HIGH
        reputations[url.normalized_url] = reputation
        severities[url.normalized_url] = severity

        db.add(
            EmailUrl(
                email_id=email.id,
                original_url=url.original_url,
                normalized_url=url.normalized_url,
                scheme=url.scheme,
                hostname=url.hostname,
                registered_domain=url.registered_domain,
                punycode_hostname=url.unicode_hostname if url.is_punycode else None,
                port=url.port,
                path=url.path,
                query=url.query,
                fragment=url.fragment,
                anchor_text=url.anchor_text,
                source_part=url.source_part,
                occurrences=url.occurrences,
                is_ip_literal=url.is_ip_literal,
                is_shortener=url.is_shortener,
                is_punycode=url.is_punycode,
                risk_score=url.risk_score,
                severity=severity,
                reputation=reputation,
                signals=url.signals,
            )
        )
    db.flush()
    return reputations, severities


def _persist_attachments(db: Session, email: Email, result: PipelineResult) -> None:
    intel_by_hash: dict[str, Reputation] = {
        v.get("indicator_value", ""): Reputation(v.get("reputation", "unknown"))
        for v in result.intel_verdicts
        if v.get("indicator_type") == IndicatorType.HASH.value and v.get("succeeded")
    }
    for attachment in result.parsed.attachments[:50]:
        flags = attachment.flags
        severity = Severity.INFO
        if {"executable", "script", "double_extension", "container", "hidden_executable"} & set(flags):
            severity = Severity.CRITICAL
        elif {"macro_capable", "encrypted_archive", "html", "mime_mismatch"} & set(flags):
            severity = Severity.HIGH
        elif flags:
            severity = Severity.LOW

        stored_key = None
        stored = False
        # Attachments are retained only when small enough to be useful for later hash
        # lookups; they are never opened, and never given execute permission.
        if attachment.payload and attachment.size_bytes <= settings.MAX_ATTACHMENT_STORE_BYTES:
            try:
                stored_key = storage.new_key("attachments")
                storage.write(stored_key, attachment.payload)
                stored = True
            except Exception as exc:
                logger.warning("Could not store attachment: %s", type(exc).__name__)
                stored_key = None

        db.add(
            Attachment(
                email_id=email.id,
                filename=attachment.filename[:255],
                sanitized_filename=attachment.sanitized_filename[:255],
                declared_mime=(attachment.declared_mime or "")[:160] or None,
                detected_mime=(attachment.detected_mime or "")[:160] or None,
                extension=(attachment.extension or "")[:32] or None,
                size_bytes=attachment.size_bytes,
                sha256=attachment.sha256,
                md5=attachment.md5,
                is_inline=attachment.is_inline,
                stored=stored,
                storage_key=stored_key,
                severity=severity,
                reputation=intel_by_hash.get(attachment.sha256, Reputation.UNKNOWN),
                flags=flags,
            )
        )
    db.flush()


def _persist_findings(db: Session, email: Email, analysis: Analysis, result: PipelineResult) -> None:
    for scored in result.score.findings:
        payload = finding_payload(scored)
        if payload["category"] is None:
            continue
        db.add(
            Finding(
                email_id=email.id,
                analysis_id=analysis.id,
                rule_id=payload["rule_id"],
                category=payload["category"],
                severity=payload["severity"],
                title=payload["title"][:200],
                description=payload["description"],
                recommendation=payload["recommendation"],
                confidence=payload["confidence"],
                weight=payload["weight"],
                score_contribution=payload["score_contribution"],
                source=payload["source"][:64],
                evidence=payload["evidence"],
            )
        )
    db.flush()


def _run_ai(db: Session, *, email: Email, analysis: Analysis, result: PipelineResult) -> None:
    uploader = db.get(User, email.uploaded_by_id) if email.uploaded_by_id else None
    opted_out = bool(uploader and uploader.ai_opt_out)

    verdict = {
        "risk_score": result.score.risk_score,
        "severity": result.score.severity.value,
        "classification": result.score.classification.value,
        "engine_confidence": result.score.confidence,
        "engine_version": ENGINE_VERSION,
    }
    findings = [
        {
            "rule_id": f.rule_id,
            "title": f.definition.name,
            "category": f.definition.category.value,
            "severity": f.severity.value,
            "description": f.definition.description,
            "confidence": round(f.confidence, 2),
            "evidence": f.signal.evidence_dicts()[:6],
        }
        for f in result.score.findings[:20]
    ]
    urls = [
        {
            "url": u.normalized_url[:300],
            "host": u.hostname,
            "registered_domain": u.registered_domain,
            "anchor_text": (u.anchor_text or "")[:120] or None,
            "local_risk": u.risk_score,
        }
        for u in sorted(result.urls, key=lambda x: x.risk_score, reverse=True)[:15]
    ]
    attachments = [
        {
            "filename": a.sanitized_filename,
            "sha256": a.sha256,
            "size_bytes": a.size_bytes,
            "detected_type": a.detected_mime,
            "flags": a.flags,
        }
        for a in result.parsed.attachments[:10]
    ]
    envelope = {
        "from": email.from_address,
        "from_display_name": email.from_display_name,
        "reply_to": email.reply_to_address,
        "return_path": email.return_path_address,
        "subject": email.subject,
        "date": email.sent_at.isoformat() if email.sent_at else None,
        "recipient_count": len(email.to_addresses or []) + len(email.cc_addresses or []),
    }
    body = result.parsed.text_body or ""
    if not body.strip() and result.parsed.html_body:
        from app.analyzers.content import html_to_text

        body = html_to_text(result.parsed.html_body)

    explanation = ai_registry.explain_analysis(
        verdict=verdict,
        findings=findings,
        authentication=result.authentication,
        urls=urls,
        attachments=attachments,
        envelope=envelope,
        body_excerpt=body,
        opted_out=opted_out,
    )

    analysis.ai_status = explanation.status
    analysis.ai_provider = explanation.provider
    analysis.ai_model = explanation.model
    analysis.ai_summary = explanation.executive_summary
    analysis.ai_analyst_explanation = explanation.analyst_explanation
    analysis.ai_confidence = explanation.confidence
    analysis.ai_error = explanation.error
    analysis.ai_injection_detected = (
        explanation.injection_attempt_observed
        or bool(result.observations.get("prompt_injection_detected"))
    )

    # Deterministic recommendations always exist; the AI's are merged in when available.
    actions = recommended_actions(result.score)
    for action in explanation.recommended_actions:
        if action not in actions:
            actions.append(action)
    analysis.ai_recommended_actions = actions[:12]
    db.flush()


def deterministic_actions(analysis: Analysis, findings: list[Finding]) -> list[str]:
    """Rebuild recommendations for a stored analysis (used by reports)."""
    if analysis.ai_recommended_actions:
        return list(analysis.ai_recommended_actions)
    from app.engine.scoring import ScoreResult, ScoredFinding
    from app.engine.rules import get_rule

    scored: list[ScoredFinding] = []
    for finding in findings:
        definition = get_rule(finding.rule_id)
        if definition is None:
            continue
        scored.append(
            ScoredFinding(
                rule_id=finding.rule_id,
                definition=definition,
                severity=Severity(finding.severity),
                weight=finding.weight,
                score_contribution=finding.score_contribution,
                confidence=finding.confidence,
                signal=Signal(finding.rule_id),
            )
        )
    return recommended_actions(
        ScoreResult(
            risk_score=analysis.risk_score,
            raw_score=analysis.raw_score,
            severity=Severity(analysis.severity),
            classification=Classification(analysis.classification),
            confidence=analysis.confidence,
            findings=scored,
        )
    )

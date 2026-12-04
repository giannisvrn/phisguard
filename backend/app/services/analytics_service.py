"""Dashboard and analytics aggregation.

Every number returned here is computed from stored rows. Nothing is fabricated, and when a
metric cannot be computed (no denominator, no analyst verdicts yet) it is reported as
unavailable rather than as zero — a false-positive rate of "0%" with no triaged messages
would be a lie.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import Float, case, cast, func, select
from sqlalchemy.orm import Session

from app.models.email import Analysis, Email, EmailAuthentication, EmailUrl, Finding
from app.models.enums import (
    AnalysisStatus,
    AuthMechanism,
    AuthResult,
    Classification,
    DataOrigin,
    Severity,
)
from app.models.incident import Incident
from app.schemas.misc import MetricValue, NamedCount, SeriesPoint

SEVERITY_LABELS = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Informational",
}
CLASSIFICATION_LABELS = {
    Classification.SAFE: "Safe",
    Classification.SUSPICIOUS: "Suspicious",
    Classification.PHISHING: "Phishing",
    Classification.MALICIOUS: "Malicious",
    Classification.UNKNOWN: "Unclassified",
}

MALICIOUS_CLASSES = (Classification.PHISHING, Classification.MALICIOUS)


def resolve_range(days: int | None, start: datetime | None, end: datetime | None) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    if start and end:
        return start, end
    span = days if days and days > 0 else 7
    return now - timedelta(days=span), now


def _bucket_expr(db: Session, column, hourly: bool):
    dialect = db.bind.dialect.name if db.bind else "postgresql"
    fmt = "%Y-%m-%d %H:00" if hourly else "%Y-%m-%d"
    if dialect == "sqlite":
        return func.strftime(fmt, column)
    pg_fmt = "YYYY-MM-DD HH24:00" if hourly else "YYYY-MM-DD"
    return func.to_char(column, pg_fmt)


def _pct(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(100.0 * numerator / denominator, 1)


def _delta(current: float | None, previous: float | None) -> float | None:
    if current is None or previous is None or previous == 0:
        return None
    return round(100.0 * (current - previous) / previous, 1)


def _count_emails(db: Session, start: datetime, end: datetime, **filters) -> int:
    stmt = select(func.count(Email.id)).where(Email.created_at >= start, Email.created_at <= end)
    if "classifications" in filters:
        stmt = stmt.where(Email.classification.in_(filters["classifications"]))
    if "severities" in filters:
        stmt = stmt.where(Email.severity.in_(filters["severities"]))
    return int(db.execute(stmt).scalar() or 0)


def core_metrics(db: Session, start: datetime, end: datetime) -> list[MetricValue]:
    span = end - start
    prev_start, prev_end = start - span, start

    total = _count_emails(db, start, end)
    prev_total = _count_emails(db, prev_start, prev_end)

    phishing = _count_emails(db, start, end, classifications=[Classification.PHISHING])
    malicious = _count_emails(db, start, end, classifications=[Classification.MALICIOUS])
    suspicious = _count_emails(db, start, end, classifications=[Classification.SUSPICIOUS])
    safe = _count_emails(db, start, end, classifications=[Classification.SAFE])
    critical = _count_emails(db, start, end, severities=[Severity.CRITICAL])

    prev_phishing = _count_emails(db, prev_start, prev_end, classifications=list(MALICIOUS_CLASSES))

    avg_risk = db.execute(
        select(func.avg(cast(Email.risk_score, Float))).where(
            Email.created_at >= start, Email.created_at <= end
        )
    ).scalar()
    prev_avg_risk = db.execute(
        select(func.avg(cast(Email.risk_score, Float))).where(
            Email.created_at >= prev_start, Email.created_at <= prev_end
        )
    ).scalar()

    # Detection quality is measured only against messages an analyst actually adjudicated.
    adjudicated = int(
        db.execute(
            select(func.count(Email.id)).where(
                Email.created_at >= start,
                Email.created_at <= end,
                Email.analyst_verdict.is_not(None),
            )
        ).scalar()
        or 0
    )
    true_positives = int(
        db.execute(
            select(func.count(Email.id)).where(
                Email.created_at >= start,
                Email.created_at <= end,
                Email.analyst_verdict.in_(MALICIOUS_CLASSES),
                Email.classification.in_(MALICIOUS_CLASSES),
            )
        ).scalar()
        or 0
    )
    false_positives = int(
        db.execute(
            select(func.count(Email.id)).where(
                Email.created_at >= start,
                Email.created_at <= end,
                Email.analyst_verdict == Classification.SAFE,
                Email.classification.in_(MALICIOUS_CLASSES),
            )
        ).scalar()
        or 0
    )
    false_negatives = int(
        db.execute(
            select(func.count(Email.id)).where(
                Email.created_at >= start,
                Email.created_at <= end,
                Email.analyst_verdict.in_(MALICIOUS_CLASSES),
                Email.classification.notin_(MALICIOUS_CLASSES),
            )
        ).scalar()
        or 0
    )

    detection_rate = _pct(true_positives, true_positives + false_negatives)
    false_positive_rate = _pct(false_positives, true_positives + false_positives)

    return [
        MetricValue(
            key="analyzed", label="Emails analyzed", value=total, delta_pct=_delta(total, prev_total),
            description="Messages submitted in the selected period.",
        ),
        MetricValue(
            key="phishing", label="Phishing detected", value=phishing,
            delta_pct=_delta(phishing + malicious, prev_phishing),
            description="Classified as phishing by the detection engine.",
        ),
        MetricValue(
            key="malicious", label="Malicious", value=malicious,
            description="Confirmed malware or reputation-flagged messages.",
        ),
        MetricValue(
            key="suspicious", label="Suspicious", value=suspicious,
            description="Indicators present, but insufficient to conclude phishing.",
        ),
        MetricValue(
            key="safe", label="Safe", value=safe,
            description="No substantive indicators detected.",
        ),
        MetricValue(
            key="critical", label="Critical threats", value=critical,
            description="Risk score of 80 or above.",
        ),
        MetricValue(
            key="avg_risk", label="Average risk score",
            value=round(float(avg_risk), 1) if avg_risk is not None else 0.0,
            unit="score",
            delta_pct=_delta(float(avg_risk) if avg_risk else None, float(prev_avg_risk) if prev_avg_risk else None),
            description="Mean deterministic risk score across the period.",
        ),
        MetricValue(
            key="detection_rate", label="Detection rate",
            value=detection_rate if detection_rate is not None else -1.0, unit="percent",
            description=(
                f"Of {true_positives + false_negatives} message(s) an analyst confirmed malicious, "
                f"the engine had flagged {true_positives}."
                if (true_positives + false_negatives)
                else "Requires analyst verdicts before it can be measured."
            ),
        ),
        MetricValue(
            key="false_positive_rate", label="False-positive rate",
            value=false_positive_rate if false_positive_rate is not None else -1.0, unit="percent",
            description=(
                f"{false_positives} of {true_positives + false_positives} engine detections were "
                "overturned by an analyst."
                if (true_positives + false_positives)
                else "Requires analyst verdicts before it can be measured."
            ),
        ),
        MetricValue(
            key="adjudicated", label="Analyst-reviewed", value=adjudicated,
            description="Messages with an explicit analyst verdict.",
        ),
    ]


def threat_volume(db: Session, start: datetime, end: datetime) -> list[SeriesPoint]:
    hourly = (end - start) <= timedelta(days=2)
    bucket = _bucket_expr(db, Email.created_at, hourly)
    rows = db.execute(
        select(bucket.label("bucket"), Email.classification, func.count(Email.id))
        .where(Email.created_at >= start, Email.created_at <= end)
        .group_by("bucket", Email.classification)
        .order_by("bucket")
    ).all()

    buckets: dict[str, dict[str, int]] = {}
    for bucket_value, classification, count in rows:
        entry = buckets.setdefault(
            str(bucket_value), {c.value: 0 for c in Classification if c is not Classification.UNKNOWN}
        )
        if classification in entry:
            entry[classification] = int(count)

    # Fill gaps so the chart shows a continuous timeline rather than implying missing days.
    step = timedelta(hours=1) if hourly else timedelta(days=1)
    fmt = "%Y-%m-%d %H:00" if hourly else "%Y-%m-%d"
    cursor = start.replace(minute=0, second=0, microsecond=0)
    if not hourly:
        cursor = cursor.replace(hour=0)
    ordered: list[SeriesPoint] = []
    guard = 0
    while cursor <= end and guard < 800:
        key = cursor.strftime(fmt)
        ordered.append(
            SeriesPoint(
                bucket=key,
                values=buckets.get(
                    key, {c.value: 0 for c in Classification if c is not Classification.UNKNOWN}
                ),
            )
        )
        cursor += step
        guard += 1
    return ordered


def severity_distribution(db: Session, start: datetime, end: datetime) -> list[NamedCount]:
    rows = dict(
        db.execute(
            select(Email.severity, func.count(Email.id))
            .where(Email.created_at >= start, Email.created_at <= end)
            .group_by(Email.severity)
        ).all()
    )
    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    return [
        NamedCount(key=s.value, label=SEVERITY_LABELS[s], count=int(rows.get(s, 0)), severity=s)
        for s in order
    ]


def top_indicators(db: Session, start: datetime, end: datetime, limit: int = 8) -> list[NamedCount]:
    rows = db.execute(
        select(Finding.rule_id, Finding.title, Finding.severity, func.count(Finding.id).label("n"))
        .join(Email, Email.id == Finding.email_id)
        .where(Email.created_at >= start, Email.created_at <= end)
        .group_by(Finding.rule_id, Finding.title, Finding.severity)
        .order_by(func.count(Finding.id).desc())
        .limit(limit)
    ).all()
    return [
        NamedCount(key=rule_id, label=title, count=int(count), severity=Severity(severity))
        for rule_id, title, severity, count in rows
    ]


def classification_share(db: Session, start: datetime, end: datetime) -> list[NamedCount]:
    rows = dict(
        db.execute(
            select(Email.classification, func.count(Email.id))
            .where(Email.created_at >= start, Email.created_at <= end)
            .group_by(Email.classification)
        ).all()
    )
    order = [
        Classification.SAFE,
        Classification.SUSPICIOUS,
        Classification.PHISHING,
        Classification.MALICIOUS,
    ]
    return [
        NamedCount(key=c.value, label=CLASSIFICATION_LABELS[c], count=int(rows.get(c, 0)))
        for c in order
    ]


def top_sender_domains(db: Session, start: datetime, end: datetime, limit: int = 10) -> list[NamedCount]:
    rows = db.execute(
        select(Email.sender_domain, func.count(Email.id))
        .where(
            Email.created_at >= start,
            Email.created_at <= end,
            Email.sender_domain.is_not(None),
            Email.classification.in_([Classification.SUSPICIOUS, *MALICIOUS_CLASSES]),
        )
        .group_by(Email.sender_domain)
        .order_by(func.count(Email.id).desc())
        .limit(limit)
    ).all()
    return [NamedCount(key=d or "", label=d or "unknown", count=int(c)) for d, c in rows]


def top_url_domains(db: Session, start: datetime, end: datetime, limit: int = 10) -> list[NamedCount]:
    rows = db.execute(
        select(EmailUrl.registered_domain, func.count(EmailUrl.id))
        .join(Email, Email.id == EmailUrl.email_id)
        .where(
            Email.created_at >= start,
            Email.created_at <= end,
            EmailUrl.registered_domain.is_not(None),
            EmailUrl.risk_score > 0,
        )
        .group_by(EmailUrl.registered_domain)
        .order_by(func.count(EmailUrl.id).desc())
        .limit(limit)
    ).all()
    return [NamedCount(key=d or "", label=d or "unknown", count=int(c)) for d, c in rows]


def authentication_failures(db: Session, start: datetime, end: datetime) -> list[NamedCount]:
    out: list[NamedCount] = []
    for mechanism in (AuthMechanism.SPF, AuthMechanism.DKIM, AuthMechanism.DMARC):
        total = int(
            db.execute(
                select(func.count(EmailAuthentication.id))
                .join(Email, Email.id == EmailAuthentication.email_id)
                .where(
                    Email.created_at >= start,
                    Email.created_at <= end,
                    EmailAuthentication.mechanism == mechanism,
                )
            ).scalar()
            or 0
        )
        failed = int(
            db.execute(
                select(func.count(EmailAuthentication.id))
                .join(Email, Email.id == EmailAuthentication.email_id)
                .where(
                    Email.created_at >= start,
                    Email.created_at <= end,
                    EmailAuthentication.mechanism == mechanism,
                    EmailAuthentication.result.in_(
                        [AuthResult.FAIL, AuthResult.SOFTFAIL, AuthResult.POLICY]
                    ),
                )
            ).scalar()
            or 0
        )
        out.append(
            NamedCount(
                key=mechanism.value,
                label=f"{mechanism.value.upper()} failures ({failed} of {total})",
                count=failed,
            )
        )
    return out


def attack_patterns(db: Session, start: datetime, end: datetime, limit: int = 8) -> list[NamedCount]:
    rows = db.execute(
        select(Finding.category, func.count(Finding.id))
        .join(Email, Email.id == Finding.email_id)
        .where(
            Email.created_at >= start,
            Email.created_at <= end,
            Finding.severity.in_([Severity.HIGH, Severity.CRITICAL]),
        )
        .group_by(Finding.category)
        .order_by(func.count(Finding.id).desc())
        .limit(limit)
    ).all()
    return [
        NamedCount(key=str(cat), label=str(cat).replace("_", " ").title(), count=int(c))
        for cat, c in rows
    ]


def analyst_activity(db: Session, start: datetime, end: datetime, limit: int = 8) -> list[NamedCount]:
    from app.models.user import User

    rows = db.execute(
        select(User.full_name, func.count(Email.id))
        .join(Email, Email.assigned_to_id == User.id)
        .where(Email.created_at >= start, Email.created_at <= end, Email.analyst_verdict.is_not(None))
        .group_by(User.full_name)
        .order_by(func.count(Email.id).desc())
        .limit(limit)
    ).all()
    return [NamedCount(key=name, label=name, count=int(c)) for name, c in rows]


def volume_by_day(db: Session, start: datetime, end: datetime) -> list[SeriesPoint]:
    bucket = _bucket_expr(db, Email.created_at, hourly=False)
    rows = db.execute(
        select(
            bucket.label("bucket"),
            func.count(Email.id),
            func.sum(case((Email.classification.in_(MALICIOUS_CLASSES), 1), else_=0)),
            func.avg(cast(Email.risk_score, Float)),
        )
        .where(Email.created_at >= start, Email.created_at <= end)
        .group_by("bucket")
        .order_by("bucket")
    ).all()
    return [
        SeriesPoint(
            bucket=str(b),
            values={
                "analyzed": int(total or 0),
                "malicious": int(mal or 0),
                "avg_risk": int(round(float(avg or 0))),
            },
        )
        for b, total, mal, avg in rows
    ]


def has_demo_data(db: Session) -> bool:
    return bool(
        db.execute(select(func.count(Email.id)).where(Email.origin == DataOrigin.DEMO)).scalar()
    )


def open_incident_count(db: Session) -> int:
    from app.models.enums import IncidentStatus

    return int(
        db.execute(
            select(func.count(Incident.id)).where(
                Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING])
            )
        ).scalar()
        or 0
    )


def queue_depth(db: Session) -> int:
    return int(
        db.execute(
            select(func.count(Analysis.id)).where(
                Analysis.status.in_([AnalysisStatus.QUEUED, AnalysisStatus.RUNNING])
            )
        ).scalar()
        or 0
    )

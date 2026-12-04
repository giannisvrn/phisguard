"""Demo data seeding.

Every demo record is produced by running the **real** analysis pipeline over synthetic
`.eml` files. Nothing here writes a risk score, a finding or a chart value by hand: the
dashboard you see after `docker compose up` is the genuine output of the detection engine
on generated messages.

Demo records carry `origin = demo` end to end (emails, incidents, indicators) so they can be
filtered out or deleted without touching real analyst work, and the UI labels them.
"""

from __future__ import annotations

import random
import re
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

from sqlalchemy import select

from app.core.config import settings
from app.core.logging import get_logger
from app.core.security import hash_password
from app.db.session import session_scope
from app.models.email import Email
from app.models.enums import (
    Classification,
    DataOrigin,
    IncidentStatus,
    Role,
    Severity,
    TriageStatus,
    UserStatus,
)
from app.models.incident import Incident, IncidentEmail, IncidentEvent
from app.models.user import User
from app.services import analysis_service, email_service

logger = get_logger(__name__)

DEMO_PASSWORD = "PhishGuardDemo1"

DEMO_USERS = [
    ("analyst@phishguard.local", "Priya Raman", Role.ANALYST),
    ("soc.lead@phishguard.local", "Marcus Oduya", Role.ANALYST),
    ("viewer@phishguard.local", "Dana Whitfield", Role.VIEWER),
]

# How many copies of each sample to generate, and how the copies are varied.
SAMPLE_PLAN: dict[str, int] = {
    "benign-newsletter.eml": 9,
    "benign-work-email.eml": 11,
    "suspicious-login.eml": 6,
    "suspicious-invoice.eml": 4,
    "phishing-paypal.eml": 7,
    "phishing-microsoft.eml": 6,
    "phishing-docusign-attachment.eml": 5,
}

# Variations applied to generated copies so the corpus is not 40 identical messages.
_ATTACKER_DOMAINS = [
    "secure-paypa1-verify.tk", "paypal-resolution-centre.top", "account-paypaI-secure.cf",
    "cdn-msg-delivery.xyz", "ms-quarantine-review.click", "o365-mailguard.live",
    "docu-sign-review.click", "esign-document-portal.top",
    "notify-account-services.info", "signin-alert-services.online",
    "brightline-supplies.net", "brightline-invoices.click",
]
_RECIPIENTS = [
    "priya.raman@acme-corp.example", "marcus.oduya@acme-corp.example",
    "dana.whitfield@acme-corp.example", "accounts.payable@acme-corp.example",
    "j.fitzgerald@acme-corp.example", "helpdesk@acme-corp.example",
]
_SUBJECT_VARIANTS = {
    "phishing-paypal.eml": [
        "Urgent: Your PayPal account has been limited - action required within 24 hours",
        "Final notice: unusual activity detected on your PayPal account",
        "Your PayPal account will be suspended in 24 hours",
        "Security alert: confirm your PayPal identity immediately",
    ],
    "phishing-microsoft.eml": [
        "Re: Action needed: 3 messages held in quarantine",
        "Your Microsoft 365 password expires today",
        "Re: 7 messages pending release - review required",
        "Action required: mailbox storage limit reached",
    ],
    "suspicious-login.eml": [
        "New sign-in to your account from Warsaw, Poland",
        "New sign-in to your account from Lagos, Nigeria",
        "Unrecognised device signed in to your account",
    ],
    "suspicious-invoice.eml": [
        "Re: FW: Outstanding invoice INV-2025-4471 - updated bank details",
        "Re: Overdue invoice INV-2025-5120 - remittance required",
        "URGENT: Invoice INV-2025-6033 payment pending",
    ],
    "benign-newsletter.eml": [
        "Dev Weekly #312 - Build systems, WASM, and the return of server-side rendering",
        "Dev Weekly #313 - Type systems, edge runtimes and a database deep dive",
        "Dev Weekly #314 - Observability, incident reviews and the cost of complexity",
    ],
    "phishing-docusign-attachment.eml": [
        "Completed: Please review and sign - Statement_August_2025",
        "Action required: document awaiting your signature",
        "Reminder: Statement_September_2025 needs your signature",
    ],
    "benign-work-email.eml": [
        "Notes from the Q3 capacity review",
        "Re: Deployment window for the storage migration",
        "Draft agenda - platform sync Thursday",
        "Re: Access request for the staging cluster",
    ],
}


def sample_dir() -> Path:
    """Locate `sample-emails/` whether running from the repo or from a container."""
    candidates = [
        Path(__file__).resolve().parents[3] / "sample-emails",
        Path(__file__).resolve().parents[2] / "sample-emails",
        Path("/app/sample-emails"),
        Path("./sample-emails"),
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


def _vary(raw: bytes, *, sample: str, index: int, sent_at: datetime, rng: random.Random) -> bytes:
    """Produce a realistic variant of a sample message.

    Only headers and a few surface strings change; the structural properties the detection
    engine reads (authentication results, link shapes, attachments) are preserved, so the
    resulting analyses are genuine rather than randomised.
    """
    text = raw.decode("utf-8", errors="replace")

    text = re.sub(
        r"^Date: .*$",
        f"Date: {format_datetime(sent_at)}",
        text,
        count=1,
        flags=re.MULTILINE,
    )
    text = re.sub(
        r";\s*\w{3}, \d{1,2} \w{3} \d{4} [\d:]{8} \+0000 \(UTC\)",
        f"; {format_datetime(sent_at)}",
        text,
    )

    subjects = _SUBJECT_VARIANTS.get(sample)
    if subjects:
        text = re.sub(
            r"^Subject: .*$",
            f"Subject: {subjects[index % len(subjects)]}",
            text,
            count=1,
            flags=re.MULTILINE,
        )

    recipient = _RECIPIENTS[index % len(_RECIPIENTS)]
    text = re.sub(
        r"^To: .*$", f"To: {recipient}", text, count=1, flags=re.MULTILINE
    )
    text = text.replace("priya.raman@acme-corp.example", recipient)
    text = text.replace("dana.whitfield@acme-corp.example", recipient)

    # Rotate the attacker infrastructure on malicious samples only.
    if sample.startswith(("phishing", "suspicious")) and index > 0:
        original_domain = {
            "phishing-paypal.eml": "secure-paypa1-verify.tk",
            "phishing-microsoft.eml": "cdn-msg-delivery.xyz",
            "suspicious-login.eml": "notify-account-services.info",
            "suspicious-invoice.eml": "brightline-supplies.net",
            "phishing-docusign-attachment.eml": "docu-sign-review.click",
        }.get(sample)
        if original_domain:
            pool = [d for d in _ATTACKER_DOMAINS if d != original_domain]
            text = text.replace(original_domain, rng.choice(pool))

    text = re.sub(
        r"^Message-ID: <(.+)>$",
        lambda m: f"Message-ID: <demo{index:03d}.{m.group(1)}>",
        text,
        count=1,
        flags=re.MULTILINE,
    )
    return text.encode("utf-8")


def _ensure_demo_users(db) -> list[User]:
    users: list[User] = []
    for email, name, role in DEMO_USERS:
        user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if user is None:
            user = User(
                email=email,
                full_name=name,
                role=role,
                status=UserStatus.ACTIVE,
                hashed_password=hash_password(DEMO_PASSWORD),
                origin=DataOrigin.DEMO,
            )
            db.add(user)
            db.flush()
        users.append(user)
    return users


def seed_demo_data(force: bool = False) -> int:
    """Generate and analyse the demo corpus. Returns the number of messages created."""
    with session_scope() as db:
        already = db.execute(
            select(Email.id).where(Email.origin == DataOrigin.DEMO).limit(1)
        ).scalar_one_or_none()
        if already and not force:
            return 0

    directory = sample_dir()
    if not directory.is_dir():
        logger.warning("Demo seeding skipped: sample-emails directory not found at %s", directory)
        return 0

    rng = random.Random(20250814)  # deterministic corpus across restarts
    now = datetime.now(timezone.utc)
    created: list[tuple[str, str]] = []  # (email_id, analysis_id)

    with session_scope() as db:
        demo_users = _ensure_demo_users(db)
        analysts = [u for u in demo_users if u.role == Role.ANALYST] or demo_users

        for sample, copies in SAMPLE_PLAN.items():
            path = directory / sample
            if not path.is_file():
                logger.warning("Demo sample missing: %s", sample)
                continue
            raw = path.read_bytes()
            for index in range(copies):
                # Spread across the last 30 days, weighted toward the recent week so the
                # default dashboard range has real density.
                age_days = rng.choice([0, 0, 1, 1, 2, 3, 4, 5, 6, 8, 11, 14, 18, 22, 27])
                sent_at = now - timedelta(
                    days=age_days, hours=rng.randint(0, 23), minutes=rng.randint(0, 59)
                )
                data = _vary(raw, sample=sample, index=index, sent_at=sent_at, rng=rng)
                try:
                    email_service.validate_upload(data=data, claimed_filename=sample)
                except Exception as exc:
                    logger.warning("Demo sample %s failed validation: %s", sample, exc)
                    continue

                email, analysis, _ = email_service.ingest(
                    db,
                    data=data,
                    filename=sample,
                    user=rng.choice(analysts),
                    source="demo",
                    origin=DataOrigin.DEMO,
                )
                # Backdate so the charts show a real distribution over time.
                email.created_at = sent_at
                email.updated_at = sent_at
                analysis.created_at = sent_at
                db.flush()
                created.append((email.id, analysis.id))

    logger.info("Analysing %d demo messages with the real detection engine…", len(created))
    for _email_id, analysis_id in created:
        with session_scope() as db:
            try:
                analysis_service.run_and_persist(db, analysis_id)
            except Exception:
                logger.exception("Demo analysis failed for %s", analysis_id)

    with session_scope() as db:
        _apply_demo_triage(db, rng)
        _create_demo_incidents(db, rng)

    logger.info("Demo data ready: %d analysed messages, clearly labelled as demo.", len(created))
    return len(created)


def _apply_demo_triage(db, rng: random.Random) -> None:
    """Give some messages analyst verdicts so detection-quality metrics have a denominator.

    Includes a small number of deliberate disagreements with the engine, because a
    false-positive rate of exactly zero would be an unrealistic demo.
    """
    emails = (
        db.execute(select(Email).where(Email.origin == DataOrigin.DEMO).order_by(Email.created_at))
        .scalars()
        .all()
    )
    analysts = (
        db.execute(select(User).where(User.origin == DataOrigin.DEMO, User.role == Role.ANALYST))
        .scalars()
        .all()
    )
    if not analysts:
        return

    for email in emails:
        classification = Classification(email.classification)
        roll = rng.random()

        if classification in (Classification.PHISHING, Classification.MALICIOUS):
            if roll < 0.72:
                email.analyst_verdict = classification
                email.triage_status = TriageStatus.CONFIRMED_PHISHING
            elif roll < 0.80:
                # A genuine analyst disagreement — the engine over-called this one.
                email.analyst_verdict = Classification.SAFE
                email.triage_status = TriageStatus.FALSE_POSITIVE
                email.triage_note = (
                    "Confirmed with the sending organisation: legitimate bulk mail sent "
                    "through a misconfigured relay. Detection was correct about the "
                    "authentication failure but the message is not malicious."
                )
            else:
                email.triage_status = TriageStatus.IN_REVIEW
        elif classification is Classification.SUSPICIOUS:
            if roll < 0.35:
                email.analyst_verdict = Classification.PHISHING
                email.triage_status = TriageStatus.CONFIRMED_PHISHING
            elif roll < 0.6:
                email.analyst_verdict = Classification.SAFE
                email.triage_status = TriageStatus.CONFIRMED_SAFE
            else:
                email.triage_status = TriageStatus.IN_REVIEW
        else:
            if roll < 0.5:
                email.analyst_verdict = Classification.SAFE
                email.triage_status = TriageStatus.CONFIRMED_SAFE

        if email.analyst_verdict is not None:
            email.triaged_at = email.created_at + timedelta(minutes=rng.randint(6, 240))
        if rng.random() < 0.6:
            email.assigned_to_id = rng.choice(analysts).id
    db.flush()


def _create_demo_incidents(db, rng: random.Random) -> None:
    if db.execute(select(Incident.id).where(Incident.origin == DataOrigin.DEMO).limit(1)).scalar_one_or_none():
        return

    analysts = (
        db.execute(select(User).where(User.origin == DataOrigin.DEMO, User.role == Role.ANALYST))
        .scalars()
        .all()
    )
    if not analysts:
        return

    definitions = [
        (
            "PayPal credential-harvesting campaign targeting finance",
            "Multiple messages impersonating PayPal, all failing DMARC and pointing at "
            "lookalike domains hosting a credential-capture page. Same infrastructure "
            "pattern across all samples.",
            Severity.CRITICAL,
            IncidentStatus.INVESTIGATING,
            ["paypa", "paypal"],
        ),
        (
            "Microsoft 365 quarantine-notification phishing",
            "Fake Message Center notifications using a brand name in the subdomain of an "
            "unrelated registrable domain, with hidden text used to evade keyword filtering.",
            Severity.HIGH,
            IncidentStatus.OPEN,
            ["cdn-msg", "ms-quarantine", "o365"],
        ),
        (
            "Malware delivery via fake e-signature notification",
            "Messages impersonating an e-signature service, carrying a double-extension "
            "executable and an HTML attachment, and linking to a bare IP address. This is "
            "malware delivery rather than credential theft.",
            Severity.CRITICAL,
            IncidentStatus.OPEN,
            ["docu-sign", "esign"],
        ),
        (
            "Invoice fraud attempt - supplier bank detail change",
            "Business email compromise pattern: an invoice thread requesting a change of "
            "bank details, with a password-protected archive and a consumer Reply-To.",
            Severity.HIGH,
            IncidentStatus.CONTAINED,
            ["brightline"],
        ),
    ]

    for index, (title, description, severity, status, needles) in enumerate(definitions, start=1):
        matches = (
            db.execute(
                select(Email)
                .where(Email.origin == DataOrigin.DEMO, Email.risk_score >= 40)
                .order_by(Email.risk_score.desc())
            )
            .scalars()
            .all()
        )
        linked = [
            e
            for e in matches
            if any(needle in (e.sender_domain or "").lower() for needle in needles)
        ][:8]
        if not linked:
            continue

        creator = rng.choice(analysts)
        incident = Incident(
            reference=f"INC-{datetime.now(timezone.utc).year}-{index:04d}",
            title=title,
            description=description,
            severity=severity,
            status=status,
            origin=DataOrigin.DEMO,
            created_by_id=creator.id,
            assigned_to_id=rng.choice(analysts).id,
            resolved_at=None,
        )
        db.add(incident)
        db.flush()

        db.add(
            IncidentEvent(
                incident_id=incident.id,
                actor_id=creator.id,
                kind="created",
                body=f"Incident {incident.reference} created from {len(linked)} related messages.",
            )
        )
        for email in linked:
            db.add(
                IncidentEmail(
                    incident_id=incident.id, email_id=email.id, linked_at=email.created_at
                )
            )
        db.add(
            IncidentEvent(
                incident_id=incident.id,
                actor_id=rng.choice(analysts).id,
                kind="note",
                body=(
                    "Blocked the sending domains at the gateway and submitted the destination "
                    "URLs to the proxy block list. Hunting for recipients who interacted."
                ),
            )
        )
        if status is IncidentStatus.CONTAINED:
            db.add(
                IncidentEvent(
                    incident_id=incident.id,
                    actor_id=creator.id,
                    kind="status",
                    body="Status changed from investigating to contained.",
                )
            )
    db.flush()


def purge_demo_data() -> int:
    """Remove every demo record, leaving real analyst work untouched.

    Runs in its own transaction so it is safe to call from a request handler; the caller's
    session is never touched.
    """
    from app.services import storage

    removed = 0
    with session_scope() as db:
        for incident in db.execute(
            select(Incident).where(Incident.origin == DataOrigin.DEMO)
        ).scalars():
            db.delete(incident)
        emails = db.execute(select(Email).where(Email.origin == DataOrigin.DEMO)).scalars().all()
        for email in emails:
            storage.delete(email.storage_key)
            for attachment in email.attachments:
                storage.delete(attachment.storage_key)
            db.delete(email)
            removed += 1
        for user in db.execute(select(User).where(User.origin == DataOrigin.DEMO)).scalars():
            db.delete(user)
    logger.info("Removed %d demo messages.", removed)
    return removed

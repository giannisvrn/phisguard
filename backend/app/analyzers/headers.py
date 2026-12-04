"""Header and mail-path analysis: the route the message actually took."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from app.analyzers.base import AnalyzerOutput, Evidence, ParsedEmail, Signal
from app.analyzers.netutils import is_valid_hostname, normalize_hostname, registered_domain

# Headers surfaced in the UI's "key headers" panel, in display order.
NOTABLE_HEADERS = (
    "From", "Reply-To", "Return-Path", "To", "Cc", "Bcc", "Subject", "Date", "Message-ID",
    "In-Reply-To", "References", "Authentication-Results", "Received-SPF", "DKIM-Signature",
    "MIME-Version", "Content-Type", "Content-Transfer-Encoding", "X-Mailer", "User-Agent",
    "X-Originating-IP", "X-Priority", "Importance", "List-Unsubscribe", "X-Spam-Status",
    "X-Spam-Score", "Precedence", "Sender", "X-Sender", "Delivered-To", "Return-Receipt-To",
)

_SCRIPTED_MAILERS = (
    "phpmailer", "swiftmailer", "python", "perl", "curl", "libwww", "mailer-lite",
    "sendgrid-ruby", "smtplib", "phpmail", "x-php", "mass mailer", "bulk", "turbo-smtp",
    "powermta", "sendblaster", "atomic mail", "mailwizz", "acymailing", "gammadyne",
)
_MESSAGE_ID_RE = re.compile(r"^<[^<>@\s]+@[^<>@\s]+>$")


def analyze_headers(email: ParsedEmail) -> AnalyzerOutput:
    out = AnalyzerOutput()
    hops = email.hops

    notable: list[dict[str, str]] = []
    seen: set[str] = set()
    for name in NOTABLE_HEADERS:
        for value in email.header_all(name):
            key = f"{name}:{value}"
            if key in seen:
                continue
            seen.add(key)
            notable.append({"name": name, "value": value})

    out.observations["notable_headers"] = notable
    out.observations["all_headers"] = [{"name": n, "value": v} for n, v in email.headers]
    out.observations["hops"] = hops

    if not hops:
        out.signals.append(
            Signal(
                "infra.no_received_headers",
                [Evidence("Received headers", "None present", "mono")],
                confidence=0.9,
            )
        )
    else:
        anomalies: list[tuple[str, str]] = []
        previous_time: datetime | None = None
        for hop in hops:
            local: list[str] = []
            if hop.from_host and not is_valid_hostname(hop.from_host):
                local.append("Claimed sending hostname is not a valid domain name")
            if hop.is_private_ip and hop.position == 0 and len(hops) > 1:
                local.append("Message originates from a private/internal address")
            if hop.timestamp and previous_time and hop.timestamp < previous_time - timedelta(minutes=2):
                local.append("Timestamp goes backwards relative to the previous hop")
            if hop.delay_seconds is not None and hop.delay_seconds > 6 * 3600:
                local.append(f"Unusual {hop.delay_seconds // 3600}h delay at this hop")
            if hop.timestamp:
                previous_time = hop.timestamp
            hop.anomalies = local
            for item in local:
                anomalies.append((f"Hop {hop.position + 1}", item))

        if anomalies:
            evidence = [Evidence(where, what, "text") for where, what in anomalies[:5]]
            evidence.append(Evidence("First hop", hops[0].raw[:400], "header"))
            out.signals.append(
                Signal("infra.received_chain_anomaly", evidence, confidence=0.7,
                       intensity=min(1.6, 1.0 + 0.2 * (len(anomalies) - 1)))
            )

    # --- mailer fingerprint ------------------------------------------------------
    mailer = email.header("x-mailer") or email.header("user-agent")
    if mailer:
        lowered = mailer.lower()
        hit = next((m for m in _SCRIPTED_MAILERS if m in lowered), None)
        if hit:
            out.signals.append(
                Signal(
                    "infra.suspicious_mailer",
                    [
                        Evidence("X-Mailer / User-Agent", mailer, "mono"),
                        Evidence("Matched", hit, "mono"),
                    ],
                    confidence=0.6,
                )
            )

    # --- date sanity -------------------------------------------------------------
    now = datetime.now(timezone.utc)
    date_problems: list[str] = []
    if email.date:
        if email.date > now + timedelta(hours=24):
            date_problems.append("Date header is in the future")
        last_hop_time = next((h.timestamp for h in reversed(hops) if h.timestamp), None)
        if last_hop_time and abs((email.date - last_hop_time).total_seconds()) > 7 * 24 * 3600:
            date_problems.append("Date header is more than a week away from the delivery timestamp")
    if date_problems:
        evidence = [Evidence("Date header", email.header("date") or "", "mono")]
        evidence += [Evidence("Anomaly", p, "text") for p in date_problems]
        out.signals.append(Signal("infra.date_anomaly", evidence, confidence=0.7))

    # --- message-id sanity -------------------------------------------------------
    message_id = email.message_id
    mid_domain = None
    if message_id and _MESSAGE_ID_RE.match(message_id.strip()):
        mid_domain = normalize_hostname(message_id.strip()[1:-1].rsplit("@", 1)[-1])
    out.observations["message_id_domain"] = mid_domain
    out.observations["message_id_valid"] = bool(mid_domain)
    out.observations["sender_registered_domain"] = registered_domain(email.from_addr.domain)

    return out

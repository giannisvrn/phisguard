"""Analysis report generation: machine-readable JSON and a printable PDF."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from io import BytesIO
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundError
from app.core.logging import get_logger
from app.models.email import Analysis, Email, EmailAuthentication, Finding
from app.models.enums import ReportFormat, Severity
from app.models.report import Report
from app.models.user import User
from app.services import analysis_service, email_service, storage

logger = get_logger(__name__)

SEVERITY_HEX = {
    Severity.CRITICAL: "#B3121D",
    Severity.HIGH: "#C2560A",
    Severity.MEDIUM: "#96700A",
    Severity.LOW: "#1E6C91",
    Severity.INFO: "#4A5568",
}


def build_json(db: Session, email: Email) -> dict[str, Any]:
    """The machine-readable analysis document. Stable shape — treat as an API contract."""
    analysis = email.latest_analysis
    findings = [f for f in email.findings if analysis and f.analysis_id == analysis.id]
    findings.sort(key=lambda f: (Severity(f.severity).rank, f.score_contribution), reverse=True)
    auth = db.execute(
        select(EmailAuthentication).where(EmailAuthentication.email_id == email.id)
    ).scalars().all()

    return {
        "schema": "phishguard.analysis/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "email": {
            "id": email.id,
            "sha256": email.sha256,
            "subject": email.subject,
            "from": email.from_address,
            "from_display_name": email.from_display_name,
            "reply_to": email.reply_to_address,
            "return_path": email.return_path_address,
            "to": email.to_addresses or [],
            "cc": email.cc_addresses or [],
            "message_id": email.message_id,
            "date": email.sent_at.isoformat() if email.sent_at else None,
            "received_at": email.created_at.isoformat(),
            "size_bytes": email.size_bytes,
            "origin": email.origin,
            "source": email.source,
        },
        "risk_score": email.risk_score,
        "severity": email.severity,
        "classification": email.classification,
        "confidence": email.confidence,
        "analyst_verdict": email.analyst_verdict,
        "triage_status": email.triage_status,
        "engine": {
            "version": analysis.engine_version if analysis else None,
            "raw_score": analysis.raw_score if analysis else None,
            "duration_ms": analysis.duration_ms if analysis else None,
            "score_breakdown": analysis.score_breakdown if analysis else [],
            "degraded_components": analysis.degraded_components if analysis else [],
        },
        "findings": [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "evidence": f.evidence,
                "confidence": round(f.confidence, 3),
                "recommendation": f.recommendation,
                "source": f.source,
                "score_contribution": f.score_contribution,
            }
            for f in findings
        ],
        "authentication": {
            a.mechanism: {
                "result": a.result,
                "domain": a.domain,
                "selector": a.selector,
                "policy": a.policy,
                "aligned": a.aligned,
                "explanation": a.explanation,
                "source": a.source,
            }
            for a in auth
        },
        "urls": [
            {
                "url": u.normalized_url,
                "original": u.original_url,
                "hostname": u.hostname,
                "registered_domain": u.registered_domain,
                "anchor_text": u.anchor_text,
                "risk_score": u.risk_score,
                "severity": u.severity,
                "reputation": u.reputation,
                "signals": u.signals,
            }
            for u in sorted(email.urls, key=lambda x: x.risk_score, reverse=True)
        ],
        "attachments": [
            {
                "filename": a.sanitized_filename,
                "sha256": a.sha256,
                "md5": a.md5,
                "size_bytes": a.size_bytes,
                "declared_mime": a.declared_mime,
                "detected_mime": a.detected_mime,
                "severity": a.severity,
                "reputation": a.reputation,
                "flags": a.flags,
            }
            for a in email.attachments
        ],
        "mail_path": [
            {
                "position": h.position,
                "from_host": h.from_host,
                "from_ip": h.from_ip,
                "by_host": h.by_host,
                "protocol": h.protocol,
                "timestamp": h.timestamp.isoformat() if h.timestamp else None,
                "anomalies": h.anomalies,
            }
            for h in sorted(email.hops, key=lambda x: x.position)
        ],
        "ai_analysis": {
            "status": analysis.ai_status if analysis else "not_run",
            "provider": analysis.ai_provider if analysis else None,
            "model": analysis.ai_model if analysis else None,
            "summary": analysis.ai_summary if analysis else None,
            "analyst_explanation": analysis.ai_analyst_explanation if analysis else None,
            "confidence": analysis.ai_confidence if analysis else None,
            "injection_attempt_detected": analysis.ai_injection_detected if analysis else False,
            "error": analysis.ai_error if analysis else None,
        },
        "recommended_actions": (
            analysis.ai_recommended_actions
            if analysis and analysis.ai_recommended_actions
            else analysis_service.deterministic_actions(analysis, findings)
            if analysis
            else []
        ),
    }


def build_pdf(db: Session, email: Email) -> bytes:
    """Render the analysis as a printable PDF security report."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable,
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    data = build_json(db, email)
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title=f"PhishGuard analysis — {email.id}",
        author="PhishGuard",
        subject="Phishing email analysis report",
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )

    base = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle("t", parent=base["Title"], fontSize=19, spaceAfter=2, alignment=TA_LEFT),
        "sub": ParagraphStyle("s", parent=base["Normal"], fontSize=9, textColor=colors.HexColor("#5A6472")),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=12, spaceBefore=13, spaceAfter=5,
                             textColor=colors.HexColor("#101319")),
        "h3": ParagraphStyle("h3", parent=base["Heading3"], fontSize=10, spaceBefore=7, spaceAfter=2),
        "body": ParagraphStyle("b", parent=base["Normal"], fontSize=9, leading=13),
        "mono": ParagraphStyle("m", parent=base["Normal"], fontName="Courier", fontSize=7.5, leading=10),
        "small": ParagraphStyle("sm", parent=base["Normal"], fontSize=7.5, leading=10,
                                textColor=colors.HexColor("#5A6472")),
    }

    def esc(value: Any, limit: int = 4000) -> str:
        text = "" if value is None else str(value)
        return (
            text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:limit]
        )

    severity = Severity(data["severity"])
    accent = colors.HexColor(SEVERITY_HEX[severity])
    story: list = []

    story.append(Paragraph("PhishGuard security analysis", styles["title"]))
    story.append(
        Paragraph(
            f"Generated {datetime.now(timezone.utc).strftime('%d %B %Y %H:%M UTC')} · "
            f"Engine {esc(data['engine']['version'])} · Message ID {esc(email.id)}",
            styles["sub"],
        )
    )
    if email.origin == "demo":
        story.append(Spacer(1, 4))
        story.append(
            Paragraph(
                "<b>DEMONSTRATION DATA</b> — this report describes a synthetic sample message.",
                ParagraphStyle("demo", parent=styles["small"], textColor=colors.HexColor("#96700A")),
            )
        )
    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=2, color=accent, spaceAfter=10))

    # --- verdict -------------------------------------------------------------
    verdict = Table(
        [
            [
                Paragraph("<b>CLASSIFICATION</b>", styles["small"]),
                Paragraph("<b>RISK SCORE</b>", styles["small"]),
                Paragraph("<b>SEVERITY</b>", styles["small"]),
                Paragraph("<b>ENGINE CONFIDENCE</b>", styles["small"]),
            ],
            [
                Paragraph(f"<font size=13><b>{esc(data['classification']).upper()}</b></font>", styles["body"]),
                Paragraph(f"<font size=13><b>{data['risk_score']} / 100</b></font>", styles["body"]),
                Paragraph(f"<font size=13><b>{esc(data['severity']).upper()}</b></font>", styles["body"]),
                Paragraph(f"<font size=13><b>{round(data['confidence'] * 100)}%</b></font>", styles["body"]),
            ],
        ],
        colWidths=[43 * mm, 43 * mm, 43 * mm, 45 * mm],
    )
    verdict.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F4F6F9")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#D6DBE3")),
                ("LINEBEFORE", (1, 0), (-1, -1), 0.6, colors.HexColor("#D6DBE3")),
                ("TEXTCOLOR", (0, 1), (2, 1), accent),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(verdict)

    if email.analyst_verdict:
        story.append(Spacer(1, 5))
        story.append(
            Paragraph(
                f"Analyst verdict: <b>{esc(email.analyst_verdict).upper()}</b> "
                f"(triage status: {esc(email.triage_status)})",
                styles["body"],
            )
        )

    def kv_table(rows: list[tuple[str, str]], key_width: float = 38) -> Table:
        table = Table(
            [[Paragraph(f"<b>{esc(k)}</b>", styles["small"]), Paragraph(esc(v, 500), styles["mono"])] for k, v in rows],
            colWidths=[key_width * mm, (174 - key_width) * mm],
        )
        table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor("#E4E8EE")),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        return table

    # --- message ------------------------------------------------------------
    story.append(Paragraph("Message", styles["h2"]))
    e = data["email"]
    story.append(
        kv_table(
            [
                ("Subject", e["subject"] or "(no subject)"),
                ("From", f"{e['from_display_name'] or ''} <{e['from'] or 'unknown'}>".strip()),
                ("Reply-To", e["reply_to"] or "(not set)"),
                ("Return-Path", e["return_path"] or "(not set)"),
                ("To", ", ".join(e["to"]) or "(none)"),
                ("Date", e["date"] or "(not set)"),
                ("Message-ID", e["message_id"] or "(not set)"),
                ("SHA-256", e["sha256"]),
            ]
        )
    )

    # --- authentication -----------------------------------------------------
    story.append(Paragraph("Email authentication", styles["h2"]))
    auth_rows = [["Mechanism", "Result", "Domain", "Explanation"]]
    for mechanism in ("spf", "dkim", "dmarc"):
        entry = data["authentication"].get(mechanism)
        if not entry:
            auth_rows.append([mechanism.upper(), "NOT EVALUATED", "—", "No verdict was recorded."])
            continue
        auth_rows.append(
            [
                mechanism.upper(),
                str(entry["result"]).upper(),
                entry.get("domain") or "—",
                Paragraph(esc(entry.get("explanation"), 300), styles["small"]),
            ]
        )
    auth_table = Table(auth_rows, colWidths=[20 * mm, 24 * mm, 42 * mm, 88 * mm])
    auth_style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDF0F4")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D6DBE3")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    for index in range(1, len(auth_rows)):
        result = str(auth_rows[index][1]).lower()
        if result in ("fail", "softfail", "policy"):
            auth_style.append(("TEXTCOLOR", (1, index), (1, index), colors.HexColor("#B3121D")))
        elif result == "pass":
            auth_style.append(("TEXTCOLOR", (1, index), (1, index), colors.HexColor("#146B3A")))
    auth_table.setStyle(TableStyle(auth_style))
    story.append(auth_table)

    # --- findings -----------------------------------------------------------
    story.append(Paragraph(f"Security findings ({len(data['findings'])})", styles["h2"]))
    if not data["findings"]:
        story.append(
            Paragraph("No detection rule matched this message.", styles["body"])
        )
    for finding in data["findings"]:
        finding_severity = Severity(finding["severity"])
        block = [
            Paragraph(
                f'<font color="{SEVERITY_HEX[finding_severity]}"><b>{finding["severity"].upper()}</b></font>'
                f'  &nbsp;<b>{esc(finding["title"])}</b>'
                f'  <font size=7 color="#7A8494">({esc(finding["rule_id"])} · '
                f'confidence {round(finding["confidence"] * 100)}% · +{finding["score_contribution"]} risk)</font>',
                styles["h3"],
            ),
            Paragraph(esc(finding["description"], 900), styles["body"]),
        ]
        for item in finding["evidence"][:6]:
            block.append(
                Paragraph(
                    f'<b>{esc(item.get("label"), 80)}:</b> {esc(item.get("value"), 400)}', styles["mono"]
                )
            )
        if finding["recommendation"]:
            block.append(
                Paragraph(f'<i>Recommendation: {esc(finding["recommendation"], 500)}</i>', styles["small"])
            )
        block.append(Spacer(1, 5))
        story.append(KeepTogether(block))

    # --- urls ---------------------------------------------------------------
    if data["urls"]:
        story.append(PageBreak())
        story.append(Paragraph(f"Extracted URLs ({len(data['urls'])})", styles["h2"]))
        url_rows = [["Risk", "URL", "Registrable domain", "Reputation"]]
        for url in data["urls"][:40]:
            url_rows.append(
                [
                    str(url["risk_score"]),
                    Paragraph(esc(url["url"], 220), styles["mono"]),
                    Paragraph(esc(url["registered_domain"] or "—", 60), styles["mono"]),
                    str(url["reputation"]),
                ]
            )
        url_table = Table(url_rows, colWidths=[13 * mm, 96 * mm, 40 * mm, 25 * mm], repeatRows=1)
        url_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDF0F4")),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D6DBE3")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        story.append(url_table)

    # --- attachments --------------------------------------------------------
    if data["attachments"]:
        story.append(Paragraph(f"Attachments ({len(data['attachments'])})", styles["h2"]))
        att_rows = [["Filename", "Size", "SHA-256", "Flags"]]
        for attachment in data["attachments"]:
            att_rows.append(
                [
                    Paragraph(esc(attachment["filename"], 60), styles["mono"]),
                    f"{attachment['size_bytes']:,}",
                    Paragraph(esc(attachment["sha256"], 64), styles["mono"]),
                    Paragraph(esc(", ".join(attachment["flags"]) or "—", 80), styles["small"]),
                ]
            )
        att_table = Table(att_rows, colWidths=[42 * mm, 18 * mm, 76 * mm, 38 * mm], repeatRows=1)
        att_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDF0F4")),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D6DBE3")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(att_table)

    # --- ai -----------------------------------------------------------------
    ai = data["ai_analysis"]
    story.append(Paragraph("AI-assisted explanation", styles["h2"]))
    if ai["status"] == "completed":
        story.append(
            Paragraph(
                f'<font size=7.5 color="#7A8494">Generated by {esc(ai["provider"])} ({esc(ai["model"])}). '
                f"AI confidence {round((ai['confidence'] or 0) * 100)}% — this is the model's confidence in "
                f"its reading of the evidence, and is separate from the deterministic risk score above.</font>",
                styles["small"],
            )
        )
        story.append(Spacer(1, 4))
        if ai["summary"]:
            story.append(Paragraph("<b>Executive summary</b>", styles["h3"]))
            story.append(Paragraph(esc(ai["summary"], 2000), styles["body"]))
        if ai["analyst_explanation"]:
            story.append(Paragraph("<b>Analyst explanation</b>", styles["h3"]))
            story.append(Paragraph(esc(ai["analyst_explanation"], 4000), styles["body"]))
        if ai["injection_attempt_detected"]:
            story.append(Spacer(1, 3))
            story.append(
                Paragraph(
                    "<b>Note:</b> this message contained text designed to manipulate an AI system "
                    "reading it. The content was processed strictly as quoted data.",
                    styles["small"],
                )
            )
    else:
        story.append(
            Paragraph(
                f"Not available — {esc(ai['error'] or 'the AI layer did not run.')} "
                "The findings and risk score above are produced entirely by the deterministic engine "
                "and do not depend on AI.",
                styles["body"],
            )
        )

    # --- actions ------------------------------------------------------------
    story.append(Paragraph("Recommended actions", styles["h2"]))
    for index, action in enumerate(data["recommended_actions"], start=1):
        story.append(Paragraph(f"{index}. {esc(action, 400)}", styles["body"]))

    if data["engine"]["degraded_components"]:
        story.append(Paragraph("Analysis limitations", styles["h2"]))
        for component in data["engine"]["degraded_components"]:
            story.append(
                Paragraph(
                    f'<b>{esc(component.get("component"))}:</b> {esc(component.get("reason"), 300)} '
                    f'{esc(component.get("impact"), 300)}',
                    styles["small"],
                )
            )

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#8A93A3"))
        canvas.drawString(18 * mm, 10 * mm, f"PhishGuard analysis report · {email.id}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


def generate(db: Session, email: Email, fmt: ReportFormat, user: User | None) -> Report:
    """Render a report, store it and record it."""
    if fmt is ReportFormat.JSON:
        payload = json.dumps(build_json(db, email), indent=2, default=str).encode("utf-8")
        extension = "json"
    else:
        payload = build_pdf(db, email)
        extension = "pdf"

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"phishguard-{email.id[:12]}-{stamp}.{extension}"
    key = storage.new_key("reports", extension)
    storage.write(key, payload)

    analysis = email.latest_analysis
    report = Report(
        email_id=email.id,
        analysis_id=analysis.id if analysis else None,
        format=fmt,
        filename=filename,
        storage_key=key,
        size_bytes=len(payload),
        generated_by_id=user.id if user else None,
    )
    db.add(report)
    db.flush()
    return report


def load(db: Session, report_id: str) -> tuple[Report, bytes]:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("That report does not exist.")
    try:
        return report, storage.read(report.storage_key)
    except FileNotFoundError as exc:
        raise NotFoundError("The stored report file is no longer available.") from exc

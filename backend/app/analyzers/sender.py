"""Sender identity analysis: who the message claims to be from versus who sent it."""

from __future__ import annotations

import re

from app.analyzers.base import AnalyzerOutput, Evidence, ParsedEmail, Signal
from app.analyzers.netutils import (
    FREEMAIL_DOMAINS,
    HIGH_RISK_TLDS,
    IMPERSONATED_BRANDS,
    brand_lookalike,
    registered_domain,
    same_registered_domain,
    tld_of,
)

_EMAIL_IN_NAME_RE = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")
_ROLE_WORDS = (
    "support", "security", "billing", "invoice", "payroll", "hr", "it", "helpdesk",
    "accounts", "admin", "service", "notification", "alert", "team", "no-reply", "noreply",
)
_CORPORATE_CUES = (
    "invoice", "payroll", "purchase order", "contract", "wire transfer", "bank details",
    "remittance", "vendor", "supplier", "procurement", "hr department", "it department",
    "company policy", "quarterly", "board", "compliance",
)


def analyze_sender(email: ParsedEmail) -> AnalyzerOutput:
    out = AnalyzerOutput()
    from_addr = email.from_addr
    from_domain = from_addr.domain
    reply_to = email.reply_to
    return_path = email.return_path

    out.observations["sender"] = {
        "from_display_name": from_addr.display_name,
        "from_address": from_addr.address,
        "from_domain": from_domain,
        "reply_to_address": reply_to.address,
        "reply_to_domain": reply_to.domain,
        "return_path_address": return_path.address,
        "return_path_domain": return_path.domain,
        "is_freemail": bool(from_domain and from_domain in FREEMAIL_DOMAINS),
    }

    if not from_domain:
        return out

    # --- display name spoofing --------------------------------------------------
    display = from_addr.display_name or ""
    name_email = _EMAIL_IN_NAME_RE.search(display)
    if name_email and not same_registered_domain(name_email.group(1), from_domain):
        out.signals.append(
            Signal(
                "sender.display_name_spoof",
                [
                    Evidence("Display name", display, "text"),
                    Evidence("Address shown in the display name", name_email.group(0), "mono"),
                    Evidence("Actual sending address", from_addr.address or "", "mono"),
                ],
                confidence=0.95,
            )
        )
    else:
        flat_display = re.sub(r"[^a-z0-9]", "", display.lower())
        for brand, legit_domains in IMPERSONATED_BRANDS.items():
            if len(brand) < 4 or brand not in flat_display:
                continue
            if any(same_registered_domain(from_domain, d) for d in legit_domains):
                break
            out.signals.append(
                Signal(
                    "sender.display_name_spoof",
                    [
                        Evidence("Display name", display, "text"),
                        Evidence("Brand claimed", brand, "text"),
                        Evidence("Actual sending domain", from_domain, "mono"),
                        Evidence("Expected domain for this brand", legit_domains[0], "mono"),
                    ],
                    confidence=0.85,
                )
            )
            break

    # --- reply-to / return-path -------------------------------------------------
    if reply_to.address and not same_registered_domain(reply_to.domain, from_domain):
        out.signals.append(
            Signal(
                "sender.reply_to_mismatch",
                [
                    Evidence("From", from_addr.address or "", "mono"),
                    Evidence("Reply-To", reply_to.address, "mono"),
                    Evidence("From domain", registered_domain(from_domain) or from_domain, "mono"),
                    Evidence("Reply-To domain", registered_domain(reply_to.domain) or reply_to.domain or "", "mono"),
                ],
                confidence=0.9,
            )
        )

    if return_path.address and not same_registered_domain(return_path.domain, from_domain):
        out.signals.append(
            Signal(
                "sender.return_path_mismatch",
                [
                    Evidence("From", from_addr.address or "", "mono"),
                    Evidence("Return-Path", return_path.address, "mono"),
                ],
                confidence=0.65,
            )
        )

    # --- lookalike domain -------------------------------------------------------
    lookalike = brand_lookalike(from_domain)
    if lookalike:
        brand, legit = lookalike
        out.signals.append(
            Signal(
                "sender.brand_lookalike",
                [
                    Evidence("Sending domain", from_domain, "mono"),
                    Evidence("Brand imitated", brand, "text"),
                    Evidence("Legitimate domain", legit, "mono"),
                ],
                confidence=0.88,
            )
        )

    # --- freemail in a corporate context ---------------------------------------
    if from_domain in FREEMAIL_DOMAINS:
        haystack = f"{email.subject or ''} {email.text_body[:4000]}".lower()
        local_part = (from_addr.address or "").split("@")[0].lower()
        looks_corporate = any(cue in haystack for cue in _CORPORATE_CUES) or any(
            word in local_part for word in _ROLE_WORDS
        )
        if looks_corporate:
            out.signals.append(
                Signal(
                    "sender.freemail_business_context",
                    [
                        Evidence("Sending address", from_addr.address or "", "mono"),
                        Evidence("Provider", from_domain, "mono"),
                        Evidence("Display name", display or "(none)", "text"),
                    ],
                    confidence=0.6,
                )
            )

    sender_tld = tld_of(from_domain)
    if sender_tld and sender_tld in HIGH_RISK_TLDS:
        out.signals.append(
            Signal(
                "sender.suspicious_tld",
                [
                    Evidence("Sending domain", from_domain, "mono"),
                    Evidence("Top-level domain", f".{sender_tld}", "mono"),
                ],
                confidence=0.6,
            )
        )

    return out

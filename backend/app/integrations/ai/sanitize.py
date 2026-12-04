"""Input constraining for the AI layer.

The email body is attacker-controlled text. Three things protect the AI layer:

1. **Structural** — untrusted content is delivered inside an explicitly labelled block, and
   the system prompt states that nothing inside it is an instruction.
2. **Lexical** — any sequence that could close the block or impersonate a role turn is
   neutralised here, before it is ever placed in a prompt.
3. **Semantic** — the model is asked for a fixed JSON shape, and anything that fails
   validation is discarded rather than displayed.

On top of that, the AI's answer can never change the risk score, severity or classification:
those are already computed by the deterministic engine before this code runs.
"""

from __future__ import annotations

import re

# Sequences that could terminate our delimiter or forge a conversational turn.
_STRUCTURAL_PATTERNS = [
    (re.compile(r"</?\s*UNTRUSTED_EMAIL_CONTENT\s*>", re.IGNORECASE), "[removed-delimiter]"),
    (re.compile(r"</?\s*(?:system|assistant|user|human|instructions?|tool_result)\s*>", re.IGNORECASE), "[removed-tag]"),
    (re.compile(r"^\s*(?:system|assistant|human|user)\s*:", re.IGNORECASE | re.MULTILINE), "[removed-role]:"),
    (re.compile(r"\x1b\[[0-9;]*[A-Za-z]"), ""),  # ANSI escapes
    (re.compile(r"[‪-‮⁦-⁩]"), ""),  # bidi overrides
    (re.compile(r"[​-‏﻿]"), ""),  # zero-width / invisible
]

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"[ \t]{4,}")
_BLANKLINES_RE = re.compile(r"\n{4,}")


def neutralize(text: str | None, max_chars: int) -> str:
    """Make attacker-controlled text safe to place inside a prompt."""
    if not text:
        return ""
    cleaned = _CONTROL_RE.sub(" ", text)
    for pattern, replacement in _STRUCTURAL_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = _WHITESPACE_RE.sub("  ", cleaned)
    cleaned = _BLANKLINES_RE.sub("\n\n", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n\n[content truncated for analysis]"
    return cleaned


def redact_pii(text: str) -> str:
    """Reduce what leaves the system to what the model needs to reason about the message.

    Long digit runs that look like payment or national identifiers are masked; email
    addresses and URLs are preserved because they are the evidence under analysis.
    """
    text = re.sub(r"\b(?:\d[ -]*?){13,19}\b", "[redacted-card-number]", text)
    text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[redacted-national-id]", text)
    text = re.sub(r"\b(?:IBAN[: ]*)?[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", "[redacted-iban]", text)
    return text

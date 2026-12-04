"""Shared types for the analysis pipeline.

An analyzer never decides risk. It produces *observations* (structured facts) and
*signals* (a fact matched a named detection rule). The scoring engine is the only
place that turns signals into a number.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class Evidence:
    """A single labelled fact backing a finding. Rendered verbatim in the UI."""

    label: str
    value: str
    kind: str = "text"  # text | mono | url | header | list

    def as_dict(self) -> dict[str, Any]:
        return {"label": self.label, "value": self.value, "kind": self.kind}


@dataclass(slots=True)
class Signal:
    """A detection rule fired. `rule_id` must exist in the rule registry."""

    rule_id: str
    evidence: list[Evidence] = field(default_factory=list)
    confidence: float = 0.7
    detail: str | None = None
    source: str = "local-heuristics"
    # Multiplies the rule weight, for rules whose strength varies by observation
    # (e.g. one suspicious URL vs. five). Clamped by the scoring engine.
    intensity: float = 1.0
    target: str | None = None  # url / domain / attachment the signal is about

    def evidence_dicts(self) -> list[dict[str, Any]]:
        return [e.as_dict() for e in self.evidence]


@dataclass(slots=True)
class ParsedAddress:
    display_name: str | None
    address: str | None
    domain: str | None

    @property
    def is_empty(self) -> bool:
        return not self.address


@dataclass(slots=True)
class ParsedAttachment:
    filename: str
    sanitized_filename: str
    declared_mime: str | None
    detected_mime: str | None
    extension: str | None
    size_bytes: int
    sha256: str
    md5: str
    is_inline: bool
    payload: bytes | None = None
    flags: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ParsedHop:
    position: int
    from_host: str | None
    from_ip: str | None
    by_host: str | None
    protocol: str | None
    timestamp: datetime | None
    is_private_ip: bool
    raw: str
    anomalies: list[str] = field(default_factory=list)
    delay_seconds: int | None = None


@dataclass(slots=True)
class ParsedUrl:
    original_url: str
    normalized_url: str
    scheme: str | None
    hostname: str | None
    unicode_hostname: str | None
    registered_domain: str | None
    port: int | None
    path: str | None
    query: str | None
    fragment: str | None
    anchor_text: str | None
    source_part: str
    occurrences: int = 1
    is_ip_literal: bool = False
    is_shortener: bool = False
    is_punycode: bool = False
    signals: list[dict[str, Any]] = field(default_factory=list)
    risk_score: int = 0


@dataclass(slots=True)
class ParsedEmail:
    """Everything mechanically extractable from the raw message."""

    raw_bytes: bytes
    raw_text: str
    sha256: str
    size_bytes: int
    headers: list[tuple[str, str]]
    subject: str | None
    from_addr: ParsedAddress
    reply_to: ParsedAddress
    return_path: ParsedAddress
    to_addrs: list[ParsedAddress]
    cc_addrs: list[ParsedAddress]
    message_id: str | None
    date: datetime | None
    text_body: str
    html_body: str
    attachments: list[ParsedAttachment]
    hops: list[ParsedHop]
    parse_warnings: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None

    def header_all(self, name: str) -> list[str]:
        lowered = name.lower()
        return [v for k, v in self.headers if k.lower() == lowered]

    @property
    def combined_text(self) -> str:
        return f"{self.subject or ''}\n{self.text_body}"


@dataclass(slots=True)
class AnalyzerOutput:
    """What each analyzer hands back to the pipeline."""

    signals: list[Signal] = field(default_factory=list)
    observations: dict[str, Any] = field(default_factory=dict)
    degraded: list[dict[str, str]] = field(default_factory=list)

    def extend(self, other: "AnalyzerOutput") -> None:
        self.signals.extend(other.signals)
        self.observations.update(other.observations)
        self.degraded.extend(other.degraded)

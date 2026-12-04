"""AI explanation provider contract."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field


@dataclass(slots=True)
class AiExplanation:
    """The AI layer's output. Never influences risk score, severity or classification."""

    status: str  # completed | not_configured | disabled | failed | opted_out
    provider: str | None = None
    model: str | None = None
    executive_summary: str | None = None
    analyst_explanation: str | None = None
    recommended_actions: list[str] = field(default_factory=list)
    key_indicators: list[str] = field(default_factory=list)
    confidence: float | None = None
    injection_attempt_observed: bool = False
    error: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.status == "completed"


class AiProvider(abc.ABC):
    name: str = "provider"
    display_name: str = "Provider"

    @classmethod
    @abc.abstractmethod
    def is_configured(cls) -> bool: ...

    @abc.abstractmethod
    def explain(self, *, system_prompt: str, user_prompt: str) -> AiExplanation: ...

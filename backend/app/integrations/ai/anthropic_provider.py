"""Anthropic-backed explanation provider.

The model receives structured findings the deterministic engine already produced, plus the
message body inside an explicitly quarantined block. Its answer is parsed, validated and
clamped — anything that does not fit the expected shape is discarded rather than shown.
"""

from __future__ import annotations

import json
import re

from app.core.config import settings
from app.core.logging import get_logger
from app.integrations.ai.base import AiExplanation, AiProvider

logger = get_logger(__name__)

_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "executive_summary": {"type": "string"},
        "analyst_explanation": {"type": "string"},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number"},
        "key_indicators": {"type": "array", "items": {"type": "string"}},
        "injection_attempt_observed": {"type": "boolean"},
    },
    "required": [
        "executive_summary",
        "analyst_explanation",
        "recommended_actions",
        "confidence",
    ],
    "additionalProperties": False,
}

_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.DOTALL)


class AnthropicProvider(AiProvider):
    name = "anthropic"
    display_name = "Anthropic Claude"

    def __init__(self) -> None:
        import anthropic

        self._anthropic = anthropic
        self._client = anthropic.Anthropic(
            api_key=settings.ANTHROPIC_API_KEY,
            timeout=settings.AI_TIMEOUT_SECONDS,
            max_retries=1,
        )

    @classmethod
    def is_configured(cls) -> bool:
        return bool(settings.ANTHROPIC_API_KEY)

    def explain(self, *, system_prompt: str, user_prompt: str) -> AiExplanation:
        anthropic = self._anthropic
        request: dict = {
            "model": settings.AI_MODEL,
            "max_tokens": settings.AI_MAX_TOKENS,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            # Explanation is a bounded reasoning task; medium effort keeps latency sane.
            "output_config": {
                "effort": "medium",
                "format": {"type": "json_schema", "schema": _RESPONSE_SCHEMA},
            },
        }

        try:
            response = self._client.messages.create(**request)
        except TypeError:
            # Older SDKs do not accept `output_config`; the prompt already specifies the
            # JSON contract, so fall back to plain generation and parse defensively.
            request.pop("output_config", None)
            try:
                response = self._client.messages.create(**request)
            except Exception as exc:
                return self._failure(exc)
        except Exception as exc:
            return self._failure(exc)

        if getattr(response, "stop_reason", None) == "refusal":
            return AiExplanation(
                status="failed",
                provider=self.name,
                model=settings.AI_MODEL,
                error="The AI provider declined to analyse this content.",
            )

        text = "".join(
            block.text for block in response.content if getattr(block, "type", "") == "text"
        ).strip()
        parsed = self._parse(text)
        if parsed is None:
            return AiExplanation(
                status="failed",
                provider=self.name,
                model=getattr(response, "model", settings.AI_MODEL),
                error="The AI provider returned a response that could not be parsed.",
            )

        return AiExplanation(
            status="completed",
            provider=self.name,
            model=getattr(response, "model", settings.AI_MODEL),
            executive_summary=_clean_text(parsed.get("executive_summary"), 1200),
            analyst_explanation=_clean_text(parsed.get("analyst_explanation"), 4000),
            recommended_actions=_clean_list(parsed.get("recommended_actions"), 10, 400),
            key_indicators=_clean_list(parsed.get("key_indicators"), 12, 160),
            confidence=_clamp_confidence(parsed.get("confidence")),
            injection_attempt_observed=bool(parsed.get("injection_attempt_observed")),
        )

    # ------------------------------------------------------------------ helpers
    def _failure(self, exc: Exception) -> AiExplanation:
        anthropic = self._anthropic
        if isinstance(exc, anthropic.AuthenticationError):
            message = "The AI provider rejected the configured API key."
        elif isinstance(exc, anthropic.PermissionDeniedError):
            message = "The configured AI API key lacks permission for this model."
        elif isinstance(exc, anthropic.NotFoundError):
            message = f"The configured AI model '{settings.AI_MODEL}' was not found."
        elif isinstance(exc, anthropic.RateLimitError):
            message = "The AI provider rate limit was reached."
        elif isinstance(exc, anthropic.APITimeoutError):
            message = "The AI provider timed out."
        elif isinstance(exc, anthropic.APIStatusError):
            message = f"The AI provider returned HTTP {exc.status_code}."
        elif isinstance(exc, anthropic.APIConnectionError):
            message = "The AI provider could not be reached."
        else:
            message = f"AI analysis failed: {type(exc).__name__}."
        logger.warning("AI explanation failed: %s", type(exc).__name__)
        return AiExplanation(
            status="failed", provider=self.name, model=settings.AI_MODEL, error=message
        )

    @staticmethod
    def _parse(text: str) -> dict | None:
        if not text:
            return None
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            match = _JSON_BLOCK_RE.search(text)
            if not match:
                return None
            try:
                payload = json.loads(match.group(0))
            except json.JSONDecodeError:
                return None
        return payload if isinstance(payload, dict) else None


def _clean_text(value, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    return cleaned[:limit] or None


def _clean_list(value, max_items: int, item_limit: int) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value[:max_items]:
        if isinstance(item, str):
            cleaned = " ".join(item.split())[:item_limit]
            if cleaned:
                out.append(cleaned)
    return out


def _clamp_confidence(value) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number > 1.0:  # a model that answered in percent
        number /= 100.0
    return round(max(0.0, min(1.0, number)), 3)

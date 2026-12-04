"""AI layer entry point.

The pipeline calls `explain_analysis`. When no provider is configured, AI is disabled
globally, or the uploading analyst has opted out, this returns a status the UI renders as
a clearly-labelled unavailable state — the deterministic analysis is unaffected either way.
"""

from __future__ import annotations

from typing import Any

from app.core.config import settings
from app.integrations.ai.anthropic_provider import AnthropicProvider
from app.integrations.ai.base import AiExplanation, AiProvider
from app.integrations.ai.prompts import SYSTEM_PROMPT, build_user_prompt

PROVIDER_CLASSES: tuple[type[AiProvider], ...] = (AnthropicProvider,)


def configured_provider() -> AiProvider | None:
    if not settings.AI_ENABLED:
        return None
    for cls in PROVIDER_CLASSES:
        if cls.is_configured():
            try:
                return cls()
            except Exception:
                return None
    return None


def ai_status() -> dict[str, Any]:
    configured = any(cls.is_configured() for cls in PROVIDER_CLASSES)
    return {
        "enabled": settings.AI_ENABLED,
        "configured": configured,
        "provider": PROVIDER_CLASSES[0].display_name if configured else None,
        "model": settings.AI_MODEL if configured else None,
        "env_var": "ANTHROPIC_API_KEY",
        "available": settings.AI_ENABLED and configured,
    }


def explain_analysis(
    *,
    verdict: dict[str, Any],
    findings: list[dict[str, Any]],
    authentication: dict[str, Any],
    urls: list[dict[str, Any]],
    attachments: list[dict[str, Any]],
    envelope: dict[str, Any],
    body_excerpt: str | None,
    opted_out: bool = False,
) -> AiExplanation:
    if opted_out:
        return AiExplanation(
            status="opted_out",
            error="AI analysis is disabled for the analyst who uploaded this message.",
        )
    if not settings.AI_ENABLED:
        return AiExplanation(
            status="disabled",
            error="AI analysis is switched off by configuration (AI_ENABLED=false).",
        )
    provider = configured_provider()
    if provider is None:
        return AiExplanation(
            status="not_configured",
            error="No AI provider is configured. Set ANTHROPIC_API_KEY to enable AI explanations.",
        )

    user_prompt = build_user_prompt(
        verdict=verdict,
        findings=findings,
        authentication=authentication,
        urls=urls,
        attachments=attachments,
        envelope=envelope,
        body_excerpt=body_excerpt,
        max_body_chars=settings.AI_MAX_BODY_CHARS,
    )
    return provider.explain(system_prompt=SYSTEM_PROMPT, user_prompt=user_prompt)

"""Logging setup.

Privacy rule: email bodies, headers, credentials and provider keys never reach the logs.
Helpers here exist so call sites have a safe way to reference a record.
"""

from __future__ import annotations

import hashlib
import logging
import sys

from app.core.config import settings

_CONFIGURED = False


def configure_logging() -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)-7s %(name)s :: %(message)s")
    )
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(settings.LOG_LEVEL.upper())
    for noisy in ("httpx", "urllib3", "asyncio"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    configure_logging()
    return logging.getLogger(name)


def redact(value: str | None, keep: int = 0) -> str:
    """Produce a stable, non-reversible reference to a sensitive value."""
    if not value:
        return "<empty>"
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:10]
    if keep:
        return f"{value[:keep]}…<sha:{digest}>"
    return f"<sha:{digest}>"

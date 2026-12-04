"""Background job execution.

Two interchangeable backends behind one interface:

* **Redis + RQ** when `REDIS_URL` is set — durable, survives a restart, scales to several
  worker processes. This is what `docker compose up` runs.
* **A bounded in-process thread pool** otherwise — so the backend is fully functional on a
  bare machine with no broker, which matters for evaluation and for tests.

Analysis is I/O-bound (DNS, reputation APIs, the AI call), so threads are the right shape
for the fallback; the work itself is short and the pool is bounded to avoid unbounded
concurrency against rate-limited providers.
"""

from __future__ import annotations

import atexit
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_executor: ThreadPoolExecutor | None = None
_executor_lock = threading.Lock()
_redis_queue: Any = None
_redis_checked = False


def _get_executor() -> ThreadPoolExecutor:
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(
                max_workers=max(1, settings.INLINE_WORKERS), thread_name_prefix="pg-analysis"
            )
            atexit.register(lambda: _executor and _executor.shutdown(wait=False))
        return _executor


def _get_redis_queue():
    global _redis_queue, _redis_checked
    if _redis_checked:
        return _redis_queue
    _redis_checked = True
    if not settings.REDIS_URL:
        return None
    try:
        from redis import Redis
        from rq import Queue

        connection = Redis.from_url(settings.REDIS_URL, socket_connect_timeout=3)
        connection.ping()
        _redis_queue = Queue(settings.JOB_QUEUE_NAME, connection=connection)
        logger.info("Job queue: Redis/RQ on queue '%s'", settings.JOB_QUEUE_NAME)
    except Exception as exc:
        logger.warning(
            "REDIS_URL is set but unreachable (%s); falling back to the in-process worker pool.",
            type(exc).__name__,
        )
        _redis_queue = None
    return _redis_queue


def backend_name() -> str:
    return "redis-rq" if _get_redis_queue() is not None else "in-process"


def enqueue_analysis(analysis_id: str) -> str:
    """Schedule an analysis. Returns the backend that accepted it."""
    queue = _get_redis_queue()
    if queue is not None:
        try:
            queue.enqueue("app.jobs.tasks.analyze", analysis_id, job_timeout=600)
            return "redis-rq"
        except Exception as exc:
            logger.warning("Enqueue to Redis failed (%s); running in-process.", type(exc).__name__)

    _get_executor().submit(_run_inline, analysis_id)
    return "in-process"


def _run_inline(analysis_id: str) -> None:
    from app.jobs.tasks import analyze

    try:
        analyze(analysis_id)
    except Exception:
        logger.exception("In-process analysis job failed for %s", analysis_id)

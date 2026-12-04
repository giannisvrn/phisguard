"""RQ worker entry point: `python -m app.jobs.worker`."""

from __future__ import annotations

import sys

from app.core.config import settings
from app.core.logging import configure_logging, get_logger

logger = get_logger(__name__)


def main() -> int:
    configure_logging()
    if not settings.REDIS_URL:
        logger.error(
            "REDIS_URL is not set. The API runs analyses in-process when no broker is "
            "configured, so no separate worker is needed in that mode."
        )
        return 1
    from redis import Redis
    from rq import Queue, Worker

    connection = Redis.from_url(settings.REDIS_URL)
    queue = Queue(settings.JOB_QUEUE_NAME, connection=connection)
    logger.info("PhishGuard worker listening on queue '%s'", settings.JOB_QUEUE_NAME)
    Worker([queue], connection=connection).work(with_scheduler=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

# syntax=docker/dockerfile:1

# ---------------------------------------------------------------- base
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# libpq is needed by psycopg; curl is used by the container healthcheck.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq5 curl \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install -r requirements.txt

# The application never runs as root, and the storage directory it writes to is the only
# path it owns.
RUN useradd --create-home --uid 10001 phishguard \
 && mkdir -p /app/data/storage \
 && chown -R phishguard:phishguard /app

COPY --chown=phishguard:phishguard . .

USER phishguard

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --start-period=30s --retries=5 \
  CMD curl -fsS http://localhost:8000/api/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# ---------------------------------------------------------------- worker
FROM base AS worker
CMD ["python", "-m", "app.jobs.worker"]

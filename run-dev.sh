#!/usr/bin/env bash
#
# Run PhishGuard without Docker.
#
#   ./run-dev.sh
#
# Sets up anything missing (virtualenv, npm packages, .env, database) and starts the API,
# the analysis worker and the frontend together. Ctrl-C stops all of them.
#
# Uses a local PostgreSQL and Redis when they are already running, and otherwise falls back
# to SQLite and an in-process worker pool — which need nothing installed.

set -euo pipefail
cd "$(dirname "$0")"

info() { printf '\033[36m›\033[0m %s\n' "$1"; }
warn() { printf '\033[33m!\033[0m %s\n' "$1"; }

# ---------------------------------------------------------------- detect services
DB_URL="sqlite+pysqlite:///./data/phishguard.db"
DB_LABEL="SQLite (backend/data/phishguard.db)"
REDIS_URL_DETECTED=""
JOBS_LABEL="in-process worker pool"

PSQL="$(command -v psql || true)"
[ -z "$PSQL" ] && [ -x /opt/homebrew/opt/postgresql@14/bin/psql ] && PSQL=/opt/homebrew/opt/postgresql@14/bin/psql
CREATEDB="$(command -v createdb || true)"
[ -z "$CREATEDB" ] && [ -x /opt/homebrew/opt/postgresql@14/bin/createdb ] && CREATEDB=/opt/homebrew/opt/postgresql@14/bin/createdb

if [ -n "$PSQL" ] && "$PSQL" -lqt >/dev/null 2>&1; then
  if ! "$PSQL" -lqt 2>/dev/null | cut -d'|' -f1 | tr -d ' ' | grep -qx phishguard; then
    info "Creating the 'phishguard' PostgreSQL database"
    [ -n "$CREATEDB" ] && "$CREATEDB" phishguard 2>/dev/null || true
  fi
  if "$PSQL" -lqt 2>/dev/null | cut -d'|' -f1 | tr -d ' ' | grep -qx phishguard; then
    # Create a dedicated role matching the docker-compose defaults, so the same
    # credentials work whether the stack is running natively or in containers.
    if ! "$PSQL" -d postgres -tAc "select 1 from pg_roles where rolname='phishguard'" 2>/dev/null | grep -q 1; then
      info "Creating the 'phishguard' PostgreSQL role"
      "$PSQL" -d postgres -q -c "CREATE ROLE phishguard LOGIN PASSWORD 'phishguard';" 2>/dev/null || true
      "$PSQL" -d postgres -q -c "ALTER DATABASE phishguard OWNER TO phishguard;" 2>/dev/null || true
      "$PSQL" -d phishguard -q -c "GRANT ALL ON SCHEMA public TO phishguard;" 2>/dev/null || true
    fi
    if PGPASSWORD=phishguard "$PSQL" -h localhost -U phishguard -d phishguard -tAc "select 1" >/dev/null 2>&1; then
      DB_URL="postgresql+psycopg://phishguard:phishguard@localhost:5432/phishguard"
    else
      DB_URL="postgresql+psycopg://${USER}@localhost:5432/phishguard"
    fi
    DB_LABEL="PostgreSQL (local, database 'phishguard')"
  fi
fi

REDIS_CLI="$(command -v redis-cli || true)"
[ -z "$REDIS_CLI" ] && [ -x /opt/homebrew/opt/redis/bin/redis-cli ] && REDIS_CLI=/opt/homebrew/opt/redis/bin/redis-cli
if [ -n "$REDIS_CLI" ] && [ "$("$REDIS_CLI" ping 2>/dev/null || true)" = "PONG" ]; then
  REDIS_URL_DETECTED="redis://localhost:6379/0"
  JOBS_LABEL="Redis + RQ worker"
fi

# ---------------------------------------------------------------- .env
if [ ! -f .env ]; then
  info "Creating .env with a generated SECRET_KEY"
  cp .env.example .env
  SECRET="$(openssl rand -base64 48 | tr -d '\n')"
  SECRET="$SECRET" DB_URL="$DB_URL" REDIS_URL_DETECTED="$REDIS_URL_DETECTED" python3 - <<'PYEOF'
import os, pathlib
p = pathlib.Path(".env")
s = p.read_text()
s = s.replace(
    "SECRET_KEY=change-me-generate-with-openssl-rand-base64-48",
    "SECRET_KEY=" + os.environ["SECRET"],
)
s = s.replace(
    "# DATABASE_URL=postgresql+psycopg://phishguard:phishguard@localhost:5432/phishguard",
    "DATABASE_URL=" + os.environ["DB_URL"],
)
redis_url = os.environ.get("REDIS_URL_DETECTED", "")
if redis_url:
    s = s.replace("# REDIS_URL=redis://localhost:6379/0", "REDIS_URL=" + redis_url)
p.write_text(s)
PYEOF
  info "No default account is created — the app opens a setup screen for the first one."
fi

# Read only the few keys this script needs. The application parses .env itself via
# pydantic-settings, so the file is NOT sourced as shell — a value containing a space
# (ADMIN_NAME, for instance) would otherwise be executed as a command.
env_value() { sed -n "s/^$1=//p" .env | head -1 | sed 's/^"\(.*\)"$/\1/'; }

BACKEND_PORT="$(env_value BACKEND_PORT || true)"; BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
ADMIN_EMAIL="$(env_value ADMIN_EMAIL || true)"; ADMIN_EMAIL="${ADMIN_EMAIL:-admin@phishguard.local}"
CONFIGURED_DB="$(env_value DATABASE_URL || true)"
CONFIGURED_REDIS="$(env_value REDIS_URL || true)"

export DATABASE_URL="${CONFIGURED_DB:-$DB_URL}"
if [ -n "$CONFIGURED_REDIS" ]; then
  export REDIS_URL="$CONFIGURED_REDIS"
elif [ -n "$REDIS_URL_DETECTED" ]; then
  export REDIS_URL="$REDIS_URL_DETECTED"
fi
case "$DATABASE_URL" in
  postgresql*) DB_LABEL="PostgreSQL (local, database 'phishguard')" ;;
  sqlite*)     DB_LABEL="SQLite (backend/data/phishguard.db)" ;;
esac
[ -n "${REDIS_URL:-}" ] && JOBS_LABEL="Redis + RQ worker" || JOBS_LABEL="in-process worker pool"

# ---------------------------------------------------------------- dependencies
if [ ! -d backend/.venv ]; then
  info "Creating the backend virtual environment (one-off, takes a minute)"
  python3 -m venv backend/.venv
  backend/.venv/bin/pip install -q --upgrade pip
  backend/.venv/bin/pip install -q -r backend/requirements-dev.txt
fi

if [ ! -d frontend/node_modules ]; then
  info "Installing frontend packages (one-off)"
  (cd frontend && npm install --no-audit --no-fund)
fi

# ---------------------------------------------------------------- migrations
info "Applying database migrations"
if ! (cd backend && ./.venv/bin/alembic upgrade head >/dev/null 2>&1); then
  warn "Alembic did not run; the app will create the schema from the ORM metadata instead."
fi

# ---------------------------------------------------------------- run
cleanup() { echo; info "Stopping"; kill 0 2>/dev/null || true; }
trap cleanup EXIT INT TERM

info "Starting the API on port ${BACKEND_PORT}"
(cd backend && ./.venv/bin/uvicorn app.main:app --reload --port "${BACKEND_PORT}") &

if [ -n "${REDIS_URL:-}" ]; then
  info "Starting the analysis worker"
  (cd backend && ./.venv/bin/python -m app.jobs.worker) &
fi

info "Starting the frontend on port ${FRONTEND_PORT}"
(cd frontend && VITE_API_TARGET="http://localhost:${BACKEND_PORT}" npx vite --port "${FRONTEND_PORT}") &

cat <<BANNER_EOF

  PhishGuard is starting.

    App        http://localhost:${FRONTEND_PORT}
    API        http://localhost:${BACKEND_PORT}/api
    API docs   http://localhost:${BACKEND_PORT}/api/docs

    Database   ${DB_LABEL}
    Jobs       ${JOBS_LABEL}

  On a fresh database the app opens a one-time setup screen so you can create your
  administrator account. No default credentials are ever created.

  Ctrl-C stops everything.

BANNER_EOF

wait

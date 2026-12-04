"""PhishGuard API application."""

from __future__ import annotations

import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.gzip import GZipMiddleware

from app.api.router import api_router
from app.core.config import settings
from app.core.exceptions import PhishGuardError
from app.core.logging import configure_logging, get_logger
from app.db.bootstrap import bootstrap
from app.jobs import queue

logger = get_logger(__name__)

DESCRIPTION = """\
PhishGuard is a defensive email security platform: it analyses submitted messages for
phishing indicators and produces evidence-backed findings, a deterministic risk score and a
triage workflow.

**Authentication.** Browser clients use an HttpOnly session cookie plus a CSRF token echoed
in the `X-CSRF-Token` header on every mutating request. Programmatic clients send
`Authorization: Bearer pgk_…` using a personal API key from Settings → API.

**Roles.** `viewer` reads, `analyst` uploads and triages, `admin` configures. Every
restriction is enforced server-side.

**Analysis.** The risk score, severity and classification are produced by a deterministic
rule engine. The AI layer only explains that output — it never influences it.
"""

TAGS_METADATA = [
    {"name": "Authentication", "description": "Sign in, sessions and your own profile."},
    {"name": "Emails", "description": "Upload, triage queue, analysis detail and message content."},
    {"name": "Incidents", "description": "Group related messages into an investigation."},
    {"name": "Threat Intelligence", "description": "Indicators observed across analysed messages."},
    {"name": "Reports", "description": "Generate and download PDF or JSON analysis reports."},
    {"name": "Dashboard & Analytics", "description": "Aggregated detection metrics and search."},
    {"name": "Administration", "description": "Team, detection rules, audit log, integrations, API keys."},
    {"name": "System", "description": "Health and readiness."},
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    problems = settings.validate_runtime()
    if problems:
        for problem in problems:
            logger.error("Configuration error: %s", problem)
        raise RuntimeError("Refusing to start with an insecure production configuration.")

    bootstrap()
    logger.info(
        "PhishGuard API ready (environment=%s, job backend=%s, database=%s)",
        settings.ENVIRONMENT,
        queue.backend_name(),
        "sqlite" if settings.is_sqlite else "postgresql",
    )
    yield


app = FastAPI(
    title="PhishGuard API",
    description=DESCRIPTION,
    version="1.0.0",
    openapi_tags=TAGS_METADATA,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
    contact={"name": "PhishGuard"},
    license_info={"name": "MIT"},
)

app.add_middleware(GZipMiddleware, minimum_size=1024)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,  # required for the session cookie
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", settings.CSRF_HEADER_NAME],
    expose_headers=["Content-Disposition"],
    max_age=600,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    # The API returns JSON and binary reports only; nothing it serves should ever be
    # treated as a document by the browser.
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Resource-Policy"] = "same-site"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )
    if settings.COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Response-Time-ms"] = str(int((time.perf_counter() - started) * 1000))
    return response


@app.exception_handler(PhishGuardError)
async def phishguard_error_handler(request: Request, exc: PhishGuardError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"code": exc.code, "message": exc.message, "detail": exc.detail},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    first = exc.errors()[0] if exc.errors() else {}
    location = ".".join(str(part) for part in first.get("loc", [])[1:]) or "request"
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "code": "validation_error",
            "message": "The request could not be processed as submitted.",
            "detail": f"{location}: {first.get('msg', 'invalid value')}",
        },
    )


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    # Log the type only: query text and parameters can contain message content.
    logger.error("Database error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "code": "database_error",
            "message": "A database error prevented this request from completing.",
            "detail": None,
        },
    )


@app.exception_handler(Exception)
async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "code": "internal_error",
            "message": "An unexpected error occurred. The event has been logged.",
            "detail": None,
        },
    )


@app.get("/api/health", tags=["System"], summary="Liveness and dependency status")
def health() -> dict:
    from sqlalchemy import text

    from app.db.session import engine
    from app.integrations.ai import registry as ai_registry
    from app.integrations.threatintel import registry as ti_registry

    database_ok = True
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception:
        database_ok = False

    return {
        "status": "ok" if database_ok else "degraded",
        "version": app.version,
        "environment": settings.ENVIRONMENT,
        "database": "ok" if database_ok else "unreachable",
        "job_backend": queue.backend_name(),
        "threat_intel_configured": ti_registry.any_provider_configured(),
        "ai_configured": ai_registry.ai_status()["available"],
    }


app.include_router(api_router, prefix=settings.API_PREFIX)

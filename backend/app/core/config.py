"""Application configuration.

All secrets and provider credentials come from the environment. Nothing here has a
production-safe hardcoded default; `SECRET_KEY` deliberately refuses to start the app in
production if it is left at the development value.
"""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_SECRET = "dev-only-insecure-secret-change-me"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---- Core -------------------------------------------------------------
    ENVIRONMENT: Literal["development", "test", "production"] = "development"
    APP_NAME: str = "PhishGuard"
    API_PREFIX: str = "/api"
    SECRET_KEY: str = DEV_SECRET
    LOG_LEVEL: str = "INFO"

    # ---- Database ---------------------------------------------------------
    # PostgreSQL in docker-compose; SQLite is supported so the backend and its test
    # suite can run on a bare machine without a database server.
    DATABASE_URL: str = "postgresql+psycopg://phishguard:phishguard@localhost:5432/phishguard"

    # ---- Auth -------------------------------------------------------------
    ACCESS_TOKEN_TTL_MINUTES: int = 60 * 8
    SESSION_COOKIE_NAME: str = "pg_session"
    CSRF_COOKIE_NAME: str = "pg_csrf"
    CSRF_HEADER_NAME: str = "X-CSRF-Token"
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # ---- Bootstrap admin --------------------------------------------------
    ADMIN_EMAIL: str = "admin@phishguard.local"
    ADMIN_PASSWORD: str = ""
    ADMIN_NAME: str = "PhishGuard Admin"

    # ---- Uploads / storage ------------------------------------------------
    STORAGE_DIR: str = "./data/storage"
    MAX_UPLOAD_BYTES: int = 15 * 1024 * 1024
    MAX_ATTACHMENT_STORE_BYTES: int = 10 * 1024 * 1024
    RETENTION_DAYS: int = 0  # 0 disables automatic purging

    # ---- Jobs -------------------------------------------------------------
    REDIS_URL: str = ""
    JOB_QUEUE_NAME: str = "phishguard"
    INLINE_WORKERS: int = 2

    # ---- Threat intelligence ---------------------------------------------
    VIRUSTOTAL_API_KEY: str = ""
    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    URLSCAN_API_KEY: str = ""
    THREAT_INTEL_TIMEOUT_SECONDS: float = 8.0
    THREAT_INTEL_CACHE_TTL_HOURS: int = 24
    ENABLE_DNS_LOOKUPS: bool = True
    DNS_TIMEOUT_SECONDS: float = 3.0

    # ---- AI ---------------------------------------------------------------
    AI_ENABLED: bool = True
    ANTHROPIC_API_KEY: str = ""
    AI_MODEL: str = "claude-opus-5"
    AI_MAX_TOKENS: int = 1600
    AI_TIMEOUT_SECONDS: float = 45.0
    AI_MAX_BODY_CHARS: int = 6000

    # ---- Demo -------------------------------------------------------------
    # Off by default: a fresh deployment is a real, empty workspace. Set this to true
    # only to populate an evaluation instance with analysed sample messages.
    SEED_DEMO_DATA: bool = False

    @field_validator("SECRET_KEY")
    @classmethod
    def _validate_secret(cls, v: str, info) -> str:
        if not v:
            return secrets.token_urlsafe(48)
        return v

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    def validate_runtime(self) -> list[str]:
        """Returns a list of fatal misconfigurations (empty means we are good)."""
        problems: list[str] = []
        if self.is_production:
            if self.SECRET_KEY == DEV_SECRET:
                problems.append("SECRET_KEY must be set to a unique value in production.")
            if not self.COOKIE_SECURE:
                problems.append("COOKIE_SECURE must be true in production.")
            if self.SEED_DEMO_DATA:
                problems.append("SEED_DEMO_DATA must be false in production.")
        return problems


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

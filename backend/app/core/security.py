"""Password hashing, session tokens, CSRF tokens and API key handling."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt

from app.core.config import settings

ALGORITHM = "HS256"
API_KEY_PREFIX = "pgk_"
BCRYPT_ROUNDS = 12


# --------------------------------------------------------------------------- passwords
def _prehash(password: str) -> bytes:
    """SHA-256 the password before bcrypt.

    bcrypt silently truncates its input at 72 bytes, which would make every password
    identical past that length. Hashing first gives a fixed 64-byte hex input that
    preserves the full entropy of long passphrases.
    """
    return hashlib.sha256(password.encode("utf-8")).hexdigest().encode("ascii")


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, hashed: str) -> bool:
    if not hashed:
        return False
    try:
        return bcrypt.checkpw(_prehash(password), hashed.encode("ascii"))
    except (ValueError, TypeError):
        return False


def password_problems(password: str) -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("Password must be at least 12 characters long.")
    if password.lower() == password or password.upper() == password:
        problems.append("Password must mix upper and lower case letters.")
    if not any(c.isdigit() for c in password):
        problems.append("Password must contain at least one digit.")
    return problems


# --------------------------------------------------------------------------- sessions
def create_session_token(user_id: str, role: str, token_version: int) -> tuple[str, datetime]:
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_TTL_MINUTES)
    payload: dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "tv": token_version,
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int(expires.timestamp()),
        "iss": "phishguard",
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=ALGORITHM), expires


def decode_session_token(token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(
            token, settings.SECRET_KEY, algorithms=[ALGORITHM], issuer="phishguard"
        )
    except jwt.PyJWTError:
        return None


# --------------------------------------------------------------------------- csrf
def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_matches(cookie_value: str | None, header_value: str | None) -> bool:
    if not cookie_value or not header_value:
        return False
    return hmac.compare_digest(cookie_value, header_value)


# --------------------------------------------------------------------------- api keys
def generate_api_key() -> tuple[str, str, str]:
    """Returns (full_key, prefix, sha256_hash). The full key is shown exactly once."""
    raw = secrets.token_urlsafe(36)
    full = f"{API_KEY_PREFIX}{raw}"
    return full, full[: len(API_KEY_PREFIX) + 8], hash_api_key(full)


def hash_api_key(full_key: str) -> str:
    return hashlib.sha256(full_key.encode("utf-8")).hexdigest()

"""Isolated file storage for untrusted uploads.

Rules enforced here:

* stored names are random hex — never anything derived from user input, so path traversal
  has no surface to attack;
* every resolved path is re-checked to be inside the storage root before any I/O;
* files are written 0600 and never marked executable;
* nothing stored here is ever executed, extracted or interpreted.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from app.core.config import settings
from app.core.exceptions import ValidationError
from app.core.logging import get_logger

logger = get_logger(__name__)

_BUCKETS = {"emails", "attachments", "reports"}


def storage_root() -> Path:
    root = Path(settings.STORAGE_DIR).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _bucket_dir(bucket: str) -> Path:
    if bucket not in _BUCKETS:
        raise ValidationError(f"Unknown storage bucket: {bucket}")
    path = storage_root() / bucket
    path.mkdir(parents=True, exist_ok=True)
    return path


def new_key(bucket: str, extension: str = "") -> str:
    """Generate an opaque storage key. The extension is sanitised, not trusted."""
    safe_ext = "".join(c for c in extension.lower() if c.isalnum())[:8]
    name = secrets.token_hex(20) + (f".{safe_ext}" if safe_ext else "")
    return f"{bucket}/{name}"


def _resolve(key: str) -> Path:
    bucket, _, name = key.partition("/")
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise ValidationError("Invalid storage key.")
    path = (_bucket_dir(bucket) / name).resolve()
    root = storage_root()
    # Defence in depth: even with a sanitised name, verify containment.
    if not path.is_relative_to(root):
        raise ValidationError("Invalid storage key.")
    return path


def write(key: str, data: bytes) -> int:
    path = _resolve(key)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return len(data)


def read(key: str) -> bytes:
    path = _resolve(key)
    if not path.is_file():
        raise FileNotFoundError(key)
    return path.read_bytes()


def exists(key: str) -> bool:
    try:
        return _resolve(key).is_file()
    except ValidationError:
        return False


def delete(key: str | None) -> None:
    if not key:
        return
    try:
        path = _resolve(key)
    except ValidationError:
        return
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("Could not delete stored object: %s", type(exc).__name__)

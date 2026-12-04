"""RFC 5322 / MIME parsing.

Parsing runs on untrusted input, so everything here is defensive: the stdlib parser is
used in non-strict mode, every decode is error-tolerant, part counts and depth are
bounded, and no attachment payload is ever executed or interpreted.
"""

from __future__ import annotations

import email
import hashlib
import re
from datetime import datetime, timezone
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime
from ipaddress import ip_address

from app.analyzers.netutils import is_internal_ip
from app.analyzers.base import (
    ParsedAddress,
    ParsedAttachment,
    ParsedEmail,
    ParsedHop,
)
from app.core.logging import get_logger

logger = get_logger(__name__)

MAX_PARTS = 250
MAX_DEPTH = 20
MAX_BODY_CHARS = 1_000_000
MAX_HEADERS = 500

_RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
_RECEIVED_BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_RECEIVED_WITH_RE = re.compile(r"\bwith\s+([A-Za-z0-9/\-\.]+)", re.IGNORECASE)
_IP_IN_BRACKETS_RE = re.compile(r"[\[\(]\s*(?:IPv6:)?([0-9a-fA-F:.]{3,45})\s*[\]\)]")
_BARE_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


class EmailParseError(Exception):
    """Raised when the input cannot be treated as a message at all."""


def decode_mime_words(value: str | None) -> str | None:
    """Decode RFC 2047 encoded words, tolerating malformed input."""
    if value is None:
        return None
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def parse_address(raw: str | None) -> ParsedAddress:
    if not raw:
        return ParsedAddress(None, None, None)
    decoded = decode_mime_words(raw) or raw
    pairs = getaddresses([decoded])
    if not pairs:
        return ParsedAddress(None, None, None)
    display, addr = pairs[0]
    addr = (addr or "").strip().strip("<>").strip()
    # `Return-Path: <>` is a legitimate null sender, not a parse failure.
    if not addr:
        return ParsedAddress(display.strip() or None, None, None)
    domain = addr.rsplit("@", 1)[-1].lower() if "@" in addr else None
    return ParsedAddress(display.strip() or None, addr, domain or None)


def parse_address_list(raw_values: list[str]) -> list[ParsedAddress]:
    out: list[ParsedAddress] = []
    for raw in raw_values:
        decoded = decode_mime_words(raw) or raw
        for display, addr in getaddresses([decoded]):
            addr = (addr or "").strip()
            if not addr:
                continue
            domain = addr.rsplit("@", 1)[-1].lower() if "@" in addr else None
            out.append(ParsedAddress(display.strip() or None, addr, domain or None))
    return out


def _decode_payload(part: Message) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        return payload.decode("utf-8", errors="replace")


def _sanitize_filename(name: str) -> str:
    """Strip directory components and control characters. Never used as a real path."""
    name = (name or "").replace("\x00", "")
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\r\n\t]", "", name)
    name = re.sub(r'[<>:"|?*]', "_", name)
    name = name.strip(" .")
    return name[:200] or "unnamed"


def _guess_mime(data: bytes, declared: str | None) -> str | None:
    """Magic-byte sniffing for the handful of types that matter for triage."""
    if not data:
        return declared
    prefixes: list[tuple[bytes, str]] = [
        (b"%PDF-", "application/pdf"),
        (b"MZ", "application/x-dosexec"),
        (b"\x7fELF", "application/x-elf"),
        (b"PK\x03\x04", "application/zip"),
        (b"Rar!\x1a\x07", "application/x-rar-compressed"),
        (b"\xd0\xcf\x11\xe0", "application/x-ole-storage"),
        (b"\x1f\x8b", "application/gzip"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"\x89PNG\r\n", "image/png"),
        (b"GIF8", "image/gif"),
        (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
        (b"\xca\xfe\xba\xbe", "application/java-vm"),
    ]
    for prefix, mime in prefixes:
        if data.startswith(prefix):
            return mime
    return declared


def _is_private_ip(value: str | None) -> bool:
    return is_internal_ip(value)


def _extract_hop_ip(segment: str) -> str | None:
    for match in _IP_IN_BRACKETS_RE.finditer(segment):
        candidate = match.group(1)
        try:
            ip_address(candidate)
            return candidate
        except ValueError:
            continue
    for match in _BARE_IPV4_RE.finditer(segment):
        candidate = match.group(1)
        try:
            ip_address(candidate)
            return candidate
        except ValueError:
            continue
    return None


def parse_received(value: str, position: int) -> ParsedHop:
    """Parse one `Received:` header. Best-effort by design — these are free-form."""
    collapsed = " ".join(value.split())
    head, _, tail = collapsed.rpartition(";")
    timestamp: datetime | None = None
    if tail.strip():
        try:
            timestamp = parsedate_to_datetime(tail.strip())
            if timestamp and timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError, IndexError):
            timestamp = None
    body = head or collapsed

    from_match = _RECEIVED_FROM_RE.search(body)
    by_match = _RECEIVED_BY_RE.search(body)
    with_match = _RECEIVED_WITH_RE.search(body)

    from_segment = body
    if from_match and by_match and by_match.start() > from_match.start():
        from_segment = body[from_match.start() : by_match.start()]

    from_ip = _extract_hop_ip(from_segment)
    from_host = from_match.group(1).strip("[]();,") if from_match else None
    if from_host and from_host == from_ip:
        from_host = None

    return ParsedHop(
        position=position,
        from_host=from_host or None,
        from_ip=from_ip,
        by_host=by_match.group(1).strip("[]();,") if by_match else None,
        protocol=with_match.group(1) if with_match else None,
        timestamp=timestamp,
        is_private_ip=_is_private_ip(from_ip),
        raw=collapsed[:2000],
    )


def _walk_parts(message: Message) -> list[tuple[Message, int]]:
    """Iterative, depth- and count-bounded walk. Guards against MIME bombs."""
    out: list[tuple[Message, int]] = []
    stack: list[tuple[Message, int]] = [(message, 0)]
    while stack and len(out) < MAX_PARTS:
        part, depth = stack.pop()
        out.append((part, depth))
        if depth >= MAX_DEPTH or not part.is_multipart():
            continue
        try:
            children = part.get_payload()
        except Exception:
            continue
        if isinstance(children, list):
            for child in reversed(children):
                if isinstance(child, Message):
                    stack.append((child, depth + 1))
    return out


def parse_email(raw: bytes) -> ParsedEmail:
    """Parse raw `.eml` bytes into a `ParsedEmail`. Raises `EmailParseError` only when
    the input has no recoverable structure at all."""
    if not raw:
        raise EmailParseError("The uploaded file is empty.")

    warnings: list[str] = []
    try:
        message = email.message_from_bytes(raw, policy=policy.default)
    except Exception as exc:  # malformed header syntax etc.
        warnings.append(f"Strict parsing failed ({type(exc).__name__}); used compatibility mode.")
        try:
            message = email.message_from_bytes(raw, policy=policy.compat32)
        except Exception as inner:
            raise EmailParseError("The file could not be parsed as an email message.") from inner

    raw_text = raw.decode("utf-8", errors="replace")

    headers: list[tuple[str, str]] = []
    try:
        for key, value in list(message.items())[:MAX_HEADERS]:
            headers.append((str(key), " ".join(str(value).split())))
    except Exception:
        warnings.append("Some headers were unreadable and have been skipped.")

    if not headers:
        warnings.append("The message carries no headers.")

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[ParsedAttachment] = []
    seen_hashes: set[str] = set()

    for part, _depth in _walk_parts(message):
        if part.is_multipart():
            continue
        try:
            content_type = (part.get_content_type() or "").lower()
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
        except Exception:
            warnings.append("A MIME part had an unreadable content type and was skipped.")
            continue

        is_attachment = disposition == "attachment" or (filename and disposition != "inline" )
        if not is_attachment and content_type.startswith("text/") and not filename:
            body = _decode_payload(part)
            if content_type == "text/html":
                html_parts.append(body)
            elif content_type == "text/plain":
                text_parts.append(body)
            continue
        if not filename and not disposition:
            continue

        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            warnings.append("An attachment payload could not be decoded.")
            payload = b""

        decoded_name = decode_mime_words(filename) or filename or "unnamed"
        sanitized = _sanitize_filename(decoded_name)
        digest = hashlib.sha256(payload).hexdigest()
        dedupe_key = f"{sanitized}:{digest}"
        if dedupe_key in seen_hashes:
            continue
        seen_hashes.add(dedupe_key)
        extension = sanitized.rsplit(".", 1)[-1].lower() if "." in sanitized else None

        attachments.append(
            ParsedAttachment(
                filename=decoded_name[:250],
                sanitized_filename=sanitized,
                declared_mime=content_type or None,
                detected_mime=_guess_mime(payload[:16], content_type or None),
                extension=extension,
                size_bytes=len(payload),
                sha256=digest,
                md5=hashlib.md5(payload, usedforsecurity=False).hexdigest(),
                is_inline=disposition == "inline",
                payload=payload,
            )
        )

    text_body = "\n\n".join(text_parts)[:MAX_BODY_CHARS]
    html_body = "\n\n".join(html_parts)[:MAX_BODY_CHARS]

    date: datetime | None = None
    date_header = None
    for key, value in headers:
        if key.lower() == "date":
            date_header = value
            break
    if date_header:
        try:
            date = parsedate_to_datetime(date_header)
            if date and date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError, IndexError):
            warnings.append("The Date header could not be parsed.")

    received_values = [v for k, v in headers if k.lower() == "received"]
    # Received headers are prepended, so the last one is the origin. Position 0 = origin.
    hops = [parse_received(v, i) for i, v in enumerate(reversed(received_values))]
    for index in range(1, len(hops)):
        prev, current = hops[index - 1], hops[index]
        if prev.timestamp and current.timestamp:
            current.delay_seconds = max(0, int((current.timestamp - prev.timestamp).total_seconds()))

    def _first(name: str) -> str | None:
        for key, value in headers:
            if key.lower() == name:
                return value
        return None

    return ParsedEmail(
        raw_bytes=raw,
        raw_text=raw_text,
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
        headers=headers,
        subject=decode_mime_words(_first("subject")),
        from_addr=parse_address(_first("from")),
        reply_to=parse_address(_first("reply-to")),
        return_path=parse_address(_first("return-path")),
        to_addrs=parse_address_list([v for k, v in headers if k.lower() == "to"]),
        cc_addrs=parse_address_list([v for k, v in headers if k.lower() == "cc"]),
        message_id=(_first("message-id") or "").strip() or None,
        date=date,
        text_body=text_body,
        html_body=html_body,
        attachments=attachments,
        hops=hops,
        parse_warnings=warnings,
    )

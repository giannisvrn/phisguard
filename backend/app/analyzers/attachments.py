"""Attachment metadata analysis.

Attachments are never executed, unpacked or interpreted. We read magic bytes, compute
hashes for later reputation lookups, and reason about the filename. That is all.
"""

from __future__ import annotations

import re

from app.analyzers.base import AnalyzerOutput, Evidence, ParsedEmail, Signal

EXECUTABLE_EXTENSIONS = frozenset(
    {
        "exe", "scr", "com", "pif", "cpl", "msi", "msp", "mst", "dll", "sys", "drv",
        "app", "dmg", "pkg", "deb", "rpm", "run", "bin", "elf", "out", "jar", "apk",
        "gadget", "msc", "cab", "efi",
    }
)
SCRIPT_EXTENSIONS = frozenset(
    {
        "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "psm1", "psd1", "bat", "cmd",
        "sh", "bash", "zsh", "py", "pyc", "rb", "pl", "php", "hta", "reg", "scf", "inf",
        "ahk", "applescript", "scpt", "command",
    }
)
MACRO_EXTENSIONS = frozenset(
    {
        "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm",
        "xls", "xlt", "doc", "dot", "ppt", "pot", "xlb", "mdb", "accdb",
    }
)
ARCHIVE_EXTENSIONS = frozenset(
    {"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "z", "arj", "lzh", "cab", "ace"}
)
HTML_EXTENSIONS = frozenset({"html", "htm", "xhtml", "shtml", "mhtml", "mht", "svg"})
CONTAINER_EXTENSIONS = frozenset({"iso", "img", "vhd", "vhdx", "lnk", "url", "udf", "dmg"})
DOCUMENT_EXTENSIONS = frozenset({"pdf", "docx", "xlsx", "pptx", "odt", "ods", "rtf", "txt", "csv"})

# Extensions that look benign to a user and so are used as the *first* half of a double
# extension. `invoice.pdf.exe` renders as "invoice.pdf" in many mail clients.
_DECOY_EXTENSIONS = frozenset(
    {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "csv", "rtf", "zip", "html"}
)

_MIME_BY_EXTENSION: dict[str, tuple[str, ...]] = {
    "pdf": ("application/pdf",),
    "zip": ("application/zip", "application/x-zip-compressed"),
    "docx": ("application/zip", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    "xlsx": ("application/zip", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "pptx": ("application/zip", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
    "docm": ("application/zip",),
    "xlsm": ("application/zip",),
    "doc": ("application/x-ole-storage", "application/msword"),
    "xls": ("application/x-ole-storage", "application/vnd.ms-excel"),
    "ppt": ("application/x-ole-storage",),
    "jpg": ("image/jpeg",),
    "jpeg": ("image/jpeg",),
    "png": ("image/png",),
    "gif": ("image/gif",),
    "rar": ("application/x-rar-compressed",),
    "7z": ("application/x-7z-compressed",),
    "gz": ("application/gzip",),
    "jar": ("application/zip", "application/java-archive"),
}

_DOUBLE_EXT_RE = re.compile(r"\.([a-z0-9]{1,5})\.([a-z0-9]{1,5})$", re.IGNORECASE)
# Right-to-left override and friends: used to visually reverse an extension.
_RTL_CHARS = ("‮", "‫", "‭", "‏", "⁦", "⁧")

_ZIP_ENCRYPTED_FLAG = 0x1


def _archive_is_encrypted(payload: bytes | None, extension: str | None) -> bool:
    """Detect encryption from the container header only — nothing is extracted."""
    if not payload or len(payload) < 12:
        return False
    if extension == "zip" or payload.startswith(b"PK\x03\x04"):
        # General purpose bit flag lives at offset 6-7 of the local file header.
        flags = int.from_bytes(payload[6:8], "little")
        return bool(flags & _ZIP_ENCRYPTED_FLAG)
    if payload.startswith(b"Rar!\x1a\x07\x00") and len(payload) > 24:
        return b"\x84" in payload[10:24]  # RAR4 head flags with password bit
    if payload.startswith(b"Rar!\x1a\x07\x01"):
        return True  # RAR5 encrypted headers are indistinguishable; flag for review
    if payload.startswith(b"7z\xbc\xaf\x27\x1c"):
        return False  # 7z encryption is not visible in the signature header
    return False


def _password_mentioned(email: ParsedEmail) -> str | None:
    body = f"{email.subject or ''} {email.text_body[:4000]}"
    match = re.search(
        r"\b(?:password|passcode|pass ?word|pin)\s*(?:is|:|=)\s*[\"']?([^\s\"'<>]{3,40})",
        body,
        re.IGNORECASE,
    )
    return match.group(1) if match else None


def analyze_attachments(email: ParsedEmail) -> AnalyzerOutput:
    out = AnalyzerOutput()
    attachments = email.attachments
    out.observations["attachments"] = attachments
    if not attachments:
        return out

    def base_evidence(att) -> list[Evidence]:
        return [
            Evidence("Filename", att.filename, "mono"),
            Evidence("SHA-256", att.sha256, "mono"),
            Evidence("Size", f"{att.size_bytes:,} bytes", "mono"),
            Evidence("Declared type", att.declared_mime or "unknown", "mono"),
        ]

    for att in attachments:
        name = att.sanitized_filename
        lowered = name.lower()
        ext = (att.extension or "").lower()
        flags: list[str] = []

        if any(ch in att.filename for ch in _RTL_CHARS):
            flags.append("rtl_override")
            out.signals.append(
                Signal(
                    "attachment.double_extension",
                    base_evidence(att)
                    + [
                        Evidence(
                            "Technique",
                            "Filename contains a bidirectional override character, which visually reverses the extension",
                            "text",
                        )
                    ],
                    confidence=0.95,
                    target=att.sha256,
                )
            )

        double = _DOUBLE_EXT_RE.search(lowered)
        if double:
            first, second = double.group(1), double.group(2)
            dangerous = second in EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS | CONTAINER_EXTENSIONS
            if first in _DECOY_EXTENSIONS and dangerous:
                flags.append("double_extension")
                out.signals.append(
                    Signal(
                        "attachment.double_extension",
                        base_evidence(att)
                        + [
                            Evidence("Apparent type", f".{first}", "mono"),
                            Evidence("Actual type", f".{second}", "mono"),
                        ],
                        confidence=0.95,
                        target=att.sha256,
                    )
                )

        if ext in EXECUTABLE_EXTENSIONS:
            flags.append("executable")
            out.signals.append(
                Signal("attachment.executable", base_evidence(att) + [Evidence("Extension", f".{ext}", "mono")],
                       confidence=0.95, target=att.sha256)
            )
        elif ext in SCRIPT_EXTENSIONS:
            flags.append("script")
            out.signals.append(
                Signal("attachment.script", base_evidence(att) + [Evidence("Extension", f".{ext}", "mono")],
                       confidence=0.9, target=att.sha256)
            )
        elif ext in MACRO_EXTENSIONS:
            flags.append("macro_capable")
            out.signals.append(
                Signal(
                    "attachment.macro_document",
                    base_evidence(att)
                    + [Evidence("Format", f".{ext} can carry VBA macros", "text")],
                    confidence=0.8,
                    target=att.sha256,
                )
            )
        elif ext in HTML_EXTENSIONS:
            flags.append("html")
            out.signals.append(
                Signal("attachment.html_attachment", base_evidence(att), confidence=0.85, target=att.sha256)
            )
        elif ext in CONTAINER_EXTENSIONS:
            flags.append("container")
            out.signals.append(
                Signal(
                    "attachment.lnk_or_iso",
                    base_evidence(att) + [Evidence("Extension", f".{ext}", "mono")],
                    confidence=0.9,
                    target=att.sha256,
                )
            )
        elif ext in ARCHIVE_EXTENSIONS:
            flags.append("archive")
            encrypted = _archive_is_encrypted(att.payload, ext)
            password = _password_mentioned(email)
            if encrypted or (password and ext in ARCHIVE_EXTENSIONS):
                flags.append("encrypted_archive")
                evidence = base_evidence(att)
                if encrypted:
                    evidence.append(Evidence("Archive header", "Encryption flag is set", "mono"))
                if password:
                    evidence.append(Evidence("Password supplied in message body", password, "mono"))
                out.signals.append(
                    Signal("attachment.encrypted_archive", evidence, confidence=0.9, target=att.sha256)
                )
            else:
                out.signals.append(
                    Signal("attachment.archive", base_evidence(att), confidence=0.6, target=att.sha256)
                )

        # Magic bytes versus claimed extension.
        expected = _MIME_BY_EXTENSION.get(ext)
        detected = att.detected_mime
        if expected and detected and detected not in expected and att.size_bytes > 8:
            flags.append("mime_mismatch")
            out.signals.append(
                Signal(
                    "attachment.mime_mismatch",
                    base_evidence(att)
                    + [
                        Evidence("Extension implies", ", ".join(expected), "mono"),
                        Evidence("Content actually is", detected, "mono"),
                    ],
                    confidence=0.85,
                    target=att.sha256,
                )
            )
        elif detected in ("application/x-dosexec", "application/x-elf") and ext not in EXECUTABLE_EXTENSIONS:
            flags.append("hidden_executable")
            out.signals.append(
                Signal(
                    "attachment.mime_mismatch",
                    base_evidence(att)
                    + [Evidence("Content actually is", f"{detected} (an executable)", "mono")],
                    confidence=0.95,
                    target=att.sha256,
                )
            )

        att.flags = flags
        out.observations.setdefault("attachment_flags", {})[att.sha256] = flags

    return out

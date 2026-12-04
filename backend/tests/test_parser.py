"""Message parsing: headers, addresses, bodies, attachments and the Received chain."""

from __future__ import annotations

import pytest

from app.analyzers.parser import (
    EmailParseError,
    decode_mime_words,
    parse_address,
    parse_email,
    parse_received,
)

MINIMAL = b"""From: Alice <alice@example.com>
To: bob@example.org
Subject: Hello
Date: Tue, 12 Aug 2025 09:13:55 +0000
Message-ID: <abc123@example.com>

Plain body text.
"""


def test_parses_core_headers():
    parsed = parse_email(MINIMAL)
    assert parsed.from_addr.address == "alice@example.com"
    assert parsed.from_addr.display_name == "Alice"
    assert parsed.from_addr.domain == "example.com"
    assert parsed.subject == "Hello"
    assert parsed.message_id == "<abc123@example.com>"
    assert parsed.date is not None and parsed.date.year == 2025
    assert "Plain body text." in parsed.text_body
    assert parsed.sha256 and len(parsed.sha256) == 64


def test_rejects_empty_input():
    with pytest.raises(EmailParseError):
        parse_email(b"")


def test_survives_garbage_input():
    # Must not raise: uploads are untrusted and may be arbitrary bytes.
    parsed = parse_email(b"\xff\xfe\x00garbage without any structure at all\x00\x01")
    assert parsed.sha256
    assert parsed.from_addr.address is None


def test_decodes_encoded_words():
    assert decode_mime_words("=?utf-8?B?SGVsbG8gd29ybGQ=?=") == "Hello world"
    # Malformed encoded words come back unchanged rather than raising.
    assert decode_mime_words("=?bogus?X?zzz?=") is not None


@pytest.mark.parametrize(
    "raw,address,domain",
    [
        ("Alice <alice@example.com>", "alice@example.com", "example.com"),
        ("bob@example.org", "bob@example.org", "example.org"),
        ('"Support Team" <support@Example.COM>', "support@Example.COM", "example.com"),
        ("<>", None, None),
        ("", None, None),
        (None, None, None),
    ],
)
def test_parse_address(raw, address, domain):
    parsed = parse_address(raw)
    assert parsed.address == address
    assert parsed.domain == domain


def test_display_name_containing_an_address_is_preserved():
    parsed = parse_address('"support@paypal.com" <attacker@evil.tk>')
    assert parsed.address == "attacker@evil.tk"
    assert "paypal.com" in (parsed.display_name or "")


def test_parse_received_extracts_hosts_and_ip():
    hop = parse_received(
        "from mail.example.com (mail.example.com [198.51.100.7]) by mx.corp.example "
        "with ESMTPS id ABC; Tue, 12 Aug 2025 09:13:58 +0000",
        0,
    )
    assert hop.from_host == "mail.example.com"
    assert hop.from_ip == "198.51.100.7"
    assert hop.by_host == "mx.corp.example"
    assert hop.protocol == "ESMTPS"
    assert hop.timestamp is not None
    # Documentation-range addresses are not "internal".
    assert hop.is_private_ip is False


def test_received_chain_ordering_and_delays(samples):
    parsed = parse_email(samples["benign-newsletter.eml"])
    assert len(parsed.hops) == 2
    # Position 0 is the origin, even though Received headers are prepended.
    assert parsed.hops[0].position == 0
    assert "devweekly" in (parsed.hops[0].from_host or "")
    assert parsed.hops[1].delay_seconds is not None


def test_extracts_attachment_metadata(samples):
    parsed = parse_email(samples["suspicious-invoice.eml"])
    assert len(parsed.attachments) == 1
    attachment = parsed.attachments[0]
    assert attachment.sanitized_filename == "INV-2025-4471.zip"
    assert attachment.extension == "zip"
    assert len(attachment.sha256) == 64
    assert len(attachment.md5) == 32
    assert attachment.detected_mime == "application/zip"


def test_filename_traversal_is_sanitized():
    raw = (
        b"From: a@b.com\nSubject: t\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
        b"Content-Type: text/plain\n\nbody\n\n--x\n"
        b"Content-Type: application/octet-stream\n"
        b'Content-Disposition: attachment; filename="../../../etc/passwd"\n\n'
        b"data\n--x--\n"
    )
    parsed = parse_email(raw)
    assert parsed.attachments
    name = parsed.attachments[0].sanitized_filename
    assert ".." not in name and "/" not in name
    assert name == "passwd"


def test_both_body_parts_are_captured(samples):
    parsed = parse_email(samples["benign-newsletter.eml"])
    assert parsed.text_body.strip()
    assert parsed.html_body.strip()
    assert "<html>" in parsed.html_body.lower()


def test_deeply_nested_multipart_is_bounded():
    # A MIME bomb must not exhaust memory or recursion.
    body = b"nested"
    for index in range(60):
        boundary = f"b{index}".encode()
        body = (
            b"Content-Type: multipart/mixed; boundary=\"" + boundary + b"\"\n\n--"
            + boundary + b"\n" + body + b"\n--" + boundary + b"--\n"
        )
    parsed = parse_email(b"From: a@b.com\nSubject: nested\nMIME-Version: 1.0\n" + body)
    assert parsed.sha256

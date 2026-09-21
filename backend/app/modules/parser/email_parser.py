"""Comprehensive email parser for SentinelX Forensics.

Parses raw ``.eml`` bytes into a structured :class:`ParsedEmail` object,
extracting headers, body content, URLs, and attachment metadata.
"""

from __future__ import annotations

import email
import email.message
import email.policy
import io
from dataclasses import dataclass, field
from typing import Any

from .url_extractor import extract_urls, extract_urls_from_html
from .attachment_analyzer import AttachmentInfo, extract_attachments


@dataclass
class ParsedEmail:
    """Structured representation of a parsed email."""

    headers: dict[str, Any]
    from_address: str
    to_address: str
    subject: str
    date: str
    message_id: str
    return_path: str
    reply_to: str
    received_headers: list[str]
    dkim_signature: str
    authentication_results: str
    x_mailer: str
    content_type: str
    body_text: str
    body_html: str
    urls: list[str]
    attachments: list[AttachmentInfo]
    raw_headers_text: str


def _decode_header_value(value: Any) -> str:
    """Safely decode a header value to a plain string.

    Handles RFC 2047 encoded words, multiple values, and non-string types.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, tuple):
        parts = []
        for charset, text in value:
            if isinstance(text, bytes):
                parts.append(text.decode(charset or "utf-8", errors="replace"))
            else:
                parts.append(text)
        return " ".join(parts)
    return str(value)


def _get_all_headers(msg: email.message.Message) -> dict[str, Any]:
    """Collect all headers into a dictionary.

    Duplicate headers are stored as a list of values; single-valued headers
    are stored as plain strings.
    """
    headers: dict[str, Any] = {}
    for key, value in msg.items():
        decoded = _decode_header_value(value)
        if key in headers:
            existing = headers[key]
            if isinstance(existing, list):
                existing.append(decoded)
            else:
                headers[key] = [existing, decoded]
        else:
            headers[key] = decoded
    return headers


def _extract_body_text(msg: email.message.Message) -> str:
    """Extract the plain-text body from a (possibly multipart) message."""
    parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain" and part.get("Content-Disposition") != "attachment":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    parts.append(payload.decode(charset, errors="replace"))
    else:
        ct = msg.get_content_type()
        if ct == "text/plain":
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                parts.append(payload.decode(charset, errors="replace"))

    return "\n".join(parts)


def _extract_body_html(msg: email.message.Message) -> str:
    """Extract the HTML body from a (possibly multipart) message."""
    parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/html" and part.get("Content-Disposition") != "attachment":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    parts.append(payload.decode(charset, errors="replace"))
    else:
        ct = msg.get_content_type()
        if ct == "text/html":
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                parts.append(payload.decode(charset, errors="replace"))

    return "\n".join(parts)


def _extract_received_headers(msg: email.message.Message) -> list[str]:
    """Return all ``Received`` headers in their raw form."""
    received: list[str] = []
    for key, value in msg.items():
        if key.lower() == "received":
            received.append(_decode_header_value(value))
    return received


def _raw_headers_text(msg: email.message.Message) -> str:
    """Reconstruct the raw header block as a single string."""
    lines: list[str] = []
    for key, value in msg.items():
        lines.append(f"{key}: {_decode_header_value(value)}")
    return "\r\n".join(lines)


def _urls_from_email(body_text: str, body_html: str) -> list[str]:
    """De-duplicated union of URLs found in text and HTML bodies."""
    seen: set[str] = set()
    urls: list[str] = []

    for url in extract_urls(body_text):
        if url not in seen:
            seen.add(url)
            urls.append(url)

    for url in extract_urls_from_html(body_html):
        if url not in seen:
            seen.add(url)
            urls.append(url)

    return urls


def parse_email(raw_eml: bytes) -> ParsedEmail:
    """Parse raw ``.eml`` bytes into a :class:`ParsedEmail`.

    Args:
        raw_eml: The complete email message as bytes (RFC 5322 / RFC 822).

    Returns:
        A fully-populated :class:`ParsedEmail` instance.

    Raises:
        ValueError: If *raw_eml* is empty or cannot be parsed.
        TypeError: If *raw_eml* is not ``bytes``.
    """
    if not isinstance(raw_eml, (bytes, bytearray)):
        raise TypeError(f"Expected bytes, got {type(raw_eml).__name__}")
    if not raw_eml:
        raise ValueError("raw_eml must not be empty")

    msg = email.message_from_bytes(raw_eml, policy=email.policy.default)

    headers = _get_all_headers(msg)
    received = _extract_received_headers(msg)
    body_text = _extract_body_text(msg)
    body_html = _extract_body_html(msg)
    urls = _urls_from_email(body_text, body_html)
    attachments = extract_attachments(msg)

    return ParsedEmail(
        headers=headers,
        from_address=_decode_header_value(msg.get("From", "")),
        to_address=_decode_header_value(msg.get("To", "")),
        subject=_decode_header_value(msg.get("Subject", "")),
        date=_decode_header_value(msg.get("Date", "")),
        message_id=_decode_header_value(msg.get("Message-ID", "")),
        return_path=_decode_header_value(msg.get("Return-Path", "")),
        reply_to=_decode_header_value(msg.get("Reply-To", "")),
        received_headers=received,
        dkim_signature=_decode_header_value(msg.get("DKIM-Signature", "")),
        authentication_results=_decode_header_value(msg.get("Authentication-Results", "")),
        x_mailer=_decode_header_value(msg.get("X-Mailer", "")),
        content_type=_decode_header_value(msg.get("Content-Type", "")),
        body_text=body_text,
        body_html=body_html,
        urls=urls,
        attachments=attachments,
        raw_headers_text=_raw_headers_text(msg),
    )

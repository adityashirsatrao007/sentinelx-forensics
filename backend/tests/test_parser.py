"""Tests for the SentinelX email parser module."""

from __future__ import annotations

import base64
import email
import email.policy
import io
import textwrap

import pytest

from app.modules.parser.email_parser import parse_email, ParsedEmail
from app.modules.parser.url_extractor import (
    extract_urls,
    extract_urls_from_html,
    analyze_url,
)
from app.modules.parser.attachment_analyzer import (
    extract_attachments,
    AttachmentInfo,
    SUSPICIOUS_EXTENSIONS,
)


# ---------------------------------------------------------------------------
# Fixtures — inline .eml byte strings
# ---------------------------------------------------------------------------

SIMPLE_EML = textwrap.dedent("""\
    From: sender@example.com
    To: recipient@example.com
    Subject: Test Email
    Date: Mon, 24 Aug 2026 10:00:00 +0530
    Message-ID: <test-123@example.com>
    Return-Path: <sender@example.com>
    Reply-To: reply@example.com
    X-Mailer: SentinelX Mailer 1.0
    MIME-Version: 1.0
    Content-Type: text/plain; charset="utf-8"
    Received: from mail.example.com (192.168.1.1) by mx.receiver.com
    DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=selector;
    Authentication-Results: mx.receiver.com; dkim=pass

    Hello, this is a plain text email body.
    Visit https://example.com for more info.
""").encode("utf-8")

MULTIPART_EML = textwrap.dedent("""\
    From: alice@corp.com
    To: bob@corp.com
    Subject: Multipart Test
    Date: Tue, 25 Aug 2026 14:30:00 +0530
    Message-ID: <multi-456@corp.com>
    Return-Path: <alice@corp.com>
    Reply-To: alice@corp.com
    X-Mailer: Outlook 16.0
    MIME-Version: 1.0
    Content-Type: multipart/alternative; boundary="boundary_abc123"
    Received: from corp.com (10.0.0.1) by mail.corp.com
    DKIM-Signature: v=1; a=rsa-sha256; d=corp.com;
    Authentication-Results: mail.corp.com; spf=pass; dkim=pass

    --boundary_abc123
    Content-Type: text/plain; charset="utf-8"

    This is the plain text version.
    Check out https://corp.com/landing and http://192.168.1.100/admin.

    --boundary_abc123
    Content-Type: text/html; charset="utf-8"

    <html><body>
    <p>This is the <b>HTML</b> version.</p>
    <a href="https://corp.com/landing">Click here</a>
    <a href="http://192.168.1.100/admin">Admin panel</a>
    </body></html>

    --boundary_abc123--
""").encode("utf-8")


def _build_attachment_part(filename: str, content_type: str, payload: bytes) -> str:
    """Build a MIME attachment part as a string for inline fixture assembly."""
    encoded = base64.b64encode(payload).decode("ascii")
    lines = [
        f"Content-Type: {content_type}",
        f'Content-Disposition: attachment; filename="{filename}"',
        "Content-Transfer-Encoding: base64",
        "",
        encoded,
    ]
    return "\r\n".join(lines)


def _make_email_with_attachments() -> bytes:
    """Build a multipart/mixed email with a text body + two attachments."""
    boundary = "mixed_boundary_789"
    body_text = "Please see the attached files."
    exe_payload = b"MZ\x90\x00fake-exe-content"
    zip_payload = b"PK\x03\x04fake-zip-content"

    parts = [
        f"Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n{body_text}",
        _build_attachment_part("malware.exe", "application/octet-stream", exe_payload),
        _build_attachment_part("data.zip", "application/zip", zip_payload),
    ]

    raw = f"From: hacker@evil.com\r\nTo: victim@target.com\r\nSubject: Payload\r\nDate: Wed, 26 Aug 2026 09:00:00 +0530\r\nMessage-ID: <attach-789@evil.com>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    for part in parts:
        raw += f"--{boundary}\r\n{part}\r\n"
    raw += f"--{boundary}--\r\n"
    return raw.encode("utf-8")


EMAIL_WITH_ATTACHMENTS_EML = _make_email_with_attachments()


# ---------------------------------------------------------------------------
# Test: parse_simple_email
# ---------------------------------------------------------------------------

class TestParseSimpleEmail:
    def test_basic_fields(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert isinstance(parsed, ParsedEmail)
        assert parsed.from_address == "sender@example.com"
        assert parsed.to_address == "recipient@example.com"
        assert parsed.subject == "Test Email"
        assert "Mon, 24 Aug 2026" in parsed.date

    def test_header_fields(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert parsed.message_id == "<test-123@example.com>"
        assert parsed.return_path == "<sender@example.com>"
        assert parsed.reply_to == "reply@example.com"
        assert parsed.x_mailer == "SentinelX Mailer 1.0"

    def test_security_headers(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert "rsa-sha256" in parsed.dkim_signature
        assert "dkim=pass" in parsed.authentication_results

    def test_received_headers(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert len(parsed.received_headers) == 1
        assert "192.168.1.1" in parsed.received_headers[0]

    def test_body_text(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert "plain text email body" in parsed.body_text
        assert parsed.body_html == ""

    def test_urls_extracted(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert "https://example.com" in parsed.urls

    def test_no_attachments(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert parsed.attachments == []

    def test_raw_headers_present(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert "From:" in parsed.raw_headers_text
        assert "Subject:" in parsed.raw_headers_text

    def test_headers_dict(self) -> None:
        parsed = parse_email(SIMPLE_EML)
        assert "From" in parsed.headers
        assert "Subject" in parsed.headers


# ---------------------------------------------------------------------------
# Test: parse_multipart_email
# ---------------------------------------------------------------------------

class TestParseMultipartEmail:
    def test_both_bodies(self) -> None:
        parsed = parse_email(MULTIPART_EML)
        assert "plain text version" in parsed.body_text
        assert "<html>" in parsed.body_html
        assert "HTML</b> version" in parsed.body_html

    def test_html_links_extracted(self) -> None:
        parsed = parse_email(MULTIPART_EML)
        assert "https://corp.com/landing" in parsed.urls
        assert "http://192.168.1.100/admin" in parsed.urls

    def test_security_headers(self) -> None:
        parsed = parse_email(MULTIPART_EML)
        assert "spf=pass" in parsed.authentication_results
        assert "dkim=pass" in parsed.authentication_results

    def test_x_mailer(self) -> None:
        parsed = parse_email(MULTIPART_EML)
        assert parsed.x_mailer == "Outlook 16.0"


# ---------------------------------------------------------------------------
# Test: parse_email_with_attachments
# ---------------------------------------------------------------------------

class TestParseEmailWithAttachments:
    def test_attachment_count(self) -> None:
        parsed = parse_email(EMAIL_WITH_ATTACHMENTS_EML)
        assert len(parsed.attachments) == 2

    def test_attachment_filenames(self) -> None:
        parsed = parse_email(EMAIL_WITH_ATTACHMENTS_EML)
        filenames = [a.filename for a in parsed.attachments]
        assert "malware.exe" in filenames
        assert "data.zip" in filenames

    def test_attachment_types(self) -> None:
        parsed = parse_email(EMAIL_WITH_ATTACHMENTS_EML)
        by_name = {a.filename: a for a in parsed.attachments}
        assert by_name["malware.exe"].content_type == "application/octet-stream"
        assert by_name["data.zip"].content_type == "application/zip"

    def test_attachment_sizes(self) -> None:
        parsed = parse_email(EMAIL_WITH_ATTACHMENTS_EML)
        by_name = {a.filename: a for a in parsed.attachments}
        assert by_name["malware.exe"].size > 0
        assert by_name["data.zip"].size > 0

    def test_suspicious_detection(self) -> None:
        parsed = parse_email(EMAIL_WITH_ATTACHMENTS_EML)
        by_name = {a.filename: a for a in parsed.attachments}
        assert by_name["malware.exe"].is_suspicious is True
        assert by_name["data.zip"].is_suspicious is True

    def test_executable_flag(self) -> None:
        parsed = parse_email(EMAIL_WITH_ATTACHMENTS_EML)
        by_name = {a.filename: a for a in parsed.attachments}
        assert by_name["malware.exe"].is_executable is True
        assert by_name["data.zip"].is_executable is False

    def test_archive_flag(self) -> None:
        parsed = parse_email(EMAIL_WITH_ATTACHMENTS_EML)
        by_name = {a.filename: a for a in parsed.attachments}
        assert by_name["malware.exe"].is_archive is False
        assert by_name["data.zip"].is_archive is True


# ---------------------------------------------------------------------------
# Test: extract_urls
# ---------------------------------------------------------------------------

class TestExtractUrls:
    def test_basic_urls(self) -> None:
        text = "Go to https://example.com and http://test.org/path?q=1"
        urls = extract_urls(text)
        assert "https://example.com" in urls
        assert "http://test.org/path?q=1" in urls

    def test_deduplication(self) -> None:
        text = "Visit https://a.com twice https://a.com again"
        urls = extract_urls(text)
        assert urls.count("https://a.com") == 1

    def test_empty_text(self) -> None:
        assert extract_urls("") == []

    def test_no_urls(self) -> None:
        assert extract_urls("hello world no urls here") == []

    def test_trailing_punctuation_stripped(self) -> None:
        text = "Check https://example.com."
        urls = extract_urls(text)
        assert urls[0] == "https://example.com"

    def test_multiple_urls(self) -> None:
        text = "https://a.com https://b.com https://c.com"
        urls = extract_urls(text)
        assert len(urls) == 3


# ---------------------------------------------------------------------------
# Test: extract_urls_from_html
# ---------------------------------------------------------------------------

class TestExtractUrlsFromHtml:
    def test_href_extraction(self) -> None:
        html = '<a href="https://example.com">Link</a>'
        urls = extract_urls_from_html(html)
        assert "https://example.com" in urls

    def test_src_extraction(self) -> None:
        html = '<img src="https://cdn.example.com/img.png">'
        urls = extract_urls_from_html(html)
        assert "https://cdn.example.com/img.png" in urls

    def test_action_extraction(self) -> None:
        html = '<form action="https://api.example.com/submit">'
        urls = extract_urls_from_html(html)
        assert "https://api.example.com/submit" in urls

    def test_ignores_mailto(self) -> None:
        html = '<a href="mailto:user@example.com">Email</a>'
        urls = extract_urls_from_html(html)
        assert all("mailto:" not in u for u in urls)

    def test_ignores_fragment_only(self) -> None:
        html = '<a href="#section">Jump</a>'
        urls = extract_urls_from_html(html)
        assert urls == []

    def test_mixed_content(self) -> None:
        html = '''
        <a href="https://example.com">link</a>
        <p>Visit https://inline.com for info</p>
        <img src="https://images.com/pic.jpg">
        '''
        urls = extract_urls_from_html(html)
        assert len(urls) >= 3

    def test_empty_html(self) -> None:
        assert extract_urls_from_html("") == []


# ---------------------------------------------------------------------------
# Test: analyze_url
# ---------------------------------------------------------------------------

class TestAnalyzeUrl:
    def test_basic_analysis(self) -> None:
        result = analyze_url("https://example.com/path?k=v")
        assert result["domain"] == "example.com"
        assert result["path"] == "/path"
        assert result["has_ip_address"] is False
        assert result["is_shortened"] is False
        assert result["length"] > 0
        assert result["entropy"] > 0

    def test_ip_address_detection(self) -> None:
        result = analyze_url("http://192.168.1.100/admin")
        assert result["has_ip_address"] is True
        assert result["domain"] == "192.168.1.100"

    def test_ip_address_255(self) -> None:
        result = analyze_url("http://255.255.255.255/")
        assert result["has_ip_address"] is True

    def test_ip_address_invalid_octet(self) -> None:
        result = analyze_url("http://999.999.999.999/")
        assert result["has_ip_address"] is False

    def test_ipv6_detection(self) -> None:
        result = analyze_url("http://[::1]:8080/path")
        assert result["has_ip_address"] is True

    def test_shortener_bitly(self) -> None:
        result = analyze_url("https://bit.ly/abc123")
        assert result["is_shortened"] is True

    def test_shortener_tinyurl(self) -> None:
        result = analyze_url("https://tinyurl.com/xyz")
        assert result["is_shortened"] is True

    def test_shortener_youtu_be(self) -> None:
        result = analyze_url("https://youtu.be/dQw4w9WgXcQ")
        assert result["is_shortened"] is True

    def test_not_shortened(self) -> None:
        result = analyze_url("https://example.com/long/path")
        assert result["is_shortened"] is False

    def test_query_params(self) -> None:
        result = analyze_url("https://example.com/search?q=test&page=1")
        params = result["query_params"]
        assert params["q"] == "test"
        assert params["page"] == "1"

    def test_domain_strips_www(self) -> None:
        result = analyze_url("https://www.example.com/")
        assert result["domain"] == "example.com"

    def test_entropy_nonzero(self) -> None:
        result = analyze_url("https://a.com/xyz123")
        assert result["entropy"] > 0

    def test_length(self) -> None:
        url = "https://example.com"
        result = analyze_url(url)
        assert result["length"] == len(url)


# ---------------------------------------------------------------------------
# Test: suspicious attachment detection
# ---------------------------------------------------------------------------

class TestSuspiciousAttachmentDetection:
    @pytest.mark.parametrize("ext", list(SUSPICIOUS_EXTENSIONS))
    def test_suspicious_extensions_flagged(self, ext: str) -> None:
        info = AttachmentInfo(
            filename=f"file{ext}",
            content_type="application/octet-stream",
            size=1024,
            content_id="",
            extension=ext,
        )
        assert info.is_suspicious is True

    def test_safe_extension_not_flagged(self) -> None:
        info = AttachmentInfo(
            filename="readme.txt",
            content_type="text/plain",
            size=512,
            content_id="",
            extension=".txt",
        )
        assert info.is_suspicious is False

    def test_pdf_not_suspicious(self) -> None:
        info = AttachmentInfo(
            filename="report.pdf",
            content_type="application/pdf",
            size=2048,
            content_id="",
            extension=".pdf",
        )
        assert info.is_suspicious is False

    def test_docm_is_suspicious(self) -> None:
        info = AttachmentInfo(
            filename="macro.docm",
            content_type="application/vnd.ms-word.document.macroEnabled.12",
            size=4096,
            content_id="",
            extension=".docm",
        )
        assert info.is_suspicious is True

    def test_xlsm_is_suspicious(self) -> None:
        info = AttachmentInfo(
            filename="spreadsheet.xlsm",
            content_type="application/vnd.ms-excel.sheet.macroEnabled.12",
            size=8192,
            content_id="",
            extension=".xlsm",
        )
        assert info.is_suspicious is True

    def test_scr_is_suspicious(self) -> None:
        info = AttachmentInfo(
            filename="setup.scr",
            content_type="application/octet-stream",
            size=1024,
            content_id="",
            extension=".scr",
        )
        assert info.is_suspicious is True


# ---------------------------------------------------------------------------
# Test: parse_email edge cases
# ---------------------------------------------------------------------------

class TestParseEmailEdgeCases:
    def test_empty_bytes_raises(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            parse_email(b"")

    def test_non_bytes_raises(self) -> None:
        with pytest.raises(TypeError):
            parse_email("not bytes")  # type: ignore[arg-type]

    def test_minimal_email(self) -> None:
        minimal = b"From: a@b.com\r\nTo: c@d.com\r\nSubject: Hi\r\n\r\n"
        parsed = parse_email(minimal)
        assert parsed.from_address == "a@b.com"
        assert parsed.to_address == "c@d.com"
        assert parsed.subject == "Hi"
        assert parsed.body_text == ""

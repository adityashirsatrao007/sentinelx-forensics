"""Tests for email authentication modules: SPF, DKIM, DMARC, and anomaly detection."""

from __future__ import annotations

import base64
import hashlib
from unittest.mock import MagicMock, patch
import pytest

from backend.app.modules.auth.spf_checker import SPFChecker, SPFResult, check_spf
from backend.app.modules.auth.dkim_verifier import DKIMVerifier, DKIMResult, verify_dkim
from backend.app.modules.auth.dmarc_checker import DMARCChecker, DMARCResult, check_dmarc
from backend.app.modules.auth.anomaly_detector import (
    AnomalyDetector,
    HeaderAnomaly,
    detect_anomalies,
)


# ──────────────────────────────────────────────────────────────────────
# SPF Tests
# ──────────────────────────────────────────────────────────────────────


class TestSPFChecker:
    """Tests for SPF record checking."""

    def test_spf_result_dataclass(self):
        result = SPFResult(result="PASS", domain="example.com", sender_ip="1.2.3.4")
        assert result.result == "PASS"
        assert result.domain == "example.com"
        assert result.sender_ip == "1.2.3.4"

    @patch("backend.app.modules.auth.spf_checker.dns.resolver.resolve")
    def test_spf_pass_ip4(self, mock_resolve):
        """SPF PASS when sender IP matches ip4 mechanism."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=spf1 ip4:1.2.3.0/24 -all"]
        mock_resolve.return_value = [mock_rdata]

        checker = SPFChecker()
        result = checker.check_spf("1.2.3.100", "example.com")
        assert result.result == "PASS"
        assert result.domain == "example.com"

    @patch("backend.app.modules.auth.spf_checker.dns.resolver.resolve")
    def test_spf_fail_ip4(self, mock_resolve):
        """SPF FAIL when sender IP does not match."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=spf1 ip4:1.2.3.0/24 -all"]
        mock_resolve.return_value = [mock_rdata]

        checker = SPFChecker()
        result = checker.check_spf("10.0.0.1", "example.com")
        assert result.result == "FAIL"

    @patch("backend.app.modules.auth.spf_checker.dns.resolver.resolve")
    def test_spf_softfail(self, mock_resolve):
        """SPF SOFTFAIL with ~all mechanism."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=spf1 ip4:1.2.3.0/24 ~all"]
        mock_resolve.return_value = [mock_rdata]

        checker = SPFChecker()
        result = checker.check_spf("10.0.0.1", "example.com")
        assert result.result == "SOFTFAIL"

    @patch("backend.app.modules.auth.spf_checker.dns.resolver.resolve")
    def test_spf_neutral(self, mock_resolve):
        """SPF NEUTRAL with ?all mechanism."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=spf1 ?all"]
        mock_resolve.return_value = [mock_rdata]

        checker = SPFChecker()
        result = checker.check_spf("1.2.3.4", "example.com")
        assert result.result == "NEUTRAL"

    @patch("backend.app.modules.auth.spf_checker.dns.resolver.resolve")
    def test_spf_no_record(self, mock_resolve):
        """SPF NONE when no record exists."""
        import dns.resolver

        mock_resolve.side_effect = dns.resolver.NXDOMAIN()

        checker = SPFChecker()
        result = checker.check_spf("1.2.3.4", "nonexistent.com")
        assert result.result == "NONE"

    @patch("backend.app.modules.auth.spf_checker.dns.resolver.resolve")
    def test_spf_single_ip(self, mock_resolve):
        """SPF with single IP (no CIDR)."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=spf1 ip4:1.2.3.4 -all"]
        mock_resolve.return_value = [mock_rdata]

        checker = SPFChecker()
        result = checker.check_spf("1.2.3.4", "example.com")
        assert result.result == "PASS"

    @patch("backend.app.modules.auth.spf_checker.dns.resolver.resolve")
    def test_spf_invalid_ip(self, mock_resolve):
        """SPF TEMPERROR for invalid IP address."""
        checker = SPFChecker()
        result = checker.check_spf("not-an-ip", "example.com")
        assert result.result == "TEMPERROR"
        assert "Invalid IP" in result.explanation

    def test_check_spf_convenience(self):
        """Test convenience function exists and is callable."""
        assert callable(check_spf)


# ──────────────────────────────────────────────────────────────────────
# DKIM Tests
# ──────────────────────────────────────────────────────────────────────


class TestDKIMVerifier:
    """Tests for DKIM signature verification."""

    def test_dkim_result_dataclass(self):
        result = DKIMResult(
            result="PASS",
            domain="example.com",
            selector="default",
        )
        assert result.result == "PASS"
        assert result.domain == "example.com"

    def test_dkim_parse_signature(self):
        """Test parsing of DKIM-Signature header."""
        verifier = DKIMVerifier()

        # Create a minimal DKIM-Signature header
        header = (
            "v=1; a=rsa-sha256; d=example.com; s=default;"
            " h=from:to:subject:date; bh=abc123; b=def456"
        )
        params = verifier._parse_dkim_signature(header)
        assert params is not None
        assert params["d"] == "example.com"
        assert params["s"] == "default"
        assert params["h"] == "from:to:subject:date"
        assert params["bh"] == "abc123"
        assert params["b"] == "def456"

    def test_dkim_parse_invalid_signature(self):
        """Test parsing of malformed DKIM-Signature header."""
        verifier = DKIMVerifier()
        result = verifier.verify(b"From: test\n\n", "invalid-header")
        assert result.result == "FAIL"

    def test_dkim_split_email(self):
        """Test splitting raw email into headers and body."""
        verifier = DKIMVerifier()
        raw = b"From: test@example.com\nTo: dest@example.com\n\nHello body"
        headers, body = verifier._split_email(raw)
        assert b"From:" in headers
        assert body == b"Hello body"

    def test_dkim_split_email_crlf(self):
        """Test splitting raw email with CRLF line endings."""
        verifier = DKIMVerifier()
        raw = b"From: test@example.com\r\nTo: dest@example.com\r\n\r\nHello body"
        headers, body = verifier._split_email(raw)
        assert b"From:" in headers
        assert body == b"Hello body"

    def test_dkim_relaxed_body(self):
        """Test relaxed body canonicalization."""
        verifier = DKIMVerifier()
        body = b"Hello   world  \n\n\n\nGoodbye  \n"
        result = verifier._relaxed_body(body)
        # Relaxed body: strip trailing whitespace per line, collapse empty lines
        assert result == b"Hello   world\n\nGoodbye\n"

    def test_dkim_relaxed_header_value(self):
        """Test relaxed header value canonicalization."""
        verifier = DKIMVerifier()
        result = verifier._relaxed_header_value("  spaces   everywhere  ")
        assert result == "spaces everywhere"

    def test_dkim_missing_params(self):
        """Test DKIM verification with missing required parameters."""
        verifier = DKIMVerifier()
        # Valid format but missing bh and b
        header = "v=1; d=example.com; s=default; h=from:to"
        result = verifier.verify(b"From: test\n\n", header)
        assert result.result == "FAIL"
        assert "Missing" in result.explanation

    def test_dkim_body_hash_mismatch(self):
        """Test DKIM verification with body hash mismatch."""
        verifier = DKIMVerifier()

        # Compute correct body hash
        body = b"Hello World\n"
        correct_hash = base64.b64encode(hashlib.sha256(body).digest()).decode()

        # Use a wrong hash
        wrong_hash = base64.b64encode(b"wrong_hash_value_here!!").decode()

        # We need a valid signature to reach body hash check
        # Mock the DNS lookup to return a key, and use proper verification
        with patch.object(verifier, "_fetch_public_key") as mock_key:
            mock_key.return_value = base64.b64encode(b"fake_public_key").decode()

            with patch.object(verifier, "_rsa_verify", return_value=True):
                header = f"v=1; d=example.com; s=default; h=from:to; bh={wrong_hash}; b=fakesig"
                result = verifier.verify(b"From: test\n\nHello World\n", header)
                assert result.result == "FAIL"
                assert "Body hash mismatch" in result.explanation

    def test_dkim_none_when_no_key(self):
        """Test DKIM NONE/TEMPERROR when public key not found."""
        import dns.resolver

        verifier = DKIMVerifier()

        with patch("backend.app.modules.auth.dkim_verifier.dns.resolver.resolve") as mock_dns:
            mock_dns.side_effect = dns.resolver.NXDOMAIN()

            header = "v=1; d=example.com; s=default; h=from:to; bh=abc123; b=def456"
            result = verifier.verify(b"From: test\n\n", header)
            assert result.result == "TEMPERROR"

    def test_verify_dkim_convenience(self):
        """Test convenience function exists and is callable."""
        assert callable(verify_dkim)


# ──────────────────────────────────────────────────────────────────────
# DMARC Tests
# ──────────────────────────────────────────────────────────────────────


class TestDMARCChecker:
    """Tests for DMARC policy checking."""

    def test_dmarc_result_dataclass(self):
        result = DMARCResult(result="PASS", policy="reject")
        assert result.result == "PASS"
        assert result.policy == "reject"

    @patch("backend.app.modules.auth.dmarc_checker.dns.resolver.resolve")
    def test_dmarc_pass_spf_aligned(self, mock_resolve):
        """DMARC PASS when SPF is aligned."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
        mock_resolve.return_value = [mock_rdata]

        checker = DMARCChecker()
        result = checker.check_dmarc(
            spf_result="PASS",
            dkim_result="FAIL",
            sender_domain="example.com",
            from_domain="example.com",
        )
        assert result.result == "PASS"
        assert result.spf_aligned is True
        assert result.policy == "reject"

    @patch("backend.app.modules.auth.dmarc_checker.dns.resolver.resolve")
    def test_dmarc_pass_dkim_aligned(self, mock_resolve):
        """DMARC PASS when DKIM is aligned."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=DMARC1; p=quarantine"]
        mock_resolve.return_value = [mock_rdata]

        checker = DMARCChecker()
        result = checker.check_dmarc(
            spf_result="FAIL",
            dkim_result="PASS",
            sender_domain="example.com",
            from_domain="example.com",
        )
        assert result.result == "PASS"
        assert result.dkim_aligned is True
        assert result.policy == "quarantine"

    @patch("backend.app.modules.auth.dmarc_checker.dns.resolver.resolve")
    def test_dmarc_fail_no_alignment(self, mock_resolve):
        """DMARC FAIL when neither SPF nor DKIM aligned."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=DMARC1; p=reject"]
        mock_resolve.return_value = [mock_rdata]

        checker = DMARCChecker()
        result = checker.check_dmarc(
            spf_result="FAIL",
            dkim_result="FAIL",
            sender_domain="evil.com",
            from_domain="example.com",
        )
        assert result.result == "FAIL"
        assert result.spf_aligned is False
        assert result.dkim_aligned is False

    @patch("backend.app.modules.auth.dmarc_checker.dns.resolver.resolve")
    def test_dmarc_relaxed_subdomain_alignment(self, mock_resolve):
        """DMARC PASS with relaxed alignment for subdomain."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=DMARC1; p=reject; aspf=r; adkim=r"]
        mock_resolve.return_value = [mock_rdata]

        checker = DMARCChecker()
        result = checker.check_dmarc(
            spf_result="PASS",
            dkim_result="FAIL",
            sender_domain="mail.example.com",
            from_domain="example.com",
        )
        assert result.result == "PASS"
        assert result.spf_aligned is True

    @patch("backend.app.modules.auth.dmarc_checker.dns.resolver.resolve")
    def test_dmarc_strict_subdomain_rejected(self, mock_resolve):
        """DMARC FAIL with strict alignment for subdomain."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=DMARC1; p=reject; aspf=s"]
        mock_resolve.return_value = [mock_rdata]

        checker = DMARCChecker()
        result = checker.check_dmarc(
            spf_result="PASS",
            dkim_result="FAIL",
            sender_domain="mail.example.com",
            from_domain="example.com",
        )
        assert result.result == "FAIL"

    @patch("backend.app.modules.auth.dmarc_checker.dns.resolver.resolve")
    def test_dmarc_none(self, mock_resolve):
        """DMARC NONE when no record exists."""
        import dns.resolver

        mock_resolve.side_effect = dns.resolver.NXDOMAIN()

        checker = DMARCChecker()
        result = checker.check_dmarc(
            spf_result="PASS",
            dkim_result="PASS",
            sender_domain="example.com",
            from_domain="example.com",
        )
        assert result.result == "NONE"

    @patch("backend.app.modules.auth.dmarc_checker.dns.resolver.resolve")
    def test_dmarc_rua_extraction(self, mock_resolve):
        """Test RUA (aggregate report URI) extraction."""
        mock_rdata = MagicMock()
        mock_rdata.strings = [b"v=DMARC1; p=none; rua=mailto:reports@example.com"]
        mock_resolve.return_value = [mock_rdata]

        checker = DMARCChecker()
        result = checker.check_dmarc(
            spf_result="PASS",
            dkim_result="PASS",
            sender_domain="example.com",
            from_domain="example.com",
        )
        assert result.rua == "mailto:reports@example.com"

    def test_check_dmarc_convenience(self):
        """Test convenience function exists and is callable."""
        assert callable(check_dmarc)


# ──────────────────────────────────────────────────────────────────────
# Anomaly Detector Tests
# ──────────────────────────────────────────────────────────────────────


class TestAnomalyDetector:
    """Tests for email header anomaly detection."""

    def test_no_anomalies(self):
        """No anomalies in a clean email."""
        email_data = {
            "from": "alice@example.com",
            "to": "bob@example.com",
            "reply_to": "alice@example.com",
            "return_path": "<alice@example.com>",
            "date": "Mon, 01 Jan 2026 12:00:00 +0000",
            "message_id": "<unique-id@example.com>",
            "dkim_signature": "v=1; a=rsa-sha256; d=example.com; s=selector",
            "received": ["from mail.example.com by mx.example.com"],
            "authentication_results": "spf=pass; dkim=pass",
            "x_mailer": "Microsoft Outlook",
        }
        anomalies = detect_anomalies(email_data)
        # Should have no anomalies (except maybe LOW MISSING_X_MAILER is not triggered)
        critical_high = [a for a in anomalies if a.severity in ("CRITICAL", "HIGH")]
        assert len(critical_high) == 0

    def test_return_path_mismatch(self):
        """Detect Return-Path != From domain."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<bounce@evil.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "RETURN_PATH_MISMATCH" in types

    def test_reply_to_mismatch(self):
        """Detect Reply-To different from From."""
        email_data = {
            "from": "alice@example.com",
            "reply_to": "attacker@evil.com",
            "return_path": "<alice@example.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "REPLY_TO_MISMATCH" in types

    def test_excessive_received_hops(self):
        """Detect excessive Received header count."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<alice@example.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
            "received": [
                f"from hop{i}.mail.com by mx.example.com" for i in range(12)
            ],
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "EXCESSIVE_HOPS" in types
        hop_anomaly = next(a for a in anomalies if a.type == "EXCESSIVE_HOPS")
        assert hop_anomaly.severity == "HIGH"

    def test_missing_dkim(self):
        """Detect missing DKIM signature."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<alice@example.com>",
            "message_id": "<id@example.com>",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "MISSING_DKIM" in types

    def test_spf_hardfail(self):
        """Detect SPF hardfail in Authentication-Results."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<alice@example.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
            "authentication_results": "mx.example.com; spf=fail",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "SPF_HARDFAIL" in types

    def test_spf_softfail(self):
        """Detect SPF softfail in Authentication-Results."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<alice@example.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
            "authentication_results": "mx.example.com; spf=softfail",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "SPF_SOFTFAIL" in types

    def test_date_future(self):
        """Detect future date."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<alice@example.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
            "date": "Fri, 01 Jan 2030 12:00:00 +0000",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "DATE_FUTURE" in types

    def test_missing_message_id(self):
        """Detect missing Message-ID."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<alice@example.com>",
            "dkim_signature": "v=1",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "MISSING_MESSAGE_ID" in types

    def test_lookalike_display_name(self):
        """Detect unicode lookalike characters in display name."""
        # Cyrillic 'а' (U+0430) looks like Latin 'a'
        email_data = {
            "from": "Аpple Security <security@example.com>",  # Cyrillic А
            "return_path": "<security@example.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "LOOKALIKE_DISPLAY_NAME" in types
        lookalike = next(a for a in anomalies if a.type == "LOOKALIKE_DISPLAY_NAME")
        assert lookalike.severity == "CRITICAL"

    def test_missing_x_mailer(self):
        """Detect missing X-Mailer header."""
        email_data = {
            "from": "alice@example.com",
            "return_path": "<alice@example.com>",
            "message_id": "<id@example.com>",
            "dkim_signature": "v=1",
        }
        anomalies = detect_anomalies(email_data)
        types = [a.type for a in anomalies]
        assert "MISSING_X_MAILER" in types

    def test_anomalies_sorted_by_severity(self):
        """Verify anomalies are sorted by severity."""
        email_data = {
            "from": "Аpple <security@example.com>",  # CRITICAL lookalike
            "return_path": "<bounce@evil.com>",  # MEDIUM mismatch
            "reply_to": "attacker@evil.com",  # MEDIUM mismatch
            "message_id": "",  # MEDIUM missing
            "authentication_results": "spf=fail",  # HIGH
            "received": [f"from hop{i}.mail.com" for i in range(12)],  # HIGH
        }
        anomalies = detect_anomalies(email_data)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        severities = [severity_order[a.severity] for a in anomalies]
        assert severities == sorted(severities)

    def test_detect_anomalies_convenience(self):
        """Test convenience function exists."""
        assert callable(detect_anomalies)

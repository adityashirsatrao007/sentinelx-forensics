"""Tests for the domain_intel module with mocked external lookups."""

from __future__ import annotations

from dataclasses import dataclass
from unittest.mock import MagicMock, patch
import pytest

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from modules.domain_intel.whois_lookup import WhoisResult, _calculate_age_days, _detect_privacy, _format_date, lookup_whois
from modules.domain_intel.dns_analyzer import DNSAnalysis, _check_mx_mismatch, _extract_mx, _query_records, analyze_dns
from modules.domain_intel.domain_analyzer import (
    DomainAnalysis,
    KNOWN_BRANDS,
    SUSPICIOUS_TLDS,
    FREE_EMAIL_PROVIDERS,
    _calculate_risk_score,
    _check_free_email,
    _check_suspicious_tld,
    _detect_typosquat,
    _levenshtein_distance,
    analyze_domain,
)
from modules.domain_intel.url_analyzer import (
    URLAnalysis,
    SHORTENER_DOMAINS,
    _count_path_depth,
    _count_query_params,
    _is_ip_address,
    _resolve_domain_to_ip,
    analyze_url,
)


# ---------------------------------------------------------------------------
# Levenshtein distance tests
# ---------------------------------------------------------------------------


class TestLevenshtein:
    """Tests for Levenshtein distance implementation."""

    def test_identical_strings(self):
        """Identical strings have zero distance."""
        assert _levenshtein_distance("google", "google") == 0

    def test_single_substitution(self):
        """One character substitution gives distance 1."""
        assert _levenshtein_distance("google", "gogle") == 1

    def test_single_insertion(self):
        """One character insertion gives distance 1."""
        assert _levenshtein_distance("gogle", "google") == 1

    def test_completely_different(self):
        """Completely different strings have high distance."""
        assert _levenshtein_distance("abc", "xyz") == 3

    def test_empty_strings(self):
        """Empty string distance equals length of other string."""
        assert _levenshtein_distance("", "abc") == 3
        assert _levenshtein_distance("abc", "") == 3

    def test_case_sensitive(self):
        """Levenshtein is case-sensitive."""
        assert _levenshtein_distance("Google", "google") == 1


# ---------------------------------------------------------------------------
# Typosquat detection tests
# ---------------------------------------------------------------------------


class TestTyposquat:
    """Tests for typosquatting detection."""

    def test_google_g00gle(self):
        """Detect 'g00gle' as typosquatting 'google'."""
        is_squat, target = _detect_typosquat("g00gle.com")
        assert is_squat is True
        assert target == "google"

    def test_exact_match_not_typosquat(self):
        """Exact brand match is NOT typosquatting."""
        is_squat, target = _detect_typosquat("google.com")
        assert is_squat is False

    def test_different_brand(self):
        """Random domain is not typosquatting."""
        is_squat, target = _detect_typosquat("randomdomain.com")
        assert is_squat is False

    def test_close_to_sbi(self):
        """'sbi' variations close to SBI are detected."""
        is_squat, target = _detect_typosquat("sb1.com")
        assert is_squat is True
        assert target == "sbi"

    def test_long_distance_not_flagged(self):
        """Strings with Levenshtein > 2 are not flagged."""
        is_squat, target = _detect_typosquat("completelydifferent.com")
        assert is_squat is False


# ---------------------------------------------------------------------------
# Suspicious TLD tests
# ---------------------------------------------------------------------------


class TestSuspiciousTLD:
    """Tests for suspicious TLD detection."""

    def test_xyz_is_suspicious(self):
        assert _check_suspicious_tld("evil.xyz") is True

    def test_top_is_suspicious(self):
        assert _check_suspicious_tld("phish.top") is True

    def test_com_not_suspicious(self):
        assert _check_suspicious_tld("google.com") is False

    def test_org_not_suspicious(self):
        assert _check_suspicious_tld("example.org") is False


# ---------------------------------------------------------------------------
# Free email provider tests
# ---------------------------------------------------------------------------


class TestFreeEmail:
    """Tests for free email provider detection."""

    def test_gmail(self):
        assert _check_free_email("gmail.com") is True

    def test_yahoo(self):
        assert _check_free_email("yahoo.com") is True

    def test_corporate(self):
        assert _check_free_email("microsoft.com") is False


# ---------------------------------------------------------------------------
# WHOIS tests
# ---------------------------------------------------------------------------


class TestWhois:
    """Tests for WHOIS lookup with mocked python-whois."""

    def test_format_date_none(self):
        """None date returns 'Unknown'."""
        assert _format_date(None) == "Unknown"

    def test_format_date_string(self):
        """String dates pass through."""
        assert _format_date("2020-01-01") == "2020-01-01"

    def test_calculate_age_days_none(self):
        """None creation date returns 0."""
        assert _calculate_age_days(None) == 0

    def test_detect_privacy_keywords(self):
        """Privacy protection detected from keywords."""

        class MockWhois:
            name = "REDACTED FOR PRIVACY"
            org = ""
            email = ""
            text = []

        assert _detect_privacy(MockWhois()) is True

    def test_detect_privacy_clean(self):
        """No privacy protection detected for clean registrant."""

        class MockWhois:
            name = "John Smith"
            org = "Acme Corp"
            email = "john@acme.com"
            text = []

        assert _detect_privacy(MockWhois()) is False

    @patch("modules.domain_intel.whois_lookup.python_whois.whois")
    def test_lookup_whois_success(self, mock_whois):
        """Successful WHOIS lookup returns WhoisResult."""
        mock_result = MagicMock()
        mock_result.registrar = "GoDaddy"
        mock_result.name_servers = ["ns1.example.com", "ns2.example.com"]
        mock_result.org = "Example Inc"
        mock_result.country = "US"
        mock_result.creation_date = MagicMock()
        mock_result.creation_date.isoformat.return_value = "2020-01-01T00:00:00"
        mock_result.expiration_date = MagicMock()
        mock_result.expiration_date.isoformat.return_value = "2030-01-01T00:00:00"
        mock_result.name = "John Doe"
        mock_result.email = "john@example.com"
        mock_result.text = []

        from datetime import datetime
        mock_result.creation_date = datetime(2020, 1, 1)
        mock_result.expiration_date = datetime(2030, 1, 1)

        mock_whois.return_value = mock_result

        result = lookup_whois("example.com")
        assert isinstance(result, WhoisResult)
        assert result.domain == "example.com"
        assert result.registrar == "GoDaddy"

    @patch("modules.domain_intel.whois_lookup.python_whois.whois")
    def test_lookup_whois_failure(self, mock_whois):
        """WHOIS lookup failure raises ConnectionError."""
        mock_whois.side_effect = Exception("Connection refused")
        with pytest.raises(ConnectionError):
            lookup_whois("invalid.invalid")

    def test_lookup_whois_invalid_domain(self):
        """Invalid domain raises ValueError."""
        with pytest.raises(ValueError):
            lookup_whois("notadomain")


# ---------------------------------------------------------------------------
# DNS Analysis tests
# ---------------------------------------------------------------------------


class TestDNSAnalysis:
    """Tests for DNS analysis with mocked DNS queries."""

    def test_check_mx_mismatch_no_mx(self):
        """No MX records means no mismatch."""
        assert _check_mx_mismatch("example.com", []) is False

    def test_check_mx_mismatch_matching(self):
        """MX records matching the domain are not flagged."""
        mx = [{"priority": 10, "exchange": "mail.example.com"}]
        assert _check_mx_mismatch("example.com", mx) is False

    def test_check_mx_mismatch_different(self):
        """MX records pointing elsewhere are flagged."""
        mx = [{"priority": 10, "exchange": "mail.attacker.com"}]
        assert _check_mx_mismatch("example.com", mx) is True

    @patch("modules.domain_intel.dns_analyzer._query_records")
    def test_analyze_dns_full(self, mock_query):
        """Full DNS analysis with mocked records."""
        def side_effect(domain, rtype):
            if rtype == "MX":
                mx_r = MagicMock()
                mx_r.preference = 10
                mx_r.exchange = "mail.example.com."
                return [mx_r]
            if rtype == "A":
                return ["93.184.216.34"]
            if rtype == "TXT":
                return ['"v=spf1 include:_spf.google.com ~all"']
            if rtype == "NS":
                return ["ns1.example.com.", "ns2.example.com."]
            return []

        mock_query.side_effect = side_effect

        result = analyze_dns("example.com")
        assert isinstance(result, DNSAnalysis)
        assert result.has_spf is True
        assert len(result.a_records) > 0

    def test_dns_analysis_to_dict(self):
        """Verify to_dict serialization."""
        analysis = DNSAnalysis(
            domain="example.com",
            mx_records=[],
            a_records=["1.2.3.4"],
            txt_records=[],
            ns_records=[],
            has_spf=False,
            has_dmarc=False,
            mx_mismatch=False,
        )
        d = analysis.to_dict()
        assert d["domain"] == "example.com"
        assert d["has_spf"] is False


# ---------------------------------------------------------------------------
# URL Analysis tests
# ---------------------------------------------------------------------------


class TestURLAnalysis:
    """Tests for URL analysis."""

    def test_is_ip_address_v4(self):
        """Valid IPv4 detected."""
        assert _is_ip_address("192.168.1.1") is True

    def test_is_ip_address_not(self):
        """Domain name is not an IP."""
        assert _is_ip_address("google.com") is False

    def test_is_ip_address_empty(self):
        """Empty string is not an IP."""
        assert _is_ip_address("") is False

    def test_count_path_depth_root(self):
        """Root path has depth 0."""
        assert _count_path_depth("/") == 0

    def test_count_path_depth_deep(self):
        """Deep path has correct depth."""
        assert _count_path_depth("/a/b/c/d") == 4

    def test_count_query_params_empty(self):
        """Empty query has 0 params."""
        assert _count_query_params("") == 0

    def test_count_query_params_multiple(self):
        """Multiple params counted correctly."""
        assert _count_query_params("a=1&b=2&c=3") == 3

    @patch("modules.domain_intel.url_analyzer._resolve_domain_to_ip")
    def test_analyze_url_shortener(self, mock_resolve):
        """URL shortener is detected."""
        mock_resolve.return_value = "1.2.3.4"
        result = analyze_url("https://bit.ly/abc123")
        assert result.is_shortened is True
        assert result.has_https is True

    @patch("modules.domain_intel.url_analyzer._resolve_domain_to_ip")
    def test_analyze_url_ip_based(self, mock_resolve):
        """IP-based URL is detected."""
        mock_resolve.return_value = ""
        result = analyze_url("http://192.168.1.1/phish")
        assert result.is_ip_url is True
        assert result.risk_score > 0

    @patch("modules.domain_intel.url_analyzer._resolve_domain_to_ip")
    @patch("modules.domain_intel.url_analyzer.lookup_whois")
    def test_analyze_url_risk_score(self, mock_whois, mock_resolve):
        """Risk score calculation with various indicators."""
        mock_resolve.return_value = "1.2.3.4"
        mock_whois.return_value = WhoisResult(
            domain="evil.xyz",
            registrar="Unknown",
            creation_date="2025-06-01",
            expiration_date="2026-06-01",
            name_servers=[],
            registrant_org="Unknown",
            registrant_country="Unknown",
            is_privacy_protected=False,
            domain_age_days=10,
        )
        result = analyze_url("https://evil.xyz/deep/path/here/and/there?x=1&y=2&z=3&w=4&v=5&u=6")
        assert result.risk_score > 0
        assert len(result.indicators) > 0

    def test_url_analysis_to_dict(self):
        """Verify to_dict serialization."""
        analysis = URLAnalysis(
            url="https://example.com",
            domain="example.com",
            ip_address="1.2.3.4",
            is_ip_url=False,
            domain_age_days=365,
            is_shortened=False,
            has_https=True,
            path_depth=0,
            query_params=0,
            risk_score=0.0,
            indicators=[],
        )
        d = analysis.to_dict()
        assert d["has_https"] is True
        assert d["risk_score"] == 0.0


# ---------------------------------------------------------------------------
# DomainAnalyzer risk score tests
# ---------------------------------------------------------------------------


class TestRiskScore:
    """Tests for the domain risk score calculator."""

    def test_risk_score_no_indicators(self):
        """Clean domain has zero risk."""
        indicators = []
        score = _calculate_risk_score(None, None, False, False, False, indicators)
        assert score == 0.0
        assert len(indicators) == 0

    def test_risk_score_typosquat(self):
        """Typosquatting adds 30 points."""
        indicators = []
        score = _calculate_risk_score(None, None, True, False, False, indicators)
        assert score == 30.0
        assert any("typosquat" in i.lower() for i in indicators)

    def test_risk_score_suspicious_tld(self):
        """Suspicious TLD adds 20 points."""
        indicators = []
        score = _calculate_risk_score(None, None, False, True, False, indicators)
        assert score == 20.0

    def test_risk_score_all_indicators(self):
        """All risk factors combined are capped at 100."""
        from datetime import datetime, timedelta

        whois = WhoisResult(
            domain="evil.xyz",
            registrar="Bad",
            creation_date="2025-07-01",
            expiration_date="2026-07-01",
            name_servers=[],
            registrant_org="Unknown",
            registrant_country="RU",
            is_privacy_protected=True,
            domain_age_days=5,
        )
        dns = DNSAnalysis(
            domain="evil.xyz",
            mx_records=[],
            a_records=[],
            txt_records=[],
            ns_records=[],
            has_spf=False,
            has_dmarc=False,
            mx_mismatch=True,
        )
        indicators = []
        score = _calculate_risk_score(whois, dns, True, True, True, indicators)
        assert score == 100.0
        assert len(indicators) >= 5


# ---------------------------------------------------------------------------
# Full domain analysis integration test
# ---------------------------------------------------------------------------


class TestDomainAnalysis:
    """Integration-style tests for full domain analysis."""

    @patch("modules.domain_intel.domain_analyzer.analyze_dns")
    @patch("modules.domain_intel.domain_analyzer.lookup_whois")
    def test_analyze_domain_suspicious(self, mock_whois, mock_dns):
        """Full analysis of a suspicious domain."""
        mock_whois.return_value = WhoisResult(
            domain="g00gle.xyz",
            registrar="Namecheap",
            creation_date="2025-07-01",
            expiration_date="2026-07-01",
            name_servers=["ns1.namecheap.com"],
            registrant_org="Privacy Protected",
            registrant_country="PA",
            is_privacy_protected=True,
            domain_age_days=15,
        )
        mock_dns.return_value = DNSAnalysis(
            domain="g00gle.xyz",
            mx_records=[],
            a_records=["1.2.3.4"],
            txt_records=[],
            ns_records=["ns1.namecheap.com"],
            has_spf=False,
            has_dmarc=False,
            mx_mismatch=False,
        )

        result = analyze_domain("g00gle.xyz")
        assert isinstance(result, DomainAnalysis)
        assert result.is_typosquat is True
        assert result.suspicious_tld is True
        assert result.risk_score > 40
        assert len(result.indicators) >= 3

    @patch("modules.domain_intel.domain_analyzer.analyze_dns")
    @patch("modules.domain_intel.domain_analyzer.lookup_whois")
    def test_analyze_domain_clean(self, mock_whois, mock_dns):
        """Full analysis of a clean domain."""
        mock_whois.return_value = WhoisResult(
            domain="example.com",
            registrar="GoDaddy",
            creation_date="1995-08-14",
            expiration_date="2030-08-14",
            name_servers=["ns1.example.com"],
            registrant_org="Example Inc",
            registrant_country="US",
            is_privacy_protected=False,
            domain_age_days=11000,
        )
        mock_dns.return_value = DNSAnalysis(
            domain="example.com",
            mx_records=[{"priority": 10, "exchange": "mail.example.com"}],
            a_records=["93.184.216.34"],
            txt_records=['"v=spf1 include:_spf.example.com ~all"'],
            ns_records=["ns1.example.com"],
            has_spf=True,
            has_dmarc=True,
            mx_mismatch=False,
        )

        result = analyze_domain("example.com")
        assert result.risk_score == 0.0
        assert result.is_typosquat is False
        assert result.suspicious_tld is False
        assert len(result.indicators) == 0

    def test_domain_analysis_to_dict(self):
        """Verify to_dict serialization."""
        analysis = DomainAnalysis(
            domain="test.com",
            risk_score=15.0,
            indicators=["Missing SPF"],
            whois=None,
            dns=None,
            is_typosquat=False,
            typosquat_target="",
            suspicious_tld=False,
            is_free_email_provider=False,
        )
        d = analysis.to_dict()
        assert d["domain"] == "test.com"
        assert d["indicators"] == ["Missing SPF"]

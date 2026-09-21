"""Tests for relay path tracing and VPN/TOR detection."""

from __future__ import annotations

from unittest.mock import patch, MagicMock
import pytest

from backend.app.modules.relay_tracer.tracer import (
    RelayTracer,
    RelayHop,
    RelayPath,
    trace_relay_path,
)
from backend.app.modules.relay_tracer.vpn_detector import (
    VPNDetector,
    VPNDetectionResult,
    detect_vpn_tor,
)


# ──────────────────────────────────────────────────────────────────────
# Relay Tracer Tests
# ──────────────────────────────────────────────────────────────────────


class TestRelayTracer:
    """Tests for relay path tracing."""

    SAMPLE_RECEIVED_HEADERS = [
        "from mail.example.com (mail.example.com [192.168.1.100])\n"
        "by mx.google.com with ESMTP id abc123\n"
        "for <user@example.com>; Mon, 01 Jan 2026 12:00:00 +0000",

        "from smtp.evil.com (unknown [10.0.0.1])\n"
        "by mail.example.com with ESMTP\n"
        "for <user@example.com>; Mon, 01 Jan 2026 11:59:50 +0000",

        "from localhost (localhost [127.0.0.1])\n"
        "by smtp.evil.com with ESMTP id xyz789\n"
        "for <user@example.com>; Mon, 01 Jan 2026 11:59:00 +0000",
    ]

    def test_parse_basic_received_header(self):
        """Test parsing a basic Received header."""
        tracer = RelayTracer()
        header = (
            "from mail.example.com (mail.example.com [192.168.1.100])\n"
            "by mx.google.com with ESMTP id abc123\n"
            "Mon, 01 Jan 2026 12:00:00 +0000"
        )
        hop = tracer._parse_received_header(header, 0)
        assert hop is not None
        assert hop.from_host == "mail.example.com"
        assert hop.from_ip == "192.168.1.100"
        assert hop.by_host == "mx.google.com"
        assert hop.protocol == "ESMTP"
        assert hop.esmtp_id == "abc123"

    def test_parse_ip_only_host(self):
        """Test parsing Received header where from is just an IP."""
        tracer = RelayTracer()
        header = "from 10.0.0.1 by mx.example.com with ESMTP"
        hop = tracer._parse_received_header(header, 0)
        assert hop is not None
        assert hop.from_ip == "10.0.0.1"

    def test_parse_ipv6_address(self):
        """Test parsing Received header with IPv6 address."""
        tracer = RelayTracer()
        header = (
            "from mail.example.com (mail.example.com [2001:db8::1])\n"
            "by mx.example.com with ESMTP"
        )
        hop = tracer._parse_received_header(header, 0)
        assert hop is not None
        assert hop.from_ip == "2001:db8::1"

    def test_empty_received_header(self):
        """Test handling of empty Received header."""
        tracer = RelayTracer()
        hop = tracer._parse_received_header("", 0)
        assert hop is None

    def test_trace_relay_path_chronological(self):
        """Test that relay path is reversed to chronological order."""
        tracer = RelayTracer()
        # Received headers are newest-first; trace should output oldest-first
        result = tracer.trace_relay_path(self.SAMPLE_RECEIVED_HEADERS)

        assert result.total_hops == 3
        assert result.hops[0].is_origin is True
        # Origin should be the last received (oldest)
        assert result.hops[0].from_ip == "127.0.0.1"

    def test_trace_relay_path_hop_numbers(self):
        """Test that hop numbers are assigned sequentially."""
        tracer = RelayTracer()
        result = tracer.trace_relay_path(self.SAMPLE_RECEIVED_HEADERS)

        for i, hop in enumerate(result.hops, start=1):
            assert hop.hop_number == i

    def test_trace_relay_path_origin_ip(self):
        """Test that origin IP is correctly identified."""
        tracer = RelayTracer()
        result = tracer.trace_relay_path(self.SAMPLE_RECEIVED_HEADERS)

        assert result.origin_ip == "127.0.0.1"
        assert result.origin_host == "localhost"

    def test_trace_empty_headers(self):
        """Test tracing with no Received headers."""
        tracer = RelayTracer()
        result = tracer.trace_relay_path([])

        assert result.total_hops == 0
        assert result.origin_ip == ""
        assert result.origin_host == ""

    def test_trace_vpn_indicator(self):
        """Test VPN indicator detection in relay path."""
        tracer = RelayTracer()
        headers = [
            "from vpn-tunnel.evil.com (unknown [10.0.0.1])\n"
            "by mx.example.com with ESMTP"
        ]
        result = tracer.trace_relay_path(headers)
        assert result.has_vpn is True

    def test_trace_tor_indicator(self):
        """Test TOR indicator detection in relay path."""
        tracer = RelayTracer()
        headers = [
            "from tor-exit.node.org (unknown [10.0.0.1])\n"
            "by mx.example.com with ESMTP"
        ]
        result = tracer.trace_relay_path(headers)
        assert result.has_tor is True

    def test_trace_missing_data_anomalies(self):
        """Test anomaly detection for missing data."""
        tracer = RelayTracer()
        headers = ["by mx.example.com with ESMTP"]
        result = tracer.trace_relay_path(headers)
        # Should detect missing from_host and from_ip
        assert len(result.anomalies) > 0

    def test_trace_convenience_function(self):
        """Test convenience function exists."""
        assert callable(trace_relay_path)

    def test_extract_ip_from_bracketed_notation(self):
        """Test IP extraction from hostname [ip] format."""
        tracer = RelayTracer()
        ip = tracer._extract_ip_from_host("mail.example.com [192.168.1.1]")
        assert ip == "192.168.1.1"

    def test_extract_ip_from_plain_ip(self):
        """Test IP extraction when host is a plain IP."""
        tracer = RelayTracer()
        ip = tracer._extract_ip_from_host("10.0.0.5")
        assert ip == "10.0.0.5"

    def test_extract_ip_empty(self):
        """Test IP extraction with empty string."""
        tracer = RelayTracer()
        ip = tracer._extract_ip_from_host("")
        assert ip == ""

    def test_timestamp_anomaly_detection(self):
        """Test detection of timestamp anomalies."""
        tracer = RelayTracer()
        headers = [
            # hop2 has EARLIER timestamp but is listed FIRST (newer) — anomaly
            "from hop2.com (unknown [10.0.0.2])\n"
            "by mx.example.com with ESMTP\n"
            "; Mon, 01 Jan 2026 12:00:00 +0000",

            "from hop1.com (unknown [10.0.0.1])\n"
            "by hop2.com with ESMTP\n"
            "; Wed, 03 Jan 2026 12:00:00 +0000",
        ]
        result = tracer.trace_relay_path(headers)
        # After reversal: hop1 (Jan 3) -> hop2 (Jan 1) = backward
        time_anomalies = [a for a in result.anomalies if "Timestamp goes backward" in a]
        assert len(time_anomalies) > 0


# ──────────────────────────────────────────────────────────────────────
# VPN Detector Tests
# ──────────────────────────────────────────────────────────────────────


class TestVPNDetector:
    """Tests for VPN/TOR/datacenter detection."""

    def test_vpn_result_dataclass(self):
        result = VPNDetectionResult(ip="1.2.3.4", is_vpn=True, confidence=0.8)
        assert result.ip == "1.2.3.4"
        assert result.is_vpn is True
        assert result.confidence == 0.8

    def test_invalid_ip(self):
        """Test detection with invalid IP."""
        result = detect_vpn_tor("not-an-ip")
        assert result.ip == "not-an-ip"
        assert result.confidence == 0.0
        assert "Invalid IP" in result.details

    def test_known_tor_exit_node(self):
        """Test detection of known TOR exit node."""
        detector = VPNDetector()
        result = detector.detect_vpn_tor("185.220.100.252")
        assert result.is_tor is True
        assert result.confidence >= 0.9
        assert "TOR" in result.details

    def test_non_tor_ip(self):
        """Test that a normal IP is not flagged as TOR."""
        detector = VPNDetector()
        # Clear cache to ensure fresh lookup
        detector.clear_cache()

        with patch.object(detector, "_query_ip_api") as mock_api:
            mock_api.return_value = {"proxy": False, "hosting": False, "isp": "Comcast"}
            result = detector.detect_vpn_tor("8.8.8.8")
            assert result.is_tor is False

    def test_datacenter_detection(self):
        """Test detection of datacenter IP range."""
        detector = VPNDetector()
        # AWS range
        result = detector.detect_vpn_tor("52.0.0.1")
        assert result.is_datacenter is True
        assert "AWS" in result.provider or "AWS" in result.details

    def test_cache_hit(self):
        """Test that cached results are returned."""
        detector = VPNDetector()
        detector._cache.clear()

        with patch.object(detector, "_query_ip_api") as mock_api:
            mock_api.return_value = {"proxy": False, "hosting": False, "isp": "Test"}
            result1 = detector.detect_vpn_tor("1.2.3.4")
            result2 = detector.detect_vpn_tor("1.2.3.4")

            # API should only be called once due to caching
            assert mock_api.call_count == 1
            assert result1.ip == result2.ip

    def test_clear_cache(self):
        """Test cache clearing."""
        detector = VPNDetector()
        detector._cache["test"] = (VPNDetectionResult(ip="test"), 0.0)
        detector.clear_cache()
        assert "test" not in detector._cache

    @patch("backend.app.modules.relay_tracer.vpn_detector.httpx.get")
    def test_api_proxy_detection(self, mock_get):
        """Test proxy detection via ip-api.com."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "status": "success",
            "proxy": True,
            "hosting": False,
            "isp": "Proxy Provider",
        }
        mock_get.return_value = mock_response

        detector = VPNDetector()
        detector.clear_cache()
        result = detector.detect_vpn_tor("1.2.3.4")
        assert result.is_proxy is True

    @patch("backend.app.modules.relay_tracer.vpn_detector.httpx.get")
    def test_api_failure(self, mock_get):
        """Test graceful handling of API failure."""
        mock_get.side_effect = Exception("Connection refused")

        detector = VPNDetector()
        detector.clear_cache()
        result = detector.detect_vpn_tor("1.2.3.4")
        # Should not crash, just return with available data
        assert result.ip == "1.2.3.4"

    def test_calculate_confidence(self):
        """Test confidence calculation."""
        detector = VPNDetector()
        assert detector._calculate_confidence(True, False, False, False, None) >= 0.9
        assert detector._calculate_confidence(False, True, False, False, None) >= 0.8
        assert detector._calculate_confidence(False, False, True, False, None) >= 0.7
        assert detector._calculate_confidence(False, False, False, False, None) == 0.0

    def test_detect_vpn_tor_convenience(self):
        """Test convenience function exists."""
        assert callable(detect_vpn_tor)

    def test_cloudflare_range(self):
        """Test detection of Cloudflare IP range."""
        detector = VPNDetector()
        result = detector.detect_vpn_tor("104.16.0.1")
        assert result.is_datacenter is True
        assert "Cloudflare" in result.provider or "Cloudflare" in result.details

    def test_digitalocean_range(self):
        """Test detection of DigitalOcean IP range."""
        detector = VPNDetector()
        result = detector.detect_vpn_tor("104.131.0.1")
        assert result.is_datacenter is True
        assert "DigitalOcean" in result.provider or "DigitalOcean" in result.details

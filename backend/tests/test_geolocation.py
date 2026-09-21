"""Tests for the geolocation module with mocked API responses."""

from __future__ import annotations

from unittest.mock import MagicMock, patch
import pytest

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from modules.geolocation.geo_service import (
    GeoResult,
    _cache,
    _fetch_ip_api,
    _fetch_ipinfo,
    _merge_results,
    _parse_ip_api,
    _parse_ipinfo,
    geolocate_ip,
)
from modules.geolocation.trace_map import (
    TraceMapData,
    _haversine_distance,
    build_trace_map,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SAMPLE_IP_API_RESPONSE = {
    "status": "success",
    "country": "United States",
    "countryCode": "US",
    "region": "California",
    "regionName": "California",
    "city": "San Francisco",
    "lat": 37.7749,
    "lon": -122.4194,
    "isp": "Cloudflare, Inc.",
    "org": "Cloudflare, Inc.",
    "as": "AS13335 Cloudflare, Inc.",
    "proxy": False,
    "hosting": True,
}

SAMPLE_IPINFO_RESPONSE = {
    "ip": "1.1.1.1",
    "hostname": "one.one.one.one",
    "city": "San Francisco",
    "region": "California",
    "country": "US",
    "loc": "37.7749,-122.4194",
    "org": "AS13335 Cloudflare, Inc.",
    "postal": "94107",
    "timezone": "America/Los_Angeles",
}


@pytest.fixture
def clear_cache():
    """Clear the geolocation cache before and after each test."""
    _cache.clear()
    yield
    _cache.clear()


# ---------------------------------------------------------------------------
# GeoResult tests
# ---------------------------------------------------------------------------


class TestGeoResult:
    """Tests for the GeoResult dataclass."""

    def test_to_dict(self):
        """Verify to_dict returns all expected keys."""
        result = GeoResult(
            ip="1.1.1.1",
            country="United States",
            country_code="US",
            region="California",
            city="San Francisco",
            latitude=37.7749,
            longitude=-122.4194,
            isp="Cloudflare",
            org="Cloudflare, Inc.",
            as_number="AS13335",
            is_proxy=False,
            is_hosting=True,
            confidence=0.95,
        )
        d = result.to_dict()
        assert d["ip"] == "1.1.1.1"
        assert d["country"] == "United States"
        assert d["latitude"] == 37.7749
        assert d["is_hosting"] is True
        assert d["confidence"] == 0.95
        assert len(d) == 13


# ---------------------------------------------------------------------------
# Parsing tests
# ---------------------------------------------------------------------------


class TestParsers:
    """Tests for parsing raw API responses into GeoResult objects."""

    def test_parse_ip_api(self):
        """Verify ip-api.com response parsing."""
        result = _parse_ip_api(SAMPLE_IP_API_RESPONSE, "1.1.1.1")
        assert result.ip == "1.1.1.1"
        assert result.country == "United States"
        assert result.country_code == "US"
        assert result.city == "San Francisco"
        assert result.latitude == 37.7749
        assert result.is_proxy is False
        assert result.is_hosting is True
        assert result.confidence == 0.85

    def test_parse_ip_api_missing_fields(self):
        """Verify ip-api.com parsing handles missing fields gracefully."""
        result = _parse_ip_api({"status": "success"}, "8.8.8.8")
        assert result.ip == "8.8.8.8"
        assert result.country == "Unknown"
        assert result.latitude == 0.0

    def test_parse_ipinfo(self):
        """Verify ipinfo.io response parsing."""
        result = _parse_ipinfo(SAMPLE_IPINFO_RESPONSE, "1.1.1.1")
        assert result.ip == "1.1.1.1"
        assert result.country_code == "US"
        assert result.city == "San Francisco"
        assert result.latitude == 37.7749
        assert result.longitude == -122.4194

    def test_parse_ipinfo_no_loc(self):
        """Verify ipinfo.io parsing handles missing loc field."""
        result = _parse_ipinfo({"ip": "1.2.3.4", "country": "IN"}, "1.2.3.4")
        assert result.latitude == 0.0
        assert result.longitude == 0.0


# ---------------------------------------------------------------------------
# Merge tests
# ---------------------------------------------------------------------------


class TestMerge:
    """Tests for merging results from two sources."""

    def test_merge_matching_country(self):
        """Merge boosts confidence when countries match."""
        primary = GeoResult(
            ip="1.1.1.1", country="US", country_code="US", region="CA",
            city="SF", latitude=37.7, longitude=-122.4, isp="C1",
            org="O1", as_number="AS1", is_proxy=False, is_hosting=False,
            confidence=0.85,
        )
        secondary = GeoResult(
            ip="1.1.1.1", country="US", country_code="US", region="CA",
            city="San Francisco", latitude=37.8, longitude=-122.5, isp="C2",
            org="O2", as_number="AS2", is_proxy=True, is_hosting=False,
            confidence=0.75,
        )
        merged = _merge_results(primary, secondary)
        assert merged.confidence == 0.95
        assert merged.is_proxy is True
        assert merged.city == "SF"

    def test_merge_different_country(self):
        """Merge reduces confidence when countries differ."""
        primary = GeoResult(
            ip="1.1.1.1", country="US", country_code="US", region="CA",
            city="SF", latitude=37.7, longitude=-122.4, isp="C1",
            org="O1", as_number="AS1", is_proxy=False, is_hosting=False,
            confidence=0.85,
        )
        secondary = GeoResult(
            ip="1.1.1.1", country="IN", country_code="IN", region="MH",
            city="Mumbai", latitude=19.0, longitude=72.8, isp="C2",
            org="O2", as_number="AS2", is_proxy=False, is_hosting=False,
            confidence=0.75,
        )
        merged = _merge_results(primary, secondary)
        assert merged.confidence == 0.80


# ---------------------------------------------------------------------------
# Geolocation fetch tests
# ---------------------------------------------------------------------------


class TestGeolocateIP:
    """Tests for the main geolocate_ip function with mocked HTTP."""

    @patch("modules.geolocation.geo_service.httpx.Client")
    @patch("modules.geolocation.geo_service._fetch_ip_api")
    @patch("modules.geolocation.geo_service._fetch_ipinfo")
    def test_both_sources_succeed(self, mock_ipinfo, mock_api, mock_client, clear_cache):
        """When both sources succeed, results are merged."""
        mock_api.return_value = SAMPLE_IP_API_RESPONSE
        mock_ipinfo.return_value = SAMPLE_IPINFO_RESPONSE
        mock_client.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_client.return_value.__exit__ = MagicMock(return_value=False)

        result = geolocate_ip("1.1.1.1")
        assert isinstance(result, GeoResult)
        assert result.ip == "1.1.1.1"
        assert result.country_code == "US"

    @patch("modules.geolocation.geo_service.httpx.Client")
    @patch("modules.geolocation.geo_service._fetch_ip_api")
    @patch("modules.geolocation.geo_service._fetch_ipinfo")
    def test_only_ip_api_succeeds(self, mock_ipinfo, mock_api, mock_client, clear_cache):
        """When only ip-api.com succeeds, uses that result."""
        mock_api.return_value = SAMPLE_IP_API_RESPONSE
        mock_ipinfo.return_value = None
        mock_client.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_client.return_value.__exit__ = MagicMock(return_value=False)

        result = geolocate_ip("1.1.1.1")
        assert result.is_hosting is True

    @patch("modules.geolocation.geo_service.httpx.Client")
    @patch("modules.geolocation.geo_service._fetch_ip_api")
    @patch("modules.geolocation.geo_service._fetch_ipinfo")
    def test_only_ipinfo_succeeds(self, mock_ipinfo, mock_api, mock_client, clear_cache):
        """When only ipinfo.io succeeds, uses that result."""
        mock_api.return_value = None
        mock_ipinfo.return_value = SAMPLE_IPINFO_RESPONSE
        mock_client.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_client.return_value.__exit__ = MagicMock(return_value=False)

        result = geolocate_ip("1.1.1.1")
        assert result.confidence == 0.75

    @patch("modules.geolocation.geo_service.httpx.Client")
    @patch("modules.geolocation.geo_service._fetch_ip_api")
    @patch("modules.geolocation.geo_service._fetch_ipinfo")
    def test_all_sources_fail(self, mock_ipinfo, mock_api, mock_client, clear_cache):
        """When all sources fail, raises ConnectionError."""
        mock_api.return_value = None
        mock_ipinfo.return_value = None
        mock_client.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_client.return_value.__exit__ = MagicMock(return_value=False)

        with pytest.raises(ConnectionError):
            geolocate_ip("1.1.1.1")

    @patch("modules.geolocation.geo_service.httpx.Client")
    @patch("modules.geolocation.geo_service._fetch_ip_api")
    @patch("modules.geolocation.geo_service._fetch_ipinfo")
    def test_caching(self, mock_ipinfo, mock_api, mock_client, clear_cache):
        """Verify that cached results are returned without API calls."""
        mock_api.return_value = SAMPLE_IP_API_RESPONSE
        mock_ipinfo.return_value = None
        mock_client.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_client.return_value.__exit__ = MagicMock(return_value=False)

        result1 = geolocate_ip("1.1.1.1")
        result2 = geolocate_ip("1.1.1.1")
        assert result1 is result2


# ---------------------------------------------------------------------------
# TraceMap tests
# ---------------------------------------------------------------------------


class TestTraceMap:
    """Tests for trace map building."""

    def test_haversine_distance(self):
        """Verify haversine distance calculation."""
        dist = _haversine_distance(37.7749, -122.4194, 19.0760, 72.8777)
        assert 12000 < dist < 15000

    def test_haversine_same_point(self):
        """Distance between same point should be zero."""
        dist = _haversine_distance(37.7749, -122.4194, 37.7749, -122.4194)
        assert dist == 0.0

    def test_build_trace_map_basic(self):
        """Build trace map from relay hops and geo results."""
        relay_path = [
            {"ip": "1.1.1.1", "latency_ms": 10.0},
            {"ip": "8.8.8.8", "latency_ms": 25.0},
        ]
        geo_results = {
            "1.1.1.1": GeoResult(
                ip="1.1.1.1", country="US", country_code="US", region="CA",
                city="San Francisco", latitude=37.7749, longitude=-122.4194,
                isp="Cloudflare", org="CF", as_number="AS13335",
                is_proxy=False, is_hosting=True, confidence=0.95,
            ),
            "8.8.8.8": GeoResult(
                ip="8.8.8.8", country="US", country_code="US", region="CA",
                city="Mountain View", latitude=37.3860, longitude=-122.0838,
                isp="Google", org="Google", as_number="AS15169",
                is_proxy=False, is_hosting=True, confidence=0.95,
            ),
        }

        result = build_trace_map(relay_path, geo_results)
        assert isinstance(result, TraceMapData)
        assert len(result.hops) == 2
        assert result.origin["country"] == "US"
        assert result.destination["city"] == "Mountain View"
        assert result.total_distance_km > 0
        assert "US" in result.country_path

    def test_build_trace_map_missing_geo(self):
        """Trace map handles missing geo data gracefully."""
        relay_path = [
            {"ip": "1.1.1.1", "latency_ms": 5.0},
            {"ip": "9.9.9.9", "latency_ms": 15.0},
        ]
        geo_results = {
            "1.1.1.1": GeoResult(
                ip="1.1.1.1", country="US", country_code="US", region="CA",
                city="SF", latitude=37.7749, longitude=-122.4194,
                isp="CF", org="CF", as_number="AS13335",
                is_proxy=False, is_hosting=True, confidence=0.95,
            ),
        }

        result = build_trace_map(relay_path, geo_results)
        assert len(result.hops) == 2
        assert result.hops[1]["country"] == "Unknown"

    def test_build_trace_map_empty(self):
        """Empty relay path produces empty trace map."""
        result = build_trace_map([], {})
        assert len(result.hops) == 0
        assert result.total_distance_km == 0.0
        assert result.country_path == []

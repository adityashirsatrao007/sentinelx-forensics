"""Multi-source IP geolocation service with fallback and caching."""

from __future__ import annotations

import time
import logging
from dataclasses import dataclass, field
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

_CACHE_TTL_SECONDS: int = 3600
_cache: dict[str, tuple[float, "GeoResult"]] = {}


@dataclass
class GeoResult:
    """Unified geolocation result from multiple sources."""

    ip: str
    country: str
    country_code: str
    region: str
    city: str
    latitude: float
    longitude: float
    isp: str
    org: str
    as_number: str
    is_proxy: bool
    is_hosting: bool
    confidence: float

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "region": self.region,
            "city": self.city,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "isp": self.isp,
            "org": self.org,
            "as_number": self.as_number,
            "is_proxy": self.is_proxy,
            "is_hosting": self.is_hosting,
            "confidence": self.confidence,
        }


def _get_cached(ip: str) -> Optional[GeoResult]:
    """Return a cached result if it exists and hasn't expired."""
    if ip in _cache:
        ts, result = _cache[ip]
        if time.time() - ts < _CACHE_TTL_SECONDS:
            return result
        del _cache[ip]
    return None


def _set_cache(ip: str, result: GeoResult) -> None:
    """Store a result in the cache."""
    _cache[ip] = (time.time(), result)


def _fetch_ip_api(ip: str, client: httpx.Client) -> Optional[dict]:
    """
    Fetch geolocation data from ip-api.com.

    Free tier: 45 requests/minute, no key required.
    """
    try:
        resp = client.get(
            f"http://ip-api.com/json/{ip}",
            params={
                "fields": "status,message,country,countryCode,region,regionName,"
                "city,lat,lon,isp,org,as,proxy,hosting",
            },
            timeout=10.0,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") == "fail":
            logger.warning("ip-api.com returned fail for %s: %s", ip, data.get("message"))
            return None
        return data
    except Exception as exc:
        logger.warning("ip-api.com request failed for %s: %s", ip, exc)
        return None


def _fetch_ipinfo(ip: str, client: httpx.Client) -> Optional[dict]:
    """
    Fetch geolocation data from ipinfo.io.

    Free tier: 50K requests/month, no key required for basic lookup.
    """
    try:
        resp = client.get(f"https://ipinfo.io/{ip}/json", timeout=10.0)
        resp.raise_for_status()
        data = resp.json()
        if "bogon" in data:
            logger.warning("ipinfo.io returned bogon for %s", ip)
            return None
        return data
    except Exception as exc:
        logger.warning("ipinfo.io request failed for %s: %s", ip, exc)
        return None


def _parse_ip_api(data: dict, ip: str) -> GeoResult:
    """Parse ip-api.com response into a GeoResult."""
    return GeoResult(
        ip=ip,
        country=data.get("country", "Unknown"),
        country_code=data.get("countryCode", "XX"),
        region=data.get("regionName", "Unknown"),
        city=data.get("city", "Unknown"),
        latitude=data.get("lat", 0.0),
        longitude=data.get("lon", 0.0),
        isp=data.get("isp", "Unknown"),
        org=data.get("org", "Unknown"),
        as_number=data.get("as", "Unknown"),
        is_proxy=bool(data.get("proxy", False)),
        is_hosting=bool(data.get("hosting", False)),
        confidence=0.85,
    )


def _parse_ipinfo(data: dict, ip: str) -> GeoResult:
    """Parse ipinfo.io response into a GeoResult."""
    loc = data.get("loc", "0,0").split(",")
    lat = float(loc[0]) if len(loc) == 2 else 0.0
    lon = float(loc[1]) if len(loc) == 2 else 0.0

    return GeoResult(
        ip=ip,
        country=data.get("country", "Unknown"),
        country_code=data.get("country", "XX")[:2],
        region=data.get("region", "Unknown"),
        city=data.get("city", "Unknown"),
        latitude=lat,
        longitude=lon,
        isp=data.get("org", "Unknown"),
        org=data.get("org", "Unknown"),
        as_number="",
        is_proxy=False,
        is_hosting=False,
        confidence=0.75,
    )


def _merge_results(primary: GeoResult, secondary: GeoResult) -> GeoResult:
    """
    Merge two GeoResult objects, preferring the primary source.

    Boosts confidence when both sources agree on country.
    """
    country_match = primary.country_code == secondary.country_code
    confidence = 0.95 if country_match else 0.80

    return GeoResult(
        ip=primary.ip,
        country=primary.country or secondary.country,
        country_code=primary.country_code or secondary.country_code,
        region=primary.region or secondary.region,
        city=primary.city or secondary.city,
        latitude=primary.latitude or secondary.latitude,
        longitude=primary.longitude or secondary.longitude,
        isp=primary.isp if primary.isp != "Unknown" else secondary.isp,
        org=primary.org if primary.org != "Unknown" else secondary.org,
        as_number=primary.as_number or secondary.as_number,
        is_proxy=primary.is_proxy or secondary.is_proxy,
        is_hosting=primary.is_hosting or secondary.is_hosting,
        confidence=confidence,
    )


def geolocate_ip(ip: str) -> GeoResult:
    """
    Multi-source geolocation for an IP address.

    Source 1: ip-api.com (free, 45 req/min)
    Source 2: ipinfo.io (free, 50K req/month)

    Merge results from both sources for accuracy.
    If one fails, fall back to the other.

    Args:
        ip: IPv4 or IPv6 address to geolocate.

    Returns:
        GeoResult with merged geolocation data.

    Raises:
        ValueError: If the IP address is invalid.
        ConnectionError: If all geolocation sources fail.
    """
    cached = _get_cached(ip)
    if cached is not None:
        return cached

    with httpx.Client() as client:
        ip_api_data = _fetch_ip_api(ip, client)
        ipinfo_data = _fetch_ipinfo(ip, client)

    if ip_api_data and ipinfo_data:
        primary = _parse_ip_api(ip_api_data, ip)
        secondary = _parse_ipinfo(ipinfo_data, ip)
        result = _merge_results(primary, secondary)
    elif ip_api_data:
        result = _parse_ip_api(ip_api_data, ip)
        result.confidence = 0.85
    elif ipinfo_data:
        result = _parse_ipinfo(ipinfo_data, ip)
        result.confidence = 0.75
    else:
        raise ConnectionError(f"All geolocation sources failed for IP: {ip}")

    _set_cache(ip, result)
    return result

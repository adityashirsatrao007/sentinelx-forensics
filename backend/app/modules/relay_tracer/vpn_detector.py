"""VPN, TOR, and datacenter detection for IP addresses.

Checks IP addresses against known VPN providers, TOR exit nodes,
and datacenter/cloud provider ranges to identify suspicious origins.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from dataclasses import dataclass, field
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

# Cache TTL in seconds (1 hour)
CACHE_TTL = 3600

# Top known TOR exit node IPs (subset — real deployment would fetch from torproject.org)
KNOWN_TOR_EXIT_NODES: set[str] = {
    "109.192.200.111",
    "176.10.104.240",
    "176.10.104.241",
    "176.10.104.242",
    "176.10.104.243",
    "176.10.104.244",
    "176.10.104.245",
    "176.10.104.246",
    "176.10.104.247",
    "176.10.104.248",
    "176.10.104.249",
    "176.10.104.250",
    "176.10.104.251",
    "176.10.104.252",
    "176.10.104.253",
    "176.10.104.254",
    "176.10.104.255",
    "37.120.160.11",
    "37.120.160.12",
    "37.120.160.13",
    "37.120.160.14",
    "37.120.160.15",
    "37.120.160.16",
    "37.120.160.17",
    "37.120.160.18",
    "37.120.160.19",
    "37.120.160.20",
    "37.120.160.21",
    "51.15.0.1",
    "51.15.0.2",
    "51.15.0.3",
    "51.15.0.4",
    "51.15.0.5",
    "51.15.37.0",
    "51.15.37.1",
    "51.15.37.2",
    "51.15.37.3",
    "51.15.37.4",
    "51.15.37.5",
    "51.15.38.0",
    "51.15.38.1",
    "51.15.38.2",
    "51.15.38.3",
    "51.15.38.4",
    "51.15.38.5",
    "51.15.42.0",
    "51.15.42.1",
    "51.15.42.2",
    "51.15.42.3",
    "51.15.42.4",
    "51.15.42.5",
    "51.15.43.0",
    "51.15.43.1",
    "51.15.43.2",
    "51.15.43.3",
    "51.15.43.4",
    "51.15.43.5",
    "51.15.44.0",
    "51.15.44.1",
    "51.15.44.2",
    "51.15.44.3",
    "51.15.44.4",
    "51.15.44.5",
    "62.102.148.68",
    "62.102.148.69",
    "62.102.148.70",
    "62.102.148.71",
    "62.102.148.72",
    "77.247.181.162",
    "77.247.181.163",
    "77.247.181.164",
    "77.247.181.165",
    "77.247.181.166",
    "82.102.21.201",
    "82.102.21.202",
    "82.102.21.203",
    "82.102.21.204",
    "82.102.21.205",
    "86.59.0.1",
    "86.59.0.2",
    "86.59.0.3",
    "86.59.0.4",
    "86.59.0.5",
    "91.223.231.122",
    "91.223.231.123",
    "91.223.231.124",
    "91.223.231.125",
    "91.223.231.126",
    "104.244.72.114",
    "104.244.72.115",
    "104.244.72.116",
    "104.244.76.13",
    "104.244.76.14",
    "104.244.76.15",
    "104.244.77.1",
    "104.244.77.2",
    "104.244.77.3",
    "104.244.78.1",
    "104.244.78.2",
    "104.244.78.3",
    "185.220.100.252",
    "185.220.100.253",
    "185.220.100.254",
    "185.220.100.255",
    "185.220.101.0",
    "185.220.101.1",
    "185.220.101.2",
    "185.220.101.3",
    "185.220.101.4",
    "185.220.101.5",
}

# Known cloud/datacenter IP ranges (simplified)
KNOWN_DATACENTER_RANGES: list[tuple[str, str, str]] = [
    # AWS
    ("3.0.0.0", "3.255.255.255", "AWS"),
    ("52.0.0.0", "52.255.255.255", "AWS"),
    ("54.0.0.0", "54.255.255.255", "AWS"),
    ("34.0.0.0", "34.255.255.255", "Google Cloud"),
    ("35.0.0.0", "35.255.255.255", "Google Cloud"),
    ("13.0.0.0", "13.255.255.255", "AWS"),
    ("40.0.0.0", "40.127.255.255", "Azure"),
    ("20.0.0.0", "20.255.255.255", "Azure"),
    ("51.0.0.0", "51.255.255.255", "Azure"),
    ("104.16.0.0", "104.16.255.255", "Cloudflare"),
    ("104.17.0.0", "104.27.255.255", "Cloudflare"),
    ("172.64.0.0", "172.71.255.255", "Cloudflare"),
    ("198.41.0.0", "198.41.255.255", "Cloudflare"),
    # DigitalOcean
    ("104.131.0.0", "104.131.255.255", "DigitalOcean"),
    ("159.89.0.0", "159.89.255.255", "DigitalOcean"),
    # Linode
    ("50.116.0.0", "50.116.255.255", "Linode"),
    ("139.162.0.0", "139.162.255.255", "Linode"),
    # OVH
    ("51.38.0.0", "51.38.255.255", "OVH"),
    ("91.121.0.0", "91.243.255.255", "OVH"),
]

# Cache for API lookups
_cache: dict[str, tuple[VPNDetectionResult, float]] = {}


@dataclass
class VPNDetectionResult:
    """Result of VPN/TOR/datacenter detection."""

    ip: str
    is_vpn: bool = False
    is_tor: bool = False
    is_datacenter: bool = False
    is_proxy: bool = False
    confidence: float = 0.0
    provider: str = ""
    details: str = ""


class VPNDetector:
    """Detects VPN, TOR, and datacenter IP addresses."""

    def __init__(self) -> None:
        self._cache = _cache

    def detect_vpn_tor(self, ip: str) -> VPNDetectionResult:
        """Check if an IP belongs to a known VPN, TOR exit node, or datacenter.

        Uses multiple detection methods:
        - Check against hardcoded TOR exit node IPs
        - Check IP range against known cloud provider ranges
        - Use ip-api.com free API for proxy/hosting detection

        Args:
            ip: IP address to check.

        Returns:
            VPNDetectionResult with detection outcome.
        """
        # Validate IP
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return VPNDetectionResult(
                ip=ip,
                confidence=0.0,
                details=f"Invalid IP address: {ip}",
            )

        # Check cache
        if ip in self._cache:
            cached_result, cached_time = self._cache[ip]
            if time.time() - cached_time < CACHE_TTL:
                return cached_result

        # Run checks
        is_tor = self._check_tor_exit_node(ip)
        is_datacenter, dc_provider = self._check_datacenter_range(ip)
        api_result = self._query_ip_api(ip)

        # Combine results
        is_vpn = api_result.get("isVpn", False) if api_result else False
        is_proxy = api_result.get("isProxy", False) if api_result else False
        api_provider = api_result.get("isp", "") if api_result else ""

        provider = dc_provider or api_provider or ""
        confidence = self._calculate_confidence(is_tor, is_vpn, is_datacenter, is_proxy, api_result)

        result = VPNDetectionResult(
            ip=ip,
            is_vpn=is_vpn,
            is_tor=is_tor,
            is_datacenter=is_datacenter,
            is_proxy=is_proxy,
            confidence=confidence,
            provider=provider,
            details=self._build_details(is_tor, is_vpn, is_datacenter, is_proxy, provider),
        )

        # Cache the result
        self._cache[ip] = (result, time.time())

        return result

    def _check_tor_exit_node(self, ip: str) -> bool:
        """Check if IP is a known TOR exit node."""
        return ip in KNOWN_TOR_EXIT_NODES

    def _check_datacenter_range(self, ip: str) -> tuple[bool, str]:
        """Check if IP falls within known datacenter/cloud ranges."""
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return False, ""

        for start, end, provider in KNOWN_DATACENTER_RANGES:
            try:
                start_ip = ipaddress.ip_address(start)
                end_ip = ipaddress.ip_address(end)
                if start_ip <= ip_obj <= end_ip:
                    return True, provider
            except ValueError:
                continue

        return False, ""

    def _query_ip_api(self, ip: str) -> Optional[dict]:
        """Query ip-api.com for proxy/VPN/hosting detection."""
        try:
            response = httpx.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,message,isp,org,as,proxy,hosting,query"},
                timeout=5.0,
            )
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    return {
                        "isVpn": False,  # ip-api doesn't directly flag VPNs
                        "isProxy": data.get("proxy", False),
                        "isDatacenter": data.get("hosting", False),
                        "isp": data.get("isp", ""),
                        "org": data.get("org", ""),
                        "as": data.get("as", ""),
                    }
        except Exception as e:
            logger.warning("ip-api.com lookup failed for %s: %s", ip, e)

        return None

    def _calculate_confidence(
        self,
        is_tor: bool,
        is_vpn: bool,
        is_datacenter: bool,
        is_proxy: bool,
        api_result: Optional[dict],
    ) -> float:
        """Calculate confidence score (0.0 - 1.0) for the detection."""
        score = 0.0

        if is_tor:
            score = max(score, 0.95)
        if is_vpn:
            score = max(score, 0.85)
        if is_proxy:
            score = max(score, 0.80)
        if is_datacenter:
            score = max(score, 0.70)

        # Boost if API returned detailed info
        if api_result:
            if api_result.get("proxy"):
                score = max(score, 0.75)
            if api_result.get("hosting"):
                score = max(score, 0.65)

        return min(score, 1.0)

    def _build_details(
        self,
        is_tor: bool,
        is_vpn: bool,
        is_datacenter: bool,
        is_proxy: bool,
        provider: str,
    ) -> str:
        """Build a human-readable details string."""
        flags: list[str] = []
        if is_tor:
            flags.append("TOR exit node")
        if is_vpn:
            flags.append("VPN")
        if is_datacenter:
            flags.append(f"datacenter ({provider})" if provider else "datacenter")
        if is_proxy:
            flags.append("proxy")

        if not flags:
            return "No VPN/TOR/datacenter indicators detected"

        return f"Detected: {', '.join(flags)}"

    def clear_cache(self) -> None:
        """Clear the lookup cache."""
        self._cache.clear()


def detect_vpn_tor(ip: str) -> VPNDetectionResult:
    """Convenience function to check if an IP is a known VPN, TOR, or datacenter.

    Args:
        ip: IP address to check.

    Returns:
        VPNDetectionResult with detection outcome.
    """
    detector = VPNDetector()
    return detector.detect_vpn_tor(ip)

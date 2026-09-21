"""Email relay path tracer.

Parses Received headers to reconstruct the email's journey through
mail servers, detecting anomalies and identifying the originating server.
"""

from __future__ import annotations

import email.utils
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

# Regex patterns for parsing Received headers
IPV4_PATTERN = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
IPV6_PATTERN = re.compile(
    r"\b([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){7}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,7}:|"
    r"(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|"
    r"[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|"
    r":(?::[0-9a-fA-F]{1,4}){1,7}|"
    r"::)\b"
)
FROM_PATTERN = re.compile(r"from\s+([^\s;(]+(?:\s*\([^\)]*\))?)", re.IGNORECASE)
BY_PATTERN = re.compile(r"\bby\s+([^\s;(]+)", re.IGNORECASE)
WITH_PATTERN = re.compile(r"\bwith\s+(\S+)", re.IGNORECASE)
ID_PATTERN = re.compile(r"\bid\s+(\S+)", re.IGNORECASE)
DATE_PATTERN = re.compile(
    r";\s*(\w{3},?\s+\d{1,2}\s+\w{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4}|\w{3},?\s+\d{1,2}\s+\w{3}\s+\d{2}:\d{2}:\d{2}\s+\w+)",
    re.IGNORECASE,
)

# Known VPN/datacenter IP ranges (simplified)
KNOWN_CLOUD_RANGES = [
    ("52.0.0.0", "52.255.255.255", "AWS"),
    ("34.0.0.0", "34.255.255.255", "Google Cloud"),
    ("13.0.0.0", "13.255.255.255", "AWS"),
    ("40.0.0.0", "40.127.255.255", "Azure"),
    ("104.0.0.0", "104.255.255.255", "Cloudflare"),
    ("20.0.0.0", "20.255.255.255", "Azure"),
    ("54.0.0.0", "54.255.255.255", "AWS"),
    ("35.0.0.0", "35.255.255.255", "Google Cloud"),
]


@dataclass
class RelayHop:
    """Represents a single hop in the email relay path."""

    hop_number: int
    from_host: str
    from_ip: str
    by_host: str
    timestamp: str
    protocol: str
    esmtp_id: str
    is_origin: bool = False


@dataclass
class RelayPath:
    """Complete relay path of an email."""

    hops: list[RelayHop]
    total_hops: int
    origin_ip: str
    origin_host: str
    has_vpn: bool
    has_tor: bool
    anomalies: list[str] = field(default_factory=list)


class RelayTracer:
    """Traces the relay path of an email through Received headers."""

    def trace_relay_path(self, received_headers: list[str]) -> RelayPath:
        """Parse Received headers and reconstruct email's journey.

        1. Parse each Received header to extract: from, by, with, id, date
        2. Extract IP addresses using regex (both IPv4 and IPv6)
        3. Reverse order (Received headers are newest-first, we need chronological)
        4. Identify the originating server (first hop)
        5. Check for VPN/TOR indicators
        6. Detect anomalies (timestamp gaps, missing data)

        Args:
            received_headers: List of Received header values (newest first).

        Returns:
            RelayPath with complete relay trace.
        """
        hops: list[RelayHop] = []
        anomalies: list[str] = []

        # Parse each Received header (they are newest-first)
        for idx, header in enumerate(received_headers):
            hop = self._parse_received_header(header, idx)
            if hop:
                hops.append(hop)

        # Reverse to get chronological order (origin first)
        hops.reverse()

        # Assign hop numbers in chronological order
        for i, hop in enumerate(hops, start=1):
            hop.hop_number = i

        # Mark origin
        if hops:
            hops[0].is_origin = True

        # Extract origin info
        origin_ip = hops[0].from_ip if hops else ""
        origin_host = hops[0].from_host if hops else ""

        # Detect anomalies
        anomalies.extend(self._detect_timestamp_anomalies(hops))
        anomalies.extend(self._detect_missing_data(hops))

        # Check for VPN/TOR
        has_vpn = self._check_vpn_indicators(hops)
        has_tor = self._check_tor_indicators(hops)

        return RelayPath(
            hops=hops,
            total_hops=len(hops),
            origin_ip=origin_ip,
            origin_host=origin_host,
            has_vpn=has_vpn,
            has_tor=has_tor,
            anomalies=anomalies,
        )

    def _parse_received_header(self, header: str, index: int) -> Optional[RelayHop]:
        """Parse a single Received header into a RelayHop."""
        if not header or not header.strip():
            return None

        header = header.strip()

        # Extract components
        from_match = FROM_PATTERN.search(header)
        by_match = BY_PATTERN.search(header)
        with_match = WITH_PATTERN.search(header)
        id_match = ID_PATTERN.search(header)
        date_match = DATE_PATTERN.search(header)

        raw_from = from_match.group(1).strip() if from_match else ""
        from_host = raw_from
        by_host = by_match.group(1).strip() if by_match else ""
        protocol = with_match.group(1).strip() if with_match else ""
        esmtp_id = id_match.group(1).strip() if id_match else ""
        timestamp = date_match.group(1).strip() if date_match else ""

        # Extract IP from raw from clause (includes parenthetical) before cleaning
        from_ip = self._extract_ip_from_host(raw_from) if raw_from else ""

        # Try to get IP from by_host if from_host doesn't have one
        if not from_ip and by_host:
            from_ip = self._extract_ip_from_host(by_host)

        # Clean from_host — remove parenthetical comments
        from_host = re.sub(r"\s*\([^)]*\)", "", from_host).strip()

        return RelayHop(
            hop_number=0,  # Will be assigned later
            from_host=from_host,
            from_ip=from_ip,
            by_host=by_host,
            timestamp=timestamp,
            protocol=protocol,
            esmtp_id=esmtp_id,
            is_origin=False,
        )

    def _extract_ip_from_host(self, host: str) -> str:
        """Extract an IP address from a host string.

        Host strings may contain IP in brackets, e.g., "mail.example.com [1.2.3.4]"
        or just an IP address.
        """
        if not host:
            return ""

        # Check for IP in brackets: hostname [1.2.3.4]
        bracket_match = re.search(r"\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]", host)
        if bracket_match:
            return bracket_match.group(1)

        # Check for IPv6 in brackets
        ipv6_bracket = re.search(r"\[([0-9a-fA-F:]+)\]", host)
        if ipv6_bracket:
            return ipv6_bracket.group(1)

        # Check if the host itself is an IPv4 address
        ipv4_match = IPV4_PATTERN.match(host)
        if ipv4_match:
            return ipv4_match.group(1)

        # Check if host is an IPv6 address
        ipv6_match = IPV6_PATTERN.match(host)
        if ipv6_match:
            return ipv6_match.group(1)

        return ""

    def _detect_timestamp_anomalies(self, hops: list[RelayHop]) -> list[str]:
        """Detect timestamp anomalies in the relay path."""
        anomalies: list[str] = []
        timestamps: list[tuple[int, datetime]] = []

        for hop in hops:
            if hop.timestamp:
                try:
                    dt = email.utils.parsedate_to_datetime(hop.timestamp)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    timestamps.append((hop.hop_number, dt))
                except (TypeError, ValueError):
                    try:
                        dt = datetime.fromisoformat(hop.timestamp)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        timestamps.append((hop.hop_number, dt))
                    except (TypeError, ValueError):
                        anomalies.append(
                            f"Hop {hop.hop_number}: Could not parse timestamp '{hop.timestamp}'"
                        )

        # Check for time going backwards
        for i in range(1, len(timestamps)):
            prev_hop, prev_dt = timestamps[i - 1]
            curr_hop, curr_dt = timestamps[i]
            if curr_dt < prev_dt:
                anomalies.append(
                    f"Hops {prev_hop}->{curr_hop}: Timestamp goes backward "
                    f"({prev_dt.isoformat()} -> {curr_dt.isoformat()})"
                )

        # Check for large gaps (> 1 hour between hops)
        for i in range(1, len(timestamps)):
            prev_hop, prev_dt = timestamps[i - 1]
            curr_hop, curr_dt = timestamps[i]
            gap = abs((curr_dt - prev_dt).total_seconds())
            if gap > 3600:
                anomalies.append(
                    f"Hops {prev_hop}->{curr_hop}: Large time gap ({gap:.0f}s / {gap/3600:.1f}h)"
                )

        return anomalies

    def _detect_missing_data(self, hops: list[RelayHop]) -> list[str]:
        """Detect missing data in relay hops."""
        anomalies: list[str] = []

        for hop in hops:
            missing: list[str] = []
            if not hop.from_host:
                missing.append("from_host")
            if not hop.by_host:
                missing.append("by_host")
            if not hop.timestamp:
                missing.append("timestamp")
            if not hop.from_ip:
                missing.append("from_ip")

            if missing:
                anomalies.append(
                    f"Hop {hop.hop_number}: Missing data: {', '.join(missing)}"
                )

        return anomalies

    def _check_vpn_indicators(self, hops: list[RelayHop]) -> bool:
        """Check for VPN indicators in relay path."""
        vpn_keywords = ["vpn", "tunnel", "proxy", "anonymizer"]
        for hop in hops:
            host_lower = hop.from_host.lower()
            if any(kw in host_lower for kw in vpn_keywords):
                return True
            by_lower = hop.by_host.lower()
            if any(kw in by_lower for kw in vpn_keywords):
                return True
        return False

    def _check_tor_indicators(self, hops: list[RelayHop]) -> bool:
        """Check for TOR indicators in relay path."""
        tor_keywords = ["tor", "onion", "exit"]
        for hop in hops:
            host_lower = hop.from_host.lower()
            if any(kw in host_lower for kw in tor_keywords):
                return True
            by_lower = hop.by_host.lower()
            if any(kw in by_lower for kw in tor_keywords):
                return True
        return False


def trace_relay_path(received_headers: list[str]) -> RelayPath:
    """Convenience function to trace the relay path of an email.

    Args:
        received_headers: List of Received header values (newest first).

    Returns:
        RelayPath with complete relay trace.
    """
    tracer = RelayTracer()
    return tracer.trace_relay_path(received_headers)

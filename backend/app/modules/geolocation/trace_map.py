"""Build trace map data combining relay hops with geolocation results."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

from .geo_service import GeoResult


@dataclass
class HopData:
    """Geolocation data for a single network hop."""

    hop_index: int
    ip: str
    country: str
    country_code: str
    city: str
    latitude: float
    longitude: float
    isp: str
    org: str
    latency_ms: float


@dataclass
class TraceMapData:
    """Visual trace map data for frontend rendering."""

    hops: list[dict]
    origin: dict
    destination: dict
    total_distance_km: float
    country_path: list[str]


def _haversine_distance(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """
    Calculate the great-circle distance between two points on Earth using the Haversine formula.

    Args:
        lat1: Latitude of point 1 in degrees.
        lon1: Longitude of point 1 in degrees.
        lat2: Latitude of point 2 in degrees.
        lon2: Longitude of point 2 in degrees.

    Returns:
        Distance in kilometers.
    """
    R = 6371.0
    lat1_rad = math.radians(lat1)
    lat2_rad = math.radians(lat2)
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)

    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(dlon / 2) ** 2
    )
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return R * c


def _hop_to_dict(hop: HopData, distance_to_next: float) -> dict:
    """Convert a HopData to a dictionary for JSON serialization."""
    return {
        "hop_index": hop.hop_index,
        "ip": hop.ip,
        "country": hop.country,
        "country_code": hop.country_code,
        "city": hop.city,
        "latitude": hop.latitude,
        "longitude": hop.longitude,
        "isp": hop.isp,
        "org": hop.org,
        "latency_ms": hop.latency_ms,
        "distance_km": round(distance_to_next, 2),
    }


def build_trace_map(
    relay_path: list[dict], geo_results: dict[str, GeoResult]
) -> TraceMapData:
    """
    Combine relay path hops with geolocation data to build a trace map.

    Takes a list of relay hops (each with an IP and optional latency)
    and a mapping of IP -> GeoResult to produce a visual trace map.

    Args:
        relay_path: List of dicts with keys 'ip' and optionally 'latency_ms'.
        geo_results: Mapping of IP address to GeoResult from geolocation lookup.

    Returns:
        TraceMapData with hops, origin, destination, total distance, and country path.
    """
    hops: list[dict] = []
    country_set: list[str] = []
    valid_points: list[tuple[float, float]] = []

    for i, hop in enumerate(relay_path):
        ip = hop.get("ip", "0.0.0.0")
        latency = hop.get("latency_ms", 0.0)
        geo = geo_results.get(ip)

        if geo:
            hop_data = HopData(
                hop_index=i,
                ip=ip,
                country=geo.country,
                country_code=geo.country_code,
                city=geo.city,
                latitude=geo.latitude,
                longitude=geo.longitude,
                isp=geo.isp,
                org=geo.org,
                latency_ms=latency,
            )
            valid_points.append((geo.latitude, geo.longitude))
            if geo.country not in country_set:
                country_set.append(geo.country)
        else:
            hop_data = HopData(
                hop_index=i,
                ip=ip,
                country="Unknown",
                country_code="XX",
                city="Unknown",
                latitude=0.0,
                longitude=0.0,
                isp="Unknown",
                org="Unknown",
                latency_ms=latency,
            )

        hops.append(hop_data)

    total_distance = 0.0
    for i in range(len(valid_points) - 1):
        total_distance += _haversine_distance(
            valid_points[i][0],
            valid_points[i][1],
            valid_points[i + 1][0],
            valid_points[i + 1][1],
        )

    hop_dicts: list[dict] = []
    for i, hop in enumerate(hops):
        dist_to_next = 0.0
        if i < len(hops) - 1 and hop.latitude != 0.0 and hops[i + 1].latitude != 0.0:
            dist_to_next = _haversine_distance(
                hop.latitude,
                hop.longitude,
                hops[i + 1].latitude,
                hops[i + 1].longitude,
            )
        hop_dicts.append(_hop_to_dict(hop, dist_to_next))

    origin = {}
    destination = {}

    if hops:
        first = hops[0]
        last = hops[-1]
        origin = {
            "lat": first.latitude,
            "lng": first.longitude,
            "city": first.city,
            "country": first.country,
            "country_code": first.country_code,
        }
        destination = {
            "lat": last.latitude,
            "lng": last.longitude,
            "city": last.city,
            "country": last.country,
            "country_code": last.country_code,
        }

    return TraceMapData(
        hops=hop_dicts,
        origin=origin,
        destination=destination,
        total_distance_km=round(total_distance, 2),
        country_path=country_set,
    )

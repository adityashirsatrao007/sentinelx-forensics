"""URL analysis for phishing and threat indicators."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from urllib.parse import urlparse

import dns.resolver

from .whois_lookup import WhoisResult, lookup_whois

logger = logging.getLogger(__name__)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly",
    "ow.ly", "rb.gy", "cutt.ly", "shorturl.at", "lnkd.in", "tiny.cc",
    "adf.ly", "bl.ink", "brandmeir.com",
}


@dataclass
class URLAnalysis:
    """URL analysis result for phishing detection."""

    url: str
    domain: str
    ip_address: str
    is_ip_url: bool
    domain_age_days: int
    is_shortened: bool
    has_https: bool
    path_depth: int
    query_params: int
    risk_score: float
    indicators: list[str]

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "url": self.url,
            "domain": self.domain,
            "ip_address": self.ip_address,
            "is_ip_url": self.is_ip_url,
            "domain_age_days": self.domain_age_days,
            "is_shortened": self.is_shortened,
            "has_https": self.has_https,
            "path_depth": self.path_depth,
            "query_params": self.query_params,
            "risk_score": self.risk_score,
            "indicators": self.indicators,
        }


def _is_ip_address(s: str) -> bool:
    """
    Check if a string is a valid IPv4 or IPv6 address.

    Args:
        s: The string to check.

    Returns:
        True if the string is a valid IP address.
    """
    ipv4_pattern = re.compile(
        r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
    )
    if ipv4_pattern.match(s):
        return True

    ipv6_pattern = re.compile(r"^[0-9a-fA-F:]+$")
    if ":" in s and ipv6_pattern.match(s):
        return True

    return False


def _resolve_domain_to_ip(domain: str) -> str:
    """
    Resolve a domain to its first A record IP address.

    Args:
        domain: The domain to resolve.

    Returns:
        IP address string, or empty string if resolution fails.
    """
    try:
        answers = dns.resolver.resolve(domain, "A")
        for rdata in answers:
            return str(rdata)
    except Exception as exc:
        logger.warning("Failed to resolve %s: %s", domain, exc)
    return ""


def _count_path_depth(path: str) -> int:
    """
    Count the depth of a URL path.

    Args:
        path: The URL path component.

    Returns:
        Number of path segments (0 for root).
    """
    path = path.strip("/")
    if not path:
        return 0
    return len(path.split("/"))


def _count_query_params(query: str) -> int:
    """
    Count the number of query parameters in a URL query string.

    Args:
        query: The URL query component.

    Returns:
        Number of key-value pairs.
    """
    if not query:
        return 0
    return len(query.split("&"))


def _calculate_url_risk_score(
    is_ip_url: bool,
    domain_age_days: int,
    is_shortened: bool,
    has_https: bool,
    path_depth: int,
    query_params: int,
    indicators: list[str],
) -> float:
    """
    Calculate a URL risk score from 0 (safe) to 100 (malicious).

    Scoring:
    - URL uses IP instead of domain: +30
    - Domain age < 30 days: +25
    - Domain age < 90 days: +10
    - URL shortener: +15
    - No HTTPS: +10
    - Deep path (>4 segments): +5
    - Excessive query params (>5): +5

    Args:
        is_ip_url: Whether URL uses an IP address.
        domain_age_days: Age of domain in days.
        is_shortened: Whether URL is a shortener.
        has_https: Whether URL uses HTTPS.
        path_depth: Number of path segments.
        query_params: Number of query parameters.
        indicators: Mutable list to append indicators to.

    Returns:
        Risk score clamped to [0, 100].
    """
    score = 0.0

    if is_ip_url:
        score += 30
        indicators.append("URL uses IP address instead of domain name")

    if 0 < domain_age_days < 30:
        score += 25
        indicators.append(f"Very new domain ({domain_age_days} days old)")
    elif 0 < domain_age_days < 90:
        score += 10
        indicators.append(f"Recently registered domain ({domain_age_days} days old)")

    if is_shortened:
        score += 15
        indicators.append("URL uses a known URL shortener service")

    if not has_https:
        score += 10
        indicators.append("No HTTPS encryption")

    if path_depth > 4:
        score += 5
        indicators.append(f"Deep URL path ({path_depth} segments)")

    if query_params > 5:
        score += 5
        indicators.append(f"Excessive query parameters ({query_params})")

    return min(100.0, max(0.0, score))


def analyze_url(url: str) -> URLAnalysis:
    """
    Analyze a URL for phishing indicators.

    Checks include: IP-based URLs, domain age, URL shortener detection,
    HTTPS usage, path depth, query parameter count, and composite risk scoring.

    Args:
        url: The full URL to analyze (e.g., 'https://example.com/path?q=1').

    Returns:
        URLAnalysis with all analysis results and risk score.
    """
    url = url.strip()
    indicators: list[str] = []

    parsed = urlparse(url if "://" in url else f"http://{url}")
    domain = parsed.hostname or ""
    domain = domain.lower()

    ip_address = ""
    is_ip_url = _is_ip_address(domain)

    if is_ip_url:
        ip_address = domain
    else:
        ip_address = _resolve_domain_to_ip(domain)

    domain_age_days = 0
    if not is_ip_url and domain:
        try:
            whois_result = lookup_whois(domain)
            domain_age_days = whois_result.domain_age_days
        except Exception as exc:
            logger.warning("WHOIS lookup failed for %s: %s", domain, exc)

    is_shortened = domain in SHORTENER_DOMAINS
    has_https = parsed.scheme == "https"
    path_depth = _count_path_depth(parsed.path)
    query_params = _count_query_params(parsed.query)

    risk_score = _calculate_url_risk_score(
        is_ip_url,
        domain_age_days,
        is_shortened,
        has_https,
        path_depth,
        query_params,
        indicators,
    )

    return URLAnalysis(
        url=url,
        domain=domain,
        ip_address=ip_address,
        is_ip_url=is_ip_url,
        domain_age_days=domain_age_days,
        is_shortened=is_shortened,
        has_https=has_https,
        path_depth=path_depth,
        query_params=query_params,
        risk_score=risk_score,
        indicators=indicators,
    )

"""URL extraction and analysis module for SentinelX email forensics."""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse, parse_qs, unquote


# Regex for bare URLs in plain text (not already inside an HTML tag context)
_URL_PATTERN = re.compile(
    r"(?:(?:https?|ftp)://)"
    r"(?:[^\s<>\"'`]+)",
    re.IGNORECASE,
)

_SHORTENER_DOMAINS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly",
    "ow.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
    "t.ly", "v.gd", "cli.gs", "qr.ae", "adf.ly", "bc.vc",
    "bl.ink", "lnkd.in", "youtu.be", "amzn.to", "a.co",
})


def extract_urls(text: str) -> list[str]:
    """Extract all URLs from arbitrary text using regex.

    Args:
        text: Plain or mixed text that may contain URLs.

    Returns:
        De-duplicated list of raw URL strings found in *text*, preserving
        the original order of first occurrence.
    """
    if not text:
        return []

    matches = _URL_PATTERN.findall(text)
    seen: set[str] = set()
    result: list[str] = []
    for url in matches:
        cleaned = url.rstrip(".,;:!?)\"'")
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def extract_urls_from_html(html: str) -> list[str]:
    """Extract URLs from href attributes in an HTML string.

    Also extracts URLs from inline ``src`` attributes (images) and
    ``action`` attributes (forms) as a secondary pass.

    Args:
        html: Raw HTML content.

    Returns:
        De-duplicated list of URL strings found in the HTML.
    """
    if not html:
        return []

    seen: set[str] = set()
    result: list[str] = []

    for attr in ("href", "src", "action"):
        pattern = re.compile(
            rf'{attr}\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))',
            re.IGNORECASE,
        )
        for match in pattern.finditer(html):
            url = match.group(1) or match.group(2) or match.group(3)
            url = unquote(url).strip()
            if url and url not in seen and not url.startswith("#") and not url.startswith("mailto:"):
                seen.add(url)
                result.append(url)

    plain_text_urls = extract_urls(html)
    for url in plain_text_urls:
        if url not in seen:
            seen.add(url)
            result.append(url)

    return result


def _has_ip_address(hostname: str) -> bool:
    """Return True if *hostname* looks like a raw IP address (v4 or v6)."""
    ipv4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    if ipv4.match(hostname):
        return all(0 <= int(octet) <= 255 for octet in hostname.split("."))
    if ":" in hostname:
        return True  # heuristic for IPv6
    return False


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )


def analyze_url(url: str) -> dict:
    """Parse and analyse a single URL, returning forensic metadata.

    Args:
        url: A single URL string.

    Returns:
        Dictionary with keys: ``domain``, ``path``, ``query_params``,
        ``has_ip_address``, ``is_shortened``, ``length``, ``entropy``.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    domain = hostname.lower().lstrip("www.")
    path = unquote(parsed.path)
    query_params = parse_qs(parsed.query)
    flat_params: dict[str, str] = {
        k: v[0] if len(v) == 1 else ", ".join(v)
        for k, v in query_params.items()
    }

    return {
        "domain": domain,
        "path": path,
        "query_params": flat_params,
        "has_ip_address": _has_ip_address(hostname),
        "is_shortened": domain in _SHORTENER_DOMAINS,
        "length": len(url),
        "entropy": round(_shannon_entropy(url), 4),
    }

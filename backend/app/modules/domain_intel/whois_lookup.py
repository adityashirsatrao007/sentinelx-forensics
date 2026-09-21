"""WHOIS lookup service for domain intelligence."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import whois as python_whois

logger = logging.getLogger(__name__)


@dataclass
class WhoisResult:
    """WHOIS lookup result for a domain."""

    domain: str
    registrar: str
    creation_date: str
    expiration_date: str
    name_servers: list[str]
    registrant_org: str
    registrant_country: str
    is_privacy_protected: bool
    domain_age_days: int

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "domain": self.domain,
            "registrar": self.registrar,
            "creation_date": self.creation_date,
            "expiration_date": self.expiration_date,
            "name_servers": self.name_servers,
            "registrant_org": self.registrant_org,
            "registrant_country": self.registrant_country,
            "is_privacy_protected": self.is_privacy_protected,
            "domain_age_days": self.domain_age_days,
        }


PRIVACY_KEYWORDS = [
    "privacy",
    "protected",
    "redacted",
    "whoisguard",
    "domains by proxy",
    "contactprivacy",
    "privacyprotect",
    "withheld",
    "data protected",
    "not disclosed",
    "identity protect",
    "perfect privacy",
]


def _format_date(date_val) -> str:
    """Format a datetime or date object to ISO 8601 string."""
    if date_val is None:
        return "Unknown"
    if isinstance(date_val, list):
        date_val = date_val[0] if date_val else None
    if date_val is None:
        return "Unknown"
    if isinstance(date_val, datetime):
        return date_val.isoformat()
    if hasattr(date_val, "isoformat"):
        return date_val.isoformat()
    return str(date_val)


def _calculate_age_days(creation_date) -> int:
    """
    Calculate the age of a domain in days from its creation date.

    Args:
        creation_date: A datetime object or date string.

    Returns:
        Number of days since domain creation, or 0 if unknown.
    """
    if creation_date is None:
        return 0

    if isinstance(creation_date, list):
        creation_date = creation_date[0] if creation_date else None

    if creation_date is None:
        return 0

    if isinstance(creation_date, datetime):
        created = creation_date.replace(tzinfo=None)
    elif hasattr(creation_date, "date"):
        created = datetime.combine(creation_date.date(), datetime.min.time())
    else:
        return 0

    delta = datetime.utcnow() - created
    return max(0, delta.days)


def _detect_privacy(whois_data) -> bool:
    """
    Detect if WHOIS privacy protection is enabled.

    Checks registrant name, org, and email for privacy-related keywords.

    Args:
        whois_data: Raw python-whois result object.

    Returns:
        True if privacy protection is likely enabled.
    """
    fields_to_check = []
    for attr in ("name", "org", "email", "text"):
        val = getattr(whois_data, attr, None)
        if val:
            if isinstance(val, list):
                fields_to_check.extend(val)
            else:
                fields_to_check.append(str(val))

    combined_text = " ".join(fields_to_check).lower()
    return any(keyword in combined_text for keyword in PRIVACY_KEYWORDS)


def lookup_whois(domain: str) -> WhoisResult:
    """
    Perform WHOIS lookup on a domain.

    Uses python-whois library to extract registration details.
    Detects WHOIS privacy protection and calculates domain age.

    Args:
        domain: The domain name to look up (e.g., 'example.com').

    Returns:
        WhoisResult with registration details.

    Raises:
        ValueError: If the domain is invalid.
        ConnectionError: If the WHOIS lookup fails.
    """
    domain = domain.strip().lower()
    if not domain or "." not in domain:
        raise ValueError(f"Invalid domain: {domain}")

    try:
        w = python_whois.whois(domain)
    except Exception as exc:
        raise ConnectionError(f"WHOIS lookup failed for {domain}: {exc}") from exc

    name_servers = []
    if w.name_servers:
        ns = w.name_servers if isinstance(w.name_servers, list) else [w.name_servers]
        name_servers = sorted(set(ns.lower() for ns in ns))

    registrant_org = "Unknown"
    if w.org:
        registrant_org = w.org[0] if isinstance(w.org, list) else str(w.org)

    registrant_country = "Unknown"
    if w.country:
        registrant_country = w.country[0] if isinstance(w.country, list) else str(w.country)

    creation_date = _format_date(w.creation_date)
    expiration_date = _format_date(w.expiration_date)

    age_days = 0
    raw_creation = w.creation_date
    if isinstance(raw_creation, list):
        raw_creation = raw_creation[0] if raw_creation else None
    if isinstance(raw_creation, datetime):
        age_days = _calculate_age_days(raw_creation)

    return WhoisResult(
        domain=domain,
        registrar=str(w.registrar) if w.registrar else "Unknown",
        creation_date=creation_date,
        expiration_date=expiration_date,
        name_servers=name_servers,
        registrant_org=registrant_org,
        registrant_country=registrant_country,
        is_privacy_protected=_detect_privacy(w),
        domain_age_days=age_days,
    )

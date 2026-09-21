"""Full domain intelligence analysis combining WHOIS, DNS, and risk indicators."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .dns_analyzer import DNSAnalysis, analyze_dns
from .whois_lookup import WhoisResult, lookup_whois

logger = logging.getLogger(__name__)

KNOWN_BRANDS = [
    "google", "microsoft", "apple", "amazon", "sbi", "hdfc",
    "icici", "paytm", "phonepe", "airtel", "jio", "gov", "nic",
]

SUSPICIOUS_TLDS = [
    "xyz", "top", "club", "buzz", "tk", "ml", "ga", "cf",
    "gq", "work", "click", "link",
]

FREE_EMAIL_PROVIDERS = [
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "aol.com", "mail.com", "protonmail.com",
]


@dataclass
class DomainAnalysis:
    """Full domain intelligence analysis result."""

    domain: str
    risk_score: float
    indicators: list[str]
    whois: Optional[WhoisResult]
    dns: Optional[DNSAnalysis]
    is_typosquat: bool
    typosquat_target: str
    suspicious_tld: bool
    is_free_email_provider: bool

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "domain": self.domain,
            "risk_score": self.risk_score,
            "indicators": self.indicators,
            "whois": self.whois.to_dict() if self.whois else None,
            "dns": self.dns.to_dict() if self.dns else None,
            "is_typosquat": self.is_typosquat,
            "typosquat_target": self.typosquat_target,
            "suspicious_tld": self.suspicious_tld,
            "is_free_email_provider": self.is_free_email_provider,
        }


def _levenshtein_distance(s1: str, s2: str) -> int:
    """
    Compute the Levenshtein edit distance between two strings.

    Uses the standard dynamic programming approach with a 2-row matrix.

    Args:
        s1: First string.
        s2: Second string.

    Returns:
        Minimum number of single-character edits (insertions, deletions,
        substitutions) required to change s1 into s2.
    """
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)

    if len(s2) == 0:
        return len(s1)

    prev_row = list(range(len(s2) + 1))
    curr_row = [0] * (len(s2) + 1)

    for i, c1 in enumerate(s1):
        curr_row[0] = i + 1
        for j, c2 in enumerate(s2):
            cost = 0 if c1 == c2 else 1
            curr_row[j + 1] = min(
                curr_row[j] + 1,
                prev_row[j + 1] + 1,
                prev_row[j] + cost,
            )
        prev_row, curr_row = curr_row, prev_row

    return prev_row[len(s2)]


def _detect_typosquat(domain: str) -> tuple[bool, str]:
    """
    Check if a domain is typosquatting a known brand.

    Extracts the second-level domain (e.g., 'google' from 'g00gle.com')
    and checks Levenshtein distance against known brands.

    Args:
        domain: The domain to check.

    Returns:
        Tuple of (is_typosquat, target_brand_name).
    """
    parts = domain.lower().split(".")
    if len(parts) < 2:
        return False, ""

    sld = parts[0]

    if sld in KNOWN_BRANDS:
        return False, ""

    for brand in KNOWN_BRANDS:
        dist = _levenshtein_distance(sld, brand)
        if 0 < dist <= 2:
            return True, brand

    return False, ""


def _check_suspicious_tld(domain: str) -> bool:
    """
    Check if a domain uses a TLD commonly associated with phishing.

    Args:
        domain: The domain to check.

    Returns:
        True if the TLD is in the suspicious list.
    """
    parts = domain.lower().split(".")
    if len(parts) < 2:
        return False
    return parts[-1] in SUSPICIOUS_TLDS


def _check_free_email(domain: str) -> bool:
    """
    Check if a domain is a free email provider.

    Args:
        domain: The domain to check.

    Returns:
        True if it's a known free email provider domain.
    """
    return domain.lower() in FREE_EMAIL_PROVIDERS


def _calculate_risk_score(
    whois: Optional[WhoisResult],
    dns_analysis: Optional[DNSAnalysis],
    is_typosquat: bool,
    suspicious_tld: bool,
    is_free_email: bool,
    indicators: list[str],
) -> float:
    """
    Calculate a composite domain risk score from 0 (safe) to 100 (malicious).

    Scoring weights:
    - WHOIS privacy enabled: +10
    - Domain age < 30 days: +25
    - Domain age < 90 days: +10
    - No SPF record: +10
    - No DMARC record: +10
    - MX mismatch: +15
    - Typosquatting: +30
    - Suspicious TLD: +20
    - Free email provider: +5

    Args:
        whois: WHOIS result.
        dns_analysis: DNS analysis result.
        is_typosquat: Whether domain is typosquatting.
        suspicious_tld: Whether domain has a suspicious TLD.
        is_free_email: Whether domain is a free email provider.
        indicators: Mutable list to append indicator strings to.

    Returns:
        Risk score clamped to [0, 100].
    """
    score = 0.0

    if whois:
        if whois.is_privacy_protected:
            score += 10
            indicators.append("WHOIS privacy protection enabled")
        if 0 < whois.domain_age_days < 30:
            score += 25
            indicators.append(f"Very new domain ({whois.domain_age_days} days old)")
        elif 0 < whois.domain_age_days < 90:
            score += 10
            indicators.append(f"Recently registered domain ({whois.domain_age_days} days old)")

    if dns_analysis:
        if not dns_analysis.has_spf:
            score += 10
            indicators.append("Missing SPF record")
        if not dns_analysis.has_dmarc:
            score += 10
            indicators.append("Missing DMARC record")
        if dns_analysis.mx_mismatch:
            score += 15
            indicators.append("MX records point to unrelated infrastructure")

    if is_typosquat:
        score += 30
        indicators.append("Domain appears to typosquat a known brand")

    if suspicious_tld:
        score += 20
        indicators.append(f"Uses suspicious TLD")

    if is_free_email:
        score += 5
        indicators.append("Domain is a free email provider")

    return min(100.0, max(0.0, score))


def analyze_domain(domain: str) -> DomainAnalysis:
    """
    Full domain intelligence analysis.

    Performs WHOIS lookup, DNS analysis, typosquatting detection,
    suspicious TLD check, free email provider check, and calculates
    a composite risk score.

    Args:
        domain: The domain name to analyze (e.g., 'example.com').

    Returns:
        DomainAnalysis with all intelligence data and risk score.
    """
    domain = domain.strip().lower()
    indicators: list[str] = []

    whois_result = None
    try:
        whois_result = lookup_whois(domain)
    except Exception as exc:
        logger.warning("WHOIS lookup failed for %s: %s", domain, exc)

    dns_result = None
    try:
        dns_result = analyze_dns(domain)
    except Exception as exc:
        logger.warning("DNS analysis failed for %s: %s", domain, exc)

    is_typosquat, typosquat_target = _detect_typosquat(domain)
    suspicious_tld = _check_suspicious_tld(domain)
    is_free_email = _check_free_email(domain)

    risk_score = _calculate_risk_score(
        whois_result,
        dns_result,
        is_typosquat,
        suspicious_tld,
        is_free_email,
        indicators,
    )

    return DomainAnalysis(
        domain=domain,
        risk_score=risk_score,
        indicators=indicators,
        whois=whois_result,
        dns=dns_result,
        is_typosquat=is_typosquat,
        typosquat_target=typosquat_target,
        suspicious_tld=suspicious_tld,
        is_free_email_provider=is_free_email,
    )

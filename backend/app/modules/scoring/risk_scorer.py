"""Risk scoring engine that aggregates all analysis modules into a single score.

Weighted formula:
    NLP  30 %  (content analysis)
    Auth 25 %  (SPF / DKIM / DMARC)
    Domain 20 %  (WHOIS / DNS reputation)
    IP   15 %  (IP reputation + geolocation)
    Graph 10 %  (campaign correlation)

Anomaly boosts are applied for critical combinations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class RiskScore:
    """Final aggregated risk score with full breakdown."""

    final_score: float = 0.0
    verdict: str = "LEGITIMATE"
    confidence: float = 0.0
    nlp_score: float = 0.0
    auth_score: float = 0.0
    domain_score: float = 0.0
    ip_score: float = 0.0
    graph_score: float = 0.0
    threat_level: str = "MINIMAL"
    contributing_factors: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Weight constants
# ---------------------------------------------------------------------------

WEIGHT_NLP: float = 0.30
WEIGHT_AUTH: float = 0.25
WEIGHT_DOMAIN: float = 0.20
WEIGHT_IP: float = 0.15
WEIGHT_GRAPH: float = 0.10


# ---------------------------------------------------------------------------
# Sub-score extractors
# ---------------------------------------------------------------------------

def _extract_nlp_score(nlp_result: Optional[Dict[str, Any]]) -> tuple[float, List[str]]:
    """Derive a 0-100 sub-score from NLP detection results."""
    if not nlp_result:
        return 0.0, []

    prob = float(nlp_result.get("phishing_probability", 0))
    factors: List[str] = []

    # Direct probability to 0-100
    score = prob * 100

    # Bonus for multiple high-signal detections
    high_count = sum(
        1 for key in [
            "urgency_score", "authority_impersonation",
            "credential_harvesting_score", "threat_language_score",
        ]
        if float(nlp_result.get(key, 0)) >= 0.5
    )
    if high_count >= 3:
        score = min(score * 1.15, 100)
        factors.append(f"NLP: {high_count} high-signal categories triggered")

    classification = nlp_result.get("classification", "LEGITIMATE")
    if classification in ("PHISHING", "BEC", "MALWARE"):
        factors.append(f"NLP classification: {classification}")

    return round(score, 2), factors


def _extract_auth_score(auth_result: Optional[Dict[str, Any]]) -> tuple[float, List[str]]:
    """Derive a 0-100 sub-score from authentication check results.

    SPF/DKIM/DMARC results are typically "pass", "fail", "softfail",
    "none", or "missing".
    """
    if not auth_result:
        return 50.0, ["Auth: no authentication data available"]

    factors: List[str] = []
    penalties = 0.0

    checks = {
        "spf": auth_result.get("spf"),
        "dkim": auth_result.get("dkim"),
        "dmarc": auth_result.get("dmarc"),
    }

    for name, result in checks.items():
        if result is None or str(result).lower() in ("none", "missing", ""):
            penalties += 15
            factors.append(f"Auth: {name.upper()} not configured")
        elif str(result).lower() in ("fail", "hardfail", "permerror"):
            penalties += 25
            factors.append(f"Auth: {name.upper()} FAIL")
        elif str(result).lower() in ("softfail", "temperror"):
            penalties += 8
            factors.append(f"Auth: {name.upper()} softfail")

    score = max(100 - penalties, 0)
    return round(score, 2), factors


def _extract_domain_score(domain_result: Optional[Dict[str, Any]]) -> tuple[float, List[str]]:
    """Derive a 0-100 sub-score from domain intelligence results."""
    if not domain_result:
        return 50.0, ["Domain: no intelligence data available"]

    factors: List[str] = []
    penalties = 0.0

    # Domain age (newly registered = suspicious)
    domain_age_days = domain_result.get("domain_age_days")
    if domain_age_days is not None:
        if domain_age_days < 30:
            penalties += 30
            factors.append(f"Domain: newly registered ({domain_age_days} days)")
        elif domain_age_days < 180:
            penalties += 15
            factors.append(f"Domain: relatively new ({domain_age_days} days)")

    # Registrar reputation
    if domain_result.get("is_privacy_protected"):
        penalties += 5
        factors.append("Domain: privacy-protected registration")

    # DNS records
    if not domain_result.get("has_mx_record"):
        penalties += 10
        factors.append("Domain: no MX record")

    if not domain_result.get("has_a_record"):
        penalties += 10
        factors.append("Domain: no A record")

    # Blacklist
    if domain_result.get("is_blacklisted"):
        penalties += 30
        factors.append("Domain: found on blacklist")

    # Suspicious TLD
    if domain_result.get("has_suspicious_tld"):
        penalties += 10
        factors.append("Domain: suspicious TLD")

    score = max(100 - penalties, 0)
    return round(score, 2), factors


def _extract_ip_score(ip_result: Optional[Dict[str, Any]]) -> tuple[float, List[str]]:
    """Derive a 0-100 sub-score from IP reputation / geolocation results."""
    if not ip_result:
        return 50.0, ["IP: no reputation data available"]

    factors: List[str] = []
    penalties = 0.0

    if ip_result.get("is_blacklisted"):
        penalties += 35
        factors.append("IP: blacklisted")

    if ip_result.get("is_proxy"):
        penalties += 20
        factors.append("IP: known proxy/VPN")

    if ip_result.get("is_tor"):
        penalties += 25
        factors.append("IP: Tor exit node")

    if ip_result.get("is_datacenter"):
        penalties += 10
        factors.append("IP: datacenter IP (not residential)")

    # Geographic risk (optional country-based heuristic)
    high_risk_countries = {"KP", "IR", "RU", "CN", "SY", "VE", "MM"}
    country = (ip_result.get("country_code") or "").upper()
    if country in high_risk_countries:
        penalties += 8
        factors.append(f"IP: high-risk origin country ({country})")

    score = max(100 - penalties, 0)
    return round(score, 2), factors


def _extract_graph_score(graph_result: Optional[Dict[str, Any]]) -> tuple[float, List[str]]:
    """Derive a 0-100 sub-score from campaign / graph correlation results."""
    if not graph_result:
        return 0.0, []

    factors: List[str] = []
    score = 0.0

    email_count = graph_result.get("related_email_count", 0)
    if email_count >= 10:
        score = 80
        factors.append(f"Graph: {email_count} related emails in campaign")
    elif email_count >= 5:
        score = 50
        factors.append(f"Graph: {email_count} related emails in campaign")
    elif email_count >= 2:
        score = 25
        factors.append(f"Graph: {email_count} related emails")

    threat_level = graph_result.get("threat_level", "").upper()
    if threat_level == "CRITICAL":
        score = max(score, 90)
        factors.append("Graph: critical campaign threat level")
    elif threat_level == "HIGH":
        score = max(score, 70)
        factors.append("Graph: high campaign threat level")

    return min(score, 100), factors


# ---------------------------------------------------------------------------
# Anomaly boost rules
# ---------------------------------------------------------------------------

def _apply_anomaly_boosts(
    base_score: float,
    nlp_score: float,
    auth_score: float,
    domain_score: float,
    ip_score: float,
    factors: List[str],
) -> tuple[float, List[str]]:
    """Apply multiplicative boosts for critical anomaly combinations.

    Returns (boosted_score, additional_factors).
    """
    boost = 1.0
    boost_factors: List[str] = []

    # SPF FAIL + high NLP phishing score
    if auth_score <= 40 and nlp_score >= 60:
        boost *= 1.30
        boost_factors.append("Anomaly boost: SPF FAIL + high NLP phishing score (×1.30)")

    # Newly registered domain + credential harvesting
    if domain_score <= 35 and nlp_score >= 50:
        boost *= 1.20
        boost_factors.append("Anomaly boost: new domain + phishing content (×1.20)")

    # Blacklisted IP + high NLP
    if ip_score <= 30 and nlp_score >= 50:
        boost *= 1.25
        boost_factors.append("Anomaly boost: blacklisted IP + phishing content (×1.25)")

    # All authentication failed
    if auth_score <= 20:
        boost *= 1.15
        boost_factors.append("Anomaly boost: all authentication checks failed (×1.15)")

    # Proxy/VPN + phishing content
    if ip_score <= 40 and nlp_score >= 60:
        boost *= 1.10
        boost_factors.append("Anomaly boost: proxy/VPN + phishing content (×1.10)")

    boosted = min(base_score * boost, 100)
    return round(boosted, 2), boost_factors


# ---------------------------------------------------------------------------
# Verdict / threat level thresholds
# ---------------------------------------------------------------------------

def _verdict_from_score(score: float) -> str:
    """Map final score to a human-readable verdict."""
    if score >= 80:
        return "PHISHING"
    if score >= 60:
        return "HIGH_RISK"
    if score >= 40:
        return "SUSPICIOUS"
    return "LEGITIMATE"


def _threat_level_from_score(score: float) -> str:
    """Map final score to a threat level."""
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    if score >= 30:
        return "LOW"
    return "MINIMAL"


def _compute_confidence(
    nlp: float, auth: float, domain: float, ip: float, graph: float,
) -> float:
    """Estimate confidence based on how many modules returned data."""
    available = sum(
        1 for s in [nlp, auth, domain, ip, graph] if s is not None
    )
    # Base confidence from module availability
    base = available / 5.0
    # Reduce confidence if scores are extremely ambiguous (near 50)
    avg = (nlp + auth + domain + ip + graph) / max(available, 1)
    ambiguity_penalty = 0.15 if 40 <= avg <= 60 else 0.0
    return round(max(base - ambiguity_penalty, 0.1), 2)


# ---------------------------------------------------------------------------
# Main scoring function
# ---------------------------------------------------------------------------

def calculate_risk_score(
    nlp_result: Optional[Dict[str, Any]] = None,
    auth_result: Optional[Dict[str, Any]] = None,
    domain_result: Optional[Dict[str, Any]] = None,
    ip_result: Optional[Dict[str, Any]] = None,
    graph_result: Optional[Dict[str, Any]] = None,
) -> RiskScore:
    """Calculate final risk score from all analysis modules.

    Args:
        nlp_result: Output from ``phishing_detector.detect_phishing``.
        auth_result: SPF/DKIM/DMARC check results.
        domain_result: WHOIS / DNS intelligence results.
        ip_result: IP reputation and geolocation results.
        graph_result: Campaign correlation results (optional).

    Returns:
        A ``RiskScore`` dataclass with the final score, verdict,
        confidence, sub-scores, threat level, and contributing factors.
    """
    all_factors: List[str] = []

    # Extract sub-scores (0-100)
    nlp_sc, nlp_fac = _extract_nlp_score(nlp_result)
    auth_sc, auth_fac = _extract_auth_score(auth_result)
    domain_sc, domain_fac = _extract_domain_score(domain_result)
    ip_sc, ip_fac = _extract_ip_score(ip_result)
    graph_sc, graph_fac = _extract_graph_score(graph_result)

    all_factors.extend(nlp_fac)
    all_factors.extend(auth_fac)
    all_factors.extend(domain_fac)
    all_factors.extend(ip_fac)
    all_factors.extend(graph_fac)

    # Weighted base score
    base_score = (
        nlp_sc * WEIGHT_NLP
        + auth_sc * WEIGHT_AUTH
        + domain_sc * WEIGHT_DOMAIN
        + ip_sc * WEIGHT_IP
        + graph_sc * WEIGHT_GRAPH
    )

    # Anomaly boosts
    boosted_score, boost_factors = _apply_anomaly_boosts(
        base_score, nlp_sc, auth_sc, domain_sc, ip_sc, all_factors,
    )
    all_factors.extend(boost_factors)

    # Confidence
    confidence = _compute_confidence(nlp_sc, auth_sc, domain_sc, ip_sc, graph_sc)

    verdict = _verdict_from_score(boosted_score)
    threat_level = _threat_level_from_score(boosted_score)

    return RiskScore(
        final_score=round(boosted_score, 2),
        verdict=verdict,
        confidence=confidence,
        nlp_score=round(nlp_sc, 2),
        auth_score=round(auth_sc, 2),
        domain_score=round(domain_sc, 2),
        ip_score=round(ip_sc, 2),
        graph_score=round(graph_sc, 2),
        threat_level=threat_level,
        contributing_factors=all_factors,
    )

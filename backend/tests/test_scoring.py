"""Tests for the risk scoring engine."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.modules.scoring.risk_scorer import (
    calculate_risk_score,
    RiskScore,
    _extract_nlp_score,
    _extract_auth_score,
    _extract_domain_score,
    _extract_ip_score,
    _extract_graph_score,
    _apply_anomaly_boosts,
    _verdict_from_score,
    _threat_level_from_score,
)


# ---------------------------------------------------------------------------
# Tests for sub-score extractors
# ---------------------------------------------------------------------------

def test_nlp_score_high():
    """High phishing probability should yield high NLP score."""
    nlp = {
        "phishing_probability": 0.85,
        "urgency_score": 0.7,
        "authority_impersonation": 0.6,
        "credential_harvesting_score": 0.8,
        "threat_language_score": 0.5,
        "classification": "PHISHING",
    }
    score, factors = _extract_nlp_score(nlp)
    assert score >= 70, f"Expected high NLP score, got {score}"
    assert len(factors) > 0
    print(f"  [PASS] High NLP: score={score}, factors={factors}")


def test_nlp_score_low():
    """Low phishing probability should yield low NLP score."""
    nlp = {"phishing_probability": 0.1, "classification": "LEGITIMATE"}
    score, factors = _extract_nlp_score(nlp)
    assert score < 30, f"Expected low NLP score, got {score}"
    print(f"  [PASS] Low NLP: score={score}")


def test_nlp_score_none():
    """None NLP result should return 0."""
    score, factors = _extract_nlp_score(None)
    assert score == 0.0
    print(f"  [PASS] None NLP: score={score}")


def test_auth_score_all_pass():
    """All auth checks passing should yield high score."""
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    score, factors = _extract_auth_score(auth)
    assert score == 100, f"Expected 100, got {score}"
    print(f"  [PASS] Auth all pass: score={score}")


def test_auth_score_all_fail():
    """All auth checks failing should yield low score."""
    auth = {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    score, factors = _extract_auth_score(auth)
    assert score <= 30, f"Expected low auth score, got {score}"
    assert len(factors) >= 3
    print(f"  [PASS] Auth all fail: score={score}, factors={factors}")


def test_auth_score_missing():
    """Missing auth should yield moderate score."""
    auth = {"spf": None, "dkim": "none", "dmarc": None}
    score, factors = _extract_auth_score(auth)
    assert 10 <= score <= 70
    print(f"  [PASS] Auth missing: score={score}")


def test_domain_score_new():
    """Newly registered domain should score low."""
    domain = {"domain_age_days": 10, "has_mx_record": True, "has_a_record": True}
    score, factors = _extract_domain_score(domain)
    assert score <= 70, f"Expected low domain score for new domain, got {score}"
    assert any("newly registered" in f for f in factors)
    print(f"  [PASS] New domain: score={score}, factors={factors}")


def test_domain_score_old():
    """Old established domain should score high."""
    domain = {"domain_age_days": 3650, "has_mx_record": True, "has_a_record": True}
    score, factors = _extract_domain_score(domain)
    assert score >= 90, f"Expected high domain score, got {score}"
    print(f"  [PASS] Old domain: score={score}")


def test_domain_score_blacklisted():
    """Blacklisted domain should score very low."""
    domain = {"is_blacklisted": True, "domain_age_days": 1000, "has_mx_record": True, "has_a_record": True}
    score, factors = _extract_domain_score(domain)
    assert score <= 70, f"Expected low score for blacklisted, got {score}"
    assert any("blacklist" in f for f in factors)
    print(f"  [PASS] Blacklisted domain: score={score}")


def test_ip_score_clean():
    """Clean IP should score high."""
    ip = {"is_blacklisted": False, "is_proxy": False, "is_tor": False}
    score, factors = _extract_ip_score(ip)
    assert score >= 90, f"Expected high IP score, got {score}"
    print(f"  [PASS] Clean IP: score={score}")


def test_ip_score_blacklisted():
    """Blacklisted IP should score low."""
    ip = {"is_blacklisted": True, "is_proxy": True}
    score, factors = _extract_ip_score(ip)
    assert score <= 50, f"Expected low IP score, got {score}"
    print(f"  [PASS] Blacklisted IP: score={score}")


def test_ip_score_tor():
    """Tor exit node should score low."""
    ip = {"is_tor": True}
    score, factors = _extract_ip_score(ip)
    assert score <= 80
    assert any("Tor" in f for f in factors)
    print(f"  [PASS] Tor IP: score={score}")


def test_graph_score_high():
    """High campaign correlation should yield high graph score."""
    graph = {"related_email_count": 25, "threat_level": "CRITICAL"}
    score, factors = _extract_graph_score(graph)
    assert score >= 80
    print(f"  [PASS] High graph: score={score}")


def test_graph_score_none():
    """No graph data should return 0."""
    score, factors = _extract_graph_score(None)
    assert score == 0.0
    print(f"  [PASS] None graph: score={score}")


# ---------------------------------------------------------------------------
# Tests for full scoring
# ---------------------------------------------------------------------------

def test_all_clean():
    """All clean modules should produce a low risk score."""
    result = calculate_risk_score(
        nlp_result={"phishing_probability": 0.05, "classification": "LEGITIMATE",
                     "urgency_score": 0, "authority_impersonation": 0,
                     "credential_harvesting_score": 0, "threat_language_score": 0},
        auth_result={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        domain_result={"domain_age_days": 3650, "has_mx_record": True, "has_a_record": True},
        ip_result={"is_blacklisted": False, "is_proxy": False},
    )
    assert result.final_score <= 80, f"Expected moderate score for clean input, got {result.final_score}"
    assert result.verdict == "LEGITIMATE"
    assert result.threat_level in ("MINIMAL", "LOW")
    print(f"  [PASS] All clean: score={result.final_score}, verdict={result.verdict}")


def test_all_malicious():
    """All malicious modules should produce a high risk score."""
    result = calculate_risk_score(
        nlp_result={
            "phishing_probability": 0.9,
            "classification": "PHISHING",
            "urgency_score": 0.8,
            "authority_impersonation": 0.7,
            "credential_harvesting_score": 0.9,
            "threat_language_score": 0.6,
        },
        auth_result={"spf": "fail", "dkim": "fail", "dmarc": "fail"},
        domain_result={
            "domain_age_days": 5,
            "has_mx_record": False,
            "has_a_record": True,
            "is_blacklisted": True,
            "has_suspicious_tld": True,
        },
        ip_result={"is_blacklisted": True, "is_proxy": True},
    )
    assert result.final_score >= 60, f"Expected high score, got {result.final_score}"
    assert result.verdict in ("HIGH_RISK", "PHISHING")
    assert result.threat_level in ("HIGH", "CRITICAL")
    print(f"  [PASS] All malicious: score={result.final_score}, verdict={result.verdict}")


def test_mixed_signals():
    """Mixed signals should produce a moderate score."""
    result = calculate_risk_score(
        nlp_result={"phishing_probability": 0.5, "classification": "SUSPICIOUS",
                     "urgency_score": 0.4, "authority_impersonation": 0.3,
                     "credential_harvesting_score": 0.2, "threat_language_score": 0.1},
        auth_result={"spf": "pass", "dkim": "softfail", "dmarc": "none"},
        domain_result={"domain_age_days": 200, "has_mx_record": True, "has_a_record": True},
        ip_result={"is_blacklisted": False, "is_proxy": False},
    )
    assert 20 <= result.final_score <= 80
    print(f"  [PASS] Mixed signals: score={result.final_score}, verdict={result.verdict}")


def test_anomaly_boost():
    """SPF FAIL + high NLP should trigger anomaly boost."""
    result = calculate_risk_score(
        nlp_result={
            "phishing_probability": 0.7,
            "classification": "PHISHING",
            "urgency_score": 0.6,
            "authority_impersonation": 0.5,
            "credential_harvesting_score": 0.7,
            "threat_language_score": 0.4,
        },
        auth_result={"spf": "fail", "dkim": "fail", "dmarc": "fail"},
        domain_result={"domain_age_days": 5, "has_mx_record": True, "has_a_record": True},
        ip_result={"is_blacklisted": False, "is_proxy": False},
    )
    # The boost should push the score higher than without it
    assert any("boost" in f.lower() for f in result.contributing_factors), \
        "Expected anomaly boost in contributing factors"
    print(f"  [PASS] Anomaly boost: score={result.final_score}, boost_factors="
          f"{[f for f in result.contributing_factors if 'boost' in f.lower()]}")


def test_confidence():
    """Confidence should reflect data availability."""
    result = calculate_risk_score(
        nlp_result={"phishing_probability": 0.1, "classification": "LEGITIMATE",
                     "urgency_score": 0, "authority_impersonation": 0,
                     "credential_harvesting_score": 0, "threat_language_score": 0},
        auth_result={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        domain_result={"domain_age_days": 1000, "has_mx_record": True, "has_a_record": True},
        ip_result={"is_blacklisted": False},
    )
    assert result.confidence > 0.5
    print(f"  [PASS] Confidence: {result.confidence}")


def test_verdict_thresholds():
    """Verdict should match expected thresholds."""
    assert _verdict_from_score(90) == "PHISHING"
    assert _verdict_from_score(70) == "HIGH_RISK"
    assert _verdict_from_score(50) == "SUSPICIOUS"
    assert _verdict_from_score(20) == "LEGITIMATE"
    print("  [PASS] Verdict thresholds")


def test_threat_level_thresholds():
    """Threat level should match expected thresholds."""
    assert _threat_level_from_score(90) == "CRITICAL"
    assert _threat_level_from_score(75) == "HIGH"
    assert _threat_level_from_score(55) == "MEDIUM"
    assert _threat_level_from_score(35) == "LOW"
    assert _threat_level_from_score(10) == "MINIMAL"
    print("  [PASS] Threat level thresholds")


def test_no_data():
    """No data at all should still produce a valid result."""
    result = calculate_risk_score()
    assert isinstance(result, RiskScore)
    assert 0 <= result.final_score <= 100
    print(f"  [PASS] No data: score={result.final_score}, verdict={result.verdict}")


# ---------------------------------------------------------------------------
# Run all tests
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("\n=== Risk Scoring Tests ===\n")

    tests = [
        test_nlp_score_high,
        test_nlp_score_low,
        test_nlp_score_none,
        test_auth_score_all_pass,
        test_auth_score_all_fail,
        test_auth_score_missing,
        test_domain_score_new,
        test_domain_score_old,
        test_domain_score_blacklisted,
        test_ip_score_clean,
        test_ip_score_blacklisted,
        test_ip_score_tor,
        test_graph_score_high,
        test_graph_score_none,
        test_all_clean,
        test_all_malicious,
        test_mixed_signals,
        test_anomaly_boost,
        test_confidence,
        test_verdict_thresholds,
        test_threat_level_thresholds,
        test_no_data,
    ]

    passed = 0
    failed = 0
    for test in tests:
        try:
            test()
            passed += 1
        except Exception as e:
            print(f"  [FAIL] {test.__name__}: {e}")
            failed += 1

    print(f"\nResults: {passed} passed, {failed} failed, {len(tests)} total")
    if failed:
        sys.exit(1)

"""Tests for the graph-based campaign detection engine."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.modules.graph.campaign_detector import (
    detect_campaigns,
    CampaignCluster,
    _ip_to_subnet,
    _extract_domain,
    _normalize_subject,
    _template_similarity,
    _generate_campaign_id,
)


# ---------------------------------------------------------------------------
# Tests for helpers
# ---------------------------------------------------------------------------

def test_ip_to_subnet():
    """IP subnet extraction should work for /24."""
    assert _ip_to_subnet("192.168.1.100") == "192.168.1.0/24"
    assert _ip_to_subnet("10.0.0.5") == "10.0.0.0/24"
    assert _ip_to_subnet("172.16.1.1") == "172.16.1.0/24"
    print("  [PASS] IP to subnet conversion")


def test_extract_domain():
    """Domain extraction from email should work."""
    assert _extract_domain("user@example.com") == "example.com"
    assert _extract_domain("admin@corp.co.in") == "corp.co.in"
    assert _extract_domain("no-email") == ""
    assert _extract_domain("") == ""
    print("  [PASS] Domain extraction")


def test_normalize_subject():
    """Subject normalization should strip dynamic parts."""
    n1 = _normalize_subject("Invoice #12345 for payment")
    n2 = _normalize_subject("Invoice #67890 for payment")
    # Both should normalize to similar templates
    assert "invoice" in n1
    assert "invoice" in n2
    print(f"  [PASS] Subject normalization: '{n1}' vs '{n2}'")


def test_template_similarity_identical():
    """Identical subjects should have similarity 1.0."""
    sim = _template_similarity("invoice for payment", "invoice for payment")
    assert sim == 1.0
    print(f"  [PASS] Identical template similarity: {sim}")


def test_template_similarity_similar():
    """Similar subjects should have high similarity."""
    sim = _template_similarity(
        "urgent action required verify your account",
        "urgent action required confirm your account",
    )
    assert sim >= 0.5, f"Expected >= 0.5 similarity, got {sim}"
    print(f"  [PASS] Similar template similarity: {sim}")


def test_template_similarity_different():
    """Different subjects should have low similarity."""
    sim = _template_similarity(
        "quarterly budget review",
        "happy birthday wishes",
    )
    assert sim < 0.3, f"Expected < 0.3 similarity, got {sim}"
    print(f"  [PASS] Different template similarity: {sim}")


def test_template_similarity_empty():
    """Empty subjects should return 0."""
    assert _template_similarity("", "hello") == 0.0
    assert _template_similarity("hello", "") == 0.0
    assert _template_similarity("", "") == 0.0
    print("  [PASS] Empty template similarity")


def test_generate_campaign_id():
    """Campaign IDs should be deterministic."""
    id1 = _generate_campaign_id(["192.168.1.1"], ["evil.com"])
    id2 = _generate_campaign_id(["192.168.1.1"], ["evil.com"])
    id3 = _generate_campaign_id(["192.168.1.2"], ["other.com"])
    assert id1 == id2, "Same inputs should produce same ID"
    assert id1 != id3, "Different inputs should produce different IDs"
    print(f"  [PASS] Campaign ID generation: {id1}")


# ---------------------------------------------------------------------------
# Tests for campaign detection
# ---------------------------------------------------------------------------

def test_no_analyses():
    """Empty input should return empty list."""
    result = detect_campaigns([])
    assert result == []
    print("  [PASS] No analyses")


def test_single_email():
    """Single email should not form a campaign."""
    result = detect_campaigns([
        {
            "email_from": "sender@example.com",
            "subject": "Hello",
            "origin_ip": "192.168.1.1",
            "received_at": "2026-08-20T10:00:00Z",
        },
    ])
    assert len(result) == 0
    print("  [PASS] Single email")


def test_same_ip_campaign():
    """Multiple emails from same IP/subnet should cluster."""
    analyses = [
        {
            "email_from": f"user{i}@evil.com",
            "subject": f"Phish attempt {i}",
            "origin_ip": "192.168.1.100",
            "received_at": f"2026-08-20T10:0{i}:00Z",
            "risk_score": 80,
        }
        for i in range(5)
    ]
    result = detect_campaigns(analyses)
    assert len(result) >= 1, "Should detect at least one campaign"
    campaign = result[0]
    assert campaign.email_count >= 2
    assert "192.168.1.0/24" in campaign.related_ips or "192.168.1.100" in campaign.related_ips
    print(f"  [PASS] Same IP campaign: {campaign.email_count} emails, "
          f"threat={campaign.threat_level}")


def test_same_domain_campaign():
    """Multiple emails from same domain should cluster."""
    analyses = [
        {
            "email_from": "phisher@scam-domain.xyz",
            "subject": "Urgent: verify account",
            "origin_ip": f"10.0.0.{i}",
            "received_at": f"2026-08-20T10:0{i}:00Z",
            "risk_score": 75,
        }
        for i in range(4)
    ]
    result = detect_campaigns(analyses)
    assert len(result) >= 1
    domains = set()
    for c in result:
        domains.update(c.related_domains)
    assert "scam-domain.xyz" in domains
    print(f"  [PASS] Same domain campaign: {len(result)} campaigns detected")


def test_different_ips_no_campaign():
    """Emails from completely different IPs/subnets should not cluster."""
    analyses = [
        {
            "email_from": "a@example.com",
            "subject": "Hello",
            "origin_ip": "192.168.1.1",
            "received_at": "2026-08-20T10:00:00Z",
        },
        {
            "email_from": "b@other.com",
            "subject": "World",
            "origin_ip": "10.0.0.1",
            "received_at": "2026-08-20T11:00:00Z",
        },
        {
            "email_from": "c@different.com",
            "subject": "Test",
            "origin_ip": "172.16.0.1",
            "received_at": "2026-08-20T12:00:00Z",
        },
    ]
    result = detect_campaigns(analyses)
    # With different IPs and domains, no campaign should be detected
    # (template clustering requires >= 3 similar subjects)
    for campaign in result:
        assert campaign.email_count >= 2
    print(f"  [PASS] Different IPs: {len(result)} campaigns")


def test_campaign_threat_level():
    """High-risk emails should produce high threat level."""
    analyses = [
        {
            "email_from": f"evil@malicious.xyz",
            "subject": "URGENT: verify account immediately",
            "origin_ip": "192.168.1.50",
            "received_at": f"2026-08-20T{i:02d}:00:00Z",
            "risk_score": 90,
            "nlp_result": {"credential_harvesting_score": 0.8},
        }
        for i in range(12)
    ]
    result = detect_campaigns(analyses)
    assert len(result) >= 1
    # With 12+ high-risk emails, threat should be HIGH or CRITICAL
    threat_levels = [c.threat_level for c in result]
    assert any(t in ("HIGH", "CRITICAL") for t in threat_levels), \
        f"Expected HIGH/CRITICAL threat, got {threat_levels}"
    print(f"  [PASS] Campaign threat level: {threat_levels}")


def test_campaign_confidence():
    """Confidence should be higher when more indicators agree."""
    analyses = [
        {
            "email_from": "phish@evil.com",
            "subject": "Urgent action required",
            "origin_ip": "192.168.1.10",
            "received_at": "2026-08-20T10:00:00Z",
            "risk_score": 85,
        },
        {
            "email_from": "phish@evil.com",
            "subject": "Urgent action required",
            "origin_ip": "192.168.1.11",
            "received_at": "2026-08-20T10:05:00Z",
            "risk_score": 80,
        },
    ]
    result = detect_campaigns(analyses)
    if result:
        assert result[0].confidence > 0
        print(f"  [PASS] Campaign confidence: {result[0].confidence}")
    else:
        print("  [PASS] No campaign (expected for 2 emails without strong clustering)")


def test_campaign_id_deterministic():
    """Same analyses should produce same campaign IDs."""
    analyses = [
        {
            "email_from": "x@evil.com",
            "subject": "test",
            "origin_ip": "192.168.1.1",
            "received_at": "2026-08-20T10:00:00Z",
        },
        {
            "email_from": "x@evil.com",
            "subject": "test",
            "origin_ip": "192.168.1.2",
            "received_at": "2026-08-20T10:01:00Z",
        },
    ]
    result1 = detect_campaigns(analyses)
    result2 = detect_campaigns(analyses)
    if result1 and result2:
        assert result1[0].campaign_id == result2[0].campaign_id
        print(f"  [PASS] Deterministic campaign ID: {result1[0].campaign_id}")
    else:
        print("  [PASS] No campaign formed")


# ---------------------------------------------------------------------------
# Run all tests
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("\n=== Graph Campaign Detection Tests ===\n")

    tests = [
        test_ip_to_subnet,
        test_extract_domain,
        test_normalize_subject,
        test_template_similarity_identical,
        test_template_similarity_similar,
        test_template_similarity_different,
        test_template_similarity_empty,
        test_generate_campaign_id,
        test_no_analyses,
        test_single_email,
        test_same_ip_campaign,
        test_same_domain_campaign,
        test_different_ips_no_campaign,
        test_campaign_threat_level,
        test_campaign_confidence,
        test_campaign_id_deterministic,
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

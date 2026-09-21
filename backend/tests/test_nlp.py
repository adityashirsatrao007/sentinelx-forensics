"""Tests for the NLP phishing detection and feature extraction modules."""

import sys
import os

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.modules.nlp.phishing_detector import (
    detect_phishing,
    PhishingDetectionResult,
    _count_keyword_hits,
    _url_analysis,
    _grammar_anomalies,
)
from app.modules.nlp.feature_extractor import extract_features, EmailFeatures


# ---------------------------------------------------------------------------
# Tests for phishing_detector
# ---------------------------------------------------------------------------

def test_legitimate_email():
    """A normal business email should score low."""
    result = detect_phishing(
        subject="Q3 Budget Review Meeting",
        body="Hi team, let's schedule the Q3 budget review for next Tuesday. "
             "Please bring your department reports.",
        urls=["https://calendar.company.com/meeting/123"],
    )
    assert result.phishing_probability < 0.3, f"Expected low score, got {result.phishing_probability}"
    assert result.classification == "LEGITIMATE"
    print(f"  [PASS] Legitimate email: score={result.phishing_probability}, class={result.classification}")


def test_obvious_phishing():
    """A textbook phishing email should score high."""
    result = detect_phishing(
        subject="URGENT: Your account has been suspended!!!",
        body="Dear Customer, your account has been suspended due to unauthorized activity. "
             "You must verify your account immediately or it will be permanently banned. "
             "Click here to confirm your identity: http://192.168.1.100/verify "
             "Login credentials required. Enter your password and SSN. "
             "Legal action will be taken if you do not respond within 24 hours.",
        urls=[
            "http://192.168.1.100/verify",
            "http://bit.ly/suspicious-link",
        ],
    )
    assert result.phishing_probability >= 0.3, f"Expected notable score, got {result.phishing_probability}"
    assert result.classification in ("PHISHING", "BEC", "MALWARE", "SUSPICIOUS")
    assert result.urgency_score > 0
    assert result.credential_harvesting_score > 0
    assert result.threat_language_score > 0
    print(f"  [PASS] Obvious phishing: score={result.phishing_probability}, class={result.classification}")


def test_bec_email():
    """A BEC (Business Email Compromise) should be detected."""
    result = detect_phishing(
        subject="Urgent Wire Transfer Required",
        body="This is the CEO. I need you to process an immediate wire transfer "
             "of $50,000 to the following bank account. This is time sensitive "
             "and confidential. Do not discuss with anyone. "
             "Account number: 1234567890, IFSC: SBIN0001234",
        urls=[],
    )
    assert result.phishing_probability >= 0.2
    assert result.financial_keyword_score > 0
    assert result.authority_impersonation > 0
    print(f"  [PASS] BEC email: score={result.phishing_probability}, class={result.classification}")


def test_no_urls():
    """Email with no URLs should still be analysable."""
    result = detect_phishing(
        subject="Hello",
        body="Just checking in.",
        urls=[],
    )
    assert result.phishing_probability < 0.3
    assert result.classification == "LEGITIMATE"
    print(f"  [PASS] No URLs: score={result.phishing_probability}, class={result.classification}")


def test_empty_input():
    """Empty email should not crash."""
    result = detect_phishing(subject="", body="", urls=[])
    assert result.phishing_probability == 0.0
    assert result.classification == "LEGITIMATE"
    print(f"  [PASS] Empty input: score={result.phishing_probability}, class={result.classification}")


def test_ip_url_detection():
    """IP-based URLs should increase the score."""
    score, flags = _url_analysis(["http://192.168.1.1/malware", "http://10.0.0.1/phish"])
    assert score > 0, "IP URLs should increase score"
    assert any("IP-based" in f for f in flags)
    print(f"  [PASS] IP URL detection: score={score:.3f}, flags={flags}")


def test_shortened_url_detection():
    """Shortened URLs should increase the score."""
    score, flags = _url_analysis(["http://bit.ly/abc123", "http://tinyurl.com/xyz"])
    assert score > 0, "Shortened URLs should increase score"
    assert any("shortened" in f for f in flags)
    print(f"  [PASS] Shortened URL detection: score={score:.3f}, flags={flags}")


def test_grammar_anomalies():
    """Excessive caps and punctuation should be detected."""
    score, flags = _grammar_anomalies("ACT NOW!!! YOUR ACCOUNT IS SUSPENDED!!! 😡😡😡")
    assert score > 0, "Grammar anomalies should be detected"
    assert len(flags) > 0
    print(f"  [PASS] Grammar anomalies: score={score:.3f}, flags={flags}")


def test_count_keyword_hits():
    """Keyword counting should work correctly."""
    count, matches = _count_keyword_hits(
        "urgent action required immediate response",
        ["urgent", "immediate", "deadline"],
    )
    assert count == 2
    assert "urgent" in matches
    assert "immediate" in matches
    print(f"  [PASS] Keyword hits: count={count}, matches={matches}")


def test_credential_harvesting():
    """Credential harvesting phrases should trigger detection."""
    result = detect_phishing(
        subject="Verify your account",
        body="Please verify your account and confirm your password. "
             "Update your login credentials and identity verification.",
        urls=[],
    )
    assert result.credential_harvesting_score > 0
    print(f"  [PASS] Credential harvesting: score={result.credential_harvesting_score:.3f}")


# ---------------------------------------------------------------------------
# Tests for feature_extractor
# ---------------------------------------------------------------------------

def test_feature_extraction_basic():
    """Feature extraction should return correct types and ranges."""
    features = extract_features(
        subject="Test Subject",
        body="This is a test body with some content.",
        urls=["https://example.com"],
        attachments=[{"filename": "report.pdf"}],
    )
    assert isinstance(features, EmailFeatures)
    assert features.subject_length == len("Test Subject")
    assert features.body_length == len("This is a test body with some content.")
    assert features.url_count == 1
    assert features.attachment_count == 1
    assert features.has_attachments is True
    print(f"  [PASS] Feature extraction basic: url_count={features.url_count}, att_count={features.attachment_count}")


def test_feature_extraction_suspicious():
    """Suspicious email features should be detected."""
    features = extract_features(
        subject="URGENT: Verify Account!!!",
        body="Your account is suspended due to unauthorized access. Click here: http://192.168.1.1/verify "
             "Enter your password and SSN immediately!!!",
        urls=["http://192.168.1.1/verify"],
        attachments=[{"filename": "malware.exe"}],
    )
    assert features.urgency_words_count > 0
    assert features.credential_words_count > 0
    assert features.has_ip_urls is True
    assert features.suspicious_attachment_count == 1
    assert features.exclamation_count >= 3
    print(f"  [PASS] Suspicious features: urgency={features.urgency_words_count}, "
          f"cred={features.credential_words_count}, ip_url={features.has_ip_urls}")


def test_feature_extraction_no_attachments():
    """No attachments should be handled correctly."""
    features = extract_features(
        subject="Plain email",
        body="Nothing suspicious here.",
        urls=[],
        attachments=None,
    )
    assert features.has_attachments is False
    assert features.attachment_count == 0
    assert features.suspicious_attachment_count == 0
    print(f"  [PASS] No attachments: count={features.attachment_count}")


def test_html_detection():
    """HTML content should be detected."""
    features = extract_features(
        subject="HTML test",
        body="<html><body><p>Hello</p></body></html>",
        urls=[],
    )
    assert features.has_html is True
    print(f"  [PASS] HTML detection: has_html={features.has_html}")


# ---------------------------------------------------------------------------
# Run all tests
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("\n=== NLP Module Tests ===\n")

    tests = [
        test_legitimate_email,
        test_obvious_phishing,
        test_bec_email,
        test_no_urls,
        test_empty_input,
        test_ip_url_detection,
        test_shortened_url_detection,
        test_grammar_anomalies,
        test_count_keyword_hits,
        test_credential_harvesting,
        test_feature_extraction_basic,
        test_feature_extraction_suspicious,
        test_feature_extraction_no_attachments,
        test_html_detection,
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

"""Feature extraction pipeline for email phishing detection.

Extracts numerical features from raw email components (subject, body,
URLs, attachments) that feed into the NLP and scoring modules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Suspicious attachment extensions
# ---------------------------------------------------------------------------

SUSPICIOUS_EXTENSIONS: List[str] = [
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js",
    ".wsf", ".hta", ".cpl", ".msi", ".jar", ".ps1", ".sh", ".py",
    ".docm", ".xlsm", ".pptm", ".dotm", ".inf", ".reg",
]

SUSPICIOUS_TLDS: List[str] = [
    ".xyz", ".top", ".club", ".work", ".live", ".buzz", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".click", ".link", ".online", ".site",
]

SHORTENER_DOMAINS: List[str] = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd",
    "ow.ly", "rb.gy", "cutt.ly",
]


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class EmailFeatures:
    """Numerical feature vector extracted from an email."""

    # Text features
    urgency_words_count: int = 0
    authority_words_count: int = 0
    financial_words_count: int = 0
    credential_words_count: int = 0
    threat_words_count: int = 0
    exclamation_count: int = 0
    caps_words_ratio: float = 0.0
    question_marks_count: int = 0
    punctuation_density: float = 0.0

    # URL features
    url_count: int = 0
    max_url_length: int = 0
    avg_url_length: float = 0.0
    has_ip_urls: bool = False
    has_shortened_urls: bool = False
    has_suspicious_tld_urls: bool = False

    # Structure features
    body_length: int = 0
    subject_length: int = 0
    has_html: bool = False
    has_attachments: bool = False
    attachment_count: int = 0
    suspicious_attachment_count: int = 0


# ---------------------------------------------------------------------------
# Keyword lists (kept in sync with phishing_detector.py)
# ---------------------------------------------------------------------------

URGENCY_WORDS: List[str] = [
    "urgent", "immediate", "immediately", "action required", "act now",
    "expires", "expiring", "deadline", "suspended", "frozen", "blocked",
    "verify now", "confirm identity", "within 24 hours", "within 48 hours",
    "limited time", "final warning", "last chance", "respond immediately",
    "time sensitive", "don't delay", "right away", "at once", "hurry",
]

AUTHORITY_WORDS: List[str] = [
    "chairman", "director", "ceo", "manager", "it department",
    "security team", "administrator", "support team", "help desk",
    "compliance office", "legal department", "human resources",
    "bank manager", "account manager", "team lead", "supervisor",
    "official notice", "government", "fbi", "police", "cyber crime",
]

FINANCIAL_WORDS: List[str] = [
    "payment", "invoice", "transaction", "wire transfer", "bank account",
    "credit card", "debit card", "refund", "lottery", "winner", "claim",
    "prize", "million dollars", "inheritance", "beneficiary", "remittance",
    "bank transfer", "upi", "paypal", "bitcoin", "wallet address",
]

CREDENTIAL_WORDS: List[str] = [
    "verify account", "confirm password", "update details",
    "login credentials", "identity verification", "ssn", "aadhaar",
    "social security", "pan card", "password reset", "re-enter password",
    "confirm your email", "verify your identity", "update payment",
    "two factor", "2fa", "otp", "one time password",
]

THREAT_WORDS: List[str] = [
    "account suspended", "account will be", "legal action", "permanent ban",
    "report to police", "fir", "account closure", "terminate account",
    "service disruption", "loss of data", "data breach", "compromised",
    "unauthorized access", "malware detected", "virus detected",
    "system hacked", "ransomware", "pay to unlock", "sextortion",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _count_keyword_matches(text: str, keywords: List[str]) -> int:
    """Count how many distinct keywords appear in *text*."""
    lower_text = text.lower()
    return sum(1 for kw in keywords if kw.lower() in lower_text)


def _analyse_urls(urls: List[str]) -> Dict[str, Any]:
    """Compute URL-based features."""
    if not urls:
        return {
            "url_count": 0,
            "max_url_length": 0,
            "avg_url_length": 0.0,
            "has_ip_urls": False,
            "has_shortened_urls": False,
            "has_suspicious_tld_urls": False,
        }

    ip_pattern = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
    lengths = [len(u) for u in urls]

    return {
        "url_count": len(urls),
        "max_url_length": max(lengths),
        "avg_url_length": round(sum(lengths) / len(lengths), 2),
        "has_ip_urls": any(ip_pattern.search(u) for u in urls),
        "has_shortened_urls": any(
            any(d in u.lower() for d in SHORTENER_DOMAINS) for u in urls
        ),
        "has_suspicious_tld_urls": any(
            any(u.lower().endswith(tld) for tld in SUSPICIOUS_TLDS)
            for u in urls
        ),
    }


def _analyse_attachments(attachments: List[Dict[str, Any]]) -> Dict[str, int]:
    """Compute attachment-based features.

    Each attachment dict is expected to have at least a ``filename`` key.
    """
    if not attachments:
        return {"attachment_count": 0, "suspicious_attachment_count": 0}

    total = len(attachments)
    suspicious = 0
    for att in attachments:
        filename = (att.get("filename") or "").lower()
        if any(filename.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
            suspicious += 1

    return {
        "attachment_count": total,
        "suspicious_attachment_count": suspicious,
    }


# ---------------------------------------------------------------------------
# Main extraction
# ---------------------------------------------------------------------------

def extract_features(
    subject: str,
    body: str,
    urls: List[str],
    attachments: Optional[List[Dict[str, Any]]] = None,
) -> EmailFeatures:
    """Extract all phishing detection features from email components.

    Args:
        subject: Email subject line.
        body: Email body text (plain text or HTML-stripped).
        urls: List of URLs found in the email.
        attachments: Optional list of attachment metadata dicts
            (each must contain at least ``filename``).

    Returns:
        An ``EmailFeatures`` dataclass with all computed features.
    """
    attachments = attachments or []
    combined = f"{subject or ''} {body or ''}"
    lower_combined = combined.lower()

    # --- Text features ---
    urgency_count = _count_keyword_matches(lower_combined, URGENCY_WORDS)
    authority_count = _count_keyword_matches(lower_combined, AUTHORITY_WORDS)
    financial_count = _count_keyword_matches(lower_combined, FINANCIAL_WORDS)
    credential_count = _count_keyword_matches(lower_combined, CREDENTIAL_WORDS)
    threat_count = _count_keyword_matches(lower_combined, THREAT_WORDS)

    exclamation_count = combined.count("!")
    question_count = combined.count("?")

    # Caps words ratio (words >= 3 chars that are ALL CAPS)
    all_words = combined.split()
    total_words = len(all_words) if all_words else 1
    caps_words = [w for w in all_words if w.isupper() and len(w) >= 3]
    caps_ratio = round(len(caps_words) / total_words, 4)

    # Punctuation density: ratio of punctuation chars to total chars
    total_chars = len(combined) if combined else 1
    punct_chars = sum(1 for c in combined if c in "!@#$%^&*()_+-=[]{}|;':\",./<>?`~")
    punct_density = round(punct_chars / total_chars, 4)

    # --- URL features ---
    url_features = _analyse_urls(urls)

    # --- Attachment features ---
    att_features = _analyse_attachments(attachments)

    # --- HTML detection ---
    has_html = bool(re.search(r"<html|<!doctype|<body|<div|<table", body, re.IGNORECASE))

    return EmailFeatures(
        urgency_words_count=urgency_count,
        authority_words_count=authority_count,
        financial_words_count=financial_count,
        credential_words_count=credential_count,
        threat_words_count=threat_count,
        exclamation_count=exclamation_count,
        caps_words_ratio=caps_ratio,
        question_marks_count=question_count,
        punctuation_density=punct_density,
        url_count=url_features["url_count"],
        max_url_length=url_features["max_url_length"],
        avg_url_length=url_features["avg_url_length"],
        has_ip_urls=url_features["has_ip_urls"],
        has_shortened_urls=url_features["has_shortened_urls"],
        has_suspicious_tld_urls=url_features["has_suspicious_tld_urls"],
        body_length=len(body) if body else 0,
        subject_length=len(subject) if subject else 0,
        has_html=has_html,
        has_attachments=bool(attachments),
        attachment_count=att_features["attachment_count"],
        suspicious_attachment_count=att_features["suspicious_attachment_count"],
    )

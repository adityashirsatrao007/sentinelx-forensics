"""Rule-based phishing detection engine using NLP heuristics.

Combines urgency, authority impersonation, financial, credential harvesting,
threat language, URL analysis, and grammar anomaly signals into a single
phishing probability score.  No ML model required — pure feature engineering.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List


# ---------------------------------------------------------------------------
# Keyword / pattern dictionaries
# ---------------------------------------------------------------------------

URGENCY_KEYWORDS: List[str] = [
    "urgent", "immediate", "immediately", "action required", "act now",
    "expires", "expiring", "deadline", "suspended", "frozen", "blocked",
    "verify now", "confirm identity", "within 24 hours", "within 48 hours",
    "limited time", "final warning", "last chance", "respond immediately",
    "time sensitive", "don't delay", "do not delay", "right away",
    "at once", "hurry", "don't wait", "before it's too late",
]

AUTHORITY_KEYWORDS: List[str] = [
    "chairman", "director", "ceo", "manager", "it department",
    "security team", "administrator", "support team", "help desk",
    "compliance office", "legal department", "human resources", "hr department",
    "bank manager", "account manager", "team lead", "supervisor",
    "chief technology officer", "cfo", "cto", "president",
    "official notice", "government", "fbi", "police", "cyber crime",
    "income tax", "gst", "sebi", "rbi",
]

FINANCIAL_KEYWORDS: List[str] = [
    "payment", "invoice", "transaction", "wire transfer", "bank account",
    "credit card", "debit card", "refund", "lottery", "winner", "claim",
    "prize", "million dollars", "inheritance", "beneficiary", "remittance",
    "bank transfer", "upi", "paypal", "bitcoin", "wallet address",
    "account number", "ifsc", "swift code", "routing number",
    "tax refund", "rebate", "cash reward", "money claim",
]

CREDENTIAL_KEYWORDS: List[str] = [
    "verify account", "confirm password", "update details",
    "login credentials", "identity verification", "ssn", "aadhaar",
    "social security", "pan card", "password reset", "re-enter password",
    "confirm your email", "verify your identity", "update payment",
    "account settings", "security question", "two factor", "2fa",
    "otp", "one time password", "session expired", "sign in again",
]

THREAT_KEYWORDS: List[str] = [
    "account suspended", "account will be", "legal action", "permanent ban",
    "report to police", "fir", "account closure", "terminate account",
    "service disruption", "loss of data", "data breach", "compromised",
    "unauthorized access", "malware detected", "virus detected",
    "system hacked", "ransomware", "encryption key", "pay to unlock",
    "blackmail", "sextortion", "deepfake", "exposed",
]

SUSPICIOUS_TLDS: List[str] = [
    ".xyz", ".top", ".club", ".work", ".live", ".buzz", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".click", ".link", ".online", ".site",
    ".website", ".space", ".tech", ".support", ".racing",
]

SHORTENER_DOMAINS: List[str] = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd",
    "ow.ly", "rb.gy", "cutt.ly", "shorturl.at", "/tiny",
]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class PhishingDetectionResult:
    """Result of rule-based phishing detection."""

    phishing_probability: float = 0.0
    classification: str = "LEGITIMATE"
    urgency_score: float = 0.0
    authority_impersonation: float = 0.0
    financial_keyword_score: float = 0.0
    credential_harvesting_score: float = 0.0
    threat_language_score: float = 0.0
    detected_patterns: List[str] = field(default_factory=list)
    flagged_phrases: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _lower(text: str) -> str:
    """Return lowercased text safely."""
    return text.lower() if text else ""


def _count_keyword_hits(text: str, keywords: List[str]) -> tuple[int, List[str]]:
    """Count how many distinct keywords from the list appear in *text*.

    Returns (hit_count, matched_keywords).
    """
    lower_text = _lower(text)
    matches: List[str] = []
    for kw in keywords:
        if kw.lower() in lower_text:
            matches.append(kw)
    return len(matches), matches


def _count_pattern_hits(text: str, patterns: List[str]) -> tuple[int, List[str]]:
    """Regex-based pattern matching (full word/phrase)."""
    lower_text = _lower(text)
    matches: List[str] = []
    for pat in patterns:
        if re.search(r"(?i)\b" + re.escape(pat) + r"\b", text):
            matches.append(pat)
    return len(matches), matches


def _url_analysis(urls: List[str]) -> tuple[float, List[str]]:
    """Analyse a list of URLs and return a 0-1 score + flagged reasons."""
    if not urls:
        return 0.0, []

    score = 0.0
    flags: List[str] = []

    # Count IP-based URLs
    ip_pattern = re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
    ip_urls = sum(1 for u in urls if ip_pattern.search(u))
    if ip_urls:
        score += min(ip_urls * 0.15, 0.3)
        flags.append(f"{ip_urls} IP-based URL(s)")

    # Count shortened URLs
    short_count = sum(
        1 for u in urls
        if any(d in _lower(u) for d in SHORTENER_DOMAINS)
    )
    if short_count:
        score += min(short_count * 0.1, 0.25)
        flags.append(f"{short_count} shortened URL(s)")

    # Suspicious TLDs
    tld_count = sum(
        1 for u in urls
        if any(_lower(u).endswith(tld) for tld in SUSPICIOUS_TLDS)
    )
    if tld_count:
        score += min(tld_count * 0.08, 0.2)
        flags.append(f"{tld_count} suspicious TLD URL(s)")

    # Very long URLs (phishing often uses long encoded paths)
    long_urls = sum(1 for u in urls if len(u) > 120)
    if long_urls:
        score += min(long_urls * 0.05, 0.15)
        flags.append(f"{long_urls} unusually long URL(s)")

    # Multiple URLs in a single email
    if len(urls) > 3:
        score += 0.1
        flags.append(f"{len(urls)} total URLs (excessive)")

    return min(score, 1.0), flags


def _grammar_anomalies(text: str) -> tuple[float, List[str]]:
    """Detect grammar / formatting anomalies typical of phishing emails.

    Returns (score, flagged_phrases).
    """
    if not text:
        return 0.0, []

    score = 0.0
    flags: List[str] = []

    # Exclamation marks
    excl = text.count("!")
    if excl >= 3:
        score += min(excl * 0.03, 0.15)
        flags.append(f"{excl} exclamation marks")

    # ALL-CAPS words (>= 3 chars to skip acronyms like "US")
    caps_words = re.findall(r"\b[A-Z]{3,}\b", text)
    total_words = len(text.split())
    if total_words > 0:
        ratio = len(caps_words) / total_words
        if ratio > 0.1:
            score += min(ratio, 0.2)
            flags.append(f"{len(caps_words)} ALL-CAPS words ({ratio:.0%})")

    # Excessive punctuation (!!!, ???, etc.)
    excess_punct = re.findall(r"[!?]{3,}", text)
    if excess_punct:
        score += min(len(excess_punct) * 0.05, 0.15)
        flags.append(f"{len(excess_punct)} excessive punctuation cluster(s)")

    # Emoticons / emoji (basic unicode range)
    emoji_pattern = re.compile(
        "[\U0001F600-\U0001F64F\U0001F300-\U0001F5FF"
        "\U0001F680-\U0001F6FF\U0001F1E0-\U0001F1FF"
        "\U00002702-\U000027B0\U0001f900-\U0001f9FF"
        "\U0001FA00-\U0001FA6F\U0001FA70-\U0001FAFF]+",
        flags=re.UNICODE,
    )
    emojis = emoji_pattern.findall(text)
    if emojis:
        score += min(len(emojis) * 0.04, 0.1)
        flags.append(f"{len(emojis)} emoji/emoticon(s)")

    # Misspellings of common words (simplified heuristic)
    common_misspell = re.findall(
        r"\b(accound|verfy|suspneded|deatils|identiy|privileg|securtiy)\b",
        _lower(text),
    )
    if common_misspell:
        score += min(len(common_misspell) * 0.05, 0.15)
        flags.append(f"{len(common_misspell)} misspelling(s)")

    return min(score, 1.0), flags


# ---------------------------------------------------------------------------
# Main detection function
# ---------------------------------------------------------------------------

def detect_phishing(
    subject: str,
    body: str,
    urls: List[str],
) -> PhishingDetectionResult:
    """Perform rule-based phishing detection on email components.

    Args:
        subject: Email subject line.
        body: Email body (plain text or stripped HTML).
        urls: List of URLs extracted from the email.

    Returns:
        A ``PhishingDetectionResult`` with per-feature scores and an
        overall phishing probability (0-1).
    """
    combined_text = f"{subject or ''} {body or ''}"
    result = PhishingDetectionResult()

    # 1. Urgency detection
    urgency_hits, urgency_phrases = _count_pattern_hits(
        combined_text, URGENCY_KEYWORDS,
    )
    result.urgency_score = min(urgency_hits / 5.0, 1.0)
    result.flagged_phrases.extend(urgency_phrases)

    # 2. Authority impersonation
    auth_hits, auth_phrases = _count_pattern_hits(
        combined_text, AUTHORITY_KEYWORDS,
    )
    result.authority_impersonation = min(auth_hits / 4.0, 1.0)
    result.flagged_phrases.extend(auth_phrases)

    # 3. Financial keywords
    fin_hits, fin_phrases = _count_pattern_hits(
        combined_text, FINANCIAL_KEYWORDS,
    )
    result.financial_keyword_score = min(fin_hits / 4.0, 1.0)
    result.flagged_phrases.extend(fin_phrases)

    # 4. Credential harvesting
    cred_hits, cred_phrases = _count_pattern_hits(
        combined_text, CREDENTIAL_KEYWORDS,
    )
    result.credential_harvesting_score = min(cred_hits / 3.0, 1.0)
    result.flagged_phrases.extend(cred_phrases)

    # 5. Threat language
    threat_hits, threat_phrases = _count_pattern_hits(
        combined_text, THREAT_KEYWORDS,
    )
    result.threat_language_score = min(threat_hits / 3.0, 1.0)
    result.flagged_phrases.extend(threat_phrases)

    # 6. URL analysis
    url_score, url_flags = _url_analysis(urls)
    result.detected_patterns.extend(url_flags)

    # 7. Grammar anomalies
    grammar_score, grammar_flags = _grammar_anomalies(combined_text)
    result.detected_patterns.extend(grammar_flags)
    result.flagged_phrases.extend(grammar_flags)

    # ------------------------------------------------------------------
    # Weighted combination
    # Weights reflect how strong each signal is for phishing classification.
    # ------------------------------------------------------------------
    WEIGHTS = {
        "urgency": 0.18,
        "authority": 0.15,
        "financial": 0.12,
        "credential": 0.20,
        "threat": 0.15,
        "url": 0.12,
        "grammar": 0.08,
    }

    raw_score = (
        result.urgency_score * WEIGHTS["urgency"]
        + result.authority_impersonation * WEIGHTS["authority"]
        + result.financial_keyword_score * WEIGHTS["financial"]
        + result.credential_harvesting_score * WEIGHTS["credential"]
        + result.threat_language_score * WEIGHTS["threat"]
        + url_score * WEIGHTS["url"]
        + grammar_score * WEIGHTS["grammar"]
    )

    # Boost: if multiple high-signal categories fire together, amplify
    high_signal_count = sum(
        1 for s in [
            result.urgency_score,
            result.authority_impersonation,
            result.credential_harvesting_score,
            result.threat_language_score,
        ]
        if s >= 0.5
    )
    if high_signal_count >= 2:
        raw_score *= 1.0 + (high_signal_count * 0.08)

    result.phishing_probability = round(min(raw_score, 1.0), 4)

    # ------------------------------------------------------------------
    # Classification thresholds
    # ------------------------------------------------------------------
    if result.phishing_probability >= 0.70:
        result.classification = "PHISHING"
    elif result.phishing_probability >= 0.50:
        # Distinguish BEC vs MALWARE vs generic phishing
        if result.authority_impersonation >= 0.6 and result.financial_keyword_score >= 0.4:
            result.classification = "BEC"
        elif any("malware" in p or "ransomware" in p for p in result.flagged_phrases):
            result.classification = "MALWARE"
        else:
            result.classification = "SUSPICIOUS"
    elif result.phishing_probability >= 0.30:
        result.classification = "SUSPICIOUS"
    else:
        result.classification = "LEGITIMATE"

    return result

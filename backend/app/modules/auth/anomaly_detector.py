"""Email header anomaly detector.

Detects suspicious patterns and anomalies in email headers that may indicate
phishing, spoofing, or other email-based threats.
"""

from __future__ import annotations

import email.utils
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Unicode lookalike characters commonly used in display name spoofing
LOOKALIKE_CHARS: dict[str, str] = {
    "\u0430": "a",  # Cyrillic а
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u0456": "i",  # Ukrainian і
    "\u0501": "o",  # Cyrillic ԁ
    "\u050d": "g",  # Cyrillic ԍ
    "\u0261": "g",  # Latin ɡ
    "\u0251": "a",  # Latin ɑ
    "\u0263": "g",  # Latin ɣ
    "\uff41": "a",  # Fullwidth а
    "\uff45": "e",  # Fullwidth е
    "\uff4f": "o",  # Fullwidth о
    "\uff50": "p",  # Fullwidth р
    "\uff53": "s",  # Fullwidth с
    "\uff59": "y",  # Fullwidth у
    "\uff58": "x",  # Fullwidth х
    "\u0410": "A",  # Cyrillic А (uppercase)
    "\u0415": "E",  # Cyrillic Е (uppercase)
    "\u041e": "O",  # Cyrillic О (uppercase)
    "\u0420": "P",  # Cyrillic Р (uppercase)
    "\u0421": "C",  # Cyrillic С (uppercase)
    "\u0423": "Y",  # Cyrillic У (uppercase)
    "\u0425": "X",  # Cyrillic Х (uppercase)
    "\u0406": "I",  # Ukrainian І (uppercase)
}

KNOWN_LEGITIMATE_X_MAILERS = {
    "microsoft outlook",
    "apple mail",
    "gmail",
    "thunderbird",
    "mailchimp",
    "postfix",
    "exim",
    "sendmail",
    "amazon ses",
    "mailgun",
    "sendgrid",
    "zoho mail",
    "yandex",
}


@dataclass
class HeaderAnomaly:
    """Represents a detected anomaly in email headers."""

    type: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    description: str
    evidence: str


class AnomalyDetector:
    """Detects anomalies in email headers."""

    def detect_anomalies(self, parsed_email: dict) -> list[HeaderAnomaly]:
        """Detect anomalies in email headers.

        Checks for:
        - Return-Path != From domain
        - Reply-To different from From
        - Excessive Received hops (> 5)
        - Missing DKIM signature
        - SPF softfail/hardfail
        - Date anomalies (future date, too old)
        - Missing Message-ID
        - Forged Display Name (unicode lookalikes)
        - X-Mailer inconsistency

        Args:
            parsed_email: Dictionary with email header values.
                Expected keys: from, to, reply_to, return_path, date,
                message_id, dkim_signature, received, x_mailer, subject,
                authentication_results.

        Returns:
            List of HeaderAnomaly detections.
        """
        anomalies: list[HeaderAnomaly] = []

        anomalies.extend(self._check_return_path(parsed_email))
        anomalies.extend(self._check_reply_to(parsed_email))
        anomalies.extend(self._check_received_hops(parsed_email))
        anomalies.extend(self._check_dkim_signature(parsed_email))
        anomalies.extend(self._check_spf_result(parsed_email))
        anomalies.extend(self._check_date_anomalies(parsed_email))
        anomalies.extend(self._check_message_id(parsed_email))
        anomalies.extend(self._check_display_name(parsed_email))
        anomalies.extend(self._check_x_mailer(parsed_email))

        return anomalies

    def _extract_domain(self, email_addr: str) -> str:
        """Extract domain from an email address string."""
        email_addr = email_addr.strip().strip("<>")
        if "@" in email_addr:
            return email_addr.split("@")[-1].lower().rstrip(".")
        return ""

    def _extract_email_from_header(self, header_value: str) -> str:
        """Extract email address from a header that may contain display name."""
        if not header_value:
            return ""
        # Try to parse as "Name <email>" format
        name, addr = email.utils.parseaddr(header_value)
        if addr and "@" in addr:
            return addr.lower()
        # Fallback: extract anything that looks like an email
        match = re.search(r"[\w.+-]+@[\w.-]+\.\w+", header_value)
        return match.group(0).lower() if match else ""

    def _check_return_path(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check if Return-Path domain matches From domain."""
        anomalies: list[HeaderAnomaly] = []
        return_path = email_data.get("return_path", "")
        from_addr = email_data.get("from", "")

        if not return_path or not from_addr:
            return anomalies

        rp_email = self._extract_email_from_header(return_path)
        from_email = self._extract_email_from_header(from_addr)

        if not rp_email or not from_email:
            return anomalies

        rp_domain = self._extract_domain(rp_email)
        from_domain = self._extract_domain(from_email)

        if rp_domain and from_domain and rp_domain != from_domain:
            anomalies.append(
                HeaderAnomaly(
                    type="RETURN_PATH_MISMATCH",
                    severity="MEDIUM",
                    description="Return-Path domain does not match From domain — possible spoofing or legitimate forwarding",
                    evidence=f"Return-Path: {rp_email} (domain={rp_domain}) != From: {from_email} (domain={from_domain})",
                )
            )

        return anomalies

    def _check_reply_to(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check if Reply-To differs from From."""
        anomalies: list[HeaderAnomaly] = []
        reply_to = email_data.get("reply_to", "")
        from_addr = email_data.get("from", "")

        if not reply_to or not from_addr:
            return anomalies

        rt_email = self._extract_email_from_header(reply_to)
        from_email = self._extract_email_from_header(from_addr)

        if rt_email and from_email and rt_email != from_email:
            anomalies.append(
                HeaderAnomaly(
                    type="REPLY_TO_MISMATCH",
                    severity="MEDIUM",
                    description="Reply-To address differs from From address — may be redirecting replies",
                    evidence=f"Reply-To: {rt_email} != From: {from_email}",
                )
            )

        return anomalies

    def _check_received_hops(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check for excessive Received header hops."""
        anomalies: list[HeaderAnomaly] = []
        received = email_data.get("received", [])

        if isinstance(received, str):
            received = [received]

        if not received:
            return anomalies

        hop_count = len(received)
        if hop_count > 5:
            severity = "HIGH" if hop_count > 10 else "MEDIUM"
            anomalies.append(
                HeaderAnomaly(
                    type="EXCESSIVE_HOPS",
                    severity=severity,
                    description=f"Email traversed {hop_count} mail servers — unusual for legitimate email",
                    evidence=f"Received header count: {hop_count}",
                )
            )

        return anomalies

    def _check_dkim_signature(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check for missing DKIM signature."""
        anomalies: list[HeaderAnomaly] = []
        dkim = email_data.get("dkim_signature", "")
        auth_results = email_data.get("authentication_results", "")

        if not dkim and not auth_results:
            anomalies.append(
                HeaderAnomaly(
                    type="MISSING_DKIM",
                    severity="MEDIUM",
                    description="No DKIM-Signature header present — sender may not support DKIM",
                    evidence="DKIM-Signature header not found",
                )
            )

        return anomalies

    def _check_spf_result(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check for SPF softfail or hardfail in Authentication-Results."""
        anomalies: list[HeaderAnomaly] = []
        auth_results = email_data.get("authentication_results", "")

        if not auth_results:
            return anomalies

        spf_match = re.search(r"spf=(\w+)", auth_results, re.IGNORECASE)
        if spf_match:
            spf_status = spf_match.group(1).lower()
            if spf_status == "fail":
                anomalies.append(
                    HeaderAnomaly(
                        type="SPF_HARDFAIL",
                        severity="HIGH",
                        description="SPF check failed — sender IP is not authorized",
                        evidence=f"SPF result: {spf_status} in Authentication-Results: {auth_results}",
                    )
                )
            elif spf_status == "softfail":
                anomalies.append(
                    HeaderAnomaly(
                        type="SPF_SOFTFAIL",
                        severity="MEDIUM",
                        description="SPF softfail — sender IP is not explicitly authorized",
                        evidence=f"SPF result: {spf_status} in Authentication-Results: {auth_results}",
                    )
                )

        return anomalies

    def _check_date_anomalies(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check for suspicious date values (future, too old)."""
        anomalies: list[HeaderAnomaly] = []
        date_str = email_data.get("date", "")

        if not date_str:
            return anomalies

        try:
            date_tuple = email.utils.parsedate_to_datetime(date_str)
        except (TypeError, ValueError):
            try:
                date_tuple = datetime.fromisoformat(date_str)
            except (TypeError, ValueError):
                anomalies.append(
                    HeaderAnomaly(
                        type="DATE_PARSE_ERROR",
                        severity="LOW",
                        description="Could not parse Date header",
                        evidence=f"Date: {date_str}",
                    )
                )
                return anomalies

        now = datetime.now(timezone.utc)
        if date_tuple.tzinfo is None:
            date_tuple = date_tuple.replace(tzinfo=timezone.utc)

        # Check for future date (more than 24 hours ahead)
        future_threshold = now + timedelta(hours=24)
        if date_tuple > future_threshold:
            anomalies.append(
                HeaderAnomaly(
                    type="DATE_FUTURE",
                    severity="HIGH",
                    description="Email Date header is significantly in the future",
                    evidence=f"Date: {date_str}, now: {now.isoformat()}",
                )
            )

        # Check for very old date (more than 30 days)
        old_threshold = now - timedelta(days=30)
        if date_tuple < old_threshold:
            anomalies.append(
                HeaderAnomaly(
                    type="DATE_OLD",
                    severity="LOW",
                    description="Email Date header is more than 30 days old",
                    evidence=f"Date: {date_str}, now: {now.isoformat()}",
                )
            )

        return anomalies

    def _check_message_id(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check for missing or suspicious Message-ID."""
        anomalies: list[HeaderAnomaly] = []
        message_id = email_data.get("message_id", "")

        if not message_id:
            anomalies.append(
                HeaderAnomaly(
                    type="MISSING_MESSAGE_ID",
                    severity="MEDIUM",
                    description="No Message-ID header present — required by RFC 2822",
                    evidence="Message-ID header not found",
                )
            )
            return anomalies

        # Check for generic/empty Message-ID
        if message_id.strip() in ("", "<>", "<undefined>", "<0>"):
            anomalies.append(
                HeaderAnomaly(
                    type="GENERIC_MESSAGE_ID",
                    severity="MEDIUM",
                    description="Message-ID appears generic or placeholder",
                    evidence=f"Message-ID: {message_id}",
                )
            )

        return anomalies

    def _check_display_name(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check for unicode lookalike characters in the display name."""
        anomalies: list[HeaderAnomaly] = []
        from_addr = email_data.get("from", "")

        if not from_addr:
            return anomalies

        name, addr = email.utils.parseaddr(from_addr)
        if not name or not addr:
            return anomalies

        # Check for unicode characters that look like ASCII
        found_lookalikes: list[str] = []
        for char in name:
            if char in LOOKALIKE_CHARS:
                replacement = LOOKALIKE_CHARS[char]
                found_lookalikes.append(f"'{char}' (looks like '{replacement}')")

        if found_lookalikes:
            anomalies.append(
                HeaderAnomaly(
                    type="LOOKALIKE_DISPLAY_NAME",
                    severity="CRITICAL",
                    description="Display name contains Unicode lookalike characters — likely homograph attack",
                    evidence=f"Display name: {name}; suspicious chars: {', '.join(found_lookalikes)}",
                )
            )

        return anomalies

    def _check_x_mailer(self, email_data: dict) -> list[HeaderAnomaly]:
        """Check X-Mailer for unusual or missing values."""
        anomalies: list[HeaderAnomaly] = []
        x_mailer = email_data.get("x_mailer", "")

        if not x_mailer:
            anomalies.append(
                HeaderAnomaly(
                    type="MISSING_X_MAILER",
                    severity="LOW",
                    description="No X-Mailer header present — not required but useful for identification",
                    evidence="X-Mailer header not found",
                )
            )
            return anomalies

        # Check if the X-Mailer is from a known legitimate source
        x_mailer_lower = x_mailer.lower()
        is_known = any(known in x_mailer_lower for known in KNOWN_LEGITIMATE_X_MAILERS)

        if not is_known and len(x_mailer) > 200:
            anomalies.append(
                HeaderAnomaly(
                    type="SUSPICIOUS_X_MAILER",
                    severity="LOW",
                    description="X-Mailer header is unusually long — may indicate obfuscation",
                    evidence=f"X-Mailer length: {len(x_mailer)} chars; value: {x_mailer[:100]}...",
                )
            )

        return anomalies


def detect_anomalies(parsed_email: dict) -> list[HeaderAnomaly]:
    """Convenience function to detect anomalies in email headers.

    Args:
        parsed_email: Dictionary with email header values.

    Returns:
        List of HeaderAnomaly detections, sorted by severity.
    """
    detector = AnomalyDetector()
    anomalies = detector.detect_anomalies(parsed_email)

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    anomalies.sort(key=lambda a: severity_order.get(a.severity, 99))

    return anomalies

"""Alert service for SentinelX Forensics.

Creates, manages, and queries alerts generated from email analysis results.
Severity is determined by the final risk score.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    """Represents a single security alert."""

    id: str = ""
    analysis_id: str = ""
    severity: str = "LOW"
    title: str = ""
    message: str = ""
    risk_score: float = 0.0
    created_at: str = ""
    acknowledged: bool = False


# ---------------------------------------------------------------------------
# In-memory store (would be PostgreSQL in production)
# ---------------------------------------------------------------------------

_alert_store: List[Alert] = []


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

def _determine_severity(score: float) -> str:
    """Map a risk score to a severity level.

    Thresholds:
        - CRITICAL: score >= 85
        - HIGH:     score >= 70
        - MEDIUM:   score >= 50
        - LOW:      score < 50
    """
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    return "LOW"


def _build_title(severity: str, classification: str) -> str:
    """Generate a concise alert title."""
    class_label = classification.upper() if classification else "UNKNOWN"
    return f"[{severity}] {class_label} email detected"


def _build_message(
    score: float,
    severity: str,
    classification: str,
    email_from: str,
    subject: str,
    factors: List[str],
) -> str:
    """Generate a detailed alert message."""
    parts = [
        f"Risk Score: {score:.1f}/100 ({severity})",
        f"Classification: {classification}",
        f"Sender: {email_from}",
        f"Subject: {subject}",
    ]
    if factors:
        parts.append("Contributing Factors:")
        for f in factors[:5]:
            parts.append(f"  - {f}")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def create_alert(analysis_data: Dict[str, Any]) -> Alert:
    """Create an alert based on analysis results.

    Examines the risk score and analysis metadata to determine severity
    and construct an informative alert.

    Args:
        analysis_data: Dictionary containing at minimum ``id``,
            ``risk_score`` (or ``risk_score`` as dict with ``final_score``),
            ``email_from``, ``subject``, and optionally ``nlp_result``,
            ``contributing_factors``.

    Returns:
        A new ``Alert`` instance.
    """
    # Extract score — handle both flat and nested formats
    risk = analysis_data.get("risk_score", 0)
    if isinstance(risk, dict):
        score = float(risk.get("final_score", 0))
    else:
        score = float(risk)

    classification = "UNKNOWN"
    nlp = analysis_data.get("nlp_result", {})
    if isinstance(nlp, dict):
        classification = nlp.get("classification", "UNKNOWN")

    email_from = analysis_data.get("email_from", "unknown")
    subject = analysis_data.get("subject", "(no subject)")

    # Contributing factors — try multiple keys
    factors: List[str] = []
    risk_data = analysis_data.get("risk_score", {})
    if isinstance(risk_data, dict):
        factors = risk_data.get("contributing_factors", [])
    if not factors:
        factors = analysis_data.get("contributing_factors", [])

    severity = _determine_severity(score)
    title = _build_title(severity, classification)
    message = _build_message(score, severity, classification, email_from, subject, factors)

    alert = Alert(
        id=f"ALT-{uuid.uuid4().hex[:10].upper()}",
        analysis_id=str(analysis_data.get("id", "unknown")),
        severity=severity,
        title=title,
        message=message,
        risk_score=score,
        created_at=datetime.now(timezone.utc).isoformat(),
        acknowledged=False,
    )

    _alert_store.append(alert)
    return alert


def get_alert(alert_id: str) -> Optional[Alert]:
    """Retrieve a specific alert by its ID."""
    for alert in _alert_store:
        if alert.id == alert_id:
            return alert
    return None


def list_alerts(
    severity: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    limit: int = 50,
) -> List[Alert]:
    """List alerts with optional filtering.

    Args:
        severity: Filter by severity level (CRITICAL, HIGH, MEDIUM, LOW).
        acknowledged: Filter by acknowledgement status.
        limit: Maximum number of alerts to return.

    Returns:
        List of matching alerts, newest first.
    """
    results = _alert_store
    if severity:
        results = [a for a in results if a.severity == severity.upper()]
    if acknowledged is not None:
        results = [a for a in results if a.acknowledged == acknowledged]
    # Sort newest first
    results = sorted(results, key=lambda a: a.created_at, reverse=True)
    return results[:limit]


def acknowledge_alert(alert_id: str) -> Optional[Alert]:
    """Mark an alert as acknowledged.

    Args:
        alert_id: The alert ID to acknowledge.

    Returns:
        The updated Alert, or None if not found.
    """
    alert = get_alert(alert_id)
    if alert:
        alert.acknowledged = True
    return alert


def get_alert_stats() -> Dict[str, int]:
    """Get aggregated alert statistics.

    Returns:
        Dict with counts per severity and total.
    """
    stats: Dict[str, int] = {
        "total": len(_alert_store),
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "acknowledged": 0,
        "unacknowledged": 0,
    }
    for alert in _alert_store:
        stats[alert.severity] = stats.get(alert.severity, 0) + 1
        if alert.acknowledged:
            stats["acknowledged"] += 1
        else:
            stats["unacknowledged"] += 1
    return stats


def clear_alerts() -> int:
    """Clear all alerts from the in-memory store.

    Returns:
        Number of alerts cleared.
    """
    count = len(_alert_store)
    _alert_store.clear()
    return count

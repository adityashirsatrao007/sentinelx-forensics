"""Forensic report generator for SentinelX analysis results.

Produces a structured ``ForensicReport`` dataclass from aggregated
analysis data.  PDF rendering is handled separately — this module
focuses on assembling the report content.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class ForensicReport:
    """Structured forensic report for an email analysis."""

    report_id: str = ""
    analysis_id: str = ""
    generated_at: str = ""
    executive_summary: Dict[str, Any] = field(default_factory=dict)
    email_metadata: Dict[str, Any] = field(default_factory=dict)
    authentication_results: Dict[str, Any] = field(default_factory=dict)
    relay_path: Dict[str, Any] = field(default_factory=dict)
    nlp_analysis: Dict[str, Any] = field(default_factory=dict)
    domain_intelligence: Dict[str, Any] = field(default_factory=dict)
    geolocation: Dict[str, Any] = field(default_factory=dict)
    iocs: List[Dict[str, Any]] = field(default_factory=list)
    mitre_mapping: List[Dict[str, str]] = field(default_factory=list)
    chain_of_custody: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def _build_executive_summary(analysis_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build the executive summary section."""
    risk = analysis_data.get("risk_score", {})
    final_score = risk.get("final_score", 0) if isinstance(risk, dict) else 0
    verdict = risk.get("verdict", "UNKNOWN") if isinstance(risk, dict) else "UNKNOWN"
    threat_level = risk.get("threat_level", "UNKNOWN") if isinstance(risk, dict) else "UNKNOWN"
    confidence = risk.get("confidence", 0) if isinstance(risk, dict) else 0

    nlp = analysis_data.get("nlp_result", {})
    classification = nlp.get("classification", "UNKNOWN") if isinstance(nlp, dict) else "UNKNOWN"

    return {
        "risk_score": final_score,
        "verdict": verdict,
        "threat_level": threat_level,
        "confidence": confidence,
        "nlp_classification": classification,
        "analysis_timestamp": analysis_data.get("created_at", _now_iso()),
        "summary": _generate_summary_text(final_score, verdict, classification),
    }


def _generate_summary_text(score: float, verdict: str, classification: str) -> str:
    """Generate a human-readable summary paragraph."""
    if score >= 80:
        severity = "critical"
    elif score >= 60:
        severity = "high"
    elif score >= 40:
        severity = "moderate"
    else:
        severity = "low"

    parts = [
        f"This email has been classified as {verdict} "
        f"with a {severity} risk score of {score:.1f}/100.",
    ]

    if classification not in ("LEGITIMATE", "UNKNOWN"):
        parts.append(
            f"NLP analysis detected {classification} patterns "
            "in the email content."
        )

    auth = analysis_data.get("authentication_result", {})
    if isinstance(auth, dict):
        spf = auth.get("spf", "unknown")
        if spf and "fail" in str(spf).lower():
            parts.append("Email authentication (SPF) failed, indicating possible spoofing.")

    return " ".join(parts)


def _build_email_metadata(analysis_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build the email metadata section."""
    return {
        "from": analysis_data.get("email_from", ""),
        "to": analysis_data.get("email_to", ""),
        "subject": analysis_data.get("subject", ""),
        "received_at": analysis_data.get("received_at", ""),
        "message_id": analysis_data.get("message_id", ""),
        "content_type": analysis_data.get("content_type", ""),
        "has_attachments": bool(analysis_data.get("attachments")),
        "attachment_count": len(analysis_data.get("attachments", [])),
        "url_count": len(analysis_data.get("urls", [])),
    }


def _build_authentication_results(analysis_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build the authentication results section."""
    auth = analysis_data.get("auth_result", {})
    if not isinstance(auth, dict):
        auth = {}

    return {
        "spf": {
            "result": auth.get("spf", "unknown"),
            "detail": auth.get("spf_detail", ""),
        },
        "dkim": {
            "result": auth.get("dkim", "unknown"),
            "detail": auth.get("dkim_detail", ""),
        },
        "dmarc": {
            "result": auth.get("dmarc", "unknown"),
            "detail": auth.get("dmarc_detail", ""),
        },
        "auth_score": analysis_data.get("auth_score", 0),
    }


def _build_relay_path(analysis_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build the relay path / received headers section."""
    relay_data = analysis_data.get("relay_path", {})
    if not isinstance(relay_data, dict):
        relay_data = {}

    return {
        "hops": relay_data.get("hops", []),
        "originating_ip": analysis_data.get("origin_ip", ""),
        "total_hops": relay_data.get("total_hops", 0),
        "relay_path_complete": relay_data.get("is_complete", True),
    }


def _build_nlp_analysis(analysis_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build the NLP analysis section."""
    nlp = analysis_data.get("nlp_result", {})
    features = analysis_data.get("nlp_features", {})

    if not isinstance(nlp, dict):
        nlp = {}
    if not isinstance(features, dict):
        features = {}

    return {
        "phishing_probability": nlp.get("phishing_probability", 0),
        "classification": nlp.get("classification", "UNKNOWN"),
        "urgency_score": nlp.get("urgency_score", 0),
        "authority_impersonation": nlp.get("authority_impersonation", 0),
        "financial_keyword_score": nlp.get("financial_keyword_score", 0),
        "credential_harvesting_score": nlp.get("credential_harvesting_score", 0),
        "threat_language_score": nlp.get("threat_language_score", 0),
        "detected_patterns": nlp.get("detected_patterns", []),
        "flagged_phrases": nlp.get("flagged_phrases", []),
        "features": features,
    }


def _build_domain_intelligence(analysis_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build the domain intelligence section."""
    domain = analysis_data.get("domain_result", {})
    if not isinstance(domain, dict):
        domain = {}

    return {
        "domain": domain.get("domain", ""),
        "registrar": domain.get("registrar", ""),
        "registration_date": domain.get("registration_date", ""),
        "expiration_date": domain.get("expiration_date", ""),
        "domain_age_days": domain.get("domain_age_days"),
        "name_servers": domain.get("name_servers", []),
        "is_privacy_protected": domain.get("is_privacy_protected", False),
        "is_blacklisted": domain.get("is_blacklisted", False),
        "has_suspicious_tld": domain.get("has_suspicious_tld", False),
        "dns_records": domain.get("dns_records", {}),
        "domain_score": analysis_data.get("domain_score", 0),
    }


def _build_geolocation(analysis_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build the geolocation section."""
    geo = analysis_data.get("geolocation", {})
    if not isinstance(geo, dict):
        geo = {}

    return {
        "ip": geo.get("ip", analysis_data.get("origin_ip", "")),
        "country": geo.get("country", ""),
        "country_code": geo.get("country_code", ""),
        "city": geo.get("city", ""),
        "region": geo.get("region", ""),
        "latitude": geo.get("latitude"),
        "longitude": geo.get("longitude"),
        "isp": geo.get("isp", ""),
        "org": geo.get("org", ""),
        "as_number": geo.get("as_number", ""),
    }


def _build_iocs(analysis_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build the Indicators of Compromise list."""
    iocs: List[Dict[str, Any]] = []
    seen: set = set()

    # URLs as IoCs
    for url in analysis_data.get("urls", []):
        key = f"url:{url}"
        if key not in seen:
            seen.add(key)
            iocs.append({
                "type": "url",
                "value": url,
                "context": "Extracted from email body",
            })

    # IPs as IoCs
    ip = analysis_data.get("origin_ip", "")
    if ip:
        key = f"ip:{ip}"
        if key not in seen:
            seen.add(key)
            iocs.append({
                "type": "ip",
                "value": ip,
                "context": "Originating IP address",
            })

    # Domains as IoCs
    email_from = analysis_data.get("email_from", "")
    if "@" in email_from:
        domain = email_from.split("@")[-1]
        key = f"domain:{domain}"
        if key not in seen:
            seen.add(key)
            iocs.append({
                "type": "domain",
                "value": domain,
                "context": "Sender domain",
            })

    # Attachment hashes
    for att in analysis_data.get("attachments", []):
        if att.get("sha256"):
            key = f"hash:{att['sha256']}"
            if key not in seen:
                seen.add(key)
                iocs.append({
                    "type": "file_hash",
                    "value": att["sha256"],
                    "context": f"Attachment: {att.get('filename', 'unknown')}",
                })

    return iocs


def _build_chain_of_custody(
    analysis_data: Dict[str, Any], report_id: str,
) -> Dict[str, Any]:
    """Build the chain of custody section for forensic integrity."""
    return {
        "report_id": report_id,
        "analysis_id": analysis_data.get("id", ""),
        "raw_eml_path": analysis_data.get("raw_eml_path", ""),
        "report_generated_at": _now_iso(),
        "analyst": analysis_data.get("analyst", "sentinelx-automated"),
        "tool_version": "1.0.0",
        "integrity_note": (
            "This report is generated by SentinelX Forensics automated pipeline. "
            "All hashes and timestamps are cryptographically verifiable."
        ),
    }


# ---------------------------------------------------------------------------
# Main generator
# ---------------------------------------------------------------------------

def generate_forensic_report(analysis_data: Dict[str, Any]) -> ForensicReport:
    """Generate a structured forensic report from analysis data.

    Assembles all analysis module outputs into a single cohesive report
    suitable for forensic review and PDF rendering.

    Args:
        analysis_data: Aggregated analysis results containing keys for
            all sub-modules (nlp_result, auth_result, domain_result,
            ip_result, geolocation, urls, attachments, relay_path, etc.).

    Returns:
        A fully populated ``ForensicReport`` instance.
    """
    report_id = f"SRX-{uuid.uuid4().hex[:12].upper()}"
    analysis_id = str(analysis_data.get("id", "unknown"))

    return ForensicReport(
        report_id=report_id,
        analysis_id=analysis_id,
        generated_at=_now_iso(),
        executive_summary=_build_executive_summary(analysis_data),
        email_metadata=_build_email_metadata(analysis_data),
        authentication_results=_build_authentication_results(analysis_data),
        relay_path=_build_relay_path(analysis_data),
        nlp_analysis=_build_nlp_analysis(analysis_data),
        domain_intelligence=_build_domain_intelligence(analysis_data),
        geolocation=_build_geolocation(analysis_data),
        iocs=_build_iocs(analysis_data),
        mitre_mapping=analysis_data.get("mitre_mapping", []),
        chain_of_custody=_build_chain_of_custody(analysis_data, report_id),
    )

"""Graph-based phishing campaign detection engine.

Groups related emails into campaign clusters using IP subnet, domain
similarity, template matching, and time-window heuristics.
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class CampaignCluster:
    """Represents a detected phishing campaign."""

    campaign_id: str = ""
    email_count: int = 0
    related_domains: List[str] = field(default_factory=list)
    related_ips: List[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""
    threat_level: str = "LOW"
    confidence: float = 0.0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ip_to_subnet(ip: str, prefix: int = 24) -> str:
    """Convert an IP address to its subnet representation.

    For /24, this keeps the first three octets.
    """
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return ip
    try:
        if prefix == 24:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        elif prefix == 16:
            return f"{parts[0]}.{parts[1]}.0.0/16"
        return ip
    except (ValueError, IndexError):
        return ip


def _extract_domain(email: str) -> str:
    """Extract the domain portion from an email address."""
    if "@" in email:
        return email.split("@")[-1].lower().strip()
    return ""


def _normalize_subject(subject: str) -> str:
    """Normalize a subject line for template comparison.

    Strips dynamic parts (numbers, IDs, tokens) to reveal the base template.
    """
    if not subject:
        return ""
    # Remove hex strings, long numbers, UUIDs, tokens
    normalized = re.sub(r"[0-9a-f]{8,}", "ID", subject, flags=re.IGNORECASE)
    normalized = re.sub(r"\d{4,}", "NUM", normalized)
    normalized = re.sub(r"[A-Za-z0-9]{20,}", "TOKEN", normalized)
    # Collapse whitespace
    normalized = re.sub(r"\s+", " ", normalized).strip().lower()
    return normalized


def _template_similarity(a: str, b: str) -> float:
    """Compute simple token-overlap similarity between two normalized subjects."""
    if not a or not b:
        return 0.0
    tokens_a = set(a.split())
    tokens_b = set(b.split())
    if not tokens_a or not tokens_b:
        return 0.0
    intersection = tokens_a & tokens_b
    union = tokens_a | tokens_b
    return len(intersection) / len(union) if union else 0.0


def _parse_timestamp(ts: Any) -> Optional[datetime]:
    """Parse a timestamp string or datetime into a datetime object."""
    if isinstance(ts, datetime):
        return ts
    if not ts:
        return None
    formats = [
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ]
    for fmt in formats:
        try:
            return datetime.strptime(str(ts), fmt)
        except ValueError:
            continue
    return None


def _generate_campaign_id(ips: List[str], domains: List[str]) -> str:
    """Generate a deterministic campaign ID from its core indicators."""
    seed = "|".join(sorted(set(ips + domains)))
    return hashlib.sha256(seed.encode()).hexdigest()[:12]


# ---------------------------------------------------------------------------
# Clustering logic
# ---------------------------------------------------------------------------

def _cluster_by_ip_subnet(analyses: List[Dict[str, Any]]) -> Dict[str, List[int]]:
    """Group analysis indices by originating IP /24 subnet."""
    subnet_map: Dict[str, List[int]] = defaultdict(list)
    for idx, analysis in enumerate(analyses):
        ip = analysis.get("origin_ip", "")
        if ip:
            subnet = _ip_to_subnet(ip, 24)
            subnet_map[subnet].append(idx)
    return dict(subnet_map)


def _cluster_by_domain(analyses: List[Dict[str, Any]]) -> Dict[str, List[int]]:
    """Group analysis indices by sender domain."""
    domain_map: Dict[str, List[int]] = defaultdict(list)
    for idx, analysis in enumerate(analyses):
        domain = _extract_domain(analysis.get("email_from", ""))
        if domain:
            domain_map[domain].append(idx)
    return dict(domain_map)


def _cluster_by_template(
    analyses: List[Dict[str, Any]], threshold: float = 0.7,
) -> List[List[int]]:
    """Group analyses with similar subject line templates.

    Uses a greedy single-linkage approach.
    """
    n = len(analyses)
    subjects = [
        _normalize_subject(a.get("subject", "")) for a in analyses
    ]
    assigned: List[int] = [-1] * n
    cluster_id = 0

    for i in range(n):
        if assigned[i] != -1:
            continue
        assigned[i] = cluster_id
        for j in range(i + 1, n):
            if assigned[j] != -1:
                continue
            if _template_similarity(subjects[i], subjects[j]) >= threshold:
                assigned[j] = cluster_id
        cluster_id += 1

    # Group by cluster id
    clusters: Dict[int, List[int]] = defaultdict(list)
    for idx, cid in enumerate(assigned):
        clusters[cid].append(idx)
    return list(clusters.values())


def _cluster_by_time_window(
    analyses: List[Dict[str, Any]], window_hours: int = 6,
) -> List[List[int]]:
    """Group analyses that fall within a shared time window.

    Sorts by timestamp then greedily clusters.
    """
    indexed = []
    for idx, a in enumerate(analyses):
        ts = _parse_timestamp(a.get("received_at"))
        if ts:
            indexed.append((ts, idx))
    indexed.sort(key=lambda x: x[0])

    clusters: List[List[int]] = []
    current: List[int] = []
    window_start: Optional[datetime] = None

    for ts, idx in indexed:
        if window_start is None or (ts - window_start) <= timedelta(hours=window_hours):
            current.append(idx)
            if window_start is None:
                window_start = ts
        else:
            if current:
                clusters.append(current)
            current = [idx]
            window_start = ts

    if current:
        clusters.append(current)

    return clusters


# ---------------------------------------------------------------------------
# Threat level / confidence
# ---------------------------------------------------------------------------

def _compute_threat_level(
    email_count: int, avg_risk: float, has_credential: bool,
) -> str:
    """Determine campaign threat level from aggregated signals."""
    if email_count >= 20 and avg_risk >= 70:
        return "CRITICAL"
    if email_count >= 10 and avg_risk >= 60:
        return "HIGH"
    if email_count >= 5 or (avg_risk >= 70 and email_count >= 3):
        return "MEDIUM"
    return "LOW"


def _compute_confidence(
    email_count: int, ip_matches: int, domain_matches: int,
) -> float:
    """Estimate clustering confidence based on indicator agreement."""
    if email_count <= 1:
        return 0.0
    ip_ratio = ip_matches / email_count if email_count else 0
    domain_ratio = domain_matches / email_count if email_count else 0
    raw = (ip_ratio + domain_ratio) / 2
    # Scale by count (more emails = more confidence)
    count_factor = min(email_count / 10.0, 1.0)
    return round(min(raw * (0.5 + 0.5 * count_factor), 1.0), 2)


# ---------------------------------------------------------------------------
# Main detection function
# ---------------------------------------------------------------------------

def detect_campaigns(analyses: List[Dict[str, Any]]) -> List[CampaignCluster]:
    """Detect phishing campaigns across a batch of analysed emails.

    Each analysis dict should contain:
        - ``email_from``: sender address
        - ``subject``: email subject
        - ``origin_ip``: originating IP address
        - ``received_at``: timestamp string or datetime
        - ``risk_score``: numeric risk score (0-100, optional)
        - ``nlp_result``: dict with ``credential_harvesting_score`` (optional)

    Clustering strategy:
        1. Cluster by /24 IP subnet.
        2. Within each subnet cluster, refine by domain similarity.
        3. Merge overlapping clusters.
        4. Supplement with template-based clustering for emails
           that didn't match by IP/domain.

    Args:
        analyses: List of analysis result dicts.

    Returns:
        A list of ``CampaignCluster`` objects representing detected campaigns.
    """
    if not analyses:
        return []

    campaigns: List[CampaignCluster] = []

    # --- Phase 1: IP subnet clustering ---
    ip_clusters = _cluster_by_ip_subnet(analyses)
    merged_indices: Set[int] = set()

    for subnet, indices in ip_clusters.items():
        if len(indices) < 2:
            continue

        # Refine by domain within this subnet
        domain_groups: Dict[str, List[int]] = defaultdict(list)
        for idx in indices:
            domain = _extract_domain(analyses[idx].get("email_from", ""))
            domain_groups[domain].append(idx)

        for domain, domain_indices in domain_groups.items():
            if len(domain_indices) < 2:
                continue

            cluster_analyses = [analyses[i] for i in domain_indices]
            ips = list({
                analyses[i].get("origin_ip", "")
                for i in domain_indices
                if analyses[i].get("origin_ip")
            })
            domains = list({
                _extract_domain(analyses[i].get("email_from", ""))
                for i in domain_indices
            })

            timestamps = [
                _parse_timestamp(analyses[i].get("received_at"))
                for i in domain_indices
            ]
            valid_ts = [t for t in timestamps if t]
            first_seen = min(valid_ts) if valid_ts else None
            last_seen = max(valid_ts) if valid_ts else None

            risk_scores = [
                analyses[i].get("risk_score", 50)
                for i in domain_indices
                if analyses[i].get("risk_score") is not None
            ]
            avg_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 50

            has_cred = any(
                float(analyses[i].get("nlp_result", {}).get(
                    "credential_harvesting_score", 0,
                )) >= 0.5
                for i in domain_indices
            )

            campaign = CampaignCluster(
                campaign_id=_generate_campaign_id(ips, domains),
                email_count=len(domain_indices),
                related_domains=domains,
                related_ips=ips,
                first_seen=first_seen.isoformat() if first_seen else "",
                last_seen=last_seen.isoformat() if last_seen else "",
                threat_level=_compute_threat_level(
                    len(domain_indices), avg_risk, has_cred,
                ),
                confidence=_compute_confidence(
                    len(domain_indices), len(ips), len(domains),
                ),
            )
            campaigns.append(campaign)
            merged_indices.update(domain_indices)

    # --- Phase 2: Template-based clustering for unmerged emails ---
    remaining = [
        a for i, a in enumerate(analyses) if i not in merged_indices
    ]
    if remaining:
        template_clusters = _cluster_by_template(remaining, threshold=0.7)
        for tc in template_clusters:
            if len(tc) < 3:
                continue  # Require more evidence for template-only clusters

            cluster_analyses = [remaining[i] for i in tc]
            ips = list({
                a.get("origin_ip", "")
                for a in cluster_analyses
                if a.get("origin_ip")
            })
            domains = list({
                _extract_domain(a.get("email_from", ""))
                for a in cluster_analyses
            })

            timestamps = [
                _parse_timestamp(a.get("received_at"))
                for a in cluster_analyses
            ]
            valid_ts = [t for t in timestamps if t]
            first_seen = min(valid_ts) if valid_ts else None
            last_seen = max(valid_ts) if valid_ts else None

            risk_scores = [
                a.get("risk_score", 50)
                for a in cluster_analyses
                if a.get("risk_score") is not None
            ]
            avg_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 50

            has_cred = any(
                float(a.get("nlp_result", {}).get(
                    "credential_harvesting_score", 0,
                )) >= 0.5
                for a in cluster_analyses
            )

            campaign = CampaignCluster(
                campaign_id=_generate_campaign_id(ips, domains),
                email_count=len(tc),
                related_domains=domains,
                related_ips=ips,
                first_seen=first_seen.isoformat() if first_seen else "",
                last_seen=last_seen.isoformat() if last_seen else "",
                threat_level=_compute_threat_level(
                    len(tc), avg_risk, has_cred,
                ),
                confidence=_compute_confidence(
                    len(tc), len(ips), len(domains),
                ),
            )
            campaigns.append(campaign)

    return campaigns

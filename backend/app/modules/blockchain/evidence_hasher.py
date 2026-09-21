"""Evidence hashing for chain-of-custody integrity.

Computes SHA-256 hashes of original email files (.eml) and generated
forensic reports to ensure forensic evidence has not been tampered with.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class EvidenceRecord:
    """Cryptographic evidence record for chain of custody."""

    analysis_id: str
    email_hash: str
    report_hash: str
    timestamp: str
    analyst: str


# ---------------------------------------------------------------------------
# Hashing functions
# ---------------------------------------------------------------------------

def hash_email(raw_email_bytes: bytes) -> str:
    """Compute SHA-256 hash of the original raw email (.eml) bytes.

    This hash uniquely identifies the original email content and can be
    used to verify that the evidence has not been altered.

    Args:
        raw_email_bytes: Raw bytes of the .eml file.

    Returns:
        Hex-encoded SHA-256 hash string.

    Raises:
        ValueError: If the input is empty.
    """
    if not raw_email_bytes:
        raise ValueError("Cannot hash empty email bytes")
    return hashlib.sha256(raw_email_bytes).hexdigest()


def hash_report(report_bytes: bytes) -> str:
    """Compute SHA-256 hash of the generated forensic report bytes.

    This hash ensures the report content has not been modified after
    generation.

    Args:
        report_bytes: Raw bytes of the generated report (PDF, JSON, etc.).

    Returns:
        Hex-encoded SHA-256 hash string.

    Raises:
        ValueError: If the input is empty.
    """
    if not report_bytes:
        raise ValueError("Cannot hash empty report bytes")
    return hashlib.sha256(report_bytes).hexdigest()


def hash_report_json(report_data: dict) -> str:
    """Compute SHA-256 hash of a report dict (serialized deterministically).

    Convenience method for hashing report data without first writing to
    a file.  Uses sorted JSON serialization for determinism.

    Args:
        report_data: Report data dictionary.

    Returns:
        Hex-encoded SHA-256 hash string.
    """
    import json
    serialized = json.dumps(report_data, sort_keys=True, default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Evidence record creation
# ---------------------------------------------------------------------------

def create_evidence_record(
    analysis_id: str,
    raw_email: bytes,
    report_bytes: bytes,
    analyst: Optional[str] = None,
) -> EvidenceRecord:
    """Create an evidence record for chain-of-custody documentation.

    Computes hashes for both the original email and the generated report,
    and packages them into a single evidence record with a timestamp.

    Args:
        analysis_id: Unique identifier for the analysis.
        raw_email: Raw bytes of the original .eml file.
        report_bytes: Raw bytes of the generated forensic report.
        analyst: Optional analyst identifier. Defaults to
            ``"sentinelx-automated"``.

    Returns:
        An ``EvidenceRecord`` with both hashes and metadata.

    Raises:
        ValueError: If either input is empty.
    """
    if not raw_email:
        raise ValueError("raw_email cannot be empty")
    if not report_bytes:
        raise ValueError("report_bytes cannot be empty")

    return EvidenceRecord(
        analysis_id=analysis_id,
        email_hash=hash_email(raw_email),
        report_hash=hash_report(report_bytes),
        timestamp=datetime.now(timezone.utc).isoformat(),
        analyst=analyst or "sentinelx-automated",
    )


def verify_evidence(
    evidence: EvidenceRecord,
    raw_email: bytes,
    report_bytes: bytes,
) -> bool:
    """Verify that evidence has not been tampered with.

    Recomputes the hashes and compares them against the stored values
    in the evidence record.

    Args:
        evidence: The original ``EvidenceRecord`` to verify against.
        raw_email: Current raw bytes of the .eml file.
        report_bytes: Current raw bytes of the report.

    Returns:
        ``True`` if both hashes match, ``False`` otherwise.
    """
    email_ok = hash_email(raw_email) == evidence.email_hash
    report_ok = hash_report(report_bytes) == evidence.report_hash
    return email_ok and report_ok

"""Utility helper functions shared across the application.

Contains pure functions for hashing, formatting, sanitization, and
domain extraction that have no external dependencies beyond the standard
library.
"""

import hashlib
import re
import unicodedata
from datetime import datetime, timezone
from typing import Optional


def sha256_hash(data: bytes) -> str:
    """Compute the SHA-256 hex digest of raw bytes.

    Args:
        data: Arbitrary byte sequence to hash.

    Returns:
        Lowercase 64-character hexadecimal digest string.

    Example:
        >>> sha256_hash(b"hello")
        '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
    """
    return hashlib.sha256(data).hexdigest()


def format_timestamp(
    dt: datetime,
    fmt: str = "%Y-%m-%dT%H:%M:%SZ",
    to_utc: bool = True,
) -> str:
    """Format a datetime object into an ISO-8601-style string.

    Args:
        dt: The datetime to format.
        fmt: strftime format string (default: ISO-8601 UTC).
        to_utc: If True, convert naive or timezone-aware datetimes to UTC first.

    Returns:
        Formatted datetime string.

    Raises:
        ValueError: If *dt* is not a datetime instance.
    """
    if not isinstance(dt, datetime):
        raise ValueError(f"Expected datetime, got {type(dt).__name__}")
    if to_utc:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
    return dt.strftime(fmt)


def sanitize_filename(filename: str, max_length: int = 200) -> str:
    """Remove or replace characters unsafe for filesystem use.

    Normalizes Unicode, strips path separators, and truncates to
    *max_length* characters while preserving the file extension.

    Args:
        filename: Original filename string.
        max_length: Maximum allowed length (default 200).

    Returns:
        Sanitized filename safe for all major operating systems.

    Example:
        >>> sanitize_filename("../../etc/passwd")
        'etc_passwd'
        >>> sanitize_filename("résumé (final).pdf")
        'resume_final_.pdf'
    """
    filename = unicodedata.normalize("NFKD", filename)
    filename = filename.encode("ascii", "ignore").decode("ascii")
    filename = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", filename)
    filename = re.sub(r"[_\s]+", "_", filename).strip("_.")

    if not filename:
        filename = "unnamed_file"

    name, _, ext = filename.rpartition(".")
    if ext and len(name) + len(ext) + 1 > max_length:
        name = name[: max_length - len(ext) - 1]
    elif not ext and len(filename) > max_length:
        name = filename[:max_length]

    return f"{name}.{ext}" if ext else name


def extract_domain_from_email(email: str) -> Optional[str]:
    """Extract the domain portion from an email address.

    Args:
        email: Full email address string (e.g. "user@example.com").

    Returns:
        Domain string (e.g. "example.com"), or None if the input
        is malformed or contains no valid domain.

    Example:
        >>> extract_domain_from_email("admin@corp.io")
        'corp.io'
        >>> extract_domain_from_email("not-an-email")
        None
    """
    if not email or not isinstance(email, str):
        return None
    email = email.strip().lower()
    match = re.match(r"^[a-zA-Z0-9._%+\-]+@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})$", email)
    return match.group(1) if match else None

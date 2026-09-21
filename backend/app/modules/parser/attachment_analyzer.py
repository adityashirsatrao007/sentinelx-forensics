"""Attachment analysis module for SentinelX email forensics."""

from __future__ import annotations

import email.message
from dataclasses import dataclass, field
from pathlib import PurePosixPath


SUSPICIOUS_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd",
    ".msi", ".jar", ".zip", ".rar", ".7z",
    ".docm", ".xlsm",
})

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2",
})

EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".scr", ".msi", ".jar", ".bat", ".cmd",
    ".ps1", ".vbs", ".js",
})


@dataclass
class AttachmentInfo:
    """Metadata for a single email attachment."""
    filename: str
    content_type: str
    size: int
    content_id: str
    is_suspicious: bool = field(default=False, init=False, repr=False)
    is_archive: bool = field(default=False, init=False, repr=False)
    is_executable: bool = field(default=False, init=False, repr=False)
    extension: str = ""
    disposition: str = ""

    def __post_init__(self) -> None:
        ext = self.extension or _get_extension(self.filename)
        self.extension = ext
        self.is_suspicious = _is_suspicious(ext)
        self.is_archive = ext in ARCHIVE_EXTENSIONS
        self.is_executable = ext in EXECUTABLE_EXTENSIONS


def _get_extension(filename: str) -> str:
    """Return the lowercased file extension including the dot."""
    ext = PurePosixPath(filename).suffix.lower()
    return ext


def _is_suspicious(ext: str) -> bool:
    return ext in SUSPICIOUS_EXTENSIONS


def extract_attachments(msg: email.message.Message) -> list[AttachmentInfo]:
    """Extract metadata for every attachment in a parsed email message.

    Walks the MIME tree and yields an :class:`AttachmentInfo` for every
    part whose ``Content-Disposition`` is ``attachment`` (or for inline
    parts that carry a filename, which some MUAs use for real attachments).

    Args:
        msg: A ``email.message.Message`` (or ``EmailMessage``) instance.

    Returns:
        List of :class:`AttachmentInfo` objects.
    """
    attachments: list[AttachmentInfo] = []

    for part in msg.walk():
        content_disposition = str(part.get("Content-Disposition", ""))
        if "attachment" not in content_disposition and "inline" not in content_disposition:
            continue

        filename = part.get_filename() or ""
        if isinstance(filename, bytes):
            filename = filename.decode("utf-8", errors="replace")

        filename = _sanitize_filename(filename)
        if not filename:
            continue

        content_type = part.get_content_type() or "application/octet-stream"
        payload = part.get_payload(decode=True)
        size = len(payload) if payload else 0
        content_id = part.get("Content-ID", "").strip("<>")
        disposition = "attachment" if "attachment" in content_disposition else "inline"

        attachments.append(AttachmentInfo(
            filename=filename,
            content_type=content_type,
            size=size,
            content_id=content_id,
            extension=_get_extension(filename),
            disposition=disposition,
        ))

    return attachments


def _sanitize_filename(name: str) -> str:
    """Strip path components and control characters from a filename."""
    if not name:
        return ""
    name = PurePosixPath(name).name
    name = "".join(ch for ch in name if ch.isprintable())
    return name.strip(". ")

"""DKIM (DomainKeys Identified Mail) signature verifier.

Verifies DKIM signatures by checking body hash and header signature
against the public key published in DNS.
"""

from __future__ import annotations

import base64
import email.message
import hashlib
import logging
import re
from dataclasses import dataclass, field
from typing import Optional

import dns.resolver
import dns.exception

logger = logging.getLogger(__name__)

MAX_BODY_HASH_LENGTH = 65536
CANONICALIZATION_RE = re.compile(r"^(simple|relaxed)(:(simple|relaxed))?$")


@dataclass
class DKIMResult:
    """Result of a DKIM verification."""

    result: str  # PASS, FAIL, NONE, TEMPERROR
    domain: str = ""
    selector: str = ""
    body_canonicalization: str = "simple"
    header_canonicalization: str = "simple"
    signed_headers: list[str] = field(default_factory=list)
    explanation: str = ""


class DKIMVerifier:
    """DKIM signature verifier."""

    def verify(self, raw_email: bytes, dkim_signature_header: str) -> DKIMResult:
        """Verify a DKIM-Signature header against raw email content.

        1. Parse DKIM-Signature header to extract d=, s=, h=, b=, bh=
        2. Fetch public key from selector._domainkey.domain DNS TXT record
        3. Verify body hash (bh=)
        4. Verify header signature (b=)

        Args:
            raw_email: Raw email bytes (headers + body).
            dkim_signature_header: Value of the DKIM-Signature header (without the header name).

        Returns:
            DKIMResult with verification outcome.
        """
        params = self._parse_dkim_signature(dkim_signature_header)
        if params is None:
            return DKIMResult(
                result="FAIL",
                explanation="Failed to parse DKIM-Signature header",
            )

        domain = params.get("d", "")
        selector = params.get("s", "")
        bh_b64 = params.get("bh", "")
        sig_b64 = params.get("b", "")
        header_canon = params.get("c", "simple")
        body_canon = params.get("c", "simple").split(":")[0] if ":" in params.get("c", "simple") else params.get("c", "simple")
        signed_headers_str = params.get("h", "")
        signed_headers = [h.strip().lower() for h in signed_headers_str.split(":")]

        if not all([domain, selector, bh_b64, sig_b64]):
            return DKIMResult(
                result="FAIL",
                domain=domain,
                selector=selector,
                explanation="Missing required DKIM-Signature parameters (d, s, bh, b)",
            )

        # Fetch public key
        public_key = self._fetch_public_key(domain, selector)
        if public_key is None:
            return DKIMResult(
                result="TEMPERROR",
                domain=domain,
                selector=selector,
                signed_headers=signed_headers,
                body_canonicalization=body_canon,
                header_canonicalization=header_canon,
                explanation=f"Could not fetch public key for {selector}._domainkey.{domain}",
            )

        # Split raw email into headers and body
        header_section, body_section = self._split_email(raw_email)

        # Verify body hash
        body_hash_ok = self._verify_body_hash(body_section, bh_b64, body_canon)
        if not body_hash_ok:
            return DKIMResult(
                result="FAIL",
                domain=domain,
                selector=selector,
                signed_headers=signed_headers,
                body_canonicalization=body_canon,
                header_canonicalization=header_canon,
                explanation="Body hash mismatch (bh= verification failed)",
            )

        # Verify header signature
        sig_ok = self._verify_signature(header_section, sig_b64, signed_headers, header_canon, public_key)
        if not sig_ok:
            return DKIMResult(
                result="FAIL",
                domain=domain,
                selector=selector,
                signed_headers=signed_headers,
                body_canonicalization=body_canon,
                header_canonicalization=header_canon,
                explanation="Header signature verification failed (b= mismatch)",
            )

        return DKIMResult(
            result="PASS",
            domain=domain,
            selector=selector,
            signed_headers=signed_headers,
            body_canonicalization=body_canon,
            header_canonicalization=header_canon,
            explanation=f"DKIM signature verified successfully for {selector}._domainkey.{domain}",
        )

    def _parse_dkim_signature(self, header: str) -> Optional[dict[str, str]]:
        """Parse a DKIM-Signature header into a dict of tag=value pairs.

        Handles folded headers (continuation lines starting with whitespace).
        """
        # Unfold continuation lines
        header = re.sub(r"\r?\n[ \t]+", " ", header)

        params: dict[str, str] = {}
        parts = header.split(";")
        for part in parts:
            part = part.strip()
            if "=" in part:
                key, _, value = part.partition("=")
                key = key.strip().lower()
                value = value.strip()
                if key and value:
                    params[key] = value

        return params if params else None

    def _fetch_public_key(self, domain: str, selector: str) -> Optional[str]:
        """Fetch DKIM public key from DNS TXT record."""
        rr_name = f"{selector}._domainkey.{domain}"

        try:
            answers = dns.resolver.resolve(rr_name, "TXT")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException) as e:
            logger.warning("DKIM DNS lookup failed for %s: %s", rr_name, e)
            return None

        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
            txt = txt.strip()

            # Parse the TXT record for p= tag
            tags = self._parse_dkim_tags(txt)
            public_key_b64 = tags.get("p", "")
            if not public_key_b64:
                # Empty p= means key is revoked
                continue

            return public_key_b64

        return None

    def _parse_dkim_tags(self, txt: str) -> dict[str, str]:
        """Parse semicolon-separated DKIM tag=value pairs from a TXT record."""
        tags: dict[str, str] = {}
        for part in txt.split(";"):
            part = part.strip()
            if "=" in part:
                key, _, value = part.partition("=")
                tags[key.strip()] = value.strip()
        return tags

    def _split_email(self, raw_email: bytes) -> tuple[bytes, bytes]:
        """Split raw email into headers and body sections."""
        # Find the blank line separating headers from body
        separators = [b"\r\n\r\n", b"\n\n"]
        for sep in separators:
            idx = raw_email.find(sep)
            if idx != -1:
                return raw_email[:idx], raw_email[idx + len(sep) :]
        return raw_email, b""

    def _verify_body_hash(self, body: bytes, expected_b64: str, canonicalization: str) -> bool:
        """Verify the body hash against bh= parameter."""
        try:
            expected_hash = base64.b64decode(expected_b64)
        except Exception:
            return False

        if canonicalization == "relaxed":
            body = self._relaxed_body(body)

        body_hash = hashlib.sha256(body).digest()
        return body_hash == expected_hash

    def _verify_signature(
        self,
        headers: bytes,
        sig_b64: str,
        signed_headers: list[str],
        canonicalization: str,
        public_key_b64: str,
    ) -> bool:
        """Verify the header signature (b=) against the signed data."""
        try:
            signature = base64.b64decode(sig_b64)
            public_key_der = base64.b64decode(public_key_b64)
        except Exception:
            return False

        # Build the signed headers string
        canonical_headers = self._canonicalize_headers(headers, signed_headers, canonicalization)
        if canonical_headers is None:
            return False

        # Verify using Python's built-in crypto
        return self._rsa_verify(canonical_headers, signature, public_key_der)

    def _canonicalize_headers(
        self,
        raw_headers: bytes,
        signed_headers: list[str],
        canonicalization: str,
    ) -> Optional[bytes]:
        """Canonicalize and extract the signed portion of headers."""
        header_text = raw_headers.decode("utf-8", errors="replace")

        # Parse all headers into a list of (name, value) pairs
        all_headers: list[tuple[str, str]] = []
        current_name = ""
        current_value = ""

        for line in header_text.split("\n"):
            line = line.rstrip("\r")
            if line.startswith((" ", "\t")) and current_name:
                # Continuation line
                current_value += " " + line.strip()
            else:
                if current_name:
                    all_headers.append((current_name, current_value))
                if ":" in line:
                    current_name, _, current_value = line.partition(":")
                    current_name = current_name.strip().lower()
                    current_value = current_value.strip()
                else:
                    current_name = ""
                    current_value = ""

        if current_name:
            all_headers.append((current_name, current_value))

        # Build signed headers in the order specified by h= tag
        signed_parts: list[str] = []
        header_dict: dict[str, list[str]] = {}
        for name, value in all_headers:
            header_dict.setdefault(name, []).append(value)

        for hdr_name in signed_headers:
            hdr_lower = hdr_name.lower().strip()
            if hdr_lower in header_dict:
                for val in header_dict[hdr_lower]:
                    if canonicalization == "relaxed":
                        val = self._relaxed_header_value(val)
                    signed_parts.append(f"{hdr_lower}:{val}")

        if not signed_parts:
            return None

        signed_data = "\r\n".join(signed_parts) + "\r\n"
        return signed_data.encode("utf-8")

    def _relaxed_body(self, body: bytes) -> bytes:
        """Apply relaxed body canonicalization.

        - Remove trailing whitespace on each line
        - Collapse multiple empty lines into a single newline
        - Ensure trailing newline
        """
        lines = body.decode("utf-8", errors="replace").split("\n")
        # Remove trailing whitespace from each line
        lines = [line.rstrip() for line in lines]
        # Collapse multiple empty lines
        result: list[str] = []
        prev_empty = False
        for line in lines:
            if not line:
                if not prev_empty:
                    result.append("")
                prev_empty = True
            else:
                result.append(line)
                prev_empty = False

        output = "\n".join(result)
        if not output.endswith("\n"):
            output += "\n"
        return output.encode("utf-8")

    def _relaxed_header_value(self, value: str) -> str:
        """Apply relaxed header value canonicalization.

        - Strip leading/trailing whitespace
        - Collapse internal whitespace to a single space
        """
        return " ".join(value.split())

    def _rsa_verify(self, data: bytes, signature: bytes, public_key_der: bytes) -> bool:
        """Verify RSA-SHA256 signature using the public key.

        Tries to use cryptography library; falls back to a basic check if unavailable.
        """
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, utils

            public_key = serialization.load_der_public_key(public_key_der)
            if not hasattr(public_key, "verify"):
                # Not an RSA key or unsupported type
                return False

            public_key.verify(
                signature,
                data,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            return True
        except ImportError:
            logger.warning("cryptography library not available; cannot verify DKIM signature")
            return False
        except Exception as e:
            logger.info("DKIM signature verification failed: %s", e)
            return False


def verify_dkim(raw_email: bytes, dkim_signature_header: str) -> DKIMResult:
    """Convenience function to verify a DKIM signature.

    Args:
        raw_email: Raw email bytes (headers + body).
        dkim_signature_header: Value of the DKIM-Signature header.

    Returns:
        DKIMResult with verification outcome.
    """
    verifier = DKIMVerifier()
    return verifier.verify(raw_email, dkim_signature_header)

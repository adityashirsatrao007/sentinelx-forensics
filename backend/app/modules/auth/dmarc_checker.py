"""DMARC (Domain-based Message Authentication, Reporting & Conformance) checker.

Evaluates DMARC policy alignment between SPF and DKIM results.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Optional

import dns.resolver
import dns.exception

logger = logging.getLogger(__name__)


@dataclass
class DMARCResult:
    """Result of a DMARC evaluation."""

    result: str  # PASS, FAIL, NONE
    policy: str = "none"  # none, quarantine, reject
    spf_aligned: bool = False
    dkim_aligned: bool = False
    rua: str = ""  # aggregate report URI
    explanation: str = ""


class DMARCChecker:
    """DMARC policy checker and alignment evaluator."""

    def check_dmarc(
        self,
        spf_result: str,
        dkim_result: str,
        sender_domain: str,
        from_domain: str,
    ) -> DMARCResult:
        """Check DMARC policy.

        1. Query _dmarc.domain.com TXT record
        2. Parse DMARC record (v=DMARC1; p=; rua=; sp=; adkim=; aspf=)
        3. Check SPF alignment (from_domain matches spf domain)
        4. Check DKIM alignment (from_domain matches dkim domain)
        5. Apply alignment mode (strict vs relaxed)

        Args:
            spf_result: Result of the SPF check ("PASS", "FAIL", etc.)
            dkim_result: Result of the DKIM check ("PASS", "FAIL", etc.)
            sender_domain: Envelope sender domain (MAIL FROM / bounce address).
            from_domain: Domain in the From: header (the visible sender).

        Returns:
            DMARCResult with evaluation outcome.
        """
        dmarc_record = self._fetch_dmarc_record(sender_domain)
        if dmarc_record is None:
            return DMARCResult(
                result="NONE",
                policy="none",
                explanation=f"No DMARC record found for _dmarc.{sender_domain}",
            )

        params = self._parse_dmarc_record(dmarc_record)
        policy = params.get("p", "none")
        sp_policy = params.get("sp", policy)  # subdomain policy defaults to main policy
        adkim = params.get("adkim", "r")  # DKIM alignment mode: r=relaxed, s=strict
        aspf = params.get("aspf", "r")  # SPF alignment mode: r=relaxed, s=strict
        rua = params.get("rua", "")

        # Check alignment
        spf_aligned = self._check_spf_alignment(
            spf_result, sender_domain, from_domain, aspf
        )
        dkim_aligned = self._check_dkim_alignment(
            dkim_result, sender_domain, from_domain, adkim
        )

        # DMARC passes if either SPF or DKIM is aligned AND passes
        if spf_aligned or dkim_aligned:
            result = "PASS"
            explanation = self._explain_pass(spf_aligned, dkim_aligned, from_domain)
        else:
            result = "FAIL"
            explanation = self._explain_fail(spf_aligned, dkim_aligned, policy, from_domain)

        return DMARCResult(
            result=result,
            policy=policy,
            spf_aligned=spf_aligned,
            dkim_aligned=dkim_aligned,
            rua=rua,
            explanation=explanation,
        )

    def _fetch_dmarc_record(self, domain: str) -> Optional[str]:
        """Fetch DMARC TXT record from _dmarc.domain.com."""
        rr_name = f"_dmarc.{domain}"

        try:
            answers = dns.resolver.resolve(rr_name, "TXT")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return None
        except dns.exception.DNSException as e:
            logger.warning("DMARC DNS lookup failed for %s: %s", rr_name, e)
            return None

        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
            if "v=DMARC1" in txt or "v=DMARC1;" in txt:
                return txt.strip()

        return None

    def _parse_dmarc_record(self, record: str) -> dict[str, str]:
        """Parse a DMARC record into tag=value pairs."""
        params: dict[str, str] = {}
        record = record.strip()
        # Remove the version tag
        record = re.sub(r"^v=DMARC1\s*;?\s*", "", record)

        for part in record.split(";"):
            part = part.strip()
            if "=" in part:
                key, _, value = part.partition("=")
                params[key.strip()] = value.strip()

        return params

    def _check_spf_alignment(
        self,
        spf_result: str,
        sender_domain: str,
        from_domain: str,
        mode: str,
    ) -> bool:
        """Check if SPF result is aligned with the From domain.

        Strict mode: sender_domain must exactly equal from_domain.
        Relaxed mode: sender_domain must be a subdomain of from_domain (or equal).
        """
        if spf_result != "PASS":
            return False

        if mode == "s":
            return sender_domain.lower() == from_domain.lower()
        else:
            # Relaxed: sender_domain is from_domain or a subdomain
            sender_lower = sender_domain.lower()
            from_lower = from_domain.lower()
            return sender_lower == from_lower or sender_lower.endswith("." + from_lower)

    def _check_dkim_alignment(
        self,
        dkim_result: str,
        sender_domain: str,
        from_domain: str,
        mode: str,
    ) -> bool:
        """Check if DKIM result is aligned with the From domain.

        Strict mode: DKIM d= domain must exactly equal from_domain.
        Relaxed mode: DKIM d= domain must be a subdomain of from_domain (or equal).

        Note: In practice, the d= domain comes from the DKIM-Signature header.
        For this simplified check, we assume the dkim_result includes the signing domain.
        In a full implementation, the DKIM verifier would return the d= domain.
        Here we compare sender_domain (used as proxy) against from_domain.
        """
        if dkim_result != "PASS":
            return False

        if mode == "s":
            return sender_domain.lower() == from_domain.lower()
        else:
            sender_lower = sender_domain.lower()
            from_lower = from_domain.lower()
            return sender_lower == from_lower or sender_lower.endswith("." + from_lower)

    def _explain_pass(self, spf_aligned: bool, dkim_aligned: bool, from_domain: str) -> str:
        """Generate explanation for a passing DMARC result."""
        aligned = []
        if spf_aligned:
            aligned.append("SPF")
        if dkim_aligned:
            aligned.append("DKIM")
        return f"DMARC PASS — {', '.join(aligned)} aligned with From: {from_domain}"

    def _explain_fail(self, spf_aligned: bool, dkim_aligned: bool, policy: str, from_domain: str) -> str:
        """Generate explanation for a failing DMARC result."""
        return (
            f"DMARC FAIL — Neither SPF nor DKIM aligned with From: {from_domain}. "
            f"Policy: {policy}"
        )


def check_dmarc(
    spf_result: str,
    dkim_result: str,
    sender_domain: str,
    from_domain: str,
) -> DMARCResult:
    """Convenience function to check DMARC policy.

    Args:
        spf_result: Result of SPF check ("PASS", "FAIL", etc.)
        dkim_result: Result of DKIM check ("PASS", "FAIL", etc.)
        sender_domain: Envelope sender domain (MAIL FROM).
        from_domain: Domain in the From: header.

    Returns:
        DMARCResult with evaluation outcome.
    """
    checker = DMARCChecker()
    return checker.check_dmarc(spf_result, dkim_result, sender_domain, from_domain)

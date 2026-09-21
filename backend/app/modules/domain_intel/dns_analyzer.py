"""Comprehensive DNS analysis for domain intelligence."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

import dns.resolver
import dns.exception

logger = logging.getLogger(__name__)


@dataclass
class DNSAnalysis:
    """DNS analysis result for a domain."""

    domain: str
    mx_records: list[dict]
    a_records: list[str]
    txt_records: list[str]
    ns_records: list[str]
    has_spf: bool
    has_dmarc: bool
    mx_mismatch: bool

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "domain": self.domain,
            "mx_records": self.mx_records,
            "a_records": self.a_records,
            "txt_records": self.txt_records,
            "ns_records": self.ns_records,
            "has_spf": self.has_spf,
            "has_dmarc": self.has_dmarc,
            "mx_mismatch": self.mx_mismatch,
        }


def _query_records(domain: str, rtype: str) -> list:
    """
    Safely query DNS records of a given type.

    Args:
        domain: The domain to query.
        rtype: DNS record type (A, MX, TXT, NS, etc.).

    Returns:
        List of dns.resolver.Rdata objects, or empty list on failure.
    """
    try:
        answers = dns.resolver.resolve(domain, rtype)
        return list(answers)
    except dns.resolver.NoAnswer:
        logger.debug("No %s records for %s", rtype, domain)
        return []
    except dns.resolver.NXDOMAIN:
        logger.debug("Domain %s does not exist", domain)
        return []
    except dns.exception.DNSException as exc:
        logger.warning("DNS query failed for %s %s: %s", domain, rtype, exc)
        return []


def _extract_mx(records: list) -> list[dict]:
    """
    Extract MX records into a list of dicts with preference and exchange.

    Args:
        records: List of MX rdata objects.

    Returns:
        List of dicts with 'priority' and 'exchange' keys.
    """
    mx_list = []
    for r in records:
        mx_list.append(
            {
                "priority": r.preference,
                "exchange": str(r.exchange).rstrip("."),
            }
        )
    mx_list.sort(key=lambda x: x["priority"])
    return mx_list


def _check_mx_mismatch(domain: str, mx_records: list[dict]) -> bool:
    """
    Detect MX mismatch: MX records pointing to infrastructure of a different domain.

    A simple heuristic: if no MX exchange shares a parent domain with the queried
    domain, flag it as a mismatch.

    Args:
        domain: The queried domain.
        mx_records: List of MX record dicts.

    Returns:
        True if MX records appear to point to unrelated infrastructure.
    """
    if not mx_records:
        return False

    domain_parts = domain.lower().split(".")
    parent_domain = ".".join(domain_parts[-2:]) if len(domain_parts) >= 2 else domain

    for mx in mx_records:
        exchange = mx["exchange"].lower()
        if parent_domain in exchange:
            return False

    return True


def analyze_dns(domain: str) -> DNSAnalysis:
    """
    Comprehensive DNS analysis for a domain.

    Queries MX, A, TXT, and NS records. Checks for SPF and DMARC
    record presence. Detects MX mismatch pointing to different infrastructure.

    Args:
        domain: The domain name to analyze.

    Returns:
        DNSAnalysis with all DNS intelligence.
    """
    domain = domain.strip().lower()

    mx_raw = _query_records(domain, "MX")
    a_raw = _query_records(domain, "A")
    txt_raw = _query_records(domain, "TXT")
    ns_raw = _query_records(domain, "NS")

    mx_records = _extract_mx(mx_raw)
    a_records = sorted(set(str(r) for r in a_raw))
    txt_records = sorted(set(str(r) for r in txt_raw))
    ns_records = sorted(set(str(r).rstrip(".") for r in ns_raw))

    has_spf = any("v=spf1" in txt for txt in txt_records)
    has_dmarc = False
    dmarc_raw = _query_records(f"_dmarc.{domain}", "TXT")
    for r in dmarc_raw:
        txt_val = str(r)
        if "v=DMARC1" in txt_val:
            has_dmarc = True
            break

    mx_mismatch = _check_mx_mismatch(domain, mx_records)

    return DNSAnalysis(
        domain=domain,
        mx_records=mx_records,
        a_records=a_records,
        txt_records=txt_records,
        ns_records=ns_records,
        has_spf=has_spf,
        has_dmarc=has_dmarc,
        mx_mismatch=mx_mismatch,
    )

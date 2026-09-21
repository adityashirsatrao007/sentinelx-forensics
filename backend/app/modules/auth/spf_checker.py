"""SPF (Sender Policy Framework) record checker.

Validates that the sending IP is authorized to send mail on behalf of a domain.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Optional

import dns.resolver
import dns.rdatatype
import dns.exception

logger = logging.getLogger(__name__)

MAX_DNS_LOOKUPS = 10
MAX_INCLUDE_DEPTH = 10


@dataclass
class SPFResult:
    """Result of an SPF evaluation."""

    result: str  # PASS, FAIL, SOFTFAIL, NEUTRAL, NONE, TEMPERROR
    domain: str
    sender_ip: str
    explanation: str = ""


class SPFChecker:
    """SPF record checker and evaluator."""

    def __init__(self) -> None:
        self._lookup_count = 0

    def check_spf(self, sender_ip: str, sender_domain: str) -> SPFResult:
        """Check SPF record for a domain.

        1. Query DNS TXT record for sender_domain
        2. Parse SPF record (v=spf1 ...)
        3. Evaluate mechanisms: ip4, ip6, include, mx, a, exists, all
        4. Return PASS/FAIL/SOFTFAIL/NEUTRAL

        Args:
            sender_ip: IP address of the mail server.
            sender_domain: Domain claimed by the sender (MAIL FROM / envelope sender).

        Returns:
            SPFResult with evaluation outcome.
        """
        self._lookup_count = 0

        try:
            ip_obj = ipaddress.ip_address(sender_ip)
        except ValueError:
            return SPFResult(
                result="TEMPERROR",
                domain=sender_domain,
                sender_ip=sender_ip,
                explanation=f"Invalid IP address: {sender_ip}",
            )

        try:
            spf_record = self._fetch_spf_record(sender_domain)
        except SPFException as e:
            return SPFResult(
                result="TEMPERROR",
                domain=sender_domain,
                sender_ip=sender_ip,
                explanation=str(e),
            )

        if spf_record is None:
            return SPFResult(
                result="NONE",
                domain=sender_domain,
                sender_ip=sender_ip,
                explanation=f"No SPF record found for {sender_domain}",
            )

        result = self._evaluate(spf_record, ip_obj, sender_domain, depth=0)
        return SPFResult(
            result=result,
            domain=sender_domain,
            sender_ip=sender_ip,
            explanation=self._explain(result, sender_domain, sender_ip),
        )

    def _fetch_spf_record(self, domain: str) -> Optional[str]:
        """Fetch the SPF TXT record for a domain."""
        if self._lookup_count >= MAX_DNS_LOOKUPS:
            raise SPFException("Maximum DNS lookup limit exceeded")

        self._lookup_count += 1

        try:
            answers = dns.resolver.resolve(domain, "TXT")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return None
        except dns.exception.DNSException as e:
            raise SPFException(f"DNS lookup failed for {domain}: {e}") from e

        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
            if txt.strip().startswith("v=spf1"):
                return txt.strip()

        return None

    def _evaluate(
        self,
        spf_record: str,
        ip: ipaddress.IPAddress,
        domain: str,
        depth: int,
    ) -> str:
        """Evaluate an SPF record against an IP address.

        Walks mechanisms left-to-right; returns on first definitive match.
        """
        if depth > MAX_INCLUDE_DEPTH:
            return "TEMPERROR"

        tokens = spf_record.split()
        if not tokens or tokens[0] != "v=spf1":
            return "NONE"

        for token in tokens[1:]:
            mechanism, qualifier = self._parse_mechanism(token)

            if mechanism is None:
                continue

            match = False

            if mechanism == "all":
                match = True

            elif mechanism.startswith("ip4:"):
                match = self._check_ip4(mechanism[4:], ip)

            elif mechanism.startswith("ip6:"):
                match = self._check_ip6(mechanism[4:], ip)

            elif mechanism.startswith("include:"):
                include_domain = mechanism[8:]
                include_result = self._handle_include(include_domain, ip, depth)
                if include_result == "PASS":
                    return "PASS"
                elif include_result in ("FAIL", "SOFTFAIL", "NEUTRAL"):
                    return include_result if qualifier == "+" else self._apply_qualifier(qualifier, match)
                continue  # TEMPERROR or NONE from include, keep evaluating

            elif mechanism == "a" or mechanism.startswith("a:"):
                a_domain = mechanism[2:] if mechanism.startswith("a:") else domain
                match = self._check_a_record(a_domain, ip)

            elif mechanism == "mx" or mechanism.startswith("mx:"):
                mx_domain = mechanism[3:] if mechanism.startswith("mx:") else domain
                match = self._check_mx_record(mx_domain, ip)

            elif mechanism.startswith("exists:"):
                exists_domain = mechanism[7:]
                match = self._check_exists(exists_domain)

            else:
                continue

            if match:
                return self._apply_qualifier(qualifier, True)

        return "NEUTRAL"

    def _parse_mechanism(self, token: str) -> tuple[Optional[str], str]:
        """Parse a single SPF token into (mechanism, qualifier)."""
        qualifier = "+"
        if token[0] in ("+", "-", "~", "?"):
            qualifier = token[0]
            token = token[1:]

        if not token:
            return None, qualifier

        prefixes = ("ip4:", "ip6:", "include:", "a:", "mx:", "exists:", "a", "mx", "all")
        for prefix in prefixes:
            if token == prefix or token.startswith(prefix):
                return token, qualifier

        return None, qualifier

    def _apply_qualifier(self, qualifier: str, matched: bool) -> str:
        """Apply SPF qualifier to a match result."""
        if not matched:
            return "NEUTRAL"
        if qualifier == "+":
            return "PASS"
        if qualifier == "-":
            return "FAIL"
        if qualifier == "~":
            return "SOFTFAIL"
        return "NEUTRAL"

    def _check_ip4(self, cidr: str, ip: ipaddress.IPAddress) -> bool:
        """Check if IP matches an ip4 mechanism (CIDR or single IP)."""
        try:
            if "/" in cidr:
                network = ipaddress.IPv4Network(cidr, strict=False)
                return ipversion_matches(ip, network)
            else:
                target = ipaddress.ip_address(cidr)
                return ip == target
        except ValueError:
            return False

    def _check_ip6(self, cidr: str, ip: ipaddress.IPAddress) -> bool:
        """Check if IP matches an ip6 mechanism."""
        try:
            if "/" in cidr:
                network = ipaddress.IPv6Network(cidr, strict=False)
                return ipversion_matches(ip, network)
            else:
                target = ipaddress.ip_address(cidr)
                return ip == target
        except ValueError:
            return False

    def _check_a_record(self, domain: str, ip: ipaddress.IPAddress) -> bool:
        """Check if IP matches A record(s) of domain."""
        if self._lookup_count >= MAX_DNS_LOOKUPS:
            return False
        self._lookup_count += 1

        try:
            answers = dns.resolver.resolve(domain, "A")
            for rdata in answers:
                if ipaddress.ip_address(rdata.address) == ip:
                    return True
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            pass
        return False

    def _check_mx_record(self, domain: str, ip: ipaddress.IPAddress) -> bool:
        """Check if IP matches MX record(s) of domain."""
        if self._lookup_count >= MAX_DNS_LOOKUPS:
            return False
        self._lookup_count += 1

        try:
            answers = dns.resolver.resolve(domain, "MX")
            for rdata in answers:
                mx_host = str(rdata.exchange).rstrip(".")
                try:
                    mx_answers = dns.resolver.resolve(mx_host, "A")
                    for mx_rdata in mx_answers:
                        if ipaddress.ip_address(mx_rdata.address) == ip:
                            return True
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
                    continue
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            pass
        return False

    def _check_exists(self, domain: str) -> bool:
        """Check if an A record exists for the domain."""
        if self._lookup_count >= MAX_DNS_LOOKUPS:
            return False
        self._lookup_count += 1

        try:
            dns.resolver.resolve(domain, "A")
            return True
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            return False

    def _handle_include(self, include_domain: str, ip: ipaddress.IPAddress, depth: int) -> str:
        """Recursively process an include mechanism."""
        if self._lookup_count >= MAX_DNS_LOOKUPS:
            return "TEMPERROR"

        spf_record = self._fetch_spf_record(include_domain)
        if spf_record is None:
            return "TEMPERROR"

        return self._evaluate(spf_record, ip, include_domain, depth + 1)

    def _explain(self, result: str, domain: str, ip: str) -> str:
        """Generate a human-readable explanation."""
        explanations = {
            "PASS": f"{ip} is authorized to send mail for {domain}",
            "FAIL": f"{ip} is NOT authorized to send mail for {domain}",
            "SOFTFAIL": f"{ip} is not authorized (softfail) for {domain} — message should be accepted but marked",
            "NEUTRAL": f"No explicit authorization claim for {ip} regarding {domain}",
            "NONE": f"No SPF record found for {domain}",
            "TEMPERROR": f"Temporary DNS error while checking SPF for {domain}",
        }
        return explanations.get(result, f"SPF result: {result}")


class SPFException(Exception):
    """Raised when an SPF lookup encounters a transient error."""


def ipversion_matches(ip: ipaddress.IPAddress, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Check if an IP address belongs to a network."""
    try:
        if isinstance(network, ipaddress.IPv4Network) and isinstance(ip, ipaddress.IPv4Address):
            return ip in network
        if isinstance(network, ipaddress.IPv6Network) and isinstance(ip, ipaddress.IPv6Address):
            return ip in network
        return False
    except TypeError:
        return False


def check_spf(sender_ip: str, sender_domain: str) -> SPFResult:
    """Convenience function to check SPF for a sender.

    Args:
        sender_ip: IP address of the sending mail server.
        sender_domain: Envelope sender domain (MAIL FROM).

    Returns:
        SPFResult with evaluation outcome.
    """
    checker = SPFChecker()
    return checker.check_spf(sender_ip, sender_domain)

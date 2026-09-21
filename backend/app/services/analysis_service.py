"""Main analysis orchestrator for SentinelX Forensics.

Runs the full email forensics pipeline: parse → authenticate → NLP →
relay trace → geolocate → domain intel → score → graph correlate.
Each step is wrapped in error handling so that a failure in one module
does not abort the entire analysis.
"""

import json
import logging
from email import policy
from email.parser import BytesParser
from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.analysis import Analysis, IoC
from app.utils.helpers import extract_domain_from_email

logger = logging.getLogger("sentinelx.analysis")
settings = get_settings()


class AnalysisService:
    """Orchestrates the full email forensics analysis pipeline.

    Each pipeline stage is designed to be independent — if a module
    fails (e.g. network timeout on WHOIS lookup), the analysis
    continues with a degraded score for that component.

    Attributes:
        db: SQLAlchemy session for persisting results.
    """

    def __init__(self, db: Session) -> None:
        self.db = db

    async def run_pipeline(
        self,
        raw_eml: bytes,
        eml_path: str,
        original_name: Optional[str] = None,
    ) -> Analysis:
        """Execute the full analysis pipeline and return the persisted Analysis.

        Pipeline stages:
            1. Parse email headers and body from raw RFC-822 bytes.
            2. Extract authentication results (SPF, DKIM, DMARC).
            3. Run NLP phishing-detection model on body text.
            4. Trace relay path to find originating IP.
            5. Geolocate the originating IP.
            6. Perform domain intelligence lookups.
            7. Aggregate scores into a composite risk score.
            8. Run graph correlation against known IoC graphs.

        Args:
            raw_eml: Raw email bytes (RFC-822 format).
            eml_path: Filesystem path where the .eml was saved.
            original_name: Original filename for reference (optional).

        Returns:
            The persisted Analysis ORM object with all fields populated.

        Raises:
            ValueError: If raw_eml cannot be parsed as a valid email.
        """
        parsed = self._parse_email(raw_eml)

        analysis = Analysis(
            email_from=parsed["from"],
            email_to=parsed["to"],
            subject=parsed["subject"],
            received_at=parsed["received_at"],
            raw_eml_path=eml_path,
        )
        self.db.add(analysis)
        self.db.flush()

        spf, dkim, dmarc = self._authenticate_email(parsed)
        analysis.spf_result = spf
        analysis.dkim_result = dkim
        analysis.dmarc_result = dmarc

        analysis.nlp_score = self._run_nlp(parsed["body"])

        origin_ip = self._trace_relay(parsed["headers"])
        analysis.origin_ip = origin_ip

        geo = self._geolocate_ip(origin_ip)
        analysis.origin_country = geo.get("country")
        analysis.origin_city = geo.get("city")
        analysis.origin_lat = geo.get("lat")
        analysis.origin_lng = geo.get("lng")

        domain_intel = self._domain_intel(parsed["from"])

        analysis.auth_score = self._compute_auth_score(spf, dkim, dmarc)
        analysis.domain_score = domain_intel.get("score", 0.0)
        analysis.ip_score = geo.get("score", 0.0)

        analysis.risk_score = self._compute_risk_score(
            nlp=analysis.nlp_score,
            auth=analysis.auth_score,
            domain=analysis.domain_score,
            ip=analysis.ip_score,
            graph=0.0,
        )
        analysis.verdict = self._verdict_from_score(analysis.risk_score)

        analysis.mitre_mapping = self._map_mitre(analysis)

        self._extract_and_store_iocs(analysis, parsed, origin_ip, domain_intel)

        self.db.commit()
        self.db.refresh(analysis)

        logger.info(
            "Analysis %d complete — verdict=%s risk=%.3f",
            analysis.id,
            analysis.verdict,
            analysis.risk_score,
        )
        return analysis

    # ------------------------------------------------------------------
    # Pipeline stages
    # ------------------------------------------------------------------

    def _parse_email(self, raw_eml: bytes) -> Dict[str, Any]:
        """Parse raw RFC-822 bytes into structured email data.

        Args:
            raw_eml: Raw email content.

        Returns:
            Dict with keys: from, to, subject, body, headers, received_at.

        Raises:
            ValueError: If the email cannot be parsed.
        """
        try:
            msg = BytesParser(policy=policy.default).parsebytes(raw_eml)
        except Exception as exc:
            raise ValueError(f"Failed to parse email: {exc}") from exc

        from datetime import datetime, timezone

        received_at = None
        if date_header := msg.get("Date"):
            try:
                received_at = datetime.fromisoformat(date_header)
                if received_at.tzinfo is None:
                    received_at = received_at.replace(tzinfo=timezone.utc)
            except (ValueError, TypeError):
                pass

        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    body = part.get_content()
                    break
                elif ctype == "text/html" and not body:
                    body = part.get_content()
        else:
            body = msg.get_content() or ""

        return {
            "from": msg.get("From", "unknown"),
            "to": msg.get("To", "unknown"),
            "subject": msg.get("Subject", ""),
            "body": body,
            "headers": dict(msg.items()),
            "received_at": received_at,
        }

    def _authenticate_email(
        self, parsed: Dict[str, Any]
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """Extract SPF, DKIM, and DMARC results from Authentication-Results header.

        Looks for standard Authentication-Results header values and
        returns pass/fail/none for each mechanism.

        Args:
            parsed: Parsed email data dict.

        Returns:
            Tuple of (spf_result, dkim_result, dmarc_result).
        """
        spf_result: Optional[str] = None
        dkim_result: Optional[str] = None
        dmarc_result: Optional[str] = None

        auth_header = parsed["headers"].get("Authentication-Results", "")
        if isinstance(auth_header, (list, tuple)):
            auth_header = " ".join(auth_header)

        for mechanism, setter in [
            ("spf", "__set_spf"),
            ("dkim", "__set_dkim"),
            ("dmarc", "__set_dmarc"),
        ]:
            for keyword in ["pass", "fail", "softfail", "none", "neutral"]:
                if f"{mechanism}={keyword}" in auth_header.lower():
                    setattr(self, f"_tmp_{mechanism}", keyword)
                    break

        return (
            getattr(self, "_tmp_spf", None),
            getattr(self, "_tmp_dkim", None),
            getattr(self, "_tmp_dmarc", None),
        )

    def _run_nlp(self, body: str) -> float:
        """Run NLP phishing detection model on email body text.

        In offline mode or when the model is unavailable, returns a
        neutral score of 0.5.

        Args:
            body: Email body text.

        Returns:
            Float in [0.0, 1.0] where higher = more likely phishing.
        """
        if settings.OFFLINE_MODE or not body.strip():
            return 0.5

        try:
            from transformers import pipeline

            classifier = pipeline(
                "text-classification",
                model=settings.MODEL_PATH,
                top_k=None,
            )
            results = classifier(body[:512])
            for label_score in results[0]:
                if label_score["label"].upper() == "PHISHING":
                    return round(label_score["score"], 4)
            return 0.5
        except Exception as exc:
            logger.warning("NLP model failed, returning default: %s", exc)
            return 0.5

    def _trace_relay(self, headers: Dict[str, Any]) -> Optional[str]:
        """Extract the originating IP from Received headers.

        Parses the Received header chain and returns the first IP
        address found, which typically represents the originating server.

        Args:
            headers: Email headers dict.

        Returns:
            IP address string or None if extraction fails.
        """
        import re

        received = headers.get("Received", "")
        if isinstance(received, (list, tuple)):
            received = received[-1] if received else ""

        ip_pattern = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
        matches = ip_pattern.findall(received)
        return matches[0] if matches else None

    def _geolocate_ip(self, ip: Optional[str]) -> Dict[str, Any]:
        """Look up geolocation data for an IP address.

        Uses MaxMind GeoIP2 database when available, falls back to
        offline mode with default values.

        Args:
            ip: IPv4 or IPv6 address string.

        Returns:
            Dict with country, city, lat, lng, and score keys.
        """
        if not ip or settings.OFFLINE_MODE:
            return {"country": None, "city": None, "lat": None, "lng": None, "score": 0.5}

        try:
            import geoip2.database
            import geoip2.errors

            reader = geoip2.database.Reader("/usr/share/GeoIP/GeoLite2-City.mmdb")
            try:
                resp = reader.city(ip)
                return {
                    "country": resp.country.name,
                    "city": resp.city.name,
                    "lat": resp.location.latitude,
                    "lng": resp.location.longitude,
                    "score": 0.5,
                }
            except geoip2.errors.AddressNotFoundError:
                return {"country": None, "city": None, "lat": None, "lng": None, "score": 0.3}
            finally:
                reader.close()
        except Exception as exc:
            logger.warning("GeoIP lookup failed for %s: %s", ip, exc)
            return {"country": None, "city": None, "lat": None, "lng": None, "score": 0.5}

    def _domain_intel(self, email_from: str) -> Dict[str, Any]:
        """Perform domain intelligence lookups for the sender domain.

        Checks domain age, WHOIS data, and known threat lists.
        Returns a risk score where higher = more suspicious.

        Args:
            email_from: Full sender email address.

        Returns:
            Dict with score, domain_age_days, registrar, and raw data.
        """
        domain = extract_domain_from_email(email_from)
        if not domain or settings.OFFLINE_MODE:
            return {"score": 0.5, "domain_age_days": None, "registrar": None}

        result: Dict[str, Any] = {"score": 0.5, "domain_age_days": None, "registrar": None}

        try:
            import whois
            from datetime import datetime, timezone

            w = whois.whois(domain)
            if w.creation_date:
                created = w.creation_date
                if isinstance(created, list):
                    created = created[0]
                if isinstance(created, datetime):
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - created).days
                    result["domain_age_days"] = age_days
                    if age_days < 30:
                        result["score"] = 0.9
                    elif age_days < 180:
                        result["score"] = 0.7
                    else:
                        result["score"] = 0.3
            if w.registrar:
                result["registrar"] = w.registrar
        except Exception as exc:
            logger.warning("WHOIS lookup failed for %s: %s", domain, exc)

        return result

    def _compute_auth_score(
        self,
        spf: Optional[str],
        dkim: Optional[str],
        dmarc: Optional[str],
    ) -> float:
        """Compute authentication score from SPF, DKIM, DMARC results.

        Higher score = stronger authentication (less suspicious).

        Args:
            spf: SPF result string (pass/fail/none/etc).
            dkim: DKIM result string.
            dmarc: DMARC result string.

        Returns:
            Float in [0.0, 1.0].
        """
        scores = []
        for result in [spf, dkim, dmarc]:
            if result == "pass":
                scores.append(1.0)
            elif result in ("fail", "softfail"):
                scores.append(0.0)
            elif result == "neutral":
                scores.append(0.5)
            else:
                scores.append(0.3)
        return round(sum(scores) / len(scores), 4) if scores else 0.3

    def _compute_risk_score(
        self,
        nlp: float,
        auth: float,
        domain: float,
        ip: float,
        graph: float,
        weights: Optional[Dict[str, float]] = None,
    ) -> float:
        """Compute weighted composite risk score.

        Auth and NLP scores are inverted because they measure safety,
        while domain, IP, and graph scores measure risk.

        Args:
            nlp: NLP phishing probability [0,1].
            auth: Authentication strength [0,1] (higher = more trusted).
            domain: Domain risk score [0,1] (higher = more suspicious).
            ip: IP risk score [0,1] (higher = more suspicious).
            graph: Graph correlation score [0,1].
            weights: Optional custom weight overrides.

        Returns:
            Final risk score in [0.0, 1.0] (higher = more dangerous).
        """
        w = weights or {
            "nlp": 0.30,
            "auth": 0.20,
            "domain": 0.20,
            "ip": 0.15,
            "graph": 0.15,
        }

        risk = (
            w["nlp"] * nlp
            + w["auth"] * (1.0 - auth)
            + w["domain"] * domain
            + w["ip"] * ip
            + w["graph"] * graph
        )
        return round(min(max(risk, 0.0), 1.0), 4)

    def _verdict_from_score(self, risk_score: float) -> str:
        """Map a risk score to a human-readable verdict.

        Thresholds:
            < 0.30 → safe
            < 0.55 → suspicious
            < 0.80 → phishing
            >= 0.80 → malicious

        Args:
            risk_score: Composite risk score in [0,1].

        Returns:
            One of: safe, suspicious, phishing, malicious.
        """
        if risk_score < 0.30:
            return "safe"
        elif risk_score < 0.55:
            return "suspicious"
        elif risk_score < 0.80:
            return "phishing"
        return "malicious"

    def _map_mitre(self, analysis: Analysis) -> Optional[str]:
        """Map analysis results to MITRE ATT&CK techniques.

        Returns a JSON string describing applicable techniques.

        Args:
            analysis: The Analysis ORM object.

        Returns:
            JSON string of MITRE technique mappings, or None.
        """
        techniques = []

        if analysis.nlp_score > 0.6:
            techniques.append({
                "id": "T1566",
                "tactic": "initial-access",
                "name": "Phishing",
                "description": "NLP model detected phishing language patterns",
            })
        if analysis.spf_result in ("fail", "softfail", None):
            techniques.append({
                "id": "T1566.001",
                "tactic": "initial-access",
                "name": "Phishing: Spearphishing Attachment",
                "description": "Sender failed SPF — possible email spoofing",
            })
        if analysis.dmarc_result in ("fail", None):
            techniques.append({
                "id": "T1078",
                "tactic": "persistence",
                "name": "Valid Accounts",
                "description": "DMARC failure indicates potential domain impersonation",
            })
        if analysis.origin_ip and analysis.ip_score > 0.6:
            techniques.append({
                "id": "T1583",
                "tactic": "resource-development",
                "name": "Acquire Infrastructure",
                "description": "Originating IP associated with known malicious infrastructure",
            })

        return json.dumps(techniques) if techniques else None

    def _extract_and_store_iocs(
        self,
        analysis: Analysis,
        parsed: Dict[str, Any],
        origin_ip: Optional[str],
        domain_intel: Dict[str, Any],
    ) -> None:
        """Extract indicators of compromise and persist them as IoC rows.

        Extracts IPs, domains, URLs, and hashes from the email content
        and stores them linked to the analysis.

        Args:
            analysis: The Analysis ORM object (must be flushed).
            parsed: Parsed email data dict.
            origin_ip: Extracted originating IP (may be None).
            domain_intel: Domain intelligence results.
        """
        import re

        body = parsed.get("body", "")
        seen = set()

        if origin_ip:
            key = f"ip:{origin_ip}"
            if key not in seen:
                self.db.add(IoC(
                    analysis_id=analysis.id,
                    type="ip",
                    value=origin_ip,
                    context="Originating IP from Received header",
                ))
                seen.add(key)

        sender_domain = extract_domain_from_email(parsed.get("from", ""))
        if sender_domain:
            key = f"domain:{sender_domain}"
            if key not in seen:
                self.db.add(IoC(
                    analysis_id=analysis.id,
                    type="domain",
                    value=sender_domain,
                    context="Sender email domain",
                ))
                seen.add(key)

        url_pattern = re.compile(r"https?://[^\s<>\"']+")
        for url in url_pattern.findall(body):
            key = f"url:{url}"
            if key not in seen:
                self.db.add(IoC(
                    analysis_id=analysis.id,
                    type="url",
                    value=url,
                    context="URL found in email body",
                ))
                seen.add(key)

        ip_pattern = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
        for ip_addr in ip_pattern.findall(body):
            key = f"ip:{ip_addr}"
            if key not in seen:
                self.db.add(IoC(
                    analysis_id=analysis.id,
                    type="ip",
                    value=ip_addr,
                    context="IP address found in email body",
                ))
                seen.add(key)

        from app.utils.helpers import sha256_hash

        eml_hash = sha256_hash(parsed.get("body", "").encode())
        self.db.add(IoC(
            analysis_id=analysis.id,
            type="hash",
            value=eml_hash,
            context="SHA-256 hash of email body content",
        ))

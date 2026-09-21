"""MITRE ATT&CK technique mapper for email phishing analysis.

Maps analysis results to specific MITRE ATT&CK techniques based on
detected patterns, indicators, and behaviours.
"""

from __future__ import annotations

from typing import Any, Dict, List


# ---------------------------------------------------------------------------
# MITRE ATT&CK technique database (email-phishing subset)
# ---------------------------------------------------------------------------

MITRE_TECHNIQUES: Dict[str, Dict[str, str]] = {
    "T1566.001": {
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversary sent a link in a spearphishing email to deliver a payload or harvest credentials.",
    },
    "T1566.002": {
        "name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversary sent a malicious attachment via spearphishing email.",
    },
    "T1566.003": {
        "name": "Spearphishing via Service",
        "tactic": "Initial Access",
        "description": "Adversary sent a spearphishing message via a third-party service.",
    },
    "T1598": {
        "name": "Phishing for Information",
        "tactic": "Reconnaissance",
        "description": "Adversary attempted to gather information via phishing for use in later targeting.",
    },
    "T1598.001": {
        "name": "Spearphishing Service",
        "tactic": "Reconnaissance",
        "description": "Adversary used a third-party service to spearphish for information.",
    },
    "T1534": {
        "name": "Internal Spearphishing",
        "tactic": "Lateral Movement",
        "description": "Adversary used a compromised internal account to send spearphishing emails.",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Persistence",
        "description": "Adversary used stolen credentials to maintain access.",
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Adversary obfuscated files or information to evade detection.",
    },
    "T1059.001": {
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversary executed PowerShell commands, often via malicious attachment.",
    },
    "T1204.002": {
        "name": "Malicious File",
        "tactic": "Execution",
        "description": "User was tricked into executing a malicious file.",
    },
    "T1056.001": {
        "name": "Keylogging",
        "tactic": "Collection",
        "description": "Adversary captured credentials via keylogger delivered through phishing.",
    },
    "T1114": {
        "name": "Email Collection",
        "tactic": "Collection",
        "description": "Adversary collected email from compromised accounts.",
    },
    "T1574.001": {
        "name": "DLL Search Order Hijacking",
        "tactic": "Persistence",
        "description": "Adversary used DLL hijacking via malicious attachment.",
    },
    "T1036.005": {
        "name": "Match Legitimate Name or Location",
        "tactic": "Defense Evasion",
        "description": "Adversary disguised malicious files using legitimate names.",
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversary transferred tools into victim network via phishing link.",
    },
}


# ---------------------------------------------------------------------------
# Mapping logic
# ---------------------------------------------------------------------------

def map_to_mitre(analysis_data: Dict[str, Any]) -> List[Dict[str, str]]:
    """Map analysis results to MITRE ATT&CK techniques.

    Examines the analysis data for indicators and maps them to the
    most relevant ATT&CK techniques.

    Args:
        analysis_data: Dictionary containing analysis results with keys
            such as ``nlp_result``, ``urls``, ``attachments``,
            ``nlp_features``, ``auth_result``, etc.

    Returns:
        A list of dicts, each containing ``technique_id``, ``name``,
        ``tactic``, and ``description``.
    """
    techniques: List[Dict[str, str]] = []
    seen_ids: set = set()

    nlp = analysis_data.get("nlp_result", {})
    features = analysis_data.get("nlp_features", {})
    urls = analysis_data.get("urls", [])
    attachments = analysis_data.get("attachments", [])
    auth = analysis_data.get("auth_result", {})

    # --- T1566.001: Spearphishing Link ---
    if urls:
        _add_technique(techniques, seen_ids, "T1566.001")

    # --- T1566.002: Spearphishing Attachment ---
    if attachments:
        _add_technique(techniques, seen_ids, "T1566.002")

        # If attachments are suspicious executables, add execution techniques
        suspicious_exts = (".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1")
        for att in attachments:
            fname = (att.get("filename") or "").lower()
            if any(fname.endswith(ext) for ext in suspicious_exts):
                _add_technique(techniques, seen_ids, "T1204.002")
                _add_technique(techniques, seen_ids, "T1059.001")
                break

        # Check for obfuscated content
        if any(
            (att.get("filename") or "").lower().endswith((".js", ".vbs", ".wsf"))
            for att in attachments
        ):
            _add_technique(techniques, seen_ids, "T1027")

        # Check for double extensions (social engineering)
        for att in attachments:
            fname = (att.get("filename") or "").lower()
            if fname.count(".") >= 2:
                _add_technique(techniques, seen_ids, "T1036.005")
                break

    # --- T1566.003: Spearphishing via Service ---
    # Trigger if body mentions social media / messaging platforms
    body_lower = analysis_data.get("body", "").lower()
    service_keywords = ["whatsapp", "telegram", "slack", "teams", "discord",
                        "facebook", "linkedin", "instagram"]
    if any(kw in body_lower for kw in service_keywords):
        _add_technique(techniques, seen_ids, "T1566.003")

    # --- T1598 / T1598.001: Phishing for Information ---
    classification = nlp.get("classification", "")
    cred_score = float(nlp.get("credential_harvesting_score", 0))
    if classification in ("SUSPICIOUS", "PHISHING") and cred_score >= 0.3:
        _add_technique(techniques, seen_ids, "T1598")
    if classification == "BEC":
        _add_technique(techniques, seen_ids, "T1598.001")

    # --- T1078: Valid Accounts ---
    # Trigger if credential harvesting is high (implies stolen credentials)
    if cred_score >= 0.5:
        _add_technique(techniques, seen_ids, "T1078")

    # --- T1027: Obfuscated Files ---
    # Trigger if HTML body has obfuscation indicators
    if features.get("has_html"):
        # Check for encoded payloads in URLs or body
        if any("eval(" in u or "base64" in u or "data:" in u for u in urls):
            _add_technique(techniques, seen_ids, "T1027")

    # --- T1534: Internal Spearphishing ---
    # Trigger if auth checks pass but content is phishing (compromised account)
    spf = str(auth.get("spf", "")).lower()
    dkim = str(auth.get("dkim", "")).lower()
    if spf == "pass" and dkim == "pass" and classification == "PHISHING":
        _add_technique(techniques, seen_ids, "T1534")

    # --- T1114: Email Collection ---
    # Trigger if email appears to be from a compromised mailbox
    if classification == "BEC" and spf == "pass":
        _add_technique(techniques, seen_ids, "T1114")

    # --- T1105: Ingress Tool Transfer ---
    # Trigger if URLs lead to downloads
    download_extensions = (".exe", ".msi", ".zip", ".rar", ".7z", ".bat", ".ps1")
    for url in urls:
        if any(ext in url.lower() for ext in download_extensions):
            _add_technique(techniques, seen_ids, "T1105")
            break

    # --- T1056.001: Keylogging ---
    # Trigger if credential harvesting + malware indicators
    if cred_score >= 0.5 and classification in ("MALWARE", "PHISHING"):
        _add_technique(techniques, seen_ids, "T1056.001")

    # --- T1574.001: DLL Hijacking ---
    for att in attachments:
        fname = (att.get("filename") or "").lower()
        if fname.endswith((".dll", ".ocx", ".sys")):
            _add_technique(techniques, seen_ids, "T1574.001")
            break

    return techniques


def _add_technique(
    techniques: List[Dict[str, str]],
    seen: set,
    technique_id: str,
) -> None:
    """Append a technique to the list if not already present."""
    if technique_id in seen:
        return
    seen.add(technique_id)
    info = MITRE_TECHNIQUES.get(technique_id)
    if info:
        techniques.append({
            "technique_id": technique_id,
            "name": info["name"],
            "tactic": info["tactic"],
            "description": info["description"],
        })

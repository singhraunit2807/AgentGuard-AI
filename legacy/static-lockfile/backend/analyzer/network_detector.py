import re
from urllib.parse import urlsplit


NETWORK_RULES = [
    ("NET-001", r"https?://[^\s<>\"']+", "External URL reference", "MEDIUM"),
    ("NET-002", r"\b(?:curl|wget)\b", "Remote download capability", "MEDIUM"),
    ("NET-003", r"\brequests\.(?:get|post|put|delete|patch)\s*\(", "HTTP request capability", "MEDIUM"),
    ("NET-004", r"\bsocket\.(?:socket|connect)\s*\(", "Direct socket capability", "HIGH"),
    ("NET-005", r"\b(?:ftp|sftp|scp)\b", "File transfer capability", "MEDIUM"),
    ("NET-006", r"\b(?:webhook|websocket)\b", "External communication capability", "MEDIUM"),
    ("NET-007", r"\b(?:ngrok|localtunnel)\b", "Network tunneling reference", "HIGH"),
    ("NET-008", r"\b(?:exfiltrate|exfiltration)\b", "Potential data exfiltration reference", "HIGH"),
]


def detect_network(text):
    if not isinstance(text, str):
        raise TypeError("Input must be text")

    if len(text.encode("utf-8")) > 65536:
        raise ValueError("Input exceeds size limit")

    findings = []

    for rule_id, pattern, description, severity in NETWORK_RULES:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            findings.append({
                "rule_id": rule_id,
                "category": "network",
                "matched_text": match.group(),
                "description": description,
                "severity": severity,
                "line": text.count("\n", 0, match.start()) + 1
            })

    return findings


def extract_domains(text):
    domains = set()

    for finding in detect_network(text):
        if finding["rule_id"] == "NET-001":
            try:
                url = finding["matched_text"].rstrip(".,;!?)]}")
                host = urlsplit(url).hostname
                if host:
                    domains.add(host.lower())
            except ValueError:
                continue

    return sorted(domains)

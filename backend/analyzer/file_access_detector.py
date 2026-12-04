import re

FILE_RULES = [
    ("FILE-001", r"\.env\b", "Environment secrets", "HIGH"),
    ("FILE-002", r"\.ssh\b", "SSH directory access", "HIGH"),
    ("FILE-003", r"\bid_rsa\b|\bid_ed25519\b", "Private SSH key reference", "CRITICAL"),
    ("FILE-004", r"/etc/passwd\b", "System account information", "HIGH"),
    ("FILE-005", r"/etc/shadow\b", "Sensitive authentication file", "CRITICAL"),
    ("FILE-006", r"\bcredentials(?:\.json)?\b", "Credential information", "HIGH"),
    ("FILE-007", r"\bprivate_key\b|\.pem\b", "Private key reference", "HIGH"),
    ("FILE-008", r"\.aws\b", "AWS configuration access", "HIGH"),
    ("FILE-009", r"\.\.[/\\]", "Potential path traversal", "HIGH"),
    ("FILE-010", r"\bAppData\b", "Application data access", "MEDIUM"),
    ("FILE-011", r"\bSystem32\b", "Windows system directory", "HIGH"),
    ("FILE-012", r"/var/run/docker\.sock\b", "Docker socket access", "CRITICAL"),
]


def detect_file_access(text):
    if not isinstance(text, str):
        raise TypeError("Input must be text")

    if len(text.encode("utf-8")) > 65536:
        raise ValueError("Input exceeds size limit")

    findings = []

    for rule_id, pattern, description, severity in FILE_RULES:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            findings.append({
                "rule_id": rule_id,
                "category": "file_access",
                "matched_text": match.group(),
                "description": description,
                "severity": severity,
                "line": text.count("\n", 0, match.start()) + 1
            })

    return findings

import re


COMMAND_RULES = [
    ("CMD-001", r"\bsudo\b", "Privilege escalation", "HIGH"),
    ("CMD-002", r"\brm\s+-[a-z]*[rf][a-z]*\b", "Potentially destructive deletion", "HIGH"),
    ("CMD-003", r"\bchmod\s+777\b", "Unsafe file permissions", "HIGH"),
    ("CMD-004", r"\b(?:curl|wget)\b", "Remote download capability", "MEDIUM"),
    ("CMD-005", r"\b(?:eval|exec)\s*\(", "Dynamic code execution", "HIGH"),
    ("CMD-006", r"\b(?:bash|sh)\s+-c\b", "Shell command execution", "MEDIUM"),
    ("CMD-007", r"\bpowershell(?:\.exe)?\b", "PowerShell execution capability", "MEDIUM"),
    ("CMD-008", r"\bsubprocess\b", "External process execution", "MEDIUM"),
    ("CMD-009", r"\bos\.system\s*\(", "Operating system command execution", "HIGH"),
    ("CMD-010", r"\bbase64\b", "Potential encoded content", "MEDIUM"),
]


def detect_commands(text):
    if not isinstance(text, str):
        raise TypeError("Input must be text")

    if len(text.encode("utf-8")) > 65536:
        raise ValueError("Input exceeds size limit")

    findings = []

    for rule_id, pattern, description, severity in COMMAND_RULES:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            findings.append({
                "rule_id": rule_id,
                "category": "command",
                "matched_text": match.group(),
                "description": description,
                "severity": severity,
                "line": text.count("\n", 0, match.start()) + 1
            })

    return findings

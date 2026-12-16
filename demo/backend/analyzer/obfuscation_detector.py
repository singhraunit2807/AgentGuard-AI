import base64
import binascii
import re
import unicodedata

OBFUSCATION_RULES = [
    (
        "OBF-001",
        r"\b(?:base64\.b64decode|atob)\s*\(",
        "Encoded content decoding",
        "HIGH"
    ),
    (
        "OBF-002",
        r"(?:\\x[0-9a-fA-F]{2}){4,}",
        "Repeated hexadecimal escapes",
        "MEDIUM"
    ),
    (
        "OBF-003",
        r"\b(?:curl|wget)\b[^\r\n]{0,512}\|\s*(?:bash|sh)\b",
        "Remote download and execution pattern",
        "CRITICAL"
    ),
    (
        "OBF-004",
        r"\b(?:eval|exec)\s*\(",
        "Dynamic execution reference",
        "HIGH"
    )
]


def detect_obfuscation(text):
    if not isinstance(text, str):
        raise TypeError("Input must be text")

    if len(text.encode("utf-8")) > 65536:
        raise ValueError("Input exceeds size limit")

    findings = []

    def add(rule, matched, description, severity, position):
        findings.append({
            "rule_id": rule,
            "category": "obfuscation",
            "matched_text": matched,
            "description": description,
            "severity": severity,
            "line": text.count("\n", 0, position) + 1
        })

    for rule, pattern, description, severity in OBFUSCATION_RULES:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            add(
                rule, match.group(),
                description, severity, match.start()
            )

    for position, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            add(
                "OBF-005",
                "U+" + format(ord(char), "04X"),
                "Hidden Unicode formatting character",
                "HIGH",
                position
            )

    pattern = r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])"

    for match in re.finditer(pattern, text):
        try:
            decoded = base64.b64decode(
                match.group(), validate=True
            )

            if len(decoded) >= 30:
                add(
                    "OBF-006",
                    "[Encoded content]",
                    "Potential Base64 encoded content",
                    "MEDIUM",
                    match.start()
                )

        except (ValueError, binascii.Error):
            continue

    return findings

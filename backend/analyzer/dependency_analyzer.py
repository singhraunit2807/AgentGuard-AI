import ast
import re


RISKY_MODULES = {
    "os": "Operating system access",
    "subprocess": "External process execution",
    "socket": "Network communication",
    "requests": "HTTP communication",
    "urllib": "Network access",
    "ctypes": "Low-level system access",
    "pickle": "Unsafe deserialization potential",
    "shutil": "Filesystem operations",
    "importlib": "Dynamic module loading",
    "paramiko": "Remote SSH communication",
    "ftplib": "File transfer capability"
}


def analyze_dependencies(source):
    if not isinstance(source, str):
        raise TypeError("Input must be text")

    if len(source.encode("utf-8")) > 65536:
        raise ValueError("Input exceeds size limit")

    dependencies = set()
    findings = []

    try:
        tree = ast.parse(source)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    dependencies.add(alias.name.split(".")[0])

            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    dependencies.add(node.module.split(".")[0])

    except (SyntaxError, ValueError, RecursionError):
        return {
            "status": "INVALID_SOURCE",
            "dependencies": [],
            "findings": [],
            "requires_review": True
        }

    for module in sorted(dependencies):
        if module in RISKY_MODULES:
            findings.append({
                "rule_id": "DEP-001",
                "category": "dependency",
                "matched_text": module,
                "description": RISKY_MODULES[module],
                "severity": "MEDIUM"
            })

    return {
        "status": "PARSED",
        "dependencies": sorted(dependencies),
        "findings": findings,
        "requires_review": bool(findings)
    }


def extract_install_references(text):
    if not isinstance(text, str):
        raise TypeError("Input must be text")

    if len(text.encode("utf-8")) > 65536:
        raise ValueError("Input exceeds size limit")

    pattern = r"\b(?:pip3?|npm)\s+install\s+([A-Za-z0-9_.-]+)"
    return sorted(set(re.findall(pattern, text)))

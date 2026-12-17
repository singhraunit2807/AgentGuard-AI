from .command_detector import detect_commands
from .context_evidence import annotate_findings
from .dependency_analyzer import analyze_dependencies, extract_install_references
from .file_access_detector import detect_file_access
from .manifest_parser import ManifestError, parse_skill
from .network_detector import detect_network, extract_domains

SEVERITY_WEIGHTS = {
    "LOW": 5,
    "MEDIUM": 15,
    "HIGH": 30,
    "CRITICAL": 60
}


def calculate_risk(findings):
    unique = {
        (item["rule_id"], item["matched_text"].lower()):
        item["severity"]
        for item in findings
    }

    return min(
        100,
        sum(SEVERITY_WEIGHTS.get(s, 30)
            for s in unique.values())
    )


def get_verdict(score):
    if score >= 60:
        return "REJECT"

    if score > 0:
        return "REVIEW"

    return "ALLOW"


def scan_skill(text, python_source=None):
    manifest = parse_skill(text)

    findings = []
    findings.extend(detect_commands(text))
    findings.extend(detect_file_access(text))
    findings.extend(detect_network(text))

    findings = annotate_findings(findings, text, 'documentation')
    dependencies = extract_install_references(text)
    domains = set(extract_domains(text))

    if python_source is not None:
        result = analyze_dependencies(python_source)

        if result["status"] != "PARSED":
            findings.append({
                "rule_id": "DEP-002",
                "category": "dependency",
                "matched_text": "Invalid Python source",
                "description": "Python analysis incomplete",
                "severity": "HIGH"
            })

        dependencies.extend(result["dependencies"])
        findings.extend(annotate_findings(result['findings'] + detect_commands(python_source) + detect_file_access(python_source) + detect_network(python_source), python_source, 'configuration_or_code'))
        domains.update(extract_domains(python_source))

    score = calculate_risk(findings)

    return {
        "skill_name": manifest["name"],
        "format": manifest["format"],
        "risk_score": score,
        "verdict": get_verdict(score),
        "total_findings": len(findings),
        "domains": sorted(domains),
        "dependencies": sorted(set(dependencies)),
        "findings": findings,
        "analysis_type": "static_heuristic",
        "execution_enabled": False
    }

from .command_detector import detect_commands
from .dependency_analyzer import extract_install_references
from .file_access_detector import detect_file_access
from .manifest_parser import ManifestError
from .network_detector import detect_network, extract_domains
from .static_analyzer import calculate_risk, get_verdict, scan_skill
from .structured_parser import parse_mcp_json, parse_openclaw_yaml


def scan_manifest(text, manifest_format="markdown"):
    if manifest_format == "markdown":
        return scan_skill(text)

    if manifest_format == "mcp_json":
        manifest = parse_mcp_json(text)

    elif manifest_format == "openclaw_yaml":
        manifest = parse_openclaw_yaml(text)

    else:
        raise ManifestError("Unsupported manifest format")

    findings = []
    findings.extend(detect_commands(text))
    findings.extend(detect_file_access(text))
    findings.extend(detect_network(text))

    score = calculate_risk(findings)
    verdict = get_verdict(score)

    if verdict == "ALLOW":
        verdict = "REVIEW"

    return {
        "format": manifest_format,
        "manifest": manifest,
        "risk_score": score,
        "verdict": verdict,
        "review_reason": "Full capability validation pending",
        "total_findings": len(findings),
        "domains": extract_domains(text),
        "dependencies": extract_install_references(text),
        "findings": findings,
        "analysis_type": "static_heuristic",
        "execution_enabled": False
    }

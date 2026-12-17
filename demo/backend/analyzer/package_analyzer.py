from pathlib import Path

from backend.classifier.hybrid_policy import hybrid_decision

from .ast_analyzer import analyze_python_ast
from .command_detector import detect_commands
from .context_evidence import annotate_findings, source_kind_for_file
from .dependency_analyzer import analyze_dependencies, extract_install_references
from .file_access_detector import detect_file_access
from .manifest_analyzer import scan_manifest
from .manifest_parser import ManifestError
from .network_detector import detect_network, extract_domains
from .obfuscation_detector import detect_obfuscation
from .package_ai import analyze_package_ai
from .package_dependencies import analyze_package_dependencies
from .package_snapshot import capture_package_snapshot
from .static_analyzer import calculate_risk, get_verdict

TEXT_EXTENSIONS = {
    ".md", ".txt", ".py", ".json", ".yaml",
    ".yml", ".sh", ".ps1", ".js", ".toml",
    ".cfg", ".ini", ".bat", ".cmd"
}


def scan_package(package_path, *, graph_store=None, classifier=None):
    snapshot = capture_package_snapshot(package_path)

    return scan_package_snapshot(
        snapshot,
        Path(package_path).name,
        graph_store=graph_store,
        classifier=classifier
    )


def scan_package_snapshot(
    snapshot, package_name, *, graph_store=None, classifier=None
):
    findings = []
    dependencies = set()
    domains = set()
    manifests = []
    incomplete = False

    def add_findings(items, filename):
        for item in items:
            findings.append({
                **item,
                "file": filename
            })

    def flag(rule, filename, description, severity):
        add_findings([{
            "rule_id": rule,
            "category": "package",
            "matched_text": filename,
            "description": description,
            "severity": severity
        }], filename)

    for filename, content in snapshot["files"].items():
        suffix = Path(filename).suffix.lower()

        if suffix not in TEXT_EXTENSIONS:
            flag(
                "PKG-001", filename,
                "Unsupported or binary file", "HIGH"
            )
            incomplete = True
            continue

        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            flag(
                "PKG-002", filename,
                "Non-UTF8 or binary content", "HIGH"
            )
            incomplete = True
            continue

        if "\x00" in text:
            flag(
                "PKG-003", filename,
                "Binary content detected", "HIGH"
            )
            incomplete = True
            continue

        add_findings(annotate_findings(detect_commands(text) + detect_file_access(text) + detect_network(text) + detect_obfuscation(text), text, source_kind_for_file(filename)), filename)

        domains.update(extract_domains(text))
        dependencies.update(extract_install_references(text))

        if suffix == ".py":
            ast_result = analyze_python_ast(text)
            dep_result = analyze_dependencies(text)

            add_findings(ast_result["findings"], filename)
            add_findings(dep_result["findings"], filename)

            dependencies.update(dep_result["dependencies"])

            if ast_result["status"] != "PARSED":
                flag(
                    "PKG-004", filename,
                    "Python analysis incomplete", "HIGH"
                )
                incomplete = True

        name = Path(filename).name.lower()
        manifest_format = None

        if name == "skill.md":
            manifest_format = "markdown"
        elif name in ("mcp.json", ".mcp.json"):
            manifest_format = "mcp_json"
        elif name in ("openclaw.yaml", "openclaw.yml"):
            manifest_format = "openclaw_yaml"

        if manifest_format:
            try:
                result = scan_manifest(text, manifest_format)

                manifests.append({
                    "file": filename,
                    "format": manifest_format,
                    "verdict": result["verdict"]
                })

                if result["verdict"] == "REVIEW":
                    incomplete = True

            except ManifestError:
                flag(
                    "PKG-005", filename,
                    "Invalid skill manifest", "HIGH"
                )
                incomplete = True

    if not manifests:
        flag(
            "PKG-006", "[package]",
            "No valid supported manifest found", "HIGH"
        )
        incomplete = True

    dependency_report = analyze_package_dependencies(
        snapshot, manifests, graph_store
    )

    if dependency_report["requires_review"]:
        incomplete = True
        flag(
            "PKG-007", "[package]",
            "Dependency graph requires review", "MEDIUM"
        )

    score = calculate_risk(findings)
    verdict = get_verdict(score)

    if incomplete and verdict == "ALLOW":
        verdict = "REVIEW"

    if any(m["verdict"] == "REJECT" for m in manifests):
        verdict = "REJECT"

    ai_report = analyze_package_ai(
        snapshot, manifests, classifier
    )

    decision = None

    if classifier is not None:
        if ai_report["status"] != "COMPLETE":
            incomplete = True

        decision = hybrid_decision(
            verdict, ai_report, complete=not incomplete
        )

        verdict = decision["verdict"]

    return {
        "package": package_name,
        "files_scanned": snapshot["file_count"],
        "total_bytes": snapshot["total_size"],
        "manifests": manifests,
        "risk_score": score,
        "verdict": verdict,
        "total_findings": len(findings),
        "findings": findings,
        "domains": sorted(domains),
        "dependencies": sorted(dependencies),
        "dependency_graph": dependency_report,
        "ai_report": ai_report,
        "hybrid_report": decision,
        "analysis_incomplete": incomplete,
        "execution_enabled": False
    }

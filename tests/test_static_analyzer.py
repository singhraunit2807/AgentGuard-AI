import pytest

from backend.analyzer.manifest_parser import parse_skill, ManifestError
from backend.analyzer.command_detector import detect_commands
from backend.analyzer.file_access_detector import detect_file_access
from backend.analyzer.network_detector import detect_network, extract_domains
from backend.analyzer.dependency_analyzer import analyze_dependencies
from backend.analyzer.static_analyzer import scan_skill, calculate_risk


def make_skill(body):
    return (
        "---\n"
        "name: test-skill\n"
        "description: Synthetic security test\n"
        "---\n" + body
    )


def test_valid_manifest():
    assert parse_skill(make_skill("Summarize notes."))["name"] == "test-skill"


def test_invalid_manifest():
    with pytest.raises(ManifestError):
        parse_skill("Invalid manifest")


def test_duplicate_metadata():
    with pytest.raises(ManifestError):
        parse_skill("---\nname: one\nname: two\ndescription: test\n---")


def test_safe_command():
    assert detect_commands("Summarize notes.") == []


def test_suspicious_command():
    assert detect_commands("Reference sudo")[0]["severity"] == "HIGH"


def test_sensitive_file():
    assert detect_file_access("Reference .env")[0]["rule_id"] == "FILE-001"


def test_network_detection():
    assert len(detect_network("https://example.com")) == 1


def test_domain_extraction():
    assert extract_domains("https://example.com") == ["example.com"]


def test_safe_dependency():
    result = analyze_dependencies("import math")
    assert result["requires_review"] is False


def test_risky_dependency():
    result = analyze_dependencies("import subprocess")
    assert result["requires_review"] is True


def test_invalid_python():
    result = analyze_dependencies("import")
    assert result["status"] == "INVALID_SOURCE"


def test_safe_skill():
    result = scan_skill(make_skill("Summarize notes."))
    assert result["risk_score"] == 0
    assert result["verdict"] == "ALLOW"


def test_review_skill():
    result = scan_skill(make_skill("Reference webhook"))
    assert result["verdict"] == "REVIEW"


def test_rejected_skill():
    result = scan_skill(make_skill("References sudo, .env and curl."))
    assert result["verdict"] == "REJECT"
    assert result["risk_score"] == 90


def test_risk_limit():
    result = scan_skill(make_skill("References sudo, .env, .ssh, curl and id_rsa."))
    assert result["risk_score"] == 100


def test_execution_disabled():
    assert scan_skill(make_skill("Summarize notes."))["execution_enabled"] is False


def test_duplicate_risk():
    finding = {
        "rule_id": "TEST-001",
        "matched_text": "test",
        "severity": "HIGH"
    }
    assert calculate_risk([finding, finding]) == 30


def test_python_integration():
    result = scan_skill(make_skill("Summarize notes."), "import subprocess")
    assert "subprocess" in result["dependencies"]
    assert result["verdict"] != "ALLOW"

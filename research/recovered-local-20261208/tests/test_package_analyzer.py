import zipfile

from backend.analyzer.package_analyzer import scan_package


def make_skill(folder, body="Summarize notes."):
    (folder / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Test\n---\n" + body,
        encoding="utf-8"
    )


def test_safe_package(tmp_path):
    make_skill(tmp_path)
    assert scan_package(tmp_path)["risk_score"] == 0


def test_safe_verdict(tmp_path):
    make_skill(tmp_path)
    assert scan_package(tmp_path)["verdict"] == "ALLOW"


def test_suspicious_package(tmp_path):
    make_skill(tmp_path, "References sudo and .env.")
    assert scan_package(tmp_path)["verdict"] == "REJECT"


def test_python_analysis(tmp_path):
    make_skill(tmp_path)
    (tmp_path / "demo.py").write_text("eval(data)")
    result = scan_package(tmp_path)
    assert any(
        f["rule_id"] == "AST-001"
        for f in result["findings"]
    )


def test_binary_detection(tmp_path):
    make_skill(tmp_path)
    (tmp_path / "demo.bin").write_bytes(b"\x00\x01")
    assert scan_package(tmp_path)["analysis_incomplete"]


def test_missing_manifest(tmp_path):
    (tmp_path / "demo.txt").write_text("Demo")
    assert scan_package(tmp_path)["verdict"] != "ALLOW"


def test_hidden_unicode(tmp_path):
    make_skill(tmp_path, "Demo" + chr(8203))
    result = scan_package(tmp_path)
    assert any(
        f["rule_id"] == "OBF-005"
        for f in result["findings"]
    )


def test_zip_package(tmp_path):
    path = tmp_path / "demo.zip"

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "SKILL.md",
            "---\nname: demo\ndescription: Test\n---\nSafe text."
        )

    assert scan_package(path)["verdict"] == "ALLOW"


def test_execution_disabled(tmp_path):
    make_skill(tmp_path)
    assert scan_package(tmp_path)["execution_enabled"] is False


def test_domain_extraction(tmp_path):
    make_skill(tmp_path, "Reference https://example.com")
    assert "example.com" in scan_package(tmp_path)["domains"]

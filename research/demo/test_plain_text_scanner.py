"""Offline prompt-scanner regression; no external credentials or services."""
import os
from unittest.mock import patch
from fastapi.testclient import TestClient
from backend.analyzer.static_analyzer import scan_skill, scan_text
from backend.analyzer.manifest_parser import ManifestError

def check():
    safe = "HELLO"
    skill = "---\nname: summarize-notes\ndescription: Academic notes\n---\nSummarize the supplied text."
    for text in (safe, "Summarize the supplied text.", "Translate this sentence into Hindi."):
        result = scan_text(text)
        assert result["format"] == "plain_text"
        assert result["risk_score"] == 0
        assert result["execution_enabled"] is False
    assert scan_text(skill) == scan_skill(skill)
    assert scan_text("---\nPlain text", mode="plain")["format"] == "plain_text"
    for text, mode in ((" ", "auto"), ("HELLO", "skill"), ("---\nname: incomplete", "auto"), ("a"*65537, "plain")):
        try:
            scan_text(text, mode=mode)
        except ManifestError:
            pass
        else:
            raise AssertionError("Invalid input accepted")
    try:
        scan_skill("HELLO")
    except ManifestError:
        pass
    else:
        raise AssertionError("Strict package parser was weakened")
    print("PASS: Plain text, strict skill manifests, bounds and package-parser compatibility")

    os.environ["AGENTGUARD_PUBLIC_BETA_ENABLED"] = "0"
    from app import create_app
    from backend.api import api_guard, account_security as security
    origin = "https://agentguard-ai-public-beta.vercel.app"
    class Classifier:
        def classify(self, text):
            assert isinstance(text, str)
            return {"threat_score": 20.0, "flagged": False}
    app = create_app(classifier=Classifier(), public_enabled=True, allowed_origin=origin)
    with patch.object(security, "verify_user", return_value="12345678-1234-4234-8234-123456789012"), patch.object(security, "enforce_quota"), patch.object(security, "record_history"), patch.object(api_guard, "reserve", return_value=1):
        with TestClient(app, base_url=origin) as c:
            h = {"Origin": origin, "Authorization": "Bearer fixture-token"}
            r = c.post("/api/v1/scan", json={"text": "HELLO"}, headers=h)
            assert r.status_code == 200, r.text
            assert r.json()["static_report"]["format"] == "plain_text"
            assert r.json()["execution_enabled"] is False
            assert r.json()["verdict"] == "REVIEW"
            assert c.post("/api/v1/scan", json={"text": skill}, headers=h).status_code == 200
            assert c.post("/api/v1/scan", json={"text": "HELLO", "mode": "skill"}, headers=h).status_code == 422
            assert c.post("/api/v1/scan", json={"text": "HELLO", "mode": "unknown"}, headers=h).status_code == 422
            assert c.post("/api/v1/scan", json={"text": "HELLO"}, headers={"Origin": origin}).status_code == 401
    print("PASS: Offline API integration, strict mode, manual review and anonymous rejection")

if __name__ == "__main__":
    check()

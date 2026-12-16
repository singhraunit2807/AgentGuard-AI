import hashlib

from fastapi.testclient import TestClient

from backend.main import app, MAX_BODY

client = TestClient(app, base_url="http://localhost")
TOKEN = "test-token-only-" + "x" * 32
HEADERS = {"Authorization": "Bearer " + TOKEN}
PAYLOAD = {"name": "demo", "format": "markdown", "text": "Summarize the notes."}


def test_health():
    assert client.get("/health").json()["execution_enabled"] is False


def test_missing_token(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_API_TOKEN", raising=False)
    assert client.post("/api/v1/scan", json=PAYLOAD).status_code == 503


def test_unauthorized(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_API_TOKEN", TOKEN)
    assert client.post("/api/v1/scan", json=PAYLOAD).status_code == 401


def test_scan_is_review_only(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_API_TOKEN", TOKEN)
    res = client.post("/api/v1/scan", json=PAYLOAD, headers=HEADERS)
    assert res.status_code == 200
    result = res.json()
    assert result["decision"] == "review"
    assert result["risk_score"] is None
    assert result["execution_enabled"] is False
    assert result["skill_id"] == hashlib.sha256(PAYLOAD["text"].encode()).hexdigest()


def test_invalid_input(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_API_TOKEN", TOKEN)
    assert client.post("/api/v1/scan", json={**PAYLOAD, "format": "exe"}, headers=HEADERS).status_code == 422


def test_oversize(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_API_TOKEN", TOKEN)
    res = client.post("/api/v1/scan", content=b"x" * (MAX_BODY + 1), headers={**HEADERS, "Content-Type": "application/json"})
    assert res.status_code == 413

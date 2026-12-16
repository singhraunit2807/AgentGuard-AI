import pytest

from backend.sandbox.audit_logger import (
    log_event, read_audit_logs
)


def test_event_creation(tmp_path):
    path = tmp_path / "audit.jsonl"
    event = log_event(
        "demo", "sandbox", "file_access",
        "test.txt", "DENY", log_path=path
    )
    assert event["decision"] == "DENY"


def test_timestamp(tmp_path):
    event = log_event(
        "demo", "runtime", "verification",
        "lockfile", "DENY",
        log_path=tmp_path / "audit.jsonl"
    )
    assert event["timestamp"].endswith("+00:00")


def test_log_storage(tmp_path):
    path = tmp_path / "audit.jsonl"
    log_event(
        "demo", "network", "request",
        "example.com", "DENY", log_path=path
    )
    assert len(read_audit_logs(path)) == 1


def test_multiple_events(tmp_path):
    path = tmp_path / "audit.jsonl"
    for i in range(3):
        log_event(
            "demo", "sandbox", "test",
            "probe", "DENY", log_path=path
        )
    assert len(read_audit_logs(path)) == 3


def test_invalid_decision(tmp_path):
    with pytest.raises(ValueError):
        log_event(
            "demo", "sandbox", "test",
            "probe", "INVALID",
            log_path=tmp_path / "audit.jsonl"
        )


def test_missing_log(tmp_path):
    assert read_audit_logs(tmp_path / "missing.jsonl") == []


def test_log_injection(tmp_path):
    path = tmp_path / "audit.jsonl"
    log_event(
        "demo", "sandbox", "test",
        "first\nsecond", "DENY", log_path=path
    )
    assert len(path.read_text().splitlines()) == 1

import pytest

from backend.sandbox.network_policy import check_network_permission


def test_allowed_domain():
    assert check_network_permission(
        "https://example.com/data", ["example.com"]
    )["allowed"]


def test_default_deny():
    assert not check_network_permission(
        "https://example.com", []
    )["allowed"]


@pytest.mark.parametrize("url", [
    "https://unauthorized.com",
    "https://example.com.evil.com",
    "https://sub.example.com",
    "http://example.com",
    "https://127.0.0.1",
    "https://192.168.1.1",
    "https://localhost",
    "https://example.com:8080",
    "https://example.com@evil.com",
    "https://user@example.com"
])
def test_blocked_requests(url):
    assert not check_network_permission(
        url, ["example.com"]
    )["allowed"]


def test_network_disabled():
    assert check_network_permission(
        "https://example.com", ["example.com"]
    )["network_enabled"] is False

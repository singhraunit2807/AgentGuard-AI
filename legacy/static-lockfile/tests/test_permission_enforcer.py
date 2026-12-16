import pytest

from backend.sandbox.permission_enforcer import check_allowlist


@pytest.fixture
def permissions():
    return {
        "files": ["data/input.txt"],
        "commands": [["/usr/bin/python3", "main.py"]],
        "domains": []
    }


def test_allowed(permissions):
    assert check_allowlist(
        permissions, ["data/input.txt"],
        ["/usr/bin/python3", "main.py"]
    )["allowed"]


def test_default_deny():
    assert not check_allowlist(
        {"files": [], "commands": [], "domains": []},
        [], ["/usr/bin/python3"]
    )["allowed"]


def test_unauthorized_file(permissions):
    assert not check_allowlist(
        permissions, ["secret.txt"],
        ["/usr/bin/python3", "main.py"]
    )["allowed"]


def test_modified_arguments(permissions):
    assert not check_allowlist(
        permissions, [],
        ["/usr/bin/python3", "other.py"]
    )["allowed"]


def test_unauthorized_command(permissions):
    assert not check_allowlist(
        permissions, [], ["/bin/sh"]
    )["allowed"]


@pytest.mark.parametrize("path", [
    "../secret.txt",
    "/etc/passwd",
    "C:\\Users\\Dell",
    "data/../../secret.txt"
])
def test_unsafe_path(permissions, path):
    assert not check_allowlist(
        permissions, [path],
        ["/usr/bin/python3", "main.py"]
    )["allowed"]


def test_invalid_permissions():
    assert not check_allowlist(
        {}, [], ["/usr/bin/python3"]
    )["allowed"]

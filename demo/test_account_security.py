from unittest.mock import patch
from fastapi import HTTPException
from backend.api import account_security as a

uid = "12345678-1234-4234-8234-123456789012"

def expect_error(code, fn, *args):
    try:
        fn(*args)
    except HTTPException as exc:
        assert exc.status_code == code
    else:
        raise AssertionError("Expected request rejection")

with patch.object(a, "request", return_value={"id": uid}):
    assert a.verify_user("Bearer test-token") == uid

expect_error(401, a.verify_user, "")

with patch.object(a, "request", return_value=True):
    a.enforce_quota(uid)

with patch.object(a, "request", return_value=False):
    expect_error(429, a.enforce_quota, uid)

with patch.object(a, "request", return_value=None):
    expect_error(503, a.enforce_quota, uid)

with patch.object(a, "request", return_value=[]):
    expect_error(403, a.require_admin, uid)

with patch.object(a, "request", return_value=[{"user_id": uid}]):
    assert a.require_admin(uid)

with patch.object(a, "request") as mock:
    a.record_history(uid, "text", 25, "REVIEW")
    payload = mock.call_args.kwargs["data"]
    assert set(payload) == {
        "user_id", "scan_type", "risk_score", "verdict"
    }
    assert payload["user_id"] == uid

print("SUCCESS: 8 account security checks passed")

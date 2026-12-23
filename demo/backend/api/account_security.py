import os
import json
import math
from uuid import UUID
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
from fastapi import HTTPException

BASE = "https://wusyzcicslkjwfgwsicm.supabase.co"

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def request(path, method="GET", data=None, token=None, privileged=False):
    key_name = (
        "SUPABASE_SECRET_KEY"
        if privileged else "SUPABASE_PUBLISHABLE_KEY"
    )

    key = os.environ.get(key_name, "")
    prefix = "sb_secret_" if privileged else "sb_publishable_"

    if not key.startswith(prefix):
        raise HTTPException(503, "Account service unavailable")

    headers = {
        "apikey": key,
        "Content-Type": "application/json",
        "Prefer": "return=minimal"
    }

    if token:
        headers["Authorization"] = "Bearer " + token

    req = Request(
        BASE + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers=headers,
        method=method
    )

    try:
        with build_opener(NoRedirect()).open(req, timeout=8) as response:
            body = response.read()
            return json.loads(body) if body else None

    except HTTPError as exc:
        if token and exc.code in (401, 403):
            raise HTTPException(401, "Invalid session")
        raise HTTPException(503, "Account service unavailable")

    except Exception:
        raise HTTPException(503, "Account service unavailable")

def verify_user(authorization):
    scheme, _, token = (authorization or "").partition(" ")

    if scheme.lower() != "bearer" or not token or len(token) > 8192:
        raise HTTPException(401, "Login required")

    user = request("/auth/v1/user", token=token)

    try:
        return str(UUID(user["id"]))
    except (ValueError, TypeError, KeyError, AttributeError):
        raise HTTPException(401, "Invalid user")

def enforce_quota(user_id):
    user_id = str(UUID(user_id))

    allowed = request(
        "/rest/v1/rpc/agentguard_consume_scan",
        method="POST",
        data={"p_user_id": user_id},
        privileged=True
    )

    if allowed is False:
        raise HTTPException(429, "Daily scan limit reached")

    if allowed is not True:
        raise HTTPException(503, "Quota verification failed")

def record_history(user_id, scan_type, risk_score, verdict):
    user_id = str(UUID(user_id))

    if scan_type not in ("text", "zip", "github"):
        raise ValueError("Invalid scan type")

    if risk_score is not None:
        risk_score = float(risk_score)

        if not math.isfinite(risk_score):
            raise ValueError("Invalid risk score")

    request(
        "/rest/v1/scan_history",
        method="POST",
        data={
            "user_id": user_id,
            "scan_type": scan_type,
            "risk_score": risk_score,
            "verdict": str(verdict)[:100]
        },
        privileged=True
    )

def require_admin(user_id):
    user_id = str(UUID(user_id))

    rows = request(
        "/rest/v1/agentguard_admins?select=user_id&user_id=eq." + user_id,
        privileged=True
    )

    if not isinstance(rows, list):
        raise HTTPException(503, "Admin verification failed")

    if not any(
        isinstance(row, dict) and row.get("user_id") == user_id
        for row in rows
    ):
        raise HTTPException(403, "Administrator access required")

    return True

def read_account_policy(user_id):
    """Server-only policy lookup for an already verified account UUID."""
    user_id = str(UUID(user_id))
    policy = request(
        "/rest/v1/rpc/agentguard_account_policy",
        method="POST", data={"p_user_id": user_id}, privileged=True
    )
    limits = {"administrator":(100,), "leader":(100,), "member":(50,), "public":(10,25), "user":(10,25)}
    if (type(policy) is not dict or type(policy.get("role")) is not str
            or policy["role"] not in limits
            or type(policy.get("daily_limit")) is not int
            or policy["daily_limit"] not in limits[policy["role"]]
            or policy.get("timezone") != "Asia/Kolkata"):
        raise HTTPException(503, "Account policy unavailable")
    return {"role":policy["role"], "daily_limit":policy["daily_limit"], "timezone":policy["timezone"]}

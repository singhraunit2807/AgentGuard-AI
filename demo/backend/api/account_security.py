import os
import json
import math
import base64
import time
from datetime import datetime, timedelta, timezone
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

def verify_active_session(token):
    """The provider's REST API validates the same JWT and checks current session.
    No session IDs or user identifiers are accepted from the caller separately.
    """
    active = request("/rest/v1/rpc/agentguard_session_is_active", token=token)
    if active is False:
        raise HTTPException(401, "Session ended. Sign in again.")
    if active is not True:
        raise HTTPException(503, "Session verification unavailable")


def verify_identity(authorization):
    scheme, _, token = (authorization or "").partition(" ")

    if scheme.lower() != "bearer" or not token or len(token) > 8192:
        raise HTTPException(401, "Login required")

    user = request("/auth/v1/user", token=token)

    try:
        if type(user) is not dict or user.get("is_anonymous") is True:
            raise ValueError("Anonymous or malformed account")
        uid = str(UUID(user["id"]))
    except (ValueError, TypeError, KeyError, AttributeError):
        raise HTTPException(401, "Invalid user")
    verify_active_session(token)
    return uid, user

def verify_user(authorization):
    uid, _ = verify_identity(authorization)
    _require_verified_mfa(authorization, uid)
    return uid


def _verified_token_aal2(authorization, uid):
    """Call only after verify_identity authenticates the identical bearer token."""
    try:
        token = authorization.partition(" ")[2]
        parts = token.split(".")
        if len(parts) != 3 or any(not part for part in parts):
            return False
        payload = parts[1]
        claims = json.loads(base64.b64decode(
            payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True))
        return (type(claims) is dict
                and claims.get("sub") == uid
                and claims.get("iss") == BASE + "/auth/v1"
                and claims.get("role") == "authenticated"
                and claims.get("aal") == "aal2"
                and type(claims.get("exp")) is int
                and claims["exp"] > time.time()
                and str(UUID(claims["session_id"])) == claims["session_id"])
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        return False


def mfa_required(role):
    """All supported authenticated roles require MFA for protected operations."""
    if role not in ("administrator", "leader", "member", "public", "user"):
        raise HTTPException(503, "Account policy unavailable")
    return True


def recent_totp_verified(authorization, uid):
    """Check a provider-verified token for a TOTP event within ten minutes."""
    if not _verified_token_aal2(authorization, uid):
        return False
    try:
        payload = authorization.partition(" ")[2].split(".")[1]
        claims = json.loads(base64.b64decode(
            payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True))
        events = claims.get("amr")
        if type(events) is not list or len(events) > 32:
            return False
        now = time.time()
        return any(type(e) is dict and e.get("method") == "totp"
                   and type(e.get("timestamp")) is int
                   and 0 <= now - e["timestamp"] <= 600 for e in events)
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        return False


def _require_verified_mfa(authorization, uid):
    if not _verified_token_aal2(authorization, uid):
        raise HTTPException(403, "2FA required. Open Account, Check MFA status, then set up or verify your authenticator.")


def verify_scan_user(authorization):
    uid, _ = verify_identity(authorization)
    if mfa_required(read_account_policy(uid)["role"]):
        _require_verified_mfa(authorization, uid)
    return uid


def verify_administrator(authorization):
    uid, _ = verify_identity(authorization)
    require_admin(uid)
    _require_verified_mfa(authorization, uid)
    return uid


def read_daily_usage(user_id):
    """Read only the server-verified account's quota; never consume or reset it."""
    user_id = str(UUID(user_id))
    ist = timezone(timedelta(hours=5, minutes=30))
    for _ in range(2):
        now = datetime.now(ist)
        day = now.date()
        rows = request(
            "/rest/v1/agentguard_daily_usage?select=scans&user_id=eq." +
            user_id + "&usage_date=eq." + day.isoformat() + "&limit=2",
            privileged=True
        )
        observed = datetime.now(ist)
        if observed.date() != day:
            continue
        if not isinstance(rows, list) or len(rows) > 1:
            raise HTTPException(503, "Usage unavailable")
        if rows:
            row = rows[0]
            if not isinstance(row, dict) or type(row.get("scans")) is not int or not 0 <= row["scans"] <= 100:
                raise HTTPException(503, "Usage unavailable")
            used = row["scans"]
        else:
            used = 0
        reset = (observed + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return {"used": used, "usage_date": day.isoformat(),
                "observed_at": observed.isoformat(), "reset_at": reset.isoformat()}
    raise HTTPException(503, "Usage unavailable")

def account_identity(user):
    email = user.get("email")
    if not isinstance(email, str) or not email or len(email) > 320:
        email = None
    confirmed = bool(email and isinstance(user.get("email_confirmed_at"), str)
                     and user["email_confirmed_at"] and user.get("is_anonymous") is not True)
    return {"email": email, "email_verified": confirmed}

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

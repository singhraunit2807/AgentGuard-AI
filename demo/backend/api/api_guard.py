"""Public beta request guard. Per-process fallback only; edge quotas required."""
import asyncio
import threading
import time
from collections import deque

from backend.api.global_quota import reserve, reserve_user_rate, USER_WINDOW_MS
from backend.api import account_security as security
from fastapi import HTTPException

from starlette.datastructures import Headers
from starlette.responses import JSONResponse


class APIGuard:
    def __init__(self, app, *, enabled=False, origin="", max_bytes=524288,
                 max_requests=10, window=60):
        self.app = app
        self.enabled = enabled
        self.origin = origin
        self.max_bytes = max_bytes
        self.max_requests = max_requests
        self.window = window
        self.requests = deque()
        self.lock = threading.Lock()

    def permit(self):
        with self.lock:
            now = time.monotonic()
            while self.requests and now - self.requests[0] >= self.window:
                self.requests.popleft()
            if len(self.requests) >= self.max_requests:
                return False
            self.requests.append(now)
            return True

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        if path not in {"/api/v1/scan", "/api/v1/package", "/api/v1/github"}:
            return await self.app(scope, receive, send)

        async def deny(status, detail, headers=None):
            await JSONResponse({"detail": detail}, status_code=status,
                               headers=headers)(scope, receive, send)

        if not self.enabled:
            return await deny(503, "Public beta scanning is paused")
        if scope.get("method") != "POST":
            return await deny(405, "POST required", {"Allow": "POST"})
        headers = Headers(scope=scope)
        if headers.get("origin") != self.origin:
            return await deny(403, "Use the beta website directly")
        # Origin checking reduces browser cross-site abuse; it is not authentication.
        expected = "application/zip" if path.endswith("/package") else "application/json"
        if headers.get("content-type", "").split(";")[0].strip().lower() != expected:
            return await deny(415, "Unsupported content type")
        limit = 2048 if path == "/api/v1/github" else (self.max_bytes if path.endswith("/scan") else 2097152)
        length = headers.get("content-length")
        if length is not None:
            try:
                declared = int(length)
                if declared < 0:
                    raise ValueError
            except ValueError:
                return await deny(400, "Invalid content length")
            if declared > limit:
                return await deny(413, "Request body too large")
        # Reject missing/malformed credentials without contacting Supabase or Redis.
        authorization = headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token or len(token) > 8192:
            return await deny(401, "Login required", {"Cache-Control": "no-store"})
        if not self.permit():
            return await deny(429, "Scanner rate limit reached", {"Retry-After": str(self.window)})

        # Rate-limit before remote verification; never reserve shared quota for invalid sessions.
        try:
            uid = await asyncio.to_thread(security.verify_scan_user, authorization)
        except HTTPException as exc:
            return await deny(exc.status_code, exc.detail, {"Cache-Control": "no-store"})
        scope["agentguard_verified_uid"] = uid

        # Shared per-account limit follows verified identity/MFA and precedes
        # the non-renewing global budget. Denials never consume launch quota.
        rate = await asyncio.to_thread(reserve_user_rate, uid)
        if rate == 0:
            return await deny(429, "Account scanner rate limit reached", {"Retry-After": str(USER_WINDOW_MS // 1000), "Cache-Control": "no-store"})
        if rate != 1:
            return await deny(503, "Account rate limit unavailable", {"Cache-Control": "no-store"})

        quota = await asyncio.to_thread(reserve)
        if quota == 0:
            return await deny(429, "Public beta scan budget exhausted")
        if quota != 1:
            return await deny(503, "Public beta quota unavailable")

        if path.endswith("/package"):
            # Existing package handler enforces actual stream length and timeout.
            return await self.app(scope, receive, send)
        body = bytearray()
        count = 0
        try:
            async with asyncio.timeout(15):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    count += 1
                    if count > 4096 or len(body) + len(chunk) > limit:
                        return await deny(413, "Request body too large")
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            return await deny(408, "Upload timed out")
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        return await self.app(scope, replay, send)

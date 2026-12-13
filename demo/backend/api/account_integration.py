import json
import logging
from fastapi import FastAPI, Header, HTTPException
from fastapi.routing import APIRoute
from starlette.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from backend.api import account_security as security

logger = logging.getLogger(__name__)

def protect(original, scan_type):
    async def wrapped(scope, receive, send):
        authorization = Headers(scope=scope).get("authorization")

        # Existing guest scanner remains unchanged.
        if authorization is None:
            return await original(scope, receive, send)

        try:
            uid = await run_in_threadpool(
                security.verify_user, authorization
            )
            await run_in_threadpool(
                security.enforce_quota, uid
            )
        except HTTPException as exc:
            response = JSONResponse(
                {"detail": exc.detail},
                status_code=exc.status_code,
                headers={"Cache-Control": "no-store"}
            )
            return await response(scope, receive, send)

        status = 0
        buffer = bytearray()
        oversized = False

        async def capture(message):
            nonlocal status, oversized

            if message["type"] == "http.response.start":
                status = message["status"]

            if message["type"] == "http.response.body":
                chunk = message.get("body", b"")

                if len(buffer) + len(chunk) <= 262144 and not oversized:
                    buffer.extend(chunk)
                else:
                    oversized = True
                    buffer.clear()

                if not message.get("more_body", False) and status == 200:
                    try:
                        data = {} if oversized else json.loads(buffer)
                        if not isinstance(data, dict):
                            data = {}

                        verdict = data.get("verdict", "UNAVAILABLE")
                        risk = data.get("risk_score")
                        if risk is None and scan_type == "text":
                            static = data.get("static_report")
                            if isinstance(static, dict):
                                risk = static.get("risk_score")

                        await run_in_threadpool(
                            security.record_history,
                            uid, scan_type, risk, verdict
                        )
                    except Exception:
                        logger.warning("Scan history recording unavailable")

            await send(message)

        await original(scope, receive, capture)

    return wrapped

def install_account_security(app):
    if getattr(app.state, "account_security_installed", False):
        return


    mapping = {
        '/api/v1/scan': "text",
        '/api/v1/package': "zip"
    }

    candidates = []

    for route in app.routes:
        if isinstance(route, APIRoute) and "POST" in route.methods:
            if route.path in mapping:
                candidates.append((route, mapping[route.path]))

    if sorted(k for _, k in candidates) != ["text", "zip"]:
        raise RuntimeError("Scanner mapping verification failed")

    for route, kind in candidates:
        route.app = protect(route.app, kind)
        print("Connected:", route.path, kind)

    @app.get("/api/v1/account/status")
    def account_status(authorization: str = Header(default="")):
        security.verify_user(authorization)
        return JSONResponse(
            {"authenticated": True, "daily_limit": 10},
            headers={"Cache-Control": "no-store"}
        )

    @app.get("/api/v1/account/history")
    def history(authorization: str = Header(default="")):
        uid = security.verify_user(authorization)
        token = authorization.partition(" ")[2]

        rows = security.request(
            "/rest/v1/scan_history"
            "?select=scan_type,risk_score,verdict,created_at"
            "&user_id=eq." + uid +
            "&order=created_at.desc&limit=50",
            token=token
        )

        return JSONResponse(
            {"history": rows},
            headers={"Cache-Control": "no-store"}
        )

    @app.get("/api/v1/admin/status")
    def admin_status(authorization: str = Header(default="")):
        uid = security.verify_user(authorization)
        security.require_admin(uid)

        return JSONResponse(
            {"administrator": True},
            headers={"Cache-Control": "no-store"}
        )

    app.state.account_security_installed = True

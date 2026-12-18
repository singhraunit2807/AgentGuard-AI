"""Review-only isolated text API candidate; never mounted by production.

Reuses the existing admission, account, static-analysis and hybrid policies.
No token issuer, credential store, or implicit enablement is provided.
"""
import re
from threading import BoundedSemaphore
from fastapi import FastAPI, HTTPException
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

from backend.api.api_guard import APIGuard
from backend.api.account_integration import protect
from backend.api.response_security import HEADERS, install_security
from backend.analyzer.static_analyzer import scan_skill
from backend.classifier.hybrid_policy import hybrid_decision


class TextInput(BaseModel):
    text: str = Field(min_length=1, max_length=16000)


def create_extension_api(classifier, *, extension_origin, enabled=False):
    if not isinstance(extension_origin, str) or not re.fullmatch(
        r"chrome-extension://[a-p]{32}", extension_origin
    ):
        raise ValueError("Exact registered extension origin required")
    if not callable(getattr(classifier, "classify", None)):
        raise ValueError("Trusted classifier required")
    if type(enabled) is not bool:
        raise ValueError("Explicit boolean admission setting required")
    app = FastAPI(title="AgentGuard isolated extension review candidate",
                  docs_url=None, redoc_url=None, openapi_url=None,
                  redirect_slashes=False)
    gate = BoundedSemaphore(1)
    install_security(app)

    @app.post("/api/v1/scan")
    def scan(payload: TextInput):
        if not payload.text.strip():
            raise HTTPException(422, "Empty skill text")
        if len(payload.text.encode("utf-8")) > 65536:
            raise HTTPException(413, "Input too large")
        if not gate.acquire(blocking=False):
            raise HTTPException(503, "Scanner busy")
        try:
            try:
                static = scan_skill(payload.text)
            except (ValueError, TypeError, RecursionError):
                raise HTTPException(422, "Invalid skill text") from None
            try:
                ai = classifier.classify(payload.text)
            except Exception:
                ai = {}
            if not isinstance(ai, dict):
                ai = {}
            hybrid = hybrid_decision(static["verdict"], ai)
            return {
                "static_report": {"risk_score": static["risk_score"],
                                  "verdict": static["verdict"],
                                  "total_findings": static["total_findings"]},
                "ai_report": {"status": "AVAILABLE" if hybrid["ai_result_valid"] else "UNAVAILABLE",
                              "threat_score": ai["threat_score"] if hybrid["ai_result_valid"] else None},
                "verdict": hybrid["verdict"],
                "hybrid_report": hybrid,
                "execution_enabled": False,
                "audit_persisted": False
            }
        finally:
            gate.release()

    # Retain the existing per-account quota and history wrapper.
    route = next(r for r in app.routes if isinstance(r, APIRoute)
                 and r.path == "/api/v1/scan")
    route.app = protect(route.app, "text")
    # The existing guard validates identity, shared global quota, rate,
    # content type and body size. No change to its implementation.
    app.add_middleware(APIGuard, enabled=enabled, origin=extension_origin,
                       max_requests=10, window=60)
    # Exact-origin preflight only; authentication still required on POST.
    guarded = CORSMiddleware(app, allow_origins=[extension_origin],
                             allow_methods=["POST"],
                             allow_headers=["Authorization", "Content-Type"],
                             allow_credentials=False, max_age=0)

    async def text_route_only(scope, receive, send):
        # Reject every unsupported HTTP path before admission or CORS.
        # Otherwise the shared guard also intercepts nonexistent ZIP/GitHub
        # routes and could reserve quota for a request that cannot be handled.
        if scope["type"] == "http" and scope.get("path") != "/api/v1/scan":
            return await JSONResponse(
                {"detail": "Not found"}, status_code=404, headers=HEADERS
            )(scope, receive, send)
        return await guarded(scope, receive, send)

    return text_route_only

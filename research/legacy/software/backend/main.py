"""Local-only API foundation; no skill execution or approval endpoint."""
import hashlib
import os
import secrets
from typing import Literal

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

MAX_BODY = 128 * 1024
MAX_TEXT = 64 * 1024
app = FastAPI(title="AgentGuard-AI", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: str = Field(min_length=1, max_length=200)
    format: Literal["markdown", "json", "yaml"]
    text: str = Field(min_length=1, max_length=MAX_TEXT)


@app.get("/health")
def health():
    return {"status": "ok", "stage": "foundation", "execution_enabled": False}


@app.post("/api/v1/scan")
async def scan(request: Request, authorization: str | None = Header(default=None)):
    token = os.getenv("AGENTGUARD_API_TOKEN", "")
    if len(token) < 32:
        raise HTTPException(503, "Local API token is not configured")
    expected = ("Bearer " + token).encode("utf-8")
    if not secrets.compare_digest((authorization or "").encode("utf-8"), expected):
        raise HTTPException(401, "Invalid authorization")
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "Expected application/json")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY:
            raise HTTPException(413, "Request too large")
        body.extend(chunk)
    try:
        item = ScanRequest.model_validate_json(bytes(body))
        data = item.text.encode("utf-8")
    except (ValidationError, UnicodeError, ValueError):
        raise HTTPException(422, "Invalid skill input") from None
    if len(data) > MAX_TEXT:
        raise HTTPException(413, "Skill too large")
    if not item.text.strip() or not item.name.strip():
        raise HTTPException(422, "Empty skill input")
    return {
        "schema_version": 1,
        "skill_id": hashlib.sha256(data).hexdigest(),
        "name": item.name,
        "format": item.format,
        "size_bytes": len(data),
        "decision": "review",
        "risk_score": None,
        "reasons": ["Static analyzer and trained classifier are not connected"],
        "execution_enabled": False,
    }

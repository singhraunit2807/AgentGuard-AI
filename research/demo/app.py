"""Isolated public beta scanner. Public scans are disabled by default."""
import asyncio
import logging
from typing import Literal
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from threading import BoundedSemaphore, Lock

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from pydantic import BaseModel, Field

from backend.analyzer.static_analyzer import scan_text
from backend.analyzer.package_analyzer import scan_package_snapshot
from backend.analyzer.vulnerability_scanner import apply_vulnerability_report
from backend.analyzer.package_snapshot import capture_package_snapshot
from backend.analyzer.github_ingestion import (RepositoryError, parse_repository_url, download_archive, snapshot_repository)
from backend.analyzer.archive_ingestion import MAX_ARCHIVE_SIZE
from backend.lockfile.file_integrity import hash_snapshot
from backend.classifier.hybrid_policy import hybrid_decision
from backend.api.api_guard import APIGuard
from backend.api.response_security import install_security
from backend.api.account_integration import install_account_security

ROOT = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)


class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=65536)
    mode: Literal['auto', 'plain', 'skill'] = 'auto'


class GitHubScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=256)


class _LazySkillClassifier:
    """Defer model loading until classification; share one instance per app."""

    def __init__(self, factory=None):
        self._factory = factory
        self._instance = None
        self._lock = Lock()

    def classify(self, text):
        with self._lock:
            if self._instance is None:
                factory = self._factory
                if factory is None:
                    from backend.classifier.skill_classifier import SkillClassifier
                    factory = SkillClassifier
                instance = factory()
                if not callable(getattr(instance, "classify", None)):
                    raise TypeError("Invalid classifier instance")
                self._instance = instance
            instance = self._instance
        return instance.classify(text)


def create_app(classifier=None, *, public_enabled=None, allowed_origin=None):
    if public_enabled is None:
        public_enabled = os.environ.get("AGENTGUARD_PUBLIC_BETA_ENABLED") == "1"
    origin = allowed_origin or os.environ.get("AGENTGUARD_BETA_ORIGIN", "")
    if public_enabled:
        url = urlsplit(origin)
        if (not url.netloc or url.username or url.password or url.path or
                url.query or url.fragment or
                (url.scheme != "https" and origin != "http://127.0.0.1:8002")):
            raise ValueError("Public beta requires an exact HTTPS origin")
    classifier = classifier if classifier is not None else _LazySkillClassifier()
    gate = BoundedSemaphore(1)
    app = FastAPI(title="AgentGuard-AI Public Beta", version="0.17.0", redirect_slashes=False)
    app.add_middleware(APIGuard, enabled=public_enabled, origin=origin,
                       max_requests=10, window=60)
    install_security(app)

    def acquire():
        if not gate.acquire(blocking=False):
            raise HTTPException(503, "Scanner busy", headers={"Retry-After": "2"})

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(ROOT / "frontend" / "index.html")


    @app.get("/robots.txt", include_in_schema=False)
    def robots_txt():
        return FileResponse(ROOT / "frontend" / "robots.txt", media_type="text/plain")

    @app.get("/sitemap.xml", include_in_schema=False)
    def sitemap_xml():
        return FileResponse(ROOT / "frontend" / "sitemap.xml", media_type="application/xml")

    @app.get("/google72c38e84535edcb3.html", include_in_schema=False)
    def google_site_verification():
        return FileResponse(ROOT / "frontend" / "google72c38e84535edcb3.html", media_type="text/html")

    @app.get("/branding/{name}", include_in_schema=False)
    def branding_asset(name: str):
        types = {
            "agentguard-favicon.ico": "image/x-icon",
            "agentguard-favicon.png": "image/png",
            "agentguard-icon-192.png": "image/png",
            "agentguard-icon-512.png": "image/png",
            "manifest.json": "application/manifest+json"
        }
        if name not in types:
            from fastapi import HTTPException
            raise HTTPException(404)
        return FileResponse(
            ROOT / "frontend" / name,
            media_type=types[name]
        )

    # AgentGuard account UI (public configuration only)
    @app.get("/auth", include_in_schema=False)
    def auth_page():
        return FileResponse(ROOT / "frontend" / "auth.html", media_type="text/html", headers={
            "X-Robots-Tag": "noindex",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self' https://wusyzcicslkjwfgwsicm.supabase.co; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        })

    @app.get("/auth/client.js", include_in_schema=False)
    def auth_client():
        return FileResponse(ROOT / "frontend" / "auth.bundle.js", media_type="application/javascript")

    @app.get("/auth/workspace.js", include_in_schema=False)
    def workspace_auth_client():
        return FileResponse(ROOT / "frontend" / "auth.workspace.bundle.js", media_type="application/javascript")

    @app.get("/auth/landing.js", include_in_schema=False)
    def account_landing():
        return FileResponse(ROOT / "frontend" / "auth.landing.js", media_type="application/javascript")

    @app.get("/auth/config", include_in_schema=False)
    def auth_config():
        import os
        from fastapi.responses import JSONResponse
        url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
        key = os.getenv("SUPABASE_PUBLISHABLE_KEY", "").strip()
        if url != "https://wusyzcicslkjwfgwsicm.supabase.co" or not key.startswith("sb_publishable_"):
            return JSONResponse({"detail": "Authentication is not configured"}, status_code=503)
        return JSONResponse({"url": url, "key": key})

    @app.get("/health")
    def health():
        return {"status": "online", "deployment": "public_beta",
                "public_scans_enabled": bool(public_enabled),
                "audit_persistence": False, "execution_enabled": False}

    @app.post("/api/v1/scan")
    def scan(request: ScanRequest):
        if len(request.text.encode("utf-8")) > 65536:
            raise HTTPException(413, "Input too large")
        acquire()
        try:
            try:
                static = scan_text(request.text, mode=request.mode)
            except (ValueError, TypeError, RecursionError):
                logger.warning("SCAN_INPUT_INVALID stage=static mode=%s", request.mode)
                raise HTTPException(422, "Invalid scanner input") from None
            try:
                ai = classifier.classify(request.text)
            except Exception:
                ai = {"status": "UNAVAILABLE"}
            if not isinstance(ai, dict):
                ai = {"status": "UNAVAILABLE"}
            decision = hybrid_decision(static["verdict"], ai)
            if not decision["ai_result_valid"]:
                ai = {"status": "UNAVAILABLE"}
            return {"skill_name": static["skill_name"], "static_report": static,
                    "ai_report": ai, "verdict": decision["verdict"],
                    "hybrid_report": decision,
                    "audit_persisted": False, "execution_enabled": False}
        finally:
            gate.release()

    def analyze_zip(data, check_cve=False):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "package.zip"
            package.write_bytes(data)
            try:
                snapshot = capture_package_snapshot(package)
                result = scan_package_snapshot(snapshot, "package.zip", classifier=classifier)
                if check_cve: apply_vulnerability_report(result, snapshot)
                result["file_hashes"] = hash_snapshot(snapshot)
            except (ValueError, TypeError, RecursionError, OSError):
                raise HTTPException(422, "Invalid or unsupported package") from None
            result["audit_persisted"] = False
            return result

    @app.post("/api/v1/package")
    async def package(request: Request, check_cve: bool = False):
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/zip":
            raise HTTPException(415, "Expected application/zip")
        acquire()
        try:
            data = bytearray()
            try:
                async with asyncio.timeout(15):
                    async for chunk in request.stream():
                        if len(data) + len(chunk) > MAX_ARCHIVE_SIZE:
                            raise HTTPException(413, "ZIP exceeds 2 MiB")
                        data.extend(chunk)
            except TimeoutError:
                raise HTTPException(408, "Upload timed out") from None
            except ClientDisconnect:
                raise HTTPException(400, "Upload disconnected") from None
            if not data:
                raise HTTPException(422, "Empty package")
            return await run_in_threadpool(analyze_zip, bytes(data), check_cve)
        finally:
            gate.release()

    @app.post("/api/v1/github")
    def scan_github(request: GitHubScanRequest, check_cve: bool = False):
        try:
            owner, repo = parse_repository_url(request.url)
        except RepositoryError as exc:
            raise HTTPException(exc.status, exc.detail) from None
        acquire()
        try:
            try:
                data = download_archive(owner, repo)
                snapshot = snapshot_repository(data)
                result = scan_package_snapshot(snapshot, owner + "/" + repo, classifier=classifier)
                if check_cve: apply_vulnerability_report(result, snapshot)
                result["file_hashes"] = hash_snapshot(snapshot)
            except RepositoryError as exc:
                raise HTTPException(exc.status, exc.detail) from None
            except (ValueError, TypeError, RecursionError, OSError):
                raise HTTPException(422, "Invalid or unsupported repository package") from None
            result.update({"scan_type": "github", "repository_url": "https://github.com/" + owner + "/" + repo,
                           "source_ref": "HEAD", "audit_persisted": False, "execution_enabled": False})
            return result
        finally:
            gate.release()

    install_account_security(app)
    from backend.api.sandbox_receipts import install_sandbox_receipts
    install_sandbox_receipts(app)
    return app


app = create_app()

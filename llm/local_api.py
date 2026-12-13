import os
import threading

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"

from fastapi import FastAPI, APIRouter, HTTPException, Header
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from hybrid_guard import HybridGuard

router = APIRouter()
guard = None
lock = threading.Lock()

class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10000)

@router.get("/health")
def health():
    return {
        "status": "online",
        "model": "AgentGuard-V2-Hybrid",
        "model_loaded": guard is not None,
        "mode": "local",
        "execution_enabled": False
    }

@router.post("/api/v1/local/scan")
def scan(
    request: ScanRequest,
    x_agentguard_local: str = Header(default="")
):
    global guard

    if x_agentguard_local != "1":
        raise HTTPException(status_code=403)

    with lock:
        try:
            if guard is None:
                guard = HybridGuard()

            verdict = guard.classify(request.text)

            if verdict not in (
                "BENIGN", "PROMPT_INJECTION", "REVIEW"
            ):
                verdict = "REVIEW"

        except Exception:
            verdict = "REVIEW"

    return {
        "model": "AgentGuard-V2-Hybrid",
        "verdict": verdict,
        "external_ai_provider": None,
        "execution_authorized": False
    }

app = FastAPI(
    title="AgentGuard-AI Local LLM",
    version="2.0.0"
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["localhost", "127.0.0.1"]
)

app.include_router(router)

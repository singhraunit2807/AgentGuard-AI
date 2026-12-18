"""Isolated staging text scanner. No execution, downloads, or production services."""
import os, json, base64, math, time, asyncio
from collections import deque
from threading import Lock
from urllib.request import Request as URLRequest, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
from uuid import UUID
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware
from starlette.concurrency import run_in_threadpool
from backend.analyzer.static_analyzer import scan_skill
from backend.classifier.skill_classifier import SkillClassifier
from backend.classifier.hybrid_policy import hybrid_decision

BASE="https://gqkozhhhzeeoctxqvgbf.supabase.co"
CLIENT="e366ffad-79eb-401f-8bb2-480e47c7ea81"
ORIGIN="chrome-extension://mnekihlggpfiknbcbkaipagpknebonnn"
MAX_BODY=100000
MAX_TEXT=16000
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None,redirect_slashes=False)
app.add_middleware(CORSMiddleware,allow_origins=[ORIGIN],allow_methods=["POST"],allow_headers=["Authorization","Content-Type"],allow_credentials=False,max_age=0)
class NoRedirect(HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs): return None

def configured():
 return (os.getenv("AGENTGUARD_STAGE_ENABLED")=="1"
   and os.getenv("AGENTGUARD_STAGE_SECRET_KEY","").startswith("sb_secret_")
   and os.getenv("AGENTGUARD_STAGE_PUBLISHABLE_KEY","").startswith("sb_publishable_"))

def call(path, key, *, token=None, data=None):
 headers={"apikey":key,"Accept":"application/json"}
 if token: headers["Authorization"]="Bearer "+token
 if data is not None: headers["Content-Type"]="application/json"
 request=URLRequest(BASE+path,data=None if data is None else json.dumps(data).encode(),headers=headers,method="GET" if data is None else "POST")
 try:
  with build_opener(NoRedirect()).open(request,timeout=8) as res:
   body=res.read(65537)
   if len(body)>65536: raise ValueError("oversized response")
   return json.loads(body)
 except HTTPError as exc:
  if token and exc.code in (401,403): raise HTTPException(401,"Invalid session") from None
  raise HTTPException(503,"Staging service unavailable") from None
 except Exception: raise HTTPException(503,"Staging service unavailable") from None

def verify(authorization):
 scheme,_,token=(authorization or "").partition(" ")
 if scheme!="Bearer" or not token or len(token)>8192 or token.count(".")!=2: raise HTTPException(401,"Login required")
 # Supabase Auth verifies the access token on the fixed testing project.
 user=call("/auth/v1/user",os.environ["AGENTGUARD_STAGE_PUBLISHABLE_KEY"],token=token)
 # Inspect claims only AFTER the trusted server accepts the same token.
 try:
  part=token.split(".")[1]
  claims=json.loads(base64.urlsafe_b64decode(part+"="*((-len(part))%4)))
  uid=str(UUID(user["id"]))
  now=time.time()
  if (claims.get("iss")!=BASE+"/auth/v1" or claims.get("client_id")!=CLIENT
      or claims.get("aud") not in ("authenticated",["authenticated"])
      or claims.get("role")!="authenticated" or claims.get("sub")!=uid
      or claims.get("is_anonymous") is True or user.get("is_anonymous") is True
      or not isinstance(claims.get("session_id"),str) or not claims["session_id"]
      or type(claims.get("exp")) not in (int,float) or not math.isfinite(claims["exp"]) or claims["exp"]<=now
      or type(claims.get("iat")) not in (int,float) or not math.isfinite(claims["iat"]) or claims["iat"]>now+30):
   raise ValueError("invalid claims")
  # Supabase OAuth scopes govern OIDC/UserInfo, not API access-token authorization.
  # The verified client_id, issuer, audience, identity and session bind this API.
 except (ValueError,KeyError,TypeError,AttributeError): raise HTTPException(401,"Invalid staging client session") from None
 return uid

def reserve(uid):
 allowed=call("/rest/v1/rpc/agentguard_reserve_extension_stage",os.environ["AGENTGUARD_STAGE_SECRET_KEY"],data={"p_user_id":uid})
 if allowed is False: raise HTTPException(429,"Staging scan limit reached")
 if allowed is not True: raise HTTPException(503,"Staging quota unavailable")

rate_lock=Lock()
recent=deque()
def permit():
 with rate_lock:
  now=time.monotonic()
  while recent and now-recent[0]>=60: recent.popleft()
  if len(recent)>=10: raise HTTPException(429,"Staging rate limit reached")
  recent.append(now)

model_lock=Lock()
model=None
def analyze(text):
 global model
 try: static=scan_skill(text)
 except (ValueError,TypeError,RecursionError): raise HTTPException(422,"Invalid skill text") from None
 with model_lock:
  try:
   if os.getenv("AGENTGUARD_SKILL_MODEL","baseline")!="baseline": raise ValueError("wrong model")
   if model is None: model=SkillClassifier()
   ai=model.classify(text)
  except Exception: ai={}
 decision=hybrid_decision(static["verdict"],ai)
 return {"environment":"staging","static_report":{"risk_score":static["risk_score"],"verdict":static["verdict"],"total_findings":static["total_findings"]},"ai_report":{"status":"AVAILABLE" if decision["ai_result_valid"] else "UNAVAILABLE","threat_score":ai.get("threat_score") if decision["ai_result_valid"] else None},"verdict":decision["verdict"],"hybrid_report":decision,"execution_enabled":False,"audit_persisted":False}

@app.middleware("http")
async def headers(request,call_next):
 response=await call_next(request)
 response.headers["Cache-Control"]="no-store"
 response.headers["X-Content-Type-Options"]="nosniff"
 response.headers["Referrer-Policy"]="no-referrer"
 return response

@app.get("/health")
def health():
 return {"environment":"staging","scan_configured":configured(),"execution_enabled":False}

@app.post("/api/v1/scan")
async def scan(request:Request):
 if not configured(): raise HTTPException(503,"Staging scanner not configured")
 if request.headers.get("origin")!=ORIGIN: raise HTTPException(403,"Registered extension required")
 if request.headers.get("content-type","").split(";")[0].strip().lower()!="application/json": raise HTTPException(415,"JSON required")
 body=bytearray()
 try:
  async with asyncio.timeout(15):
   async for chunk in request.stream():
    if len(body)+len(chunk)>MAX_BODY: raise HTTPException(413,"Input too large")
    body.extend(chunk)
 except TimeoutError: raise HTTPException(408,"Upload timed out") from None
 try:
  data=json.loads(body)
  if not isinstance(data,dict) or set(data)!={"text"}: raise ValueError()
  text=data["text"]
  if not isinstance(text,str) or not text.strip() or len(text)>MAX_TEXT or len(text.encode("utf-8"))>65536: raise ValueError()
 except (ValueError,TypeError,UnicodeError,RecursionError): raise HTTPException(422,"Invalid text input") from None
 permit()
 uid=await run_in_threadpool(verify,request.headers.get("authorization"))
 await run_in_threadpool(reserve,uid)
 return await run_in_threadpool(analyze,text)

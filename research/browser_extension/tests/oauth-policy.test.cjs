"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),crypto=require("node:crypto");
const {config,makeRequest,acceptCallback,tokenBody,validScanText,validateScanReport}=require("../oauth-policy.js");
test("S256 PKCE and state independently generated",async()=>{
 const a=await makeRequest(crypto.webcrypto),b=await makeRequest(crypto.webcrypto),url=new URL(a.url);
 assert.notEqual(a.state,b.state);assert.notEqual(a.verifier,b.verifier);
 assert.equal(url.origin,new URL(config.issuer).origin);assert.equal(url.searchParams.get("code_challenge_method"),"S256");
 assert.equal(url.searchParams.get("code_challenge"),crypto.createHash("sha256").update(a.verifier).digest("base64url"));
 assert.equal(url.searchParams.get("redirect_uri"),config.callback);assert.equal(url.searchParams.get("state"),a.state);
});
test("only exact matching callback accepted",()=>{
 assert.equal(acceptCallback(config.callback+"?code=fixture&state=state","state"),"fixture");
 for(const url of [config.callback+"?code=x&state=other",config.callback+"?code=x&state=state&state=state","https://example.com/?code=x&state=state",config.callback+"?error=access_denied&state=state",config.callback+"?code=x&code=y&state=state"])assert.throws(()=>acceptCallback(url,"state"));
});
test("public client exchange has no client secret",()=>{
 const body=tokenBody("fixture","verifier");assert.equal(body.get("client_id"),config.clientId);assert.equal(body.get("code_verifier"),"verifier");assert(!body.has("client_secret"));
});

test("remote text bounded and explicit endpoint",()=>{assert(validScanText("sample"));assert(!validScanText(" "));assert(!validScanText("x".repeat(16001)));assert.equal(config.scanEndpoint,"https://agentguard-ai-extension-testing.vercel.app/api/v1/scan");});
test("remote report validation and execution disabled",()=>{const r={environment:"staging",execution_enabled:false,audit_persisted:false,verdict:"REVIEW",static_report:{risk_score:0},ai_report:{status:"AVAILABLE",threat_score:20},hybrid_report:{execution_enabled:false,verdict:"REVIEW"}};assert.deepEqual(validateScanReport(r),{staticScore:0,aiScore:20,verdict:"REVIEW"});for(const patch of [{environment:"production"},{execution_enabled:true},{verdict:"ALLOW"},{ai_report:{status:"AVAILABLE",threat_score:999}}])assert.throws(()=>validateScanReport({...r,...patch}));assert.equal(validateScanReport({...r,ai_report:{status:"UNAVAILABLE",threat_score:null}}).aiScore,null);});

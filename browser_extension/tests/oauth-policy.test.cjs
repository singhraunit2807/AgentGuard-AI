"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),crypto=require("node:crypto");
const {config,makeRequest,acceptCallback,tokenBody}=require("../oauth-policy.js");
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

"use strict";
(function(root){
 const config=Object.freeze({issuer:"https://gqkozhhhzeeoctxqvgbf.supabase.co/auth/v1",clientId:"e366ffad-79eb-401f-8bb2-480e47c7ea81",callback:"https://mnekihlggpfiknbcbkaipagpknebonnn.chromiumapp.org/oauth2",sessionEndpoint:"https://agentguard-ai-oauth-testing.vercel.app/api/session",scanEndpoint:"https://agentguard-ai-extension-testing.vercel.app/api/v1/scan"});
 const encode=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
 async function makeRequest(cryptoApi=globalThis.crypto){
   const verifier=encode(cryptoApi.getRandomValues(new Uint8Array(32)));
   const state=encode(cryptoApi.getRandomValues(new Uint8Array(32)));
   const challenge=encode(await cryptoApi.subtle.digest("SHA-256",new TextEncoder().encode(verifier)));
   const url=new URL(config.issuer+"/oauth/authorize");
   url.search=new URLSearchParams({response_type:"code",client_id:config.clientId,redirect_uri:config.callback,state,code_challenge:challenge,code_challenge_method:"S256",scope:"openid email"}).toString();
   return {url:url.href,verifier,state};
 }
 function acceptCallback(value,state){
   if(typeof value!=="string"||value.length>4096)throw Error("Authorization cancelled");
   const actual=new URL(value),expected=new URL(config.callback);
   if(actual.origin!==expected.origin||actual.pathname!==expected.pathname||actual.username||actual.password||actual.hash)throw Error("Unexpected callback");
   const states=actual.searchParams.getAll("state"),codes=actual.searchParams.getAll("code");
   if(states.length!==1||states[0]!==state||actual.searchParams.has("error")||codes.length!==1||!codes[0])throw Error("Authorization denied or invalid state");
   return codes[0];
 }
 function tokenBody(code,verifier){
   return new URLSearchParams({grant_type:"authorization_code",client_id:config.clientId,redirect_uri:config.callback,code,code_verifier:verifier});
 }
 function validScanText(text){return typeof text==="string"&&!!text.trim()&&text.length<=16000&&new TextEncoder().encode(text).length<=65536;}
 function validateScanReport(report){
   const score=v=>typeof v==="number"&&Number.isFinite(v)&&v>=0&&v<=100;
   if(!report||report.environment!=="staging"||report.execution_enabled!==false||report.audit_persisted!==false||!["REVIEW","REJECT"].includes(report.verdict)||!score(report.static_report?.risk_score)||report.hybrid_report?.execution_enabled!==false||report.hybrid_report?.verdict!==report.verdict)throw Error("Invalid remote report");
   const ai=report.ai_report;
   if(!ai||!["AVAILABLE","UNAVAILABLE"].includes(ai.status)||!(ai.status==="AVAILABLE"?score(ai.threat_score):ai.threat_score===null))throw Error("Invalid AI report");
   return {staticScore:report.static_report.risk_score,aiScore:ai.threat_score,verdict:report.verdict};
 }
 const api=Object.freeze({config,makeRequest,acceptCallback,tokenBody,validScanText,validateScanReport});
 if(typeof module==="object"&&module.exports)module.exports=api;else root.AgentGuardOAuth=api;
})(globalThis);

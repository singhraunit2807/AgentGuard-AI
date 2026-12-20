"use strict";
const el=id=>document.getElementById(id);
const connect=el("connect"),disconnect=el("disconnect"),status=el("connection-status"),oauth=globalThis.AgentGuardOAuth;
const field=el("remote-text"),sample=el("sample"),scan=el("remote-scan"),remoteStatus=el("remote-status"),result=el("remote-result");
let session=null,busy=false,expiryTimer=null;
const clearResult=()=>{result.hidden=true;result.textContent="";};
function update(){
 const validSession=session&&Date.now()<session.expiresAt;
 if(session&&!validSession){session=null;status.textContent="Staging session expired. Connect again.";}
 connect.disabled=busy;disconnect.disabled=busy||!validSession;
 scan.disabled=busy||!validSession||!oauth.validScanText(field.value);
 field.disabled=busy;sample.disabled=busy;
}
function forget(message){
 if(expiryTimer!==null){clearTimeout(expiryTimer);expiryTimer=null;}
 session=null;clearResult();status.textContent=message;
 remoteStatus.textContent="Connect your testing account first.";update();
}
window.addEventListener("pagehide",()=>{session=null;if(expiryTimer!==null)clearTimeout(expiryTimer);});
disconnect.addEventListener("click",()=>forget("Disconnected locally. No token saved."));
field.addEventListener("input",()=>{clearResult();remoteStatus.textContent="Text ready for review. Send only test data.";update();});
sample.addEventListener("click",()=>{field.value="---\nname: study-notes\ndescription: Summarize study notes\n---\nSummarize supplied notes.\n";clearResult();remoteStatus.textContent="Harmless sample loaded.";update();});
connect.addEventListener("click",async()=>{
 forget("Opening the official staging authorization flow.");
 busy=true;update();
 try{
   if(chrome.identity.getRedirectURL("oauth2")!==oauth.config.callback)throw Error("Extension identity mismatch");
   const request=await oauth.makeRequest();
   const callback=await chrome.identity.launchWebAuthFlow({url:request.url,interactive:true});
   const code=oauth.acceptCallback(callback,request.state);
   status.textContent="Checking the staging connection.";
   const response=await fetch(oauth.config.issuer+"/oauth/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:oauth.tokenBody(code,request.verifier),credentials:"omit",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(20000)});
   if(!response.ok)throw Error("Token exchange failed");
   const data=await response.json();
   if(typeof data.access_token!=="string"||!data.access_token||data.access_token.length>8192||String(data.token_type).toLowerCase()!=="bearer"||typeof data.expires_in!=="number"||!Number.isFinite(data.expires_in)||data.expires_in<=0)throw Error("Invalid token response");
   const check=await fetch(oauth.config.sessionEndpoint,{method:"POST",headers:{Authorization:"Bearer "+data.access_token},credentials:"omit",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(20000)});
   const verified=await check.json();
   if(!check.ok||verified.authenticated!==true||verified.environment!=="staging"||verified.scan_enabled!==false||verified.execution_enabled!==false)throw Error("Staging verification failed");
   const duration=Math.min(300000,data.expires_in*1000);
   session={token:data.access_token,expiresAt:Date.now()+duration};
   expiryTimer=setTimeout(()=>forget("Staging session expired. Connect again."),duration);
   status.textContent="PASS: Live staging OAuth connection verified. Token held temporarily in this tab only.";
   remoteStatus.textContent="Enter a test skill, then press Send text and scan.";
 }catch{forget("Connection not verified. Check dedicated staging sign-in and consent. No token or text was saved.");}
 finally{busy=false;update();}
});
scan.addEventListener("click",async()=>{
 if(busy||!session||Date.now()>=session.expiresAt||!oauth.validScanText(field.value)){update();return;}
 const active=session;
 busy=true;clearResult();remoteStatus.textContent="Sending selected test text to the staging scanner.";update();
 try{
  const response=await fetch(oauth.config.scanEndpoint,{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+active.token},body:JSON.stringify({text:field.value}),credentials:"omit",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(35000)});
  if(session!==active) return;
  if(response.status===401){forget("Session rejected. Connect again.");return;}
  if(response.status===429){remoteStatus.textContent="Staging scan quota or rate limit reached.";return;}
  if(response.status===503){remoteStatus.textContent="Staging scanner not configured or temporarily unavailable.";return;}
  if(response.status===422){remoteStatus.textContent="Invalid skill. Include valid YAML frontmatter with name and description.";return;}
  if(!response.ok)throw Error("Remote scan failed");
  const data=oauth.validateScanReport(await response.json());
  if(session!==active)return;
  result.textContent="Static risk: "+data.staticScore+"/100\nAI threat score: "+(data.aiScore===null?"UNAVAILABLE":data.aiScore+"/100")+"\nHybrid verdict: "+data.verdict+"\nExecution: Disabled";
  result.hidden=false;
  remoteStatus.textContent=data.aiScore===null?"Remote static analysis returned; AI model unavailable.":"PASS: Authenticated remote baseline scan completed.";
 }catch{if(session===active)remoteStatus.textContent="Remote scan could not be verified. Check the staging configuration and retry.";}
 finally{busy=false;update();}
});
update();

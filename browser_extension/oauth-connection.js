"use strict";
const connect=document.getElementById("connect"),status=document.getElementById("connection-status"),oauth=globalThis.AgentGuardOAuth;
connect.addEventListener("click",async()=>{
 connect.disabled=true;
 status.textContent="Opening the official staging authorization flow.";
 try{
   if(chrome.identity.getRedirectURL("oauth2")!==oauth.config.callback)throw Error("Extension identity mismatch");
   const request=await oauth.makeRequest();
   const callback=await chrome.identity.launchWebAuthFlow({url:request.url,interactive:true});
   const code=oauth.acceptCallback(callback,request.state);
   status.textContent="Checking the staging connection.";
   const response=await fetch(oauth.config.issuer+"/oauth/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:oauth.tokenBody(code,request.verifier),credentials:"omit",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(20000)});
   if(!response.ok)throw Error("Token exchange failed");
   const data=await response.json();
   if(typeof data.access_token!=="string"||data.access_token.length>8192||String(data.token_type).toLowerCase()!=="bearer")throw Error("Invalid token response");
   const check=await fetch(oauth.config.sessionEndpoint,{method:"POST",headers:{Authorization:"Bearer "+data.access_token},credentials:"omit",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(20000)});
   const result=await check.json();
   if(!check.ok||result.authenticated!==true||result.environment!=="staging"||result.scan_enabled!==false||result.execution_enabled!==false)throw Error("Staging verification failed");
   status.textContent="PASS: Live staging OAuth connection verified. Token discarded. Full remote scanning is not enabled.";
 }catch{status.textContent="Connection not verified. Confirm staging sign-in and consent, then retry. No token or skill text was saved.";}
 finally{connect.disabled=false;}
});

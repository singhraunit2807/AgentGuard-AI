import {createClient} from "@supabase/supabase-js";
import {config} from "./config.mjs";
import {validAuthorizationId,checkedCallback,validateDetails} from "./policy.mjs";
const byId=id=>document.getElementById(id);
const status=byId("status"), login=byId("login"), decision=byId("decision");
const params=new URL(location.href).searchParams;
const authorizationId=params.get("authorization_id");
const client=createClient(config.authUrl,config.publishableKey,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false,flowType:"pkce"}});
let busy=false, approvedDetails=false;
function show(message){status.textContent=message;}
function lock(value){busy=value;for(const element of document.querySelectorAll("button,input"))element.disabled=value;}
function finish(url){const checked=checkedCallback(url);login.hidden=true;decision.hidden=true;show("Returning to the registered staging extension.");location.replace(checked);}
async function details(){
 const user=await client.auth.getUser();
 if(user.error||!user.data?.user)throw new Error("Staging sign-in required");
 const {data,error}=await client.auth.oauth.getAuthorizationDetails(authorizationId);
 if(error||!data)throw new Error("Invalid or expired authorization request");
 if(!("authorization_id" in data)){finish(data.redirect_url);return;}
 const verified=validateDetails(data,authorizationId);
 byId("client").textContent=verified.name;byId("scope").textContent=verified.scopes.join(", ");
 approvedDetails=true;login.hidden=true;decision.hidden=false;show("Review and approve or deny this staging request.");
}
login.addEventListener("submit",async event=>{
 event.preventDefault();if(busy||!validAuthorizationId(authorizationId))return;
 lock(true);show("Signing in to the testing project.");
 try{
  const email=byId("email").value.trim(),password=byId("password").value;
  byId("password").value="";
  const {error}=await client.auth.signInWithPassword({email,password});
  if(error)throw new Error("Sign-in failed");
  await details();
 }catch{show("Unable to sign in or load the authorization request. Confirm your dedicated test account and start a new request if expired.");}
 finally{lock(false);}
});
async function decide(approve){
 if(busy||!approvedDetails)return;lock(true);show("Submitting your decision.");
 try{
  const method=approve?"approveAuthorization":"denyAuthorization";
  const {data,error}=await client.auth.oauth[method](authorizationId,{skipBrowserRedirect:true});
  if(error||!data)throw new Error("Consent failed");
  finish(data.redirect_url);
 }catch{show("Authorization could not be completed. Start a new request.");approvedDetails=false;decision.hidden=true;}
 finally{lock(false);}
}
byId("approve").addEventListener("click",()=>decide(true));
byId("deny").addEventListener("click",()=>decide(false));
if(location.origin!==config.site||params.getAll("authorization_id").length!==1||!validAuthorizationId(authorizationId)){
 show("Missing or invalid authorization request. Open sign-in from the staging extension.");
}else{login.hidden=false;show("Sign in with an existing dedicated testing account.");}

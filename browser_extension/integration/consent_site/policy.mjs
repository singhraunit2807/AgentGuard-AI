import { config } from "./config.mjs";
export function validAuthorizationId(value) {
  return typeof value==="string" && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(value);
}
export function checkedCallback(value) {
  if(typeof value!=="string" || value.length>4096) throw new Error("Invalid callback");
  const expected=new URL(config.callback), actual=new URL(value);
  if(actual.origin!==expected.origin || actual.pathname!==expected.pathname || actual.username || actual.password || actual.hash) throw new Error("Unexpected callback");
  const code=actual.searchParams.getAll("code"), error=actual.searchParams.getAll("error"), state=actual.searchParams.getAll("state");
  if(state.length!==1 || !state[0] || !((code.length===1 && code[0] && error.length===0)||(error.length===1 && error[0] && code.length===0))) throw new Error("Invalid callback result");
  return actual.href;
}
export function validateDetails(data, id) {
  if(!data || data.authorization_id!==id || data.client?.id!==config.clientId || data.redirect_uri!==config.callback) throw new Error("Unexpected OAuth application");
  const scopes=(data.scope||"").trim().split(/\s+/).filter(Boolean);
  if(!scopes.length || scopes.some(s=>!["openid","email"].includes(s))) throw new Error("Unexpected permissions");
  return {name:"AgentGuard-AI Browser Extension (Staging)",scopes};
}

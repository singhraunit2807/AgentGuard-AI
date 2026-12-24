import { createClient } from '@supabase/supabase-js';
let clientPromise;
async function client(){
 if(!clientPromise){
  clientPromise=(async()=>{
   const response=await fetch('/auth/config',{cache:'no-store',credentials:'same-origin',redirect:'error'});
   if(!response.ok)throw Error('Authentication service unavailable.');
   const cfg=await response.json();
   return createClient(cfg.url,cfg.key,{auth:{flowType:'pkce',persistSession:true,autoRefreshToken:false,detectSessionInUrl:false}});
  })().catch(err=>{clientPromise=undefined;throw err;});
 }
 return clientPromise;
}
export async function getScanToken(){
 const auth=await client();
 const {data,error}=await auth.auth.getSession();
 if(error)throw error;
 return data.session?.access_token||null;
}

export async function signOutWorkspace(){
 const auth=await client();
 const {error}=await auth.auth.signOut({scope:'local'});
 if(error)throw error;
}

/* Account MFA: user-controlled enrollment, never log or persist setup secrets. */
function initAdministratorMfa(getClient, doc, win, request){
 const el=id=>doc.getElementById(id);
 if(!el('administratorMfa'))return;
 let flow=null,busy=false,generation=0;
 const status=v=>{el('mfaStatus').textContent=v;};
 function clear(){generation++;flow=null;el('mfaSetupKey').value='';el('mfaCode').value='';el('mfaSetupKeyArea').hidden=true;el('mfaVerification').hidden=true;el('mfaStart').hidden=true;}
 function reset(){clear();status('Check your account session to set up an authenticator app.');}
 async function context(){
  const a=await getClient(),{data:u,error:ue}=await a.auth.getUser(),{data:s,error:se}=await a.auth.getSession();
  if(ue||se||!u?.user||!s?.session?.access_token||s.session.user?.id!==u.user.id)throw Error('SESSION');
  const r=await request('/api/v1/account/status',{cache:'no-store',credentials:'same-origin',redirect:'error',headers:{Authorization:'Bearer '+s.session.access_token}});
  if(!r.ok)throw Error('SESSION');
  const p=await r.json();
  if(p.authenticated!==true||!['administrator','leader','member','public','user'].includes(p.role))throw Error('ROLE');
  if(typeof p.mfa_verified!=='boolean'||typeof p.mfa_required!=='boolean')throw Error('MFA');
  return {a,uid:u.user.id,role:p.role,verified:p.mfa_verified,required:p.mfa_required,recent:p.recent_totp_verified===true};
 }
 async function factors(a){const {data,error}=await a.auth.mfa.listFactors();if(error||!Array.isArray(data?.totp))throw Error('MFA');return data.totp.filter(f=>f.status==='verified'&&f.factor_type==='totp'&&typeof f.id==='string');}
 async function pending(a){const {data,error}=await a.auth.mfa.listFactors();if(error||!Array.isArray(data?.all))throw Error('MFA');return data.all.filter(f=>f.status==='unverified'&&f.factor_type==='totp'&&['AgentGuard administrator','AgentGuard account'].includes(f.friendly_name)&&typeof f.id==='string');}
 async function level(a){const {data,error}=await a.auth.mfa.getAuthenticatorAssuranceLevel();if(error||!data)throw Error('MFA');return data.currentLevel;}
 async function check(){
  clear();const g=generation,{a,verified,required,recent}=await context(),f=await factors(a),l=await level(a),p=f.length?[]:await pending(a);
  if(g!==generation)return;
  if(f.length&&l==='aal2'&&verified){status('2FA enrolled · current session verified (AAL2). '+(recent?'Recent verification confirmed.':'Re-verify before sensitive profile changes.'));el('mfaStart').hidden=false;el('mfaStart').textContent='Re-verify authenticator';return;}
  if(f.length&&l==='aal2'&&!verified){status('Authenticator verified by provider, but server session verification is incomplete. Sign in again and check status.');return;}
  el('mfaStart').hidden=false;el('mfaStart').textContent=f.length?'Verify current session':p.length?'Continue unfinished setup':'Set up 2FA';
  status(f.length?'Authenticator enrolled. Verify your current session.':p.length?'An unfinished setup exists. Continue it using your authenticator, or discard that unfinished setup and start again.':(required?'2FA required for scanner access. Choose Set up 2FA.':'No verified authenticator enrolled. Choose Set up 2FA.'));
 }
 async function start(){
  clear();const g=generation,{a,uid,role,verified}=await context(),f=await factors(a);
  if(g!==generation)return;
  el('mfaCancel').textContent='Cancel';
  if(f.length){if(g!==generation)return;flow={id:f[0].id,uid,created:false};status('Enter your existing authenticator code to verify or re-verify this session.');}
  else{
   const p=await pending(a);
   if(g!==generation)return;
   if(p.length){
    flow={id:p[0].id,uid,created:true};
    el('mfaCancel').textContent='Discard unfinished setup';
    status('Enter the current code from the existing AgentGuard-AI authenticator entry. If you no longer have that entry, choose Discard unfinished setup, then Check MFA status to enroll again.');
    el('mfaVerification').hidden=false;el('mfaCode').focus();return;
   }
   const {data,error}=await a.auth.mfa.enroll({factorType:'totp',friendlyName:role==='administrator'?'AgentGuard administrator':'AgentGuard account'});
   if(error||typeof data?.id!=='string'||typeof data?.totp?.secret!=='string'||!/^[A-Z2-7]+=*$/i.test(data.totp.secret))throw Error('MFA');
   const current=await context();if(g!==generation||current.uid!==uid)return;
   flow={id:data.id,uid,created:true};el('mfaSetupKey').value=data.totp.secret;el('mfaSetupKeyArea').hidden=false;status('Add the private setup key in your authenticator, then enter its code.');
  }
  el('mfaVerification').hidden=false;el('mfaCode').focus();
 }
 async function verify(){
  if(!flow)return;
  const f=flow,g=generation,code=el('mfaCode').value.trim();el('mfaCode').value='';
  if(!/^[0-9]{6}$/.test(code)){status('Enter the six-digit authenticator code.');return;}
  const {a,uid}=await context();if(g!==generation||uid!==f.uid){reset();return;}
  const {error}=await a.auth.mfa.challengeAndVerify({factorId:f.id,code});
  if(g!==generation)return;
  if(error){status('Code not verified. Use the current six-digit AgentGuard-AI code; ensure automatic date and time is enabled on your phone.');return;}
  clear();const c=await context();if(c.uid!==uid){reset();return;}
  const fs=await factors(c.a),l=await level(c.a);
  status(fs.some(x=>x.id===f.id)&&l==='aal2'&&c.verified?'2FA enrolled · current session verified (AAL2). '+(c.recent?'Recent verification confirmed.':'Check status before sensitive changes.'):'Verification response received. Check status to confirm.');
 }
 async function cancel(){
  const f=flow;clear();
  if(f?.created){const {a,uid}=await context();if(uid===f.uid){const p=await pending(a);if(p.some(x=>x.id===f.id)){const r=await a.auth.mfa.unenroll({factorId:f.id});if(r.error){status('Could not discard unfinished setup. Check MFA status before retrying.');return;}const remaining=await pending(a);if(remaining.some(x=>x.id===f.id)){status('Discard could not be confirmed. Check MFA status.');return;}}}}
  status('Setup closed. Check MFA status to begin again.');
 }
 function run(fn){return async()=>{if(busy)return;busy=true;const ids=['mfaCheck','mfaStart','mfaVerify','mfaCancel'];ids.forEach(id=>el(id).disabled=true);try{await fn();}catch(e){clear();status(e.message==='ROLE'?'A supported signed-in account is required.':e.message==='SESSION'?'Sign in to your account first.':'Authenticator service unavailable or enrollment incomplete. Check status and try again.');}finally{busy=false;ids.forEach(id=>el(id).disabled=false);}};}
 for(const [id,fn] of [['mfaCheck',check],['mfaStart',start],['mfaVerify',verify],['mfaCancel',cancel]])el(id).addEventListener('click',run(fn));
 for(const id of ['accountSignOut','accountSwitch','workspaceManage'])el(id)?.addEventListener('click',reset,true);
 win.addEventListener('pagehide',reset);win.addEventListener('storage',e=>{if(typeof e.key!=='string'||e.key.includes('auth-token'))reset();});
 win.addEventListener('hashchange',()=>{if(!['#account','#account-panel'].includes(win.location.hash))reset();});
}

if(typeof document!=="undefined"&&typeof window!=="undefined")initAdministratorMfa(client,document,window,fetch.bind(window));

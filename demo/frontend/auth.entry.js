import { createClient } from '@supabase/supabase-js';
const $ = id => document.getElementById(id);
const note = text => { $('notice').textContent = text; };
let auth, recovery = false, generation = 0, busy = false;
const callback = location.origin + '/auth';
function mode(name) { for (const id of ['login','register','forgot']) $(id).hidden = id !== name; }
function screen(name) {
 for(const id of ['guest','account','recovery']) $(id).hidden = id !== name;
 if(name !== 'account') { generation++; for(const id of ['identity','profileinfo','historynotice','accountlimit','scanresult','adminstatus']) $(id).textContent=''; $('historylist').replaceChildren(); $('scantext').value=''; $('scanzip').value=''; }
}
async function run(fn) { if(busy)return; busy=true; const buttons=[...document.querySelectorAll('button')]; buttons.forEach(b=>b.disabled=true); try{await fn();}catch(e){note(e?.message || 'Request failed.');}finally{busy=false; buttons.forEach(b=>b.disabled=false);} }
function check(result) { if(result.error) throw result.error; return result.data; }
async function accountRequest(path, options={}) {
 const {session}=check(await auth.auth.getSession());
 if(!session || recovery) throw Error('Sign in again.');
 const res=await fetch(path,{...options,cache:'no-store',credentials:'same-origin',headers:{...options.headers,Authorization:'Bearer '+session.access_token}});
 const data=await res.json().catch(()=>({}));
 if(!res.ok){const err=Error(typeof data.detail==='string'?data.detail:'Account request failed (HTTP '+res.status+').'); err.status=res.status; throw err;}
 return data;
}
async function loadHistory() {
 const g=generation; $('historynotice').textContent='Loading...';
 const data=await accountRequest('/api/v1/account/history');
 if(g!==generation || $('account').hidden)return;
 renderHistory(data.history);
}
function renderHistory(history) {
 $('historylist').replaceChildren();
 const rows=Array.isArray(history)?history:[];
 $('historynotice').textContent=rows.length?'Latest '+rows.length+' records.':'No saved scans yet.';
 for(const item of rows){const li=document.createElement('li');li.textContent=[item.scan_type,item.verdict,item.risk_score==null?'No score':String(item.risk_score),new Date(item.created_at).toLocaleString('en-IN',{timeZone:'Asia/Kolkata'})].join(' | ');$('historylist').append(li);}
}
async function showAccount() {
 if(recovery)return;
 const g=++generation;
 const {session}=check(await auth.auth.getSession());
 if(!session){screen('guest');return;}
 const status=await accountRequest('/api/v1/account/status?include_history=true');
 if(g!==generation || recovery)return;
 if(!status.authenticated)throw Error('Session verification failed.');
 $('identity').textContent=session.user.email||'Signed-in account';
 const roles={administrator:'Administrator',leader:'Leader',member:'Member',user:'User',public:'User'};
 const limits={administrator:[100],leader:[100],member:[50],user:[10,25],public:[10,25]};
 if(!Object.hasOwn(roles,status.role)||!limits[status.role].includes(status.daily_limit)||status.timezone!=='Asia/Kolkata')throw Error('Account policy unavailable.');
 $('profileinfo').textContent='Verified account · '+roles[status.role];
 $('accountlimit').textContent='Daily account limit: '+status.daily_limit+' scans. Resets at midnight IST. Shared global limits also apply.';
 screen('account');note('Signed in.');
 if(status.history_unavailable){$('historylist').replaceChildren();$('historynotice').textContent='History unavailable. Use Refresh scan history to retry.';}else{renderHistory(status.history);}
}
async function scan(path,body,type) {
 const g=generation; $('scanresult').textContent='Scanning...';
 try{const data=await accountRequest(path,{method:'POST',headers:{'Content-Type':type},body});if(g!==generation||$('account').hidden)return;$('scanresult').textContent=JSON.stringify(data,null,2);await loadHistory();}catch(e){if(g===generation&&!$('account').hidden)$('scanresult').textContent=e.message;}
}
for(const [id,name] of [['showlogin','login'],['showregister','register'],['showforgot','forgot']])$(id).addEventListener('click',()=>{mode(name);note('');});
for(const form of document.querySelectorAll('form'))form.addEventListener('submit',e=>e.preventDefault());
try {
 const response=await fetch('/auth/config',{cache:'no-store'});
 if(!response.ok)throw Error('Authentication is not configured.');
 const cfg=await response.json();
 auth=createClient(cfg.url,cfg.key,{auth:{flowType:'pkce',persistSession:true,autoRefreshToken:true,detectSessionInUrl:true}});
 auth.auth.onAuthStateChange((event,session)=>{
  if(event==='PASSWORD_RECOVERY'){recovery=true;screen('recovery');note('Choose your new password.');}
  else if(event==='SIGNED_OUT'){recovery=false;screen('guest');mode('login');}
  else if(event==='INITIAL_SESSION'&&session&&!recovery){setTimeout(()=>{if(!busy&&!recovery)run(showAccount);},0);}
 });
 $('googlelogin').addEventListener('click',()=>run(async()=>{check(await auth.auth.signInWithOAuth({provider:'google',options:{redirectTo:callback}}));}));
 $('refreshhistory').addEventListener('click',()=>run(loadHistory));
 $('accounttext').addEventListener('submit',()=>run(async()=>{await scan('/api/v1/scan',JSON.stringify({text:$('scantext').value}),'application/json');}));
 $('accountzip').addEventListener('submit',()=>run(async()=>{const file=$('scanzip').files[0];if(!file||file.size>2097152)throw Error('Choose a ZIP of at most 2 MiB.');await scan('/api/v1/package',file,'application/zip');}));
 $('admincheck').addEventListener('click',()=>run(async()=>{const g=generation;try{const data=await accountRequest('/api/v1/admin/status');if(g===generation&&!$('account').hidden)$('adminstatus').textContent=data.administrator?'Administrator access verified.':'Administrator access unavailable.';}catch(e){if(g===generation&&!$('account').hidden)$('adminstatus').textContent=e.status===403?'Administrator access denied. Verify your account session and authenticator status.':e.status===401?'Session could not be verified. Sign in again.':e.message;}}));
 $('login').addEventListener('submit',()=>run(async()=>{check(await auth.auth.signInWithPassword({email:$('email').value.trim(),password:$('password').value}));$('password').value='';await showAccount();}));
 $('register').addEventListener('submit',()=>run(async()=>{const data=check(await auth.auth.signUp({email:$('regemail').value.trim(),password:$('regpassword').value,options:{emailRedirectTo:callback}}));$('regpassword').value='';if(data.session){await showAccount();}else{mode('login');note('If registration is available, check your inbox for a confirmation link.');}}));
 $('forgot').addEventListener('submit',()=>run(async()=>{check(await auth.auth.resetPasswordForEmail($('resetemail').value.trim(),{redirectTo:callback}));note('If an eligible account exists, check your inbox for a reset link.');}));
 $('recovery').addEventListener('submit',()=>run(async()=>{if(!recovery)throw Error('Open your password recovery link first.');check(await auth.auth.updateUser({password:$('newpassword').value}));$('newpassword').value='';recovery=false;check(await auth.auth.signOut());screen('guest');mode('login');note('Password updated. Please sign in again.');}));
 $('logout').addEventListener('click',()=>run(async()=>{check(await auth.auth.signOut());screen('guest');mode('login');note('Signed out.');}));
 note('');
} catch(e){note(e?.message || 'Authentication unavailable.');document.querySelectorAll('button').forEach(b=>b.disabled=true);}

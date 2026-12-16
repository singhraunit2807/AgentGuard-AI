// Reference ownership boundary for SYNTHETIC sandbox fixture records.
// Offline only: does not create sessions, expose endpoints, execute code or use secrets.
// In production, identity must come from the existing server-side verify_user.
// Provider metadata must come from trusted control-plane reads, not the browser.
// In-memory state is deliberately unsuitable for multi-instance production.
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const identifier = x => typeof x === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(x);
const clock = t => Number.isSafeInteger(t) && t >= 0;
const policy = p => p?.persistent === false && p?.networkMode === 'deny-all' &&
  p?.vcpus === 1 && p?.memoryMiB === 2048 && p?.timeoutMs === 120000 &&
  Array.isArray(p?.ports) && p.ports.length === 0 &&
  Array.isArray(p?.mounts) && p.mounts.length === 0 &&
  p?.inheritedSecrets === false;
class OwnerIsolationReference {
  #verify;
  #jobs = new Map();
  #usedSessions = new Set();
  constructor(verify) {
    if (typeof verify !== 'function') throw new TypeError('Trusted verifier required');
    this.#verify = verify;
  }
  #owner(auth) {
    try {
      const uid = this.#verify(auth);
      return typeof uid === 'string' && uuid.test(uid) ? uid : null;
    } catch { return null; }
  }
  // Only the fixed operation is represented. Approval is a trusted server decision.
  approve(auth, job, approved, now) {
    const uid = this.#owner(auth);
    if (!uid || approved !== true || !identifier(job) || !clock(now) ||
        !Number.isSafeInteger(now + 60000) || this.#jobs.has(job) ||
        this.#jobs.size >= 64) return false;
    for (const j of this.#jobs.values()) {
      if (j.uid === uid && (j.state === 'BOUND' ||
          (j.state === 'APPROVED' && now < j.expires))) return false;
    }
    this.#jobs.set(job,{uid,state:'APPROVED',issued:now,expires:now+60000,session:null});
    return true;
  }
  // Trusted test adapter only. Provider session identifiers never enter public status.
  bind(auth, job, session, config, now) {
    const uid = this.#owner(auth), j = this.#jobs.get(job);
    if (!uid || !j || j.uid !== uid || j.state !== 'APPROVED' ||
        !clock(now) || now < j.issued || now >= j.expires ||
        !identifier(session) || this.#usedSessions.has(session) || !policy(config)) return false;
    this.#usedSessions.add(session);
    j.session = session;
    j.state = 'BOUND';
    return true;
  }
  // Cleanup is acknowledged only from a trusted fixture-control-plane result.
  close(auth, job, session, confirmedStopped) {
    const uid = this.#owner(auth), j = this.#jobs.get(job);
    if (!uid || !j || j.uid !== uid || j.state !== 'BOUND' ||
        j.session !== session || confirmedStopped !== true) return false;
    j.session = null;
    j.state = 'CLOSED';
    return true;
  }
  status(auth, job) {
    const uid = this.#owner(auth), j = this.#jobs.get(job);
    if (!uid || !j || j.uid !== uid) return null;
    return {state:j.state,operation:'ISOLATION_FIXTURE',execution_enabled:false};
  }
}
function selfTest() {
  const A='00000000-0000-4000-8000-000000000001';
  const B='00000000-0000-4000-8000-000000000002';
  const p=new OwnerIsolationReference(auth=>{
    if(auth==='synthetic-a')return A;
    if(auth==='synthetic-b')return B;
    if(auth==='synthetic-error')throw Error('Verifier unavailable');
    return null;
  });
  const a='synthetic-a',b='synthetic-b',t=1000;
  const cfg={persistent:false,networkMode:'deny-all',vcpus:1,memoryMiB:2048,
    timeoutMs:120000,ports:[],mounts:[],inheritedSecrets:false};
  const checks=[
    ['anonymous denied', !p.approve(null,'a',true,t)],
    ['forged identity object denied', !p.approve({uid:A,verified:true},'a',true,t)],
    ['verifier error denied', !p.approve('synthetic-error','a',true,t)],
    ['explicit approval required', !p.approve(a,'a',1,t)],
    ['A approved',p.approve(a,'a',true,t)],
    ['B approved',p.approve(b,'b',true,t)],
    ['cross-owner status denied',p.status(b,'a')===null],
    ['cross-owner bind denied',!p.bind(b,'a','session-a',cfg,t)],
    ['public port denied',!p.bind(a,'a','session-a',{...cfg,ports:[8080]},t)],
    ['shared mount denied',!p.bind(a,'a','session-a',{...cfg,mounts:['fixture']},t)],
    ['persistent session denied',!p.bind(a,'a','session-a',{...cfg,persistent:true},t)],
    ['open network denied',!p.bind(a,'a','session-a',{...cfg,networkMode:'allow-all'},t)],
    ['inherited secret denied',!p.bind(a,'a','session-a',{...cfg,inheritedSecrets:true},t)],
    ['excess resource denied',!p.bind(a,'a','session-a',{...cfg,vcpus:2},t)],
    ['excess duration denied',!p.bind(a,'a','session-a',{...cfg,timeoutMs:240000},t)],
    ['A owns session A',p.bind(a,'a','session-a',cfg,t)],
    ['rebind denied',!p.bind(a,'a','session-x',cfg,t)],
    ['session sharing denied',!p.bind(b,'b','session-a',cfg,t)],
    ['B owns separate session B',p.bind(b,'b','session-b',cfg,t)],
    ['session handles absent from status',!Object.hasOwn(p.status(a,'a'),'session')],
    ['same owner active job denied',!p.approve(a,'a2',true,t)],
    ['cross-owner cleanup denied',!p.close(b,'a','session-a',true)],
    ['wrong session cleanup denied',!p.close(a,'a','session-b',true)],
    ['unconfirmed cleanup denied',!p.close(a,'a','session-a',false)],
    ['confirmed cleanup accepted',p.close(a,'a','session-a',true)],
    ['closed job cannot bind',!p.bind(a,'a','session-x',cfg,t)],
    ['new job after cleanup',p.approve(a,'a2',true,t)],
    ['old session reuse denied',!p.bind(a,'a2','session-a',cfg,t)],
    ['expired approval denied',!p.bind(a,'a2','session-x',cfg,t+60000)],
    ['B cleanup accepted',p.close(b,'b','session-b',true)],
    ['closed record remains owner-only',p.status(b,'a')===null],
    ['public execution remains disabled',p.status(a,'a').execution_enabled===false]
  ];
  const failures=checks.filter(c=>!c[1]).map(c=>c[0]);
  return {passed:checks.length-failures.length,total:checks.length,failures,
    scope:'SYNTHETIC_IDENTITY_AND_SESSION_METADATA_ONLY',execution_enabled:false};
}
export {OwnerIsolationReference,selfTest};

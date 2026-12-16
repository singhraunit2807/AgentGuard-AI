// Offline reference policy for the fixed synthetic isolation fixture ONLY.
 // No provider SDK, command dispatcher, network calls, credentials or public API.
 // All identities, approval flags, job IDs and timestamps must come from trusted
 // server-side code. Never pass a request body's identity or approval directly.
 // This in-memory reference is not a distributed authorization or quota store.

const OP = 'ISOLATION_FIXTURE';
const TTL_MS = 60000;
const MAX_JOBS = 64;
const validId = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const verified = i => i?.verified === true && validId(i.uid);
const validTime = t => Number.isSafeInteger(t) && t >= 0;

class FixturePolicy {
  #jobs = new Map();

  issue(identity, jobId, operation, approved, now) {
    if (!verified(identity) || approved !== true || operation !== OP ||
        !validId(jobId) || !validTime(now) || this.#jobs.has(jobId) ||
        this.#jobs.size >= MAX_JOBS || !Number.isSafeInteger(now + TTL_MS)) return false;
    // Limit to one outstanding fixture per verified owner in this instance.
    for (const job of this.#jobs.values()) {
      if (job.uid === identity.uid && (job.state === 'RUNNING' ||
          (job.state === 'APPROVED' && now < job.expires))) return false;
    }
    this.#jobs.set(jobId, {uid:identity.uid, operation:OP,
                          issued:now, expires:now+TTL_MS, state:'APPROVED'});
    return true;
  }

  claim(identity, jobId, operation, now) {
    if (!verified(identity) || operation !== OP || !validTime(now)) return false;
    const job = this.#jobs.get(jobId);
    if (!job || job.uid !== identity.uid || job.state !== 'APPROVED' ||
        now < job.issued || now >= job.expires) return false;
    job.state = 'RUNNING'; // synchronous reference transition; no worker launch
    return true;
  }

  finish(identity, jobId, result) {
    if (!verified(identity) || !['PASS','FAIL','CANCELLED'].includes(result)) return false;
    const job = this.#jobs.get(jobId);
    if (!job || job.uid !== identity.uid || job.state !== 'RUNNING') return false;
    job.state = 'FINISHED';
    job.result = result;
    return true;
  }

  status(identity, jobId) {
    if (!verified(identity)) return null;
    const job = this.#jobs.get(jobId);
    if (!job || job.uid !== identity.uid) return null;
    return {operation:job.operation, state:job.state, expires:job.expires,
            result:job.result ?? null};
  }
}

function selfTest() {
  const p = new FixturePolicy();
  const A = {uid:'synthetic-user-a', verified:true};
  const B = {uid:'synthetic-user-b', verified:true};
  const U = {uid:'synthetic-user-a', verified:false};
  const now = 1000;
  const checks = [
    ['unverified denied', !p.issue(U,'a',OP,true,now)],
    ['approval required', !p.issue(A,'a',OP,false,now)],
    ['unknown operation denied', !p.issue(A,'a','OTHER',true,now)],
    ['invalid job id denied', !p.issue(A,'bad id',OP,true,now)],
    ['invalid time denied', !p.issue(A,'a',OP,true,-1)],
    ['owner approval accepted', p.issue(A,'a',OP,true,now)],
    ['duplicate job denied', !p.issue(A,'a',OP,true,now)],
    ['owner active-job limit', !p.issue(A,'a2',OP,true,now)],
    ['second synthetic owner accepted', p.issue(B,'b',OP,true,now)],
    ['cross-owner status hidden', p.status(B,'a') === null],
    ['cross-owner claim denied', !p.claim(B,'a',OP,now)],
    ['unverified claim denied', !p.claim(U,'a',OP,now)],
    ['invalid operation claim denied', !p.claim(A,'a','OTHER',now)],
    ['pre-issue time denied', !p.claim(A,'a',OP,now-1)],
    ['owner claim accepted', p.claim(A,'a',OP,now+1)],
    ['claim replay denied', !p.claim(A,'a',OP,now+2)],
    ['cross-owner finish denied', !p.finish(B,'a','PASS')],
    ['invalid result denied', !p.finish(A,'a','UNKNOWN')],
    ['owner finish accepted', p.finish(A,'a','PASS')],
    ['completed status correct', p.status(A,'a')?.state === 'FINISHED'],
    ['completed replay denied', !p.claim(A,'a',OP,now+3)],
    ['expired approval denied', !p.claim(B,'b',OP,now+TTL_MS)],
    ['unauthenticated status hidden', p.status(U,'a') === null]
  ];
  const failures=checks.filter(x=>!x[1]).map(x=>x[0]);
  return {passed:checks.length-failures.length,total:checks.length,failures,
          scope:'OFFLINE_POLICY_ONLY',execution_enabled:false};
}

export {FixturePolicy, selfTest};

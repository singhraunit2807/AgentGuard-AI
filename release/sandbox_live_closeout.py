"""One supervised fixed-fixture closeout. Run only in the operator's trusted environment.
Uses two real consenting test accounts. No public runner, no arbitrary task input.
Requires the exact reviewed allocator and account_security module on PYTHONPATH,
installed SDK 1.1.0 and existing authorized local project credentials.
No credential values, user identifiers or provider session identifiers are printed.
"""
import asyncio
import getpass
import importlib.util
import importlib.metadata
import os
import sys
import threading
from pathlib import Path
from uuid import UUID
from urllib.request import Request, build_opener
from backend.api import account_security as sec
import json

API = 'https://agentguard-ai-public-beta.vercel.app/api/v1/account/sandbox-receipts'
TABLE = '/rest/v1/agentguard_sandbox_fixture_receipts'
QUOTA = '/rest/v1/rpc/agentguard_reserve_fixture'
PROJECT = 'prj_5Q6vfGEcROpVvX6FKWl4dJFfj5sb'
TEAM = 'team_GsLA9WJPEsqWcbIrEv6vjsUE'

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def login(label):
    print('Use only your own designated test account: ' + label)
    email = input('Test account email: ').strip()
    password = getpass.getpass('Test account password (local only): ')
    try:
        res = sec.request('/auth/v1/token?grant_type=password', method='POST',
                          data={'email': email, 'password': password})
    finally:
        del password
    token = res.get('access_token') if isinstance(res,dict) else None
    require(isinstance(token,str) and bool(token), 'Login did not return a session')
    auth = 'Bearer ' + token
    return auth, sec.verify_user(auth)

def api_ids(auth):
    req = Request(API, headers={'Authorization': auth, 'Cache-Control':'no-store'})
    with build_opener(sec.NoRedirect()).open(req, timeout=15) as response:
        require(response.status == 200, 'Receipt API unavailable')
        require('no-store' in response.headers.get('Cache-Control','').lower(),
                'Receipt response cache policy mismatch')
        body=json.loads(response.read())
    require(body.get('authenticated') is True and body.get('execution_enabled') is False,
            'Unexpected receipt API scope')
    rows=body.get('receipts')
    require(isinstance(rows,list) and len(rows)<=20,'Unexpected receipt API list')
    for row in rows:
        require(set(row)=={'id','result','created_at'}, 'Unexpected receipt fields')
    return {str(UUID(r['id'])) for r in rows}

def load_allocator(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    require(spec is not None and spec.loader is not None, 'Allocator source missing')
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

async def main():
    require(len(sys.argv)==2,'Provide the integrity-verified local allocator path')
    require(sys.stdin.isatty(), 'Interactive operator terminal required')
    require(importlib.metadata.version('vercel-sandbox')=='1.1.0','Pinned SDK required')
    require(os.environ.get('SUPABASE_PUBLISHABLE_KEY','').startswith('sb_publishable_'),
            'Existing local Supabase publishable key required')
    require(os.environ.get('SUPABASE_SECRET_KEY','').startswith('sb_secret_'),
            'Existing authorized local Supabase service credential required')
    require(os.environ.get('VERCEL_PROJECT_ID')==PROJECT and os.environ.get('VERCEL_TEAM_ID')==TEAM,
            'Expected authorized Vercel project/team environment required')
    require(bool(os.environ.get('VERCEL_TOKEN') or os.environ.get('VERCEL_OIDC_TOKEN')),
            'Existing authorized Vercel SDK credential required')
    from vercel.sandbox import NetworkPolicy, SandboxResources, SandboxStatus
    # Validate imports before spending a reservation.
    NetworkPolicy.deny_all()
    SandboxResources(vcpus=1,memory=2048)
    auth_a, uid_a=login('A (existing administrator)')
    auth_b, uid_b=login('B (different existing test account)')
    require(uid_a!=uid_b,'Distinct accounts required')
    require(sec.require_admin(uid_a) is True,'Administrator A required')
    before_a=api_ids(auth_a); before_b=api_ids(auth_b)
    budget=sec.request('/rest/v1/agentguard_fixture_budget?select=reserved&singleton=eq.true',
                       privileged=True)
    require(isinstance(budget,list) and len(budget)==1 and type(budget[0].get('reserved')) is int
            and 0<=budget[0]['reserved']<2, 'No remaining fixture budget or quota unavailable')
    before=budget[0]['reserved']
    require(input('Type RUN ONE FIXTURE to consume one real quota reservation: ').strip()
            =='RUN ONE FIXTURE','Operator did not approve')
    print('PASS: real login, distinct test accounts, receipt API and quota preflight')
    mods=[load_allocator('closeout_worker_a',Path(sys.argv[1])),
          load_allocator('closeout_worker_b',Path(sys.argv[1]))]
    original=sec.request
    gate=threading.Barrier(2,timeout=25)
    lock=threading.Lock()
    answers=[]
    sessions=[]
    started=False

    def coordinated_request(path,*args,**kw):
        if path!=QUOTA:
            return original(path,*args,**kw)
        require(kw.get('privileged') is True and kw.get('data')=={'p_user_id':uid_a},
                'Unexpected quota request')
        gate.wait()
        try:
            answer=original(path,*args,**kw)
        except Exception:
            gate.abort()
            raise
        with lock:
            answers.append(answer)
        gate.wait()
        # Neither worker may allocate until BOTH real RPC outcomes are known.
        require(len(answers)==2 and all(type(x) is bool for x in answers)
                and sum(answers)==1,'Concurrent quota did not grant exactly one reservation')
        return answer

    async def one_fixture():
        nonlocal started
        require(not started,'Local safety guard blocked second cloud fixture')
        started=True
        sid=await original_fixture()
        sessions.append(sid)
        return sid

    original_fixture=mods[0]._fixed_cloud_fixture
    for m in mods:
        m._fixed_cloud_fixture=one_fixture
    sec.request=coordinated_request
    try:
        results=await asyncio.gather(*(m.allocate_once(auth_a,operator_approved=True)
                                      for m in mods),return_exceptions=True)
    finally:
        sec.request=original
    require(len(answers)==2 and all(type(x) is bool for x in answers) and sum(answers)==1,
            'Real concurrent quota check failed')
    after=sec.request('/rest/v1/agentguard_fixture_budget?select=reserved&singleton=eq.true',
                      privileged=True)
    require(isinstance(after,list) and len(after)==1 and after[0].get('reserved')==before+1,
            'Expected exactly one consumed reservation; no reset attempted')
    print('PASS: two concurrent live quota calls, exactly one accepted')
    good=[x for x in results if isinstance(x,dict) and x.get('result')=='PASS'
          and x.get('public_execution_enabled') is False]
    denied=[x for x in results if type(x) is RuntimeError
            and str(x)=='Fixture quota unavailable or exhausted']
    require(len(good)==1 and len(denied)==1 and len(sessions)==1,
            'Live fixture or cleanup/receipt write not confirmed')
    # Private operator query checks the exact completed provider session.
    row=sec.request(TABLE+'?select=id,owner_id,result,cleanup_confirmed&provider_session_id=eq.'
                    +sessions[0],privileged=True)
    require(isinstance(row,list) and len(row)==1 and row[0].get('owner_id')==uid_a
            and row[0].get('result')=='PASS' and row[0].get('cleanup_confirmed') is True,
            'Exact verified-owner receipt missing')
    rid=str(UUID(row[0]['id']))
    require(rid not in before_a and rid not in before_b,'Expected new receipt')
    print('PASS: real authenticated fixed fixture, exact-session cleanup and private receipt')
    query=TABLE+'?select=id,owner_id,result,created_at&id=eq.'+rid
    owner=sec.request(query,token=auth_a.partition(' ')[2])
    other=sec.request(query,token=auth_b.partition(' ')[2])
    require(isinstance(owner,list) and len(owner)==1 and owner[0].get('id')==rid
            and owner[0].get('owner_id')==uid_a and other==[],
            'Direct signed-in database receipt isolation failed')
    require(rid in api_ids(auth_a) and rid not in api_ids(auth_b),
            'Production receipt API isolation failed')
    print('PASS: real A/B database and production API receipt isolation')
    print('PASS: ALL THREE LIVE CHECKS; one quota consumed; public execution remains disabled')

if __name__=='__main__':
    try:
        asyncio.run(main())
    except Exception as exc:
        # Do not print exceptions containing request data, identifiers or credentials.
        print('CHECK REQUIRED: Combined closeout stopped ('+type(exc).__name__+'). No automatic retry.')
        print('Inspect authorized local service/provider state before another attempt. Quota may already be consumed.')
        sys.exit(1)

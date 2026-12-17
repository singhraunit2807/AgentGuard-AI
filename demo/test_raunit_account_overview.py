"""Offline request-count and access-control regression checks."""
from unittest.mock import patch
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from backend.api import account_security as security
from backend.api.account_integration import install_account_security

UID = '12345678-1234-4234-8234-123456789012'
ROWS = [{'scan_type':'text','risk_score':0,'verdict':'REVIEW','created_at':'2026-12-14T00:00:00Z'}]
app = FastAPI()
@app.post('/api/v1/scan')
def scan(): return {'verdict':'REVIEW'}
@app.post('/api/v1/package')
def package(): return {'verdict':'REVIEW'}
@app.post('/api/v1/github')
def github(): return {'verdict':'REVIEW'}
install_account_security(app)
calls = []
mode = 'normal'

def fake(path, method='GET', data=None, token=None, privileged=False):
    calls.append(path)
    if path == '/auth/v1/user':
        if token != 'valid-test-token': raise HTTPException(401,'Invalid session')
        return {'id':UID}
    if path == '/rest/v1/rpc/agentguard_account_policy':
        assert privileged and method == 'POST' and data == {'p_user_id':UID}
        return {'role':'administrator','daily_limit':100,'timezone':'Asia/Kolkata'}
    if path.startswith('/rest/v1/scan_history?'):
        assert token == 'valid-test-token' and not privileged
        assert 'user_id=eq.'+UID in path and 'limit=50' in path
        if mode == 'outage': raise HTTPException(503,'Unavailable')
        if mode == 'invalid': raise HTTPException(401,'Invalid session')
        return ROWS
    if path.startswith('/rest/v1/agentguard_admins?'):
        assert privileged
        return []
    raise AssertionError('Unexpected service call: '+path)

with patch.object(security,'request',side_effect=fake):
    with TestClient(app) as c:
        h={'Authorization':'Bearer valid-test-token'}
        status='/api/v1/account/status'; combined=status+'?include_history=true'; history='/api/v1/account/history'
        a=c.get(status,headers=h); b=c.get(history,headers=h)
        assert a.status_code == b.status_code == 200 and len(calls)==4
        assert a.json()=={'authenticated':True,'daily_limit':100,'role':'administrator','timezone':'Asia/Kolkata'} and b.json()=={'history':ROWS}
        calls.clear(); r=c.get(combined,headers=h)
        assert r.status_code==200 and r.json()=={'authenticated':True,'daily_limit':100,'role':'administrator','timezone':'Asia/Kolkata','history':ROWS}
        assert len(calls)==3 and calls[0]=='/auth/v1/user' and r.headers['cache-control']=='no-store'
        print('PASS: Dashboard startup: 4 -> 3 Supabase requests, 2 -> 1 application requests')
        calls.clear(); assert c.get(combined).status_code==401 and calls==[]
        assert c.get(combined,headers={'Authorization':'Bearer invalid'}).status_code==401 and calls==['/auth/v1/user']
        print('PASS: Missing/invalid credentials fail closed; no history lookup')
        mode='outage'; calls.clear(); r=c.get(combined,headers=h)
        assert r.status_code==200 and r.json()=={'authenticated':True,'daily_limit':100,'role':'administrator','timezone':'Asia/Kolkata','history_unavailable':True} and len(calls)==3
        assert c.get(history,headers=h).status_code==503
        mode='invalid'; assert c.get(combined,headers=h).status_code==401
        mode='normal'; assert c.get('/api/v1/admin/status',headers=h).status_code==403
        print('PASS: History outage handling, expired session rejection, admin protection and old endpoints retained')
print('SUCCESS: RAUNIT request-count tests passed (offline mocks)')

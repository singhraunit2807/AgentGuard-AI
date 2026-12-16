from unittest.mock import patch
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from backend.api import sandbox_receipts as mod

A = '00000000-0000-4000-8000-000000000001'
B = '00000000-0000-4000-8000-000000000002'
RID = '00000000-0000-4000-8000-000000000003'
ROW = {'id': RID, 'owner_id': A, 'result': 'PASS', 'created_at': '2026-12-16T00:00:00Z'}
PATH = '/api/v1/account/sandbox-receipts'


def verify(auth):
    if auth == 'Bearer synthetic-a': return A
    if auth == 'Bearer synthetic-b': return B
    raise HTTPException(401, 'Login required')


def fixture_request(path, *, token):
    owner = {'synthetic-a': A, 'synthetic-b': B}[token]
    assert 'owner_id=eq.' + owner + '&' in path
    return [ROW] if owner == A else []


def test_boundary():
    app = FastAPI()
    mod.install_sandbox_receipts(app)
    mod.install_sandbox_receipts(app)
    client = TestClient(app)
    a = {'Authorization': 'Bearer synthetic-a'}
    b = {'Authorization': 'Bearer synthetic-b'}
    with patch.object(mod.security, 'verify_user', side_effect=verify), patch.object(mod.security, 'request', side_effect=fixture_request) as request:
        assert client.get(PATH).status_code == 401
        assert client.get(PATH, headers={'Authorization':'Bearer fake'}).status_code == 401
        request.assert_not_called()
        response = client.get(PATH, headers=a)
        assert response.status_code == 200
        assert response.headers['cache-control'] == 'no-store'
        assert response.json()['receipts'] == [{'id':RID,'result':'PASS','created_at':ROW['created_at']}]
        assert response.json()['execution_enabled'] is False
        assert client.get(PATH + '?owner_id=' + A, headers=b).json()['receipts'] == []
        assert client.post(PATH, headers=a, json={'owner_id':B}).status_code == 405
        assert len([r for r in app.routes if getattr(r,'path',None)==PATH]) == 1
    for invalid in ([{**ROW,'owner_id':B}], None, [ROW]*21, [{'id':'bad'}]):
        with patch.object(mod.security,'verify_user',return_value=A), patch.object(mod.security,'request',return_value=invalid):
            assert client.get(PATH, headers=a).status_code == 503
    with patch.object(mod.security,'verify_user',side_effect=HTTPException(503,'Account service unavailable')):
        assert client.get(PATH,headers=a).status_code == 503

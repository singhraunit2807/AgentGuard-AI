"""Offline integration checks; every Supabase and Redis call is mocked."""
import io, os, zipfile
from unittest.mock import patch
from fastapi import HTTPException
from fastapi.testclient import TestClient
os.environ['AGENTGUARD_PUBLIC_BETA_ENABLED'] = '0'
from app import create_app
from backend.api import api_guard, account_security as security
ORIGIN = 'https://agentguard-ai-public-beta.vercel.app'
UID = '12345678-1234-4234-8234-123456789012'
SKILL = '---\nname: summarize-notes\ndescription: Summarize study notes\n---\n\n# Instructions\nSummarize the supplied notes in simple language.\n'
archive = io.BytesIO()
with zipfile.ZipFile(archive, 'w') as z:
    z.writestr('SKILL.md', SKILL)
app = create_app(public_enabled=True, allowed_origin=ORIGIN)
calls = []
quota_allowed = True

def fake_request(path, method='GET', data=None, token=None, privileged=False):
    calls.append(path)
    if path == '/auth/v1/user':
        if token == 'unavailable':
            raise HTTPException(503, 'Account service unavailable')
        if token != 'valid-test-token':
            raise HTTPException(401, 'Invalid session')
        return {'id': UID}
    if path == '/rest/v1/rpc/agentguard_consume_scan':
        assert privileged and data == {'p_user_id': UID}
        return quota_allowed
    if path == '/rest/v1/scan_history':
        assert privileged and data['user_id'] == UID
        assert data['scan_type'] in ('text', 'zip')
        assert isinstance(data['risk_score'], (int, float))
        return None
    raise AssertionError('Unexpected service call: ' + path)

def expect(r, code):
    if r.status_code != code:
        raise AssertionError(f'Expected HTTP {code}, received {r.status_code}: {r.text[:200]}')

with patch.object(security, 'request', side_effect=fake_request), patch.object(api_guard, 'reserve', return_value=1) as reserve:
    with TestClient(app, base_url=ORIGIN) as c:
        h = {'Origin': ORIGIN}
        def scan(token=None, zip_scan=False):
            headers = dict(h)
            if token is not None:
                headers['Authorization'] = token
            if zip_scan:
                headers['Content-Type'] = 'application/zip'
                return c.post('/api/v1/package', content=archive.getvalue(), headers=headers)
            return c.post('/api/v1/scan', json={'text': SKILL}, headers=headers)
        for path in ('/', '/auth', '/auth/client.js', '/auth/workspace.js', '/health', '/docs'):
            expect(c.get(path), 200)
        assert '90.52' in c.get('/').text
        print('PASS: Public homepage, research, login and documentation preserved')
        expect(scan(), 401)
        expect(scan(zip_scan=True), 401)
        expect(scan('Basic invalid'), 401)
        assert not calls and reserve.call_count == 0
        print('PASS: Anonymous text/ZIP and malformed authorization blocked before API use')
        expect(scan('Bearer invalid'), 401)
        expect(scan('Bearer unavailable'), 503)
        assert reserve.call_count == 0
        print('PASS: Invalid sessions and unavailable authentication fail closed before Redis')
        calls.clear()
        expect(scan('Bearer valid-test-token'), 200)
        assert calls == ['/auth/v1/user','/rest/v1/rpc/agentguard_consume_scan','/rest/v1/scan_history'], calls
        calls.clear()
        expect(scan('Bearer valid-test-token', True), 200)
        assert calls == ['/auth/v1/user','/rest/v1/rpc/agentguard_consume_scan','/rest/v1/scan_history'], calls
        assert reserve.call_count == 2
        print('PASS: Signed-in text/ZIP scans, single verification, quota and risk history')
        quota_allowed = False
        calls.clear()
        expect(scan('Bearer valid-test-token'), 429)
        assert calls == ['/auth/v1/user','/rest/v1/rpc/agentguard_consume_scan']
        reserve.return_value = -1
        quota_allowed = True
        calls.clear()
        expect(scan('Bearer valid-test-token'), 503)
        assert calls == ['/auth/v1/user']
        print('PASS: Existing daily and shared quota restrictions preserved')
        expect(c.get('/api/v1/account/history'), 401)
        expect(c.get('/api/v1/admin/status'), 401)
        print('PASS: Private history and admin rejection unchanged')
print('SUCCESS: Mandatory login offline integration checks passed')

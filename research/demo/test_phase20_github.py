"""Phase 20 offline regression: real archive parser and scanner, mocked network."""
import io, os, zipfile, stat
from unittest.mock import patch, MagicMock
from fastapi import HTTPException
from fastapi.testclient import TestClient
os.environ['AGENTGUARD_PUBLIC_BETA_ENABLED']='0'
import app as module
from backend.analyzer import github_ingestion as gh
from backend.api import api_guard, account_security as sec

URL='https://github.com/example/safe-skill'
ORIGIN='https://agentguard-ai-public-beta.vercel.app'
UID='12345678-1234-4234-8234-123456789012'
SKILL=b'---\nname: summarize-notes\ndescription: Summarize study notes\n---\n\n# Instructions\nSummarize the supplied notes in simple language.\n'

def archive(name='safe-skill-main/SKILL.md', content=SKILL, mode=None):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w') as z:
        info=zipfile.ZipInfo(name)
        if mode is not None: info.create_system=3; info.external_attr=mode<<16
        z.writestr(info,content)
    return b.getvalue()

def rejected(fn, status):
    try: fn()
    except gh.RepositoryError as exc: assert exc.status==status, (exc.status,status)
    else: raise AssertionError('Expected rejection')

assert gh.parse_repository_url(URL)==('example','safe-skill')
assert gh.parse_repository_url(URL+'.git')==('example','safe-skill')
assert gh.parse_repository_url(URL+'.git/')==('example','safe-skill')
assert gh.parse_repository_url('https://github.com/BittuKumar362/AgentGuard-Safe-Test-Repo.git')==('BittuKumar362','AgentGuard-Safe-Test-Repo')
for invalid_suffix in ('.git', '...git', 'safe-skill.git.git'):
    rejected(lambda:gh.parse_repository_url('https://github.com/example/'+invalid_suffix),422)
for url in ['http://github.com/a/b','https://github.com.evil.test/a/b','https://github.com@evil.test/a/b','https://github.com:443/a/b','https://github.com/a/b/tree/main','https://github.com/a/..','https://github.com/a/%2e%2e','https://github.com/a/b?x=1','https://github.com/a/b#x','https://127.0.0.1/a/b','https://github.com/a/b\n','https://github.com/a//b']:
    rejected(lambda:gh.parse_repository_url(url),422)
print('PASS: Repository URL allowlist and SSRF input rejection')
data=archive(); snapshot=gh.snapshot_repository(data)
assert snapshot['file_count']==1 and snapshot['files']['SKILL.md']==SKILL
for bad in [archive('root/../escape'),archive('root/link',b'/etc/passwd',stat.S_IFLNK|0o777),archive('root/large.txt',b'x'*65537),b'not a ZIP']:
    rejected(lambda:gh.snapshot_repository(bad),422)
print('PASS: Actual archive ingestion, root removal, traversal/symlink/size rejection')

def fake_response(status=200, payload=data, headers=None):
    r=MagicMock();r.status=status;headers=headers or {}
    r.getheader.side_effect=lambda k,d=None:headers.get(k,d)
    stream=io.BytesIO(payload);r.read1.side_effect=stream.read
    return r
with patch.object(gh.http.client,'HTTPSConnection') as connection:
    conn=connection.return_value;conn.getresponse.return_value=fake_response()
    assert gh.download_archive('example','safe-skill')==data
    assert connection.call_args.args[0]=='codeload.github.com'
    assert conn.request.call_args.args==('GET','/example/safe-skill/zip/HEAD')
    assert 'Authorization' not in conn.request.call_args.kwargs['headers']
    conn.getresponse.return_value=fake_response(302,headers={'Location':'https://evil.test/'})
    rejected(lambda:gh.download_archive('example','safe-skill'),502)
    conn.getresponse.return_value=fake_response(404);rejected(lambda:gh.download_archive('example','safe-skill'),404)
    conn.getresponse.return_value=fake_response(headers={'Content-Length':str(2097153)})
    rejected(lambda:gh.download_archive('example','safe-skill'),413)
    conn.getresponse.return_value=fake_response(payload=b'x'*2097153)
    rejected(lambda:gh.download_archive('example','safe-skill'),413)
print('PASS: Fixed TLS destination, one request, no redirect, bounded streaming')

class Classifier:
    def classify(self,text): return {'status':'UNAVAILABLE'}

calls=[]; allow=True

def fake(path,method='GET',data=None,token=None,privileged=False):
    calls.append(path)
    if path=='/auth/v1/user':
        if token!='valid-test-token': raise HTTPException(401,'Invalid session')
        return {'id':UID}
    if path=='/rest/v1/rpc/agentguard_consume_scan':
        assert privileged and data=={'p_user_id':UID};return allow
    if path=='/rest/v1/scan_history':
        assert privileged and data['user_id']==UID and data['scan_type']=='github'
        assert isinstance(data['risk_score'],(int,float));return None
    raise AssertionError('Unexpected service call: '+path)

app=module.create_app(classifier=Classifier(),public_enabled=True,allowed_origin=ORIGIN)
with patch.object(sec,'request',side_effect=fake),patch.object(api_guard,'reserve',return_value=1) as reserve,patch.object(module,'download_archive',return_value=data) as download:
    with TestClient(app,base_url=ORIGIN) as c:
        h={'Origin':ORIGIN};auth={**h,'Authorization':'Bearer valid-test-token'}
        def scan(headers, url=URL): return c.post('/api/v1/github',json={'url':url},headers=headers)
        assert scan(h).status_code==401 and not calls and reserve.call_count==download.call_count==0
        assert scan({**h,'Authorization':'Bearer invalid'}).status_code==401 and download.call_count==reserve.call_count==0
        calls.clear();r=scan(auth);assert r.status_code==200,r.text[:300]
        j=r.json();assert j['scan_type']=='github' and j['repository_url']==URL and j['execution_enabled'] is False
        assert j['files_scanned']==1 and len(j['file_hashes']['SKILL.md'])==64
        assert calls==['/auth/v1/user','/rest/v1/rpc/agentguard_consume_scan','/rest/v1/scan_history'] and reserve.call_count==download.call_count==1
        print('PASS: Authenticated repository scan, actual analyzer, one download, quota and private history metadata')
        assert scan(auth,'https://example.com/repo').status_code==422 and download.call_count==1
        allow=False;assert scan(auth).status_code==429 and download.call_count==1
        allow=True;reserve.return_value=0;assert scan(auth).status_code==429 and download.call_count==1
        reserve.return_value=-1;assert scan(auth).status_code==503 and download.call_count==1
        assert c.get('/api/v1/account/history').status_code==401
        assert c.get('/api/v1/admin/status').status_code==401
        assert '/api/v1/github' in c.get('/openapi.json').json()['paths']
        home=c.get('/').text;assert 'id="scanRepo"' in home and '90.52' in home and 'rel="canonical"' in home
        assert c.get('/sitemap.xml').status_code==200 and c.get('/google72c38e84535edcb3.html').status_code==200
        print('PASS: Quota rejection, no unauthorized GitHub download, SEO and homepage preserved')
print('SUCCESS: Phase 20 offline integration tests passed')

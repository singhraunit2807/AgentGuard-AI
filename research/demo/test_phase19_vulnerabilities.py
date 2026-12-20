"""Offline OSV transport/parser and authenticated ZIP/GitHub integration checks."""
import io, json, os, zipfile
from unittest.mock import patch, MagicMock
from fastapi import HTTPException
from fastapi.testclient import TestClient
os.environ['AGENTGUARD_PUBLIC_BETA_ENABLED']='0'
import app as module
from backend.analyzer import vulnerability_scanner as osv
from backend.api import api_guard, account_security as sec

snapshot={'files':{'requirements.txt':b'Jinja2==2.4.1\nFlask>=2\njinja2==2.4.1\n', 'package.json':b'{"dependencies":{"lodash":"4.17.20","express":"^4.0.0"}}'}}
versions,skipped,manifests=osv.collect_versions(snapshot)
assert versions==[('PyPI','jinja2','2.4.1'),('npm','lodash','4.17.20')] and skipped==2 and manifests==2
lock={'files':{'package-lock.json':b'{"lockfileVersion":3,"packages":{"":{},"node_modules/@scope/pkg":{"version":"1.2.3"},"node_modules/x/node_modules/lodash":{"version":"4.17.20"}}}', 'package.json':b'{"dependencies":{"lodash":"^4.0.0"}}'}}
assert osv.collect_versions(lock)==([('npm','@scope/pkg','1.2.3'),('npm','lodash','4.17.20')],0,2)
assert len(osv.collect_versions({'files':{'requirements.txt':'\n'.join(f'p{i}==1.0' for i in range(40)).encode()}})[0])==32
print('PASS: Exact version extraction, deduplication, lockfile and 32-package limit')

payload=[{'vulns':[{'id':'CVE-2020-12345'},{'id':'GHSA-test-1234-5678'}]},{}]
def response(data,status=200):
    r=MagicMock();r.status=status;r.getheader.side_effect=lambda k,d=None:d
    r.read1.side_effect=io.BytesIO(data).read;return r
with patch.object(osv.http.client,'HTTPSConnection') as factory:
    conn=factory.return_value;conn.getresponse.return_value=response(json.dumps({'results':payload}).encode())
    assert osv.query_batch(versions)==payload
    assert factory.call_args.args[0]=='api.osv.dev' and conn.request.call_args.args==('POST','/v1/querybatch')
    sent=json.loads(conn.request.call_args.kwargs['body']);assert len(sent['queries'])==2
    assert 'Authorization' not in conn.request.call_args.kwargs['headers']
    conn.getresponse.return_value=response(b'{}',302)
    try:osv.query_batch(versions)
    except ValueError:pass
    else:raise AssertionError('Redirect accepted')
    conn.getresponse.return_value=response(b'x'*(osv.MAX_RESPONSE+1))
    try:osv.query_batch(versions)
    except ValueError:pass
    else:raise AssertionError('Oversized response accepted')
print('PASS: One fixed TLS batch request, no credentials or redirects, response bound')
with patch.object(osv,'query_batch',return_value=payload) as lookup:
    r=osv.scan_vulnerabilities(snapshot);assert r['status']=='PARTIAL' and r['matches'][0]['cve_ids']==['CVE-2020-12345'] and r['requires_review']
    assert lookup.call_count==1
    r=osv.scan_vulnerabilities({'files':{'SKILL.md':b'hello'}});assert r['status']=='NO_SUPPORTED_VERSIONS' and lookup.call_count==1
with patch.object(osv,'query_batch',side_effect=OSError('offline')):
    r=osv.apply_vulnerability_report({'verdict':'ALLOW'},{'files':{'requirements.txt':b'jinja2==2.4.1'}});assert r['verdict']=='REVIEW' and r['vulnerability_report']['status']=='UNAVAILABLE'
with patch.object(osv,'query_batch',return_value=[{'next_page_token':'more'}]):
    assert osv.scan_vulnerabilities({'files':{'requirements.txt':b'jinja2==2.4.1'}})['status']=='PARTIAL'
with patch.object(osv,'query_batch',return_value=[{}]):
    r=osv.apply_vulnerability_report({'verdict':'REJECT'},{'files':{'requirements.txt':b'jinja2==2.4.1'}});assert r['verdict']=='REJECT' and r['vulnerability_report']['status']=='NO_KNOWN_MATCHES'
print('PASS: Advisory IDs, incomplete results, outage, no downgrade of existing verdict')

ORIGIN='https://agentguard-ai-public-beta.vercel.app';UID='12345678-1234-4234-8234-123456789012';calls=[]
SKILL='---\nname: summarize-notes\ndescription: Summarize study notes\n---\n\n# Instructions\nSummarize supplied notes.\n'
def make_zip(root=''):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w') as z:z.writestr(root+'SKILL.md',SKILL);z.writestr(root+'requirements.txt','jinja2==2.4.1\n')
    return out.getvalue()
def fake(path,method='GET',data=None,token=None,privileged=False):
    calls.append(path)
    if path=='/auth/v1/user':
        if token!='valid-test-token':raise HTTPException(401,'Invalid session')
        return {'id':UID}
    if path=='/rest/v1/rpc/agentguard_consume_scan':return True
    if path=='/rest/v1/scan_history':assert data['user_id']==UID and data['scan_type'] in ('zip','github');return None
    raise AssertionError('Unexpected service call: '+path)
class Classifier:
    def classify(self,text):return {'status':'UNAVAILABLE'}
app=module.create_app(classifier=Classifier(),public_enabled=True,allowed_origin=ORIGIN)
with patch.object(sec,'request',side_effect=fake),patch.object(api_guard,'reserve',return_value=1) as reserve,patch.object(module,'download_archive',return_value=make_zip('repo-main/')) as download,patch.object(osv,'query_batch',return_value=[payload[0]]) as lookup:
    with TestClient(app,base_url=ORIGIN) as c:
        h={'Origin':ORIGIN,'Content-Type':'application/zip'};auth={**h,'Authorization':'Bearer valid-test-token'};github={'Origin':ORIGIN,'Authorization':'Bearer valid-test-token'}
        url='/api/v1/package?check_cve=true'
        assert c.post(url,content=make_zip(),headers=h).status_code==401 and lookup.call_count==reserve.call_count==0
        r=c.post('/api/v1/package',content=make_zip(),headers=auth);assert r.status_code==200 and 'vulnerability_report' not in r.json() and lookup.call_count==0,r.text[:300]
        r=c.post(url,content=make_zip(),headers=auth);assert r.status_code==200,r.text[:300]
        assert r.json()['vulnerability_report']['status']=='MATCHES_FOUND' and lookup.call_count==1
        r=c.post('/api/v1/github?check_cve=true',json={'url':'https://github.com/example/repo'},headers=github);assert r.status_code==200,r.text[:300]
        assert r.json()['vulnerability_report']['matches'] and lookup.call_count==2 and download.call_count==1
        reserve.return_value=0;assert c.post(url,content=make_zip(),headers=auth).status_code==429 and lookup.call_count==2
        assert 'id="checkCve"' in c.get('/').text and c.get('/sitemap.xml').status_code==200
print('PASS: Opt-in ZIP/GitHub scanning, existing authentication and quota, no lookup by default or for denied requests')
print('SUCCESS: Phase 19 offline integration checks passed')

import os, json, xml.etree.ElementTree as ET
from unittest.mock import patch
from fastapi.testclient import TestClient
from backend.api import account_security, api_guard
os.environ['AGENTGUARD_PUBLIC_BETA_ENABLED']='0'
from app import create_app
ORIGIN='https://agentguard-ai-public-beta.vercel.app'
with patch.object(account_security,'request',side_effect=AssertionError('unexpected Supabase request')) as supa, patch.object(api_guard,'reserve',side_effect=AssertionError('unexpected Redis request')) as redis:
    with TestClient(create_app(public_enabled=True,allowed_origin=ORIGIN),base_url=ORIGIN) as c:
        home=c.get('/'); assert home.status_code==200
        for marker in ['AI Agent Security &amp; Skill Scanner','name="description"','rel="canonical" href="'+ORIGIN+'/"','application/ld+json','90.52','Login required for all security scans','/auth/workspace.js']:
            assert marker in home.text, marker
        robots=c.get('/robots.txt'); assert robots.status_code==200 and 'Sitemap: '+ORIGIN+'/sitemap.xml' in robots.text
        sitemap=c.get('/sitemap.xml'); assert sitemap.status_code==200
        assert [x.text for x in ET.fromstring(sitemap.content).iter('{http://www.sitemaps.org/schemas/sitemap/0.9}loc')]==[ORIGIN+'/']
        verification=c.get('/'+'google72c38e84535edcb3.html'); assert verification.status_code==200 and verification.text.strip()=='google-site-verification: google72c38e84535edcb3.html'
        auth=c.get('/auth'); assert auth.status_code==200 and auth.headers['x-robots-tag']=='noindex' and 'Continue with Google' in auth.text
        for p,ct in [('/api/v1/scan','application/json'),('/api/v1/package','application/zip')]:
            r=c.post(p,content=b'{}',headers={'Origin':ORIGIN,'Content-Type':ct});assert r.status_code==401 and r.json()['detail']=='Login required'
        assert supa.call_count==redis.call_count==0
print('PASS: SEO metadata, sitemap XML, robots, Google file, public homepage, login privacy and zero quota usage')

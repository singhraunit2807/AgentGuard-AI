import os,unittest,base64,json,time
from unittest.mock import patch
from fastapi.testclient import TestClient
from fastapi import HTTPException
from browser_extension.integration.remote_scanner.app import app,ORIGIN,recent,verify as real_verify,BASE,CLIENT
TEXT="---\nname: study-notes\ndescription: Summarize study notes\n---\nSummarize supplied notes.\n"
MOD="browser_extension.integration.remote_scanner.app"
class TestRemote(unittest.TestCase):
 def setUp(self):
  recent.clear()
  self.client=TestClient(app)
  self.env=self.enterContext(patch.dict(os.environ,{"AGENTGUARD_STAGE_ENABLED":"1","AGENTGUARD_STAGE_SECRET_KEY":"sb_secret_fixture_only","AGENTGUARD_STAGE_PUBLISHABLE_KEY":"sb_publishable_fixture_only"}))
  self.verify=self.enterContext(patch(MOD+".verify",return_value="00000000-0000-4000-8000-000000000001"))
  self.reserve=self.enterContext(patch(MOD+".reserve"))
 def post(self,text=TEXT,origin=ORIGIN): return self.client.post("/api/v1/scan",headers={"Origin":origin,"Authorization":"Bearer fixture"},json={"text":text})
 def test_disabled(self):
  os.environ["AGENTGUARD_STAGE_ENABLED"]="0"
  self.assertEqual(self.post().status_code,503)
  self.verify.assert_not_called();self.reserve.assert_not_called()
 def test_wrong_origin(self):
  self.assertEqual(self.post(origin="https://example.com").status_code,403)
  self.verify.assert_not_called();self.reserve.assert_not_called()
 def test_oversize(self):
  self.assertEqual(self.post(text="x"*16001).status_code,422)
  self.verify.assert_not_called();self.reserve.assert_not_called()
 def test_bad_session(self):
  self.verify.side_effect=HTTPException(401,"Invalid session")
  self.assertEqual(self.post().status_code,401);self.reserve.assert_not_called()
 def test_quota(self):
  self.reserve.side_effect=HTTPException(429,"Limit")
  self.assertEqual(self.post().status_code,429)
 def test_real_baseline(self):
  r=self.post();self.assertEqual(r.status_code,200,r.text)
  data=r.json();self.assertEqual(data["environment"],"staging")
  self.assertEqual(data["ai_report"]["status"],"AVAILABLE")
  self.assertEqual(data["verdict"],"REVIEW")
  self.assertFalse(data["execution_enabled"]);self.assertEqual(data["static_report"]["risk_score"],0)
 def test_routes(self):
  for p in ["/api/v1/package","/api/v1/github","/docs"]:self.assertEqual(self.client.get(p).status_code,404)
  self.reserve.assert_not_called()
class ClaimTests(unittest.TestCase):
 def test_verified_client_claims(self):
  uid="00000000-0000-4000-8000-000000000001"
  now=time.time()
  good={"iss":BASE+"/auth/v1","client_id":CLIENT,"aud":"authenticated","role":"authenticated","sub":uid,"session_id":"fixture","iat":now-10,"exp":now+300}
  def auth(claims):
   # Local fixture only: trusted Auth verification is mocked; never a live token.
   payload=base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
   return "Bearer fixture."+payload+".fixture"
  with patch.dict(os.environ,{"AGENTGUARD_STAGE_PUBLISHABLE_KEY":"sb_publishable_fixture_only"}),patch(MOD+".call",return_value={"id":uid}) as checked:
   self.assertEqual(real_verify(auth(good)),uid)
   self.assertEqual(checked.call_args.args[0],"/auth/v1/user")
   for bad in [{"client_id":"other"},{"iss":"https://example.com/auth/v1"},{"aud":"other"},{"exp":now-1},{"sub":"other"},{"session_id":""},{"role":"anon"},{"is_anonymous":True}]:
    with self.assertRaises(HTTPException) as err:real_verify(auth({**good,**bad}))
    self.assertEqual(err.exception.status_code,401)
  with patch.dict(os.environ,{"AGENTGUARD_STAGE_PUBLISHABLE_KEY":"sb_publishable_fixture_only"}),patch(MOD+".call",side_effect=HTTPException(401,"Invalid session")):
   with self.assertRaises(HTTPException):real_verify(auth(good))

if __name__=="__main__":unittest.main(verbosity=2)

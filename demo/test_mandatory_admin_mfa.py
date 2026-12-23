import base64,json,time,unittest
from unittest.mock import patch
from fastapi import HTTPException
from backend.api import account_security as sec

UID="00000000-0000-4000-8000-000000000001"
SESSION="00000000-0000-4000-8000-000000000002"

def token(**changes):
    # Synthetic fixture only; provider verification mocked.
    claims=dict(sub=UID,iss=sec.BASE+"/auth/v1",role="authenticated",aal="aal2",exp=int(time.time())+120,session_id=SESSION)
    claims.update(changes)
    payload=base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "Bearer fixture."+payload+".fixture"

class TestMFA(unittest.TestCase):
    def test_admin_aal2(self):
        with patch.object(sec,"verify_identity",return_value=(UID,{})),patch.object(sec,"require_admin",return_value=True):
            self.assertEqual(sec.verify_administrator(token()),UID)
    def test_admin_aal1(self):
        with patch.object(sec,"verify_identity",return_value=(UID,{})),patch.object(sec,"require_admin",return_value=True):
            with self.assertRaises(HTTPException) as e: sec.verify_administrator(token(aal="aal1"))
            self.assertEqual(e.exception.status_code,403)
    def test_invalid_identity_stops(self):
        with patch.object(sec,"verify_identity",side_effect=HTTPException(401,"Invalid session")),patch.object(sec,"_verified_token_aal2") as check:
            with self.assertRaises(HTTPException): sec.verify_scan_user(token())
            check.assert_not_called()
    def test_nonadmin_denied(self):
        with patch.object(sec,"verify_identity",return_value=(UID,{})),patch.object(sec,"require_admin",side_effect=HTTPException(403,"Administrator access required")):
            with self.assertRaises(HTTPException) as e: sec.verify_administrator(token())
            self.assertEqual(e.exception.status_code,403)
    def test_admin_scan(self):
        with patch.object(sec,"verify_identity",return_value=(UID,{})),patch.object(sec,"read_account_policy",return_value={"role":"administrator"}):
            with self.assertRaises(HTTPException) as e: sec.verify_scan_user(token(aal="aal1"))
            self.assertEqual(e.exception.status_code,403)
            self.assertEqual(sec.verify_scan_user(token()),UID)
    def test_other_roles(self):
        for role in ("user","public","member","leader"):
            with self.subTest(role=role),patch.object(sec,"verify_identity",return_value=(UID,{})),patch.object(sec,"read_account_policy",return_value={"role":role}):
                self.assertEqual(sec.verify_scan_user(token(aal="aal1")),UID)
    def test_claim_validation(self):
        for change in ({"aal":None},{"aal":"aal1"},{"sub":"wrong"},{"iss":"wrong"},{"role":"anon"},{"exp":0},{"exp":True},{"session_id":"bad"}):
            with self.subTest(change=change): self.assertFalse(sec._verified_token_aal2(token(**change),UID))
        self.assertFalse(sec._verified_token_aal2("Bearer malformed",UID))
        self.assertFalse(sec._verified_token_aal2("Bearer a.!.b",UID))
    def test_policy_failure(self):
        with patch.object(sec,"verify_identity",return_value=(UID,{})),patch.object(sec,"read_account_policy",side_effect=HTTPException(503,"Account policy unavailable")):
            with self.assertRaises(HTTPException) as e: sec.verify_scan_user(token())
            self.assertEqual(e.exception.status_code,503)

if __name__=="__main__":
    unittest.main()

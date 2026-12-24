import base64,json,time,unittest
from unittest.mock import patch
from fastapi import HTTPException
from backend.api import account_security as s
UID="00000000-0000-4000-8000-000000000001"
SID="00000000-0000-4000-8000-000000000002"
def token(**changes):
    # Local synthetic claims: never a real access credential.
    claims=dict(sub=UID,iss=s.BASE+"/auth/v1",role="authenticated",aal="aal2",exp=int(time.time())+100,session_id=SID,amr=[{"method":"totp","timestamp":int(time.time())-30}])
    claims.update(changes)
    return "Bearer fixture."+base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")+".fixture"
class MandatoryAll(unittest.TestCase):
    def test_all_roles(self):
        for role in ("administrator","leader","member","public","user"):
            self.assertTrue(s.mfa_required(role))
    def test_unknown_role(self):
        with self.assertRaises(HTTPException): s.mfa_required("unknown")
    def test_scan_aal1_denied(self):
        for role in ("administrator","leader","member","public","user"):
            with patch.object(s,"verify_identity",return_value=(UID,{})),patch.object(s,"read_account_policy",return_value={"role":role}):
                with self.assertRaises(HTTPException) as e: s.verify_scan_user(token(aal="aal1"))
                self.assertEqual(e.exception.status_code,403)
    def test_scan_aal2_allowed(self):
        with patch.object(s,"verify_identity",return_value=(UID,{})),patch.object(s,"read_account_policy",return_value={"role":"user"}):
            self.assertEqual(s.verify_scan_user(token()),UID)
    def test_protected_read_requires_mfa(self):
        with patch.object(s,"verify_identity",return_value=(UID,{})):
            with self.assertRaises(HTTPException): s.verify_user(token(aal="aal1"))
            self.assertEqual(s.verify_user(token()),UID)
    def test_recent_totp(self):
        self.assertTrue(s.recent_totp_verified(token(),UID))
    def test_stale_totp(self):
        self.assertFalse(s.recent_totp_verified(token(amr=[{"method":"totp","timestamp":int(time.time())-601}]),UID))
    def test_wrong_method_and_future(self):
        for event in ({"method":"password","timestamp":int(time.time())},{"method":"totp","timestamp":int(time.time())+60},{"method":"totp","timestamp":True}):
            self.assertFalse(s.recent_totp_verified(token(amr=[event]),UID))
    def test_missing_or_malformed_amr(self):
        for events in (None,{},[],[{}]):
            self.assertFalse(s.recent_totp_verified(token(amr=events),UID))
    def test_mismatched_identity_aal(self):
        self.assertFalse(s.recent_totp_verified(token(aal="aal1"),UID))
        self.assertFalse(s.recent_totp_verified(token(sub=SID),UID))
    def test_invalid_identity_stops(self):
        with patch.object(s,"verify_identity",side_effect=HTTPException(401,"Invalid session")),patch.object(s,"_require_verified_mfa") as m:
            with self.assertRaises(HTTPException): s.verify_user(token())
            m.assert_not_called()
if __name__=="__main__": unittest.main()

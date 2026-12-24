import unittest
from unittest.mock import patch,call
from fastapi import HTTPException
from backend.api import account_security as s
UID="00000000-0000-4000-8000-000000000001"
USER={"id":UID,"is_anonymous":False}
class SessionLifecycle(unittest.TestCase):
    def test_active(self):
        with patch.object(s,"request",side_effect=[USER,True]) as req:
            self.assertEqual(s.verify_identity("Bearer fixture"),(UID,USER))
            self.assertEqual(req.call_args_list,[call("/auth/v1/user",token="fixture"),call("/rest/v1/rpc/agentguard_session_is_active",token="fixture")])
    def test_revoked(self):
        with patch.object(s,"request",side_effect=[USER,False]):
            with self.assertRaises(HTTPException) as e:s.verify_identity("Bearer fixture")
            self.assertEqual(e.exception.status_code,401)
    def test_malformed_rpc(self):
        for result in (None,0,1,{},[],{"active":True},"true"):
            with self.subTest(result=result),patch.object(s,"request",side_effect=[USER,result]):
                with self.assertRaises(HTTPException) as e:s.verify_identity("Bearer fixture")
                self.assertEqual(e.exception.status_code,503)
    def test_provider_outage(self):
        with patch.object(s,"request",side_effect=[USER,HTTPException(503,"Unavailable")]):
            with self.assertRaises(HTTPException) as e:s.verify_identity("Bearer fixture")
            self.assertEqual(e.exception.status_code,503)
    def test_bad_identity_stops(self):
        for user in (None,{},{"id":"bad"},{"id":UID,"is_anonymous":True}):
            with self.subTest(user=user),patch.object(s,"request",return_value=user) as req:
                with self.assertRaises(HTTPException):s.verify_identity("Bearer fixture")
                req.assert_called_once()
    def test_missing_token_stops(self):
        with patch.object(s,"request") as req:
            with self.assertRaises(HTTPException):s.verify_identity("")
            req.assert_not_called()
    def test_revocation_before_scan_policy(self):
        with patch.object(s,"request",side_effect=[USER,False]),patch.object(s,"read_account_policy") as policy:
            with self.assertRaises(HTTPException):s.verify_scan_user("Bearer fixture")
            policy.assert_not_called()
    def test_revocation_before_admin(self):
        with patch.object(s,"request",side_effect=[USER,False]),patch.object(s,"require_admin") as admin:
            with self.assertRaises(HTTPException):s.verify_administrator("Bearer fixture")
            admin.assert_not_called()
if __name__=="__main__":unittest.main()

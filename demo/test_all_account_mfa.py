import os
import unittest
from unittest.mock import patch
from fastapi import HTTPException
from backend.api import account_security as s

UID="00000000-0000-4000-8000-000000000001"
class EnrollmentPolicy(unittest.TestCase):
    def test_admin_always_requires_mfa(self):
        for value in ("0","1"):
            with patch.dict(os.environ,{"AGENTGUARD_REQUIRE_ALL_MFA":value}):
                self.assertTrue(s.mfa_required("administrator"))
    def test_staged_roles(self):
        for role in ("public","user","member","leader"):
            with self.subTest(role=role),patch.dict(os.environ,{"AGENTGUARD_REQUIRE_ALL_MFA":"0"}):
                self.assertFalse(s.mfa_required(role))
            with self.subTest(role=role),patch.dict(os.environ,{"AGENTGUARD_REQUIRE_ALL_MFA":"1"}):
                self.assertTrue(s.mfa_required(role))
    def test_invalid_role_or_config_fails_closed(self):
        with patch.dict(os.environ,{"AGENTGUARD_REQUIRE_ALL_MFA":"invalid"}):
            with self.assertRaises(HTTPException): s.mfa_required("user")
        with patch.dict(os.environ,{"AGENTGUARD_REQUIRE_ALL_MFA":"0"}):
            with self.assertRaises(HTTPException): s.mfa_required("unknown")
    def test_staged_scan_access(self):
        with patch.dict(os.environ,{"AGENTGUARD_REQUIRE_ALL_MFA":"0"}),patch.object(s,"verify_identity",return_value=(UID,{})),patch.object(s,"read_account_policy",return_value={"role":"user"}),patch.object(s,"_require_verified_mfa") as require:
            self.assertEqual(s.verify_scan_user("fixture"),UID)
            require.assert_not_called()
    def test_enabled_scan_gate(self):
        with patch.dict(os.environ,{"AGENTGUARD_REQUIRE_ALL_MFA":"1"}),patch.object(s,"verify_identity",return_value=(UID,{})),patch.object(s,"read_account_policy",return_value={"role":"user"}),patch.object(s,"_require_verified_mfa",side_effect=HTTPException(403,"2FA required")):
            with self.assertRaises(HTTPException) as e: s.verify_scan_user("fixture")
            self.assertEqual(e.exception.status_code,403)
    def test_valid_identity(self):
        with patch.object(s,"request",return_value={"id":UID,"is_anonymous":False}):
            self.assertEqual(s.verify_identity("Bearer fixture")[0],UID)
    def test_anonymous_denied(self):
        with patch.object(s,"request",return_value={"id":UID,"is_anonymous":True}):
            with self.assertRaises(HTTPException) as e: s.verify_identity("Bearer fixture")
            self.assertEqual(e.exception.status_code,401)
    def test_malformed_user_denied(self):
        for user in (None,[],{"id":"bad"}):
            with self.subTest(user=user),patch.object(s,"request",return_value=user):
                with self.assertRaises(HTTPException): s.verify_identity("Bearer fixture")

if __name__=="__main__":
    unittest.main()

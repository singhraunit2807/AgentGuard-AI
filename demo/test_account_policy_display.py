import unittest
from unittest.mock import patch
from fastapi import HTTPException
from backend.api import account_security as a

UID="12345678-1234-4234-8234-123456789012"

class PolicyTests(unittest.TestCase):
    def test_all_roles(self):
        for role,limit in [("administrator",100),("leader",100),("member",50),("user",10)]:
            policy={"role":role,"daily_limit":limit,"timezone":"Asia/Kolkata"}
            with patch.object(a,"request",return_value=policy) as req:
                self.assertEqual(a.read_account_policy(UID),policy)
                req.assert_called_once_with("/rest/v1/rpc/agentguard_account_policy",method="POST",data={"p_user_id":UID},privileged=True)
    def test_bad_responses(self):
        for value in [None,{},{"role":"member","daily_limit":100,"timezone":"Asia/Kolkata"},{"role":"administrator","daily_limit":"100","timezone":"Asia/Kolkata"},{"role":"user","daily_limit":10,"timezone":"UTC"},{"role":"other","daily_limit":10,"timezone":"Asia/Kolkata"}]:
            with patch.object(a,"request",return_value=value):
                with self.assertRaises(HTTPException) as cm: a.read_account_policy(UID)
                self.assertEqual(cm.exception.status_code,503)
    def test_no_lookup_with_invalid_uuid(self):
        with patch.object(a,"request") as req:
            with self.assertRaises(ValueError): a.read_account_policy("invalid")
            req.assert_not_called()
if __name__=="__main__": unittest.main()

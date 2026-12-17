import json
import unittest
from datetime import datetime, timezone, timedelta
from types import MappingProxyType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from backend.lockfile.file_integrity import hash_snapshot
from backend.lockfile.signed_approval import issue_lock, verify_lock, review_snapshot
from backend.lockfile.runtime_policy import REQUIRED, check_policy, pre_run_review

NOW = datetime(2026,12,17,12,tzinfo=timezone.utc)
def snapshot(files):
    return MappingProxyType({"files":MappingProxyType(files),"file_count":len(files),"total_size":sum(map(len, files.values()))})

class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.files={"SKILL.md":b"---\nname: notes\ndescription: Summarize notes\n---\nSummarize supplied notes.\n"}
        self.snapshot=snapshot(self.files.copy())
        self.key=Ed25519PrivateKey.generate()
        self.report={"execution_enabled":False,"analysis_incomplete":False,"verdict":"REVIEW","file_hashes":hash_snapshot(self.snapshot)}
    def issue(self, **kw):
        return issue_lock(self.snapshot,self.key,"test-project",manual_approval=kw.get("approval",True),scan_report=kw.get("report",self.report),now=NOW)
    def verify(self, raw, snap=None, key=None, scope="test-project", now=NOW):
        return verify_lock(raw,snap or self.snapshot,key or self.key.public_key(),scope,now=now)
    def test_valid_signature(self):
        result=self.verify(self.issue())
        self.assertTrue(result["lock_verified"])
        self.assertFalse(result["execution_enabled"])
    def test_snapshot_modification_add_remove(self):
        raw=self.issue()
        for files in [{"SKILL.md":b"changed"},{"SKILL.md":self.files["SKILL.md"],"extra.txt":b"extra"},{}]:
            self.assertFalse(self.verify(raw,snapshot(files))["lock_verified"])
    def test_wrong_key_scope_expiry(self):
        raw=self.issue()
        self.assertFalse(self.verify(raw,key=Ed25519PrivateKey.generate().public_key())["lock_verified"])
        self.assertFalse(self.verify(raw,scope="other-project")["lock_verified"])
        self.assertFalse(self.verify(raw,now=NOW+timedelta(hours=24))["lock_verified"])
    def test_permission_tampering(self):
        value=json.loads(self.issue())
        value["payload"]["permissions"]["network"]=True
        self.assertFalse(self.verify(json.dumps(value).encode())["lock_verified"])
    def test_manual_review_required(self):
        for report in [{**self.report,"verdict":"REJECT"},{**self.report,"analysis_incomplete":True},{**self.report,"file_hashes":{}},{**self.report,"execution_enabled":True}]:
            with self.assertRaises(ValueError): self.issue(report=report)
        with self.assertRaises(ValueError): self.issue(approval=False)
    def test_real_scanner_bound_snapshot(self):
        from backend.classifier.skill_classifier import SkillClassifier
        report=review_snapshot(self.snapshot,SkillClassifier())
        self.assertEqual(report["file_hashes"],hash_snapshot(self.snapshot))
        self.assertFalse(report["execution_enabled"])
        self.assertFalse(report["analysis_incomplete"])
        raw=self.issue(report=report)
        self.assertTrue(self.verify(raw)["lock_verified"])
    def test_invalid_lock_input(self):
        for raw in [b"",b"{}",b'{"payload":{},"payload":{},"signature":""}',b"x"*65537]:
            self.assertFalse(self.verify(raw)["lock_verified"])
    def test_policy_fail_closed(self):
        valid=self.verify(self.issue())
        self.assertTrue(check_policy(dict(REQUIRED))["policy_matches"])
        self.assertFalse(pre_run_review(valid,dict(REQUIRED))["execution_enabled"])
        for key,value in REQUIRED.items():
            bad=dict(REQUIRED); bad[key]=not value if type(value) is bool else "other"
            self.assertFalse(check_policy(bad)["policy_matches"])
            self.assertEqual(pre_run_review(valid,bad)["status"],"DENIED")
        self.assertIn("SIGNED_LOCK_NOT_VERIFIED",pre_run_review({"lock_verified":False},dict(REQUIRED))["reasons"])

if __name__=="__main__": unittest.main()

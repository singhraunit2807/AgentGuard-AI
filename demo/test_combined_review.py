"""Integration tests using inert Markdown and temporary test-only keys."""
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from backend.classifier.skill_classifier import SkillClassifier
from backend.lockfile.key_container import protect_key, unlock_key, fingerprint
from backend.lockfile.signed_approval import review_snapshot, issue_lock, verify_lock
from backend.lockfile.runtime_policy import REQUIRED, pre_run_review

def snapshot(body):
    files=MappingProxyType({"SKILL.md":body})
    return MappingProxyType({"files":files,"file_count":1,"total_size":len(body)})

class CombinedReview(unittest.TestCase):
    def test_encrypted_key_roundtrip_and_pre_run_denial(self):
        original=snapshot(b"---\nname: notes\ndescription: Summarize notes\n---\nSummarize supplied notes.\n")
        key=Ed25519PrivateKey.generate()
        identity=fingerprint(key.public_key())
        password=b"fixture-only-password-2026"
        encrypted=protect_key(key,password)
        self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY",encrypted)
        self.assertNotIn(password,encrypted)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"test-key.pem"
            with path.open("xb") as stream: stream.write(encrypted)
            restored=unlock_key(path.read_bytes(),password,identity)
        with self.assertRaises(ValueError):
            unlock_key(encrypted,b"incorrect-password-2026",identity)
        with self.assertRaises(ValueError):
            unlock_key(encrypted,password,"0"*64)
        report=review_snapshot(original,SkillClassifier())
        self.assertIs(report["analysis_incomplete"],False)
        self.assertIs(report["execution_enabled"],False)
        raw=issue_lock(original,restored,"combined-test",manual_approval=True,scan_report=report)
        result=verify_lock(raw,original,key.public_key(),"combined-test")
        self.assertIs(result["lock_verified"],True)
        gate=pre_run_review(result,dict(REQUIRED))
        self.assertEqual(gate["reasons"],["LIVE_SANDBOX_ATTESTATION_REQUIRED"])
        self.assertIs(gate["execution_enabled"],False)
        changed=snapshot(b"changed fixture")
        denied=pre_run_review(verify_lock(raw,changed,key.public_key(),"combined-test"),dict(REQUIRED))
        self.assertIn("SIGNED_LOCK_NOT_VERIFIED",denied["reasons"])
        self.assertEqual(denied["status"],"DENIED")
        print("PASS: actual scanner, encrypted test key, signed snapshot, pre-run denial for tamper, execution remains disabled")

if __name__=="__main__": unittest.main()

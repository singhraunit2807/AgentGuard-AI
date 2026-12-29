"""New lifecycle tests only; inert text and ephemeral generated test keys."""
import unittest
from datetime import datetime, timezone
from types import MappingProxyType
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from backend.lockfile.key_lifecycle import ReviewKeyring
from backend.lockfile.key_container import fingerprint, protect_key, unlock_key
from backend.lockfile.file_integrity import hash_snapshot
from backend.lockfile.signed_approval import issue_lock

NOW = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.old = Ed25519PrivateKey.generate()
        self.new = Ed25519PrivateKey.generate()
        self.id = fingerprint(self.old.public_key())
        self.ring = ReviewKeyring("review-test", self.old.public_key())
        files = MappingProxyType({"SKILL.md": b"Summarize supplied study notes."})
        self.snapshot = MappingProxyType({"files": files, "file_count": 1,
                                         "total_size": len(files["SKILL.md"])})
        self.report = {"execution_enabled": False, "analysis_incomplete": False,
                       "verdict": "REVIEW", "file_hashes": hash_snapshot(self.snapshot)}

    def lock(self, key, scope="review-test"):
        return issue_lock(self.snapshot, key, scope, manual_approval=True,
                          scan_report=self.report, now=NOW)

    def verify(self, raw):
        result = self.ring.verify(raw, self.snapshot, now=NOW)
        self.assertIs(result["execution_enabled"], False)
        return result["lock_verified"]

    def rotate(self):
        return self.ring.rotate(self.new.public_key(), expected_revision=1,
                                expected_active_fingerprint=self.id)

    def test_rotation_invalidates_old_approvals(self):
        old_lock = self.lock(self.old)
        new_lock = self.lock(self.new)
        self.assertTrue(self.verify(old_lock))
        self.assertFalse(self.verify(new_lock))
        state = self.rotate()
        self.assertEqual(state["revision"], 2)
        self.assertIn(self.id, state["retired_fingerprints"])
        self.assertFalse(self.verify(old_lock))
        self.assertTrue(self.verify(new_lock))

    def test_revocation_rejects_all_until_replacement(self):
        self.ring.revoke(expected_revision=1, expected_active_fingerprint=self.id)
        self.assertFalse(self.verify(self.lock(self.old)))
        self.assertFalse(self.verify(self.lock(self.new)))
        self.ring.rotate(self.new.public_key(), expected_revision=2,
                         expected_active_fingerprint=None)
        self.assertTrue(self.verify(self.lock(self.new)))
        self.assertFalse(self.verify(self.lock(self.old)))

    def test_retired_key_cannot_be_reactivated(self):
        state = self.rotate()
        with self.assertRaises(ValueError):
            self.ring.rotate(self.old.public_key(), expected_revision=2,
                             expected_active_fingerprint=state["active_fingerprint"])

    def test_stale_or_wrong_identity_cannot_mutate(self):
        for revision, identity in ((0, self.id), (True, self.id), (1, "wrong")):
            with self.assertRaises(ValueError):
                self.ring.revoke(expected_revision=revision,
                                 expected_active_fingerprint=identity)
            with self.assertRaises(ValueError):
                self.ring.rotate(self.new.public_key(), expected_revision=revision,
                                 expected_active_fingerprint=identity)
        self.assertEqual(self.ring.status()["revision"], 1)
        self.assertTrue(self.verify(self.lock(self.old)))

    def test_duplicate_rotation_rejected(self):
        with self.assertRaises(ValueError):
            self.ring.rotate(self.old.public_key(), expected_revision=1,
                             expected_active_fingerprint=self.id)

    def test_only_one_concurrent_rotation_succeeds(self):
        def attempt(key):
            try:
                self.ring.rotate(key.public_key(), expected_revision=1,
                                 expected_active_fingerprint=self.id)
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, [self.new, Ed25519PrivateKey.generate()]))
        self.assertEqual(sum(results), 1)
        self.assertEqual(self.ring.status()["revision"], 2)

    def test_encrypted_replacement_interoperability(self):
        password = b"ephemeral-unit-test-password-only"
        encrypted = protect_key(self.new, password)
        restored = unlock_key(encrypted, password, fingerprint(self.new.public_key()))
        self.rotate()
        self.assertTrue(self.verify(self.lock(restored)))
        self.assertFalse(self.verify(self.lock(self.old)))

    def test_wrong_scope_and_malformed_lock_denied(self):
        self.assertFalse(self.verify(self.lock(self.old, "other-project")))
        self.assertFalse(self.verify(b"{}"))

    def test_status_explicitly_nondurable(self):
        state = self.ring.status()
        self.assertIs(state["durable"], False)
        self.assertIs(state["execution_enabled"], False)
        self.assertEqual(state["active_fingerprint"], self.id)

if __name__ == "__main__":
    unittest.main()

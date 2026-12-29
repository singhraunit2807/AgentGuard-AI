"""Persistent registry tests: temporary stores and ephemeral keys only."""
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from backend.lockfile.persistent_review_keys import PersistentReviewKeys
from backend.lockfile.signed_approval import issue_lock
from backend.lockfile.file_integrity import hash_snapshot

NOW = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)

class PersistentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "public-state.db"
        self.old = Ed25519PrivateKey.generate()
        self.new = Ed25519PrivateKey.generate()
        self.store = self.open()
        self.cp = self.store.initialize(self.old.public_key())
        self.snapshot = MappingProxyType({"files": MappingProxyType({"SKILL.md": b"Organize study notes."}), "file_count": 1, "total_size": 21})
        self.report = {"execution_enabled": False, "analysis_incomplete": False,
                       "verdict": "REVIEW", "file_hashes": hash_snapshot(self.snapshot)}

    def open(self, scope="durable-test"):
        return PersistentReviewKeys(self.path, scope)

    def signed(self, key):
        return issue_lock(self.snapshot, key, "durable-test", manual_approval=True,
                          scan_report=self.report, now=NOW)

    def valid(self, key, cp, store=None):
        result = (store or self.open()).verify(self.signed(key), self.snapshot,
                                              expected_checkpoint=cp, now=NOW)
        self.assertIs(result["execution_enabled"], False)
        return result["lock_verified"]

    def test_restart_rotation(self):
        self.assertTrue(self.valid(self.old, self.cp))
        latest = self.store.change(self.cp, self.new.public_key())
        self.assertFalse(self.valid(self.old, latest))
        self.assertTrue(self.valid(self.new, latest))

    def test_restart_revocation_and_replacement(self):
        revoked = self.store.change(self.cp)
        self.assertFalse(self.valid(self.old, revoked))
        with self.assertRaises(ValueError):
            self.open().change(revoked, self.old.public_key())
        latest = self.open().change(revoked, self.new.public_key())
        self.assertTrue(self.valid(self.new, latest))
        self.assertFalse(self.valid(self.old, latest))

    def test_separate_checkpoint_required(self):
        for cp in (None, "", "0" * 64):
            self.assertFalse(self.valid(self.old, cp))
        self.assertFalse(self.valid(self.old, self.cp, self.open("wrong-scope")))

    def test_stale_checkpoint_denies_after_commit(self):
        latest = self.store.change(self.cp, self.new.public_key())
        self.assertFalse(self.valid(self.old, self.cp))
        self.assertFalse(self.valid(self.new, self.cp))
        with self.assertRaises(ValueError):
            self.open().change(self.cp)
        self.assertTrue(self.valid(self.new, latest))

    def test_backup_restore_detected_with_current_checkpoint(self):
        backup = self.path.read_bytes()
        latest = self.store.change(self.cp, self.new.public_key())
        self.path.write_bytes(backup)
        self.assertFalse(self.valid(self.old, latest))
        self.assertFalse(self.valid(self.new, latest))

    def test_missing_database_denies_without_recreating(self):
        self.path.unlink()
        self.assertFalse(self.valid(self.old, self.cp))
        self.assertFalse(self.path.exists())

    def test_corrupt_state_denies(self):
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute("UPDATE registry SET state='{}'")
        finally:
            db.close()
        self.assertFalse(self.valid(self.old, self.cp))

    def test_existing_registry_cannot_be_reinitialized(self):
        with self.assertRaises(FileExistsError):
            self.open().initialize(self.new.public_key())
        self.assertTrue(self.valid(self.old, self.cp))

    def test_only_one_concurrent_change_succeeds(self):
        def attempt(key):
            try:
                return self.open().change(self.cp, key.public_key())
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            keys = [self.new, Ed25519PrivateKey.generate()]
            results = list(pool.map(attempt, keys))
        self.assertEqual(sum(x is not None for x in results), 1)
        index = next(i for i,x in enumerate(results) if x is not None)
        self.assertTrue(self.valid(keys[index], results[index]))
        self.assertFalse(self.valid(self.old, results[index]))

if __name__ == "__main__":
    unittest.main()

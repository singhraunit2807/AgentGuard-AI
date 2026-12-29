"""Local authority integration tests; no real credentials or skill execution."""
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from backend.lockfile.checkpoint_authority import CheckpointAuthority
from backend.lockfile.persistent_review_keys import PersistentReviewKeys
from backend.lockfile.signed_approval import issue_lock
from backend.lockfile.file_integrity import hash_snapshot

NOW = datetime(2026,12,30,12,tzinfo=timezone.utc)

class AuthorityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.registry_path = root / "registry.db"
        self.authority_path = root / "authority.db"
        self.old = Ed25519PrivateKey.generate()
        self.new = Ed25519PrivateKey.generate()
        self.registry = PersistentReviewKeys(self.registry_path, "authority-test")
        self.cp = self.registry.initialize(self.old.public_key())
        self.a = self.client()
        self.a.initialize(self.cp)
        self.b = self.client()
        files = MappingProxyType({"SKILL.md": b"Organize study notes."})
        self.snapshot = MappingProxyType({"files": files, "file_count": 1,
                                          "total_size": len(files["SKILL.md"])})
        self.report = {"execution_enabled":False,"analysis_incomplete":False,
                       "verdict":"REVIEW","file_hashes":hash_snapshot(self.snapshot)}

    def client(self):
        return CheckpointAuthority(self.authority_path,
                 PersistentReviewKeys(self.registry_path,"authority-test"))

    def signed(self, key):
        return issue_lock(self.snapshot,key,"authority-test",manual_approval=True,
                          scan_report=self.report,now=NOW)

    def valid(self, client, key):
        result = client.verify(self.signed(key),self.snapshot,now=NOW)
        self.assertIs(result["execution_enabled"],False)
        return result["lock_verified"]

    def test_rotation_visible_to_existing_clients(self):
        self.assertTrue(self.valid(self.a,self.old))
        self.assertTrue(self.valid(self.b,self.old))
        self.assertEqual(self.a.change(expected_revision=1,replacement=self.new.public_key()),2)
        for client in (self.a,self.b,self.client()):
            self.assertFalse(self.valid(client,self.old))
            self.assertTrue(self.valid(client,self.new))

    def test_revoke_visible_without_cache(self):
        self.b.change(expected_revision=1)
        for client in (self.a,self.b,self.client()):
            self.assertFalse(self.valid(client,self.old))
        with self.assertRaises(ValueError):
            self.a.change(expected_revision=2,replacement=self.old.public_key())

    def test_missing_authority_denies(self):
        self.authority_path.unlink()
        self.assertFalse(self.valid(self.a,self.old))
        self.assertFalse(self.authority_path.exists())

    def test_authority_unavailable_denies(self):
        with patch.object(self.a,"connect",side_effect=sqlite3.OperationalError("unavailable")):
            self.assertFalse(self.valid(self.a,self.old))

    def test_failed_publication_denies_both_keys(self):
        with patch.object(self.a,"_publish",side_effect=sqlite3.OperationalError("fixture interruption")):
            with self.assertRaises(sqlite3.OperationalError):
                self.a.change(expected_revision=1,replacement=self.new.public_key())
        for client in (self.b,self.client()):
            self.assertFalse(self.valid(client,self.old))
            self.assertFalse(self.valid(client,self.new))

    def test_restore_registry_rejected_by_latest_authority(self):
        old = self.registry_path.read_bytes()
        self.a.change(expected_revision=1,replacement=self.new.public_key())
        self.registry_path.write_bytes(old)
        self.assertFalse(self.valid(self.b,self.old))
        self.assertFalse(self.valid(self.b,self.new))

    def test_only_one_concurrent_change(self):
        def attempt(client,key):
            try:
                return client.change(expected_revision=1,replacement=key.public_key())
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda args:attempt(*args),
                           [(self.a,self.new),(self.b,Ed25519PrivateKey.generate())]))
        self.assertEqual(sum(x==2 for x in results),1)
        self.assertFalse(self.valid(self.client(),self.old))

    def test_no_automatic_reinitialization(self):
        with self.assertRaises(FileExistsError):
            self.a.initialize(self.cp)
        with self.assertRaises(ValueError):
            CheckpointAuthority(self.registry_path,self.registry)

    def test_revision_mismatch_denied(self):
        db=sqlite3.connect(self.authority_path)
        try:
            with db:
                db.execute("UPDATE authority SET revision=2")
        finally:
            db.close()
        self.assertFalse(self.valid(self.b,self.old))

if __name__=="__main__":
    unittest.main()

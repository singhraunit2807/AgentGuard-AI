"""Separate SQLite checkpoint authority fixture, for local review only.

Serializes fresh verification and key changes across cooperating clients.
The authority file must be trusted independently of registry state. This is
NOT a hardened remote service, authentication boundary, or rollback-proof
hardware counter. No private keys or skill execution.
"""
import sqlite3
from pathlib import Path

from backend.lockfile.persistent_review_keys import HEX, SCOPE, PersistentReviewKeys

DENIED = {"lock_verified": False, "status": "DENIED", "execution_enabled": False}

class CheckpointAuthority:
    def __init__(self, path, registry):
        if not isinstance(registry, PersistentReviewKeys):
            raise TypeError("Trusted registry required")
        self.path = Path(path).resolve()
        self.registry = registry
        if self.path == registry.path or (self.path.exists() and registry.path.exists() and self.path.samefile(registry.path)):
            raise ValueError("Separate authority store required")

    def connect(self):
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True,
                               timeout=2, isolation_level=None)

    def initialize(self, initial_checkpoint):
        """Explicit trusted provisioning; never initialize on a failed read."""
        if type(initial_checkpoint) is not str or not HEX.fullmatch(initial_checkpoint):
            raise ValueError("Invalid initial checkpoint")
        registry_db = self.registry.connect()
        try:
            state = self.registry.read(registry_db, initial_checkpoint)
            if state["revision"] != 1:
                raise ValueError("Initial provisioning only")
        finally:
            registry_db.close()
        with self.path.open("xb"):
            pass
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE authority (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL, revision INTEGER NOT NULL, checkpoint TEXT NOT NULL)")
            db.execute("INSERT INTO authority VALUES (1, ?, 1, ?)", (self.registry.scope, initial_checkpoint))
            db.commit()
        finally:
            db.close()

    def _read(self, db):
        rows = db.execute("SELECT id, scope, revision, checkpoint FROM authority").fetchall()
        if len(rows) != 1:
            raise ValueError("Invalid authority state")
        identity, scope, revision, cp = rows[0]
        if (identity != 1 or scope != self.registry.scope or type(scope) is not str or not SCOPE.fullmatch(scope)
            or type(revision) is not int or revision < 1 or type(cp) is not str or not HEX.fullmatch(cp)):
            raise ValueError("Invalid authority record")
        return revision, cp

    def _publish(self, db, revision, old_checkpoint, new_checkpoint):
        updated = db.execute("UPDATE authority SET revision=?, checkpoint=? WHERE id=1 AND revision=? AND checkpoint=?",
                             (revision+1, new_checkpoint, revision, old_checkpoint))
        if updated.rowcount != 1:
            raise ValueError("Authority compare-and-swap failed")

    def change(self, *, expected_revision, replacement=None):
        """Trusted operator only; caller must independently authorize operation.

        The authority transaction is held through registry mutation and
        publication. If publication fails after registry commit, subsequent
        checks deny due to checkpoint mismatch. No automatic repair.
        """
        if type(expected_revision) is not int:
            raise ValueError("Expected revision required")
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            revision, cp = self._read(db)
            if expected_revision != revision:
                raise ValueError("Stale authority revision")
            new_cp = self.registry.change(cp, replacement)
            self._publish(db, revision, cp, new_cp)
            db.commit()
            return revision+1
        finally:
            db.close()

    def verify(self, raw, snapshot, *, now=None):
        """No caller-selected checkpoint and no cache. Never authorize execution."""
        try:
            db = self.connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                revision, cp = self._read(db)
                result = self.registry.verify(raw, snapshot, expected_checkpoint=cp, now=now)
                if result.get("lock_verified") is not True or result.get("registry_revision") != revision:
                    return dict(DENIED)
                return {**result, "authority_revision": revision, "execution_enabled": False}
            finally:
                db.close()
        except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, RecursionError):
            return dict(DENIED)

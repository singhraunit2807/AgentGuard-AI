"""Isolated persistent PUBLIC-key review registry. No private-key storage.

The caller must obtain the expected checkpoint from a separately protected,
authoritative source. A checkpoint read from this same database is not trusted.
A crash between DB commit and checkpoint publication stops verification until
authorized reconciliation. No production authorization or execution is provided.
"""
import hashlib
import hmac
import json
import re
import sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from backend.lockfile.key_container import fingerprint
from backend.lockfile.signed_approval import verify_lock

HEX = re.compile(r"[0-9a-f]{64}")
SCOPE = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_RETIRED = 4096

def encode(state):
    return json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

def checkpoint(state):
    return hashlib.sha256(encode(state).encode("ascii")).hexdigest()

def public_hex(key):
    fingerprint(key)
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

def parse_state(raw):
    if not isinstance(raw, str) or len(raw) > 300000:
        raise ValueError("Invalid state size")
    state = json.loads(raw)
    if type(state) is not dict or set(state) != {"scope", "revision", "active", "retired"}:
        raise ValueError("Invalid state")
    if type(state["scope"]) is not str or not SCOPE.fullmatch(state["scope"]):
        raise ValueError("Invalid scope")
    if type(state["revision"]) is not int or state["revision"] < 1:
        raise ValueError("Invalid revision")
    retired = state["retired"]
    if (type(retired) is not list or len(retired) > MAX_RETIRED or
        any(type(x) is not str or not HEX.fullmatch(x) for x in retired) or
        retired != sorted(set(retired))):
        raise ValueError("Invalid retirement state")
    active = state["active"]
    if active is not None:
        if type(active) is not str or not HEX.fullmatch(active):
            raise ValueError("Invalid public key")
        if fingerprint(Ed25519PublicKey.from_public_bytes(bytes.fromhex(active))) in retired:
            raise ValueError("Retired key active")
    if encode(state) != raw:
        raise ValueError("Noncanonical state")
    return state

class PersistentReviewKeys:
    def __init__(self, path, scope):
        if type(scope) is not str or not SCOPE.fullmatch(scope):
            raise ValueError("Invalid scope")
        self.path = Path(path).resolve()
        self.scope = scope

    def connect(self):
        # Do not silently create a replacement store on missing state.
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True,
                               timeout=2, isolation_level=None)

    def initialize(self, key):
        state = {"scope": self.scope, "revision": 1,
                 "active": public_hex(key), "retired": []}
        # Exclusive creation: never overwrite an existing database.
        with self.path.open("xb"):
            pass
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE registry (id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL)")
            db.execute("INSERT INTO registry VALUES (1, ?)", (encode(state),))
            db.commit()
            return checkpoint(state)
        finally:
            db.close()

    def read(self, db, expected):
        if type(expected) is not str or not HEX.fullmatch(expected):
            raise ValueError("External trusted checkpoint required")
        rows = db.execute("SELECT id, state FROM registry").fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise ValueError("Missing or ambiguous registry")
        state = parse_state(rows[0][1])
        if state["scope"] != self.scope or not hmac.compare_digest(checkpoint(state), expected):
            raise ValueError("Untrusted or stale registry")
        return state

    def change(self, expected, replacement=None):
        """Trusted operator only. Return candidate checkpoint after DB commit.

        Caller must publish it to the independent authority using its own
        authorized compare-and-swap process. Until then verification denies.
        """
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            state = self.read(db, expected)
            current = state["active"]
            new = public_hex(replacement) if replacement is not None else None
            if current is None and new is None:
                raise ValueError("Already revoked")
            if new is not None:
                new_id = fingerprint(replacement)
                if new == current or new_id in state["retired"]:
                    raise ValueError("Key reuse prohibited")
            if current is not None:
                retired_id = fingerprint(Ed25519PublicKey.from_public_bytes(bytes.fromhex(current)))
                state["retired"] = sorted(state["retired"] + [retired_id])
            state["active"] = new
            state["revision"] += 1
            raw = encode(state)
            parse_state(raw)
            db.execute("UPDATE registry SET state=? WHERE id=1", (raw,))
            db.commit()
            return checkpoint(state)
        finally:
            db.close()

    def verify(self, raw, snapshot, *, expected_checkpoint, now=None):
        denied = {"lock_verified": False, "status": "DENIED", "execution_enabled": False}
        try:
            db = self.connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                state = self.read(db, expected_checkpoint)
                if state["active"] is None:
                    return denied
                key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(state["active"]))
                result = verify_lock(raw, snapshot, key, self.scope, now=now)
                return {**result, "registry_revision": state["revision"]}
            finally:
                db.close()
        except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, RecursionError):
            return denied

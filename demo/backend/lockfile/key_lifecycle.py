"""Process-local trusted approval key lifecycle (review-only).

The application must supply a trusted public key and authorize administrative
operations separately. No persistence, vault, credentials, signing, or execution.
A process restart must NOT be treated as durable revocation recovery.
"""
from threading import RLock
import re

from backend.lockfile.key_container import fingerprint
from backend.lockfile.signed_approval import verify_lock


class ReviewKeyring:
    """One active Ed25519 public key for a fixed approval scope.

    Rotation immediately invalidates the preceding key for this keyring.
    Revocation is terminal for a key within this process. The revision is
    a local concurrency guard, not a durable anti-rollback mechanism.
    """

    def __init__(self, scope, public_key):
        if type(scope) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", scope):
            raise ValueError("Invalid approval scope")
        key_id = fingerprint(public_key)
        self._lock = RLock()
        self._scope = scope
        self._active = (key_id, public_key)
        self._retired = set()
        self._revision = 1

    def status(self):
        with self._lock:
            return {
                "scope": self._scope,
                "revision": self._revision,
                "active_fingerprint": self._active[0] if self._active else None,
                "retired_fingerprints": tuple(sorted(self._retired)),
                "durable": False,
                "execution_enabled": False,
            }

    def _require_revision(self, expected_revision):
        if type(expected_revision) is not int or expected_revision != self._revision:
            raise ValueError("Stale keyring revision")

    def rotate(self, public_key, *, expected_revision, expected_active_fingerprint):
        """Trusted administrator only; no automatic authorization is provided."""
        candidate = fingerprint(public_key)
        with self._lock:
            self._require_revision(expected_revision)
            current = self._active[0] if self._active else None
            if expected_active_fingerprint != current:
                raise ValueError("Active key changed")
            if candidate == current or candidate in self._retired:
                raise ValueError("Key reuse prohibited")
            if current is not None:
                self._retired.add(current)
            self._active = (candidate, public_key)
            self._revision += 1
            return self.status()

    def revoke(self, *, expected_revision, expected_active_fingerprint):
        """Immediately stop accepting the active key in this process."""
        with self._lock:
            self._require_revision(expected_revision)
            if self._active is None or expected_active_fingerprint != self._active[0]:
                raise ValueError("No matching active key")
            self._retired.add(self._active[0])
            self._active = None
            self._revision += 1
            return self.status()

    def verify(self, raw, snapshot, *, now=None):
        """The current key is chosen by the trusted ring, never by skill input."""
        with self._lock:
            if self._active is None:
                result = {"lock_verified": False, "status": "DENIED", "execution_enabled": False}
            else:
                result = verify_lock(raw, snapshot, self._active[1], self._scope, now=now)
            return {**result, "keyring_revision": self._revision}

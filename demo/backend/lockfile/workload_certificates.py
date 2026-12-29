"""Process-local workload certificate lifecycle for the isolated mTLS review pilot.

Trusted supervisor provisions a fixed set of worker identities and tokens.
TLS authenticates the CA chain separately; this policy binds the authenticated
leaf to a workload, checks its validity, and rejects retired credentials.
No production issuance, persistence, management endpoint, or execution.
"""
from datetime import datetime, timezone, timedelta
from threading import RLock
import hmac
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID
from backend.lockfile.worker_review_service import valid_token

IDENTITY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
PREFIX = "spiffe://agentguard.test/worker/"
MAX_VALIDITY = timedelta(hours=24)
MAX_RETIRED = 4096

class WorkloadCertificates:
    def __init__(self, tokens, *, clock=None):
        if (type(tokens) is not dict or not 1 <= len(tokens) <= 16
            or not all(type(k) is str and IDENTITY.fullmatch(k) and valid_token(v)
                       for k,v in tokens.items())
            or len(set(tokens.values())) != len(tokens)):
            raise ValueError("Unique trusted workload credentials required")
        if clock is not None and not callable(clock):
            raise ValueError("Invalid trusted clock")
        self._tokens = dict(tokens)
        self._active = {}
        self._retired = set()
        self._revision = 0
        self._lock = RLock()
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def _now(self):
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("Trusted UTC clock required")
        return now.astimezone(timezone.utc)

    def _inspect(self, cert):
        if not isinstance(cert, x509.Certificate):
            raise ValueError("Leaf certificate required")
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound as exc:
            raise ValueError("Required workload certificate extension missing") from exc
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        if (bc.ca or not ku.digital_signature or list(eku) != [ExtendedKeyUsageOID.CLIENT_AUTH]
            or len(san) != 1 or len(uris) != 1 or not uris[0].startswith(PREFIX)):
            raise ValueError("Invalid workload certificate usage or identity")
        identity = uris[0][len(PREFIX):]
        if not IDENTITY.fullmatch(identity) or identity not in self._tokens:
            raise ValueError("Unknown workload identity")
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        if not timedelta(0) < end-start <= MAX_VALIDITY or not start <= self._now() < end:
            raise ValueError("Certificate outside approved validity")
        return identity, cert.fingerprint(hashes.SHA256()).hex()

    def worker_tokens(self):
        """Trusted in-process service configuration only; never log the result."""
        return tuple(self._tokens.values())

    def status(self):
        with self._lock:
            return {"revision": self._revision, "active": dict(self._active),
                    "retired_count": len(self._retired), "durable": False,
                    "execution_enabled": False}

    def _require_revision(self, expected):
        if type(expected) is not int or expected != self._revision:
            raise ValueError("Stale workload registry revision")

    def _retire(self, fp):
        if len(self._retired) >= MAX_RETIRED:
            raise ValueError("Retirement capacity reached; stop service and reconcile")
        self._retired.add(fp)

    def rotate(self, identity, cert, *, expected_revision):
        """Trusted supervisor only. First enrollment or replacement, no grace period."""
        with self._lock:
            self._require_revision(expected_revision)
            actual, fp = self._inspect(cert)
            if actual != identity or fp in self._retired or fp in self._active.values():
                raise ValueError("Identity mismatch or certificate reuse")
            if identity in self._active:
                self._retire(self._active[identity])
            self._active[identity] = fp
            self._revision += 1
            return self.status()

    def revoke(self, identity, *, expected_revision):
        with self._lock:
            self._require_revision(expected_revision)
            if identity not in self._active:
                raise ValueError("No active workload certificate")
            self._retire(self._active[identity])
            del self._active[identity]
            self._revision += 1
            return self.status()

    def check_peer(self, connection, supplied):
        """Called only after successful TLS chain verification."""
        try:
            with self._lock:
                der = connection.getpeercert(binary_form=True)
                if type(der) is not bytes or not 1 <= len(der) <= 32768:
                    return False
                identity, fp = self._inspect(x509.load_der_x509_certificate(der))
                return (self._active.get(identity) == fp and fp not in self._retired
                        and type(supplied) is str and supplied.isascii()
                        and hmac.compare_digest(supplied, "Bearer " + self._tokens[identity]))
        except (OSError, ValueError, TypeError, AttributeError, OverflowError):
            return False

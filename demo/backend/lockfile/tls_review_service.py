"""Mutual TLS loopback review pilot. No production PKI or remote endpoint.

Both peer certificates must chain to the explicitly configured fixture CA.
The worker certificate fingerprint must match its bearer credential. Never
disable hostname or certificate checks; never fall back to plaintext.
"""
import hashlib
import hmac
import http.client
import re
import ssl

from backend.lockfile.checkpoint_authority import DENIED
from backend.lockfile.worker_review_service import make_server, valid_token, verify_connection
from backend.lockfile.signed_approval import MAX_LOCK_BYTES

FINGERPRINT = re.compile(r"[a-f0-9]{64}")

def make_tls_server(authority, snapshot, bindings, *, ca_file, cert_file, key_file, now=None):
    if (type(bindings) is not dict or not 1 <= len(bindings) <= 16
        or not all(type(k) is str and FINGERPRINT.fullmatch(k)
                   and valid_token(v) for k,v in bindings.items())
        or len(set(bindings.values())) != len(bindings)):
        raise ValueError("Unique fixture certificate/credential bindings required")
    approved = dict(bindings)
    def check_peer(connection, supplied):
        der = connection.getpeercert(binary_form=True)
        if not der:
            return False
        expected = approved.get(hashlib.sha256(der).hexdigest())
        return expected is not None and hmac.compare_digest(supplied, "Bearer " + expected)

    return _make_tls_server(authority, snapshot, list(approved.values()), check_peer,
                            ca_file=ca_file, cert_file=cert_file, key_file=key_file, now=now)

def make_lifecycle_tls_server(authority, snapshot, lifecycle, *, ca_file, cert_file, key_file, now=None):
    from backend.lockfile.workload_certificates import WorkloadCertificates
    if not isinstance(lifecycle, WorkloadCertificates):
        raise ValueError("Trusted workload certificate policy required")
    return _make_tls_server(authority, snapshot, lifecycle.worker_tokens(), lifecycle.check_peer,
                            ca_file=ca_file, cert_file=cert_file, key_file=key_file, now=now)

def _make_tls_server(authority, snapshot, tokens, peer_check, *, ca_file, cert_file, key_file, now):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca_file))
    context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

    server = make_server(authority, snapshot, tokens, now=now, peer_check=peer_check)
    try:
        # Handshake happens on the accepted socket; existing timeout bounds I/O.
        server.socket = context.wrap_socket(server.socket, server_side=True,
                                            do_handshake_on_connect=False)
        return server
    except Exception:
        server.server_close()
        raise

def verify_tls(port, token, raw, *, ca_file, cert_file, key_file):
    """Mutually authenticated HTTPS, exclusively to the supervised loopback fixture."""
    if (type(port) is not int or not 1 <= port <= 65535 or not valid_token(token)
        or type(raw) is not bytes or not 1 <= len(raw) <= MAX_LOCK_BYTES):
        return dict(DENIED)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=str(ca_file))
        context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        # PROTOCOL_TLS_CLIENT requires peer verification and hostname checking.
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=4,
                                           context=context)
        return verify_connection(conn, token, raw)
    except (OSError, ValueError, TypeError, ssl.SSLError):
        return dict(DENIED)

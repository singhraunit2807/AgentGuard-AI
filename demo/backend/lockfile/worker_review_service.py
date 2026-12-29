"""Authenticated loopback review service for a fixed trusted snapshot.

Local acceptance prototype only. No remote bind, mutation endpoint, skill
execution, credential persistence or production transport security. Bearer
tokens are test-only secrets supplied by the trusted process supervisor.
"""
import hmac
import http.client
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import MappingProxyType

from backend.lockfile.checkpoint_authority import CheckpointAuthority, DENIED
from backend.lockfile.persistent_review_keys import PersistentReviewKeys
from backend.lockfile.signed_approval import MAX_LOCK_BYTES

TOKEN = re.compile(r"[0-9a-f]{64}")
MAX_RESPONSE = 4096
ROUTE = "/review/verify"

def valid_token(token):
    return type(token) is str and TOKEN.fullmatch(token) is not None

class ReviewServer(HTTPServer):
    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(2)
        return sock, address

def make_server(authority, snapshot, worker_tokens, now=None, *, peer_check=None):
    if peer_check is not None and not callable(peer_check):
        raise ValueError("Invalid peer verification callback")
    if (not isinstance(worker_tokens, (tuple, list)) or not worker_tokens
        or len(worker_tokens) > 16 or not all(valid_token(t) for t in worker_tokens)
        or len(set(worker_tokens)) != len(worker_tokens)):
        raise ValueError("Unique test worker credentials required")
    credentials = tuple("Bearer " + t for t in worker_tokens)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *_):
            pass

        def reply(self, status, result):
            body = json.dumps(result, separators=(",", ":")).encode("ascii")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != ROUTE:
                self.reply(404, DENIED)
                return
            values = self.headers.get_all("Authorization", [])
            supplied = values[0] if len(values) == 1 else ""
            # Only compare bounded ASCII values. Never log or echo tokens.
            if (len(supplied) != 71 or not supplied.isascii()
                or not any(hmac.compare_digest(supplied, expected) for expected in credentials)):
                self.reply(401, DENIED)
                return
            if peer_check is not None:
                try:
                    matched = peer_check(self.connection, supplied)
                except (OSError, ValueError, TypeError, AttributeError):
                    matched = False
                if matched is not True:
                    self.reply(403, DENIED)
                    return
            lengths = self.headers.get_all("Content-Length", [])
            if (self.headers.get_all("Transfer-Encoding", [])
                or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
                or not 1 <= int(lengths[0]) <= MAX_LOCK_BYTES
                or self.headers.get("Content-Type") != "application/octet-stream"):
                self.reply(400, DENIED)
                return
            try:
                size = int(lengths[0])
                raw = self.rfile.read(size)
                if len(raw) != size:
                    self.reply(400, DENIED)
                    return
                result = authority.verify(raw, snapshot, now=now)
            except (OSError, ValueError, TypeError):
                self.reply(503, DENIED)
                return
            self.reply(200, result)

    server = ReviewServer(("127.0.0.1", 0), Handler)
    server.timeout = .2
    return server

def verify_remote(port, token, raw):
    """Only contact the supervised local service. No proxy or redirect."""
    if (type(port) is not int or not 1 <= port <= 65535 or not valid_token(token)
        or type(raw) is not bytes or not 1 <= len(raw) <= MAX_LOCK_BYTES):
        return dict(DENIED)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    return verify_connection(conn, token, raw)

def verify_connection(conn, token, raw):
    """Internal response contract for a trusted, preconfigured transport."""
    try:
        conn.request("POST", ROUTE, body=raw, headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/octet-stream",
            "Connection": "close",
        })
        response = conn.getresponse()
        data = response.read(MAX_RESPONSE + 1)
        if response.status != 200 or len(data) > MAX_RESPONSE:
            return dict(DENIED)
        value = json.loads(data)
        if (type(value) is not dict or set(value) != {
                "lock_verified", "status", "execution_enabled",
                "registry_revision", "authority_revision"}
            or value["lock_verified"] is not True or value["status"] != "VERIFIED"
            or value["execution_enabled"] is not False
            or type(value["registry_revision"]) is not int
            or value["registry_revision"] < 1
            or type(value["authority_revision"]) is not int
            or value["authority_revision"] != value["registry_revision"]):
            return dict(DENIED)
        return value
    except (OSError, http.client.HTTPException, ValueError, TypeError, RecursionError):
        return dict(DENIED)
    finally:
        conn.close()

def serve_fixture(authority_path, registry_path, scope, files, tokens, now, ready, stop):
    """Trusted supervisor supplies only a fixed benign fixture and ephemeral tokens."""
    immutable = MappingProxyType(dict(files))
    snapshot = MappingProxyType({"files": immutable, "file_count": len(immutable),
                                 "total_size": sum(map(len, immutable.values()))})
    registry = PersistentReviewKeys(registry_path, scope)
    authority = CheckpointAuthority(authority_path, registry)
    with make_server(authority, snapshot, tokens, now=now) as server:
        ready.send((server.server_port,))
        ready.close()
        while not stop.is_set():
            server.handle_request()

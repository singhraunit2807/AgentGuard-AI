"""Local signed approval evidence. Verification never authorizes execution."""
import json
import re
from datetime import datetime, timezone, timedelta
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from backend.lockfile.file_integrity import hash_snapshot

MAX_LOCK_BYTES = 65536
MAX_FILES = 256
MAX_LIFETIME = timedelta(hours=24)
PERMISSIONS = {"network": False, "host_read": False, "host_write": False, "shell": False}
DOMAIN = b"AgentGuard-AI/local-approval/v1\x00"

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate lockfile key")
        result[key] = value
    return result

def validate_hashes(files):
    if type(files) is not dict or not 1 <= len(files) <= MAX_FILES:
        raise ValueError("Invalid file count")
    for name, digest in files.items():
        if (type(name) is not str or not 1 <= len(name) <= 512 or
            any(ord(c)<32 or c in "\\:" for c in name) or
            any(p in ("", ".", "..") for p in name.split("/")) or
            type(digest) is not str or not re.fullmatch("[0-9a-f]{64}", digest)):
            raise ValueError("Invalid file entry")
    if len({n.casefold() for n in files}) != len(files):
        raise ValueError("Ambiguous file names")
    return files

def utc_stamp(value):
    if type(value) is not str or len(value) != 25 or not value.endswith("+00:00"):
        raise ValueError("Invalid timestamp")
    result = datetime.fromisoformat(value)
    if result.isoformat(timespec="seconds") != value:
        raise ValueError("Noncanonical timestamp")
    return result

def validate_payload(payload, scope, now):
    if type(payload) is not dict or set(payload) != {"version","scope","issued_at","expires_at","files","permissions"}:
        raise ValueError("Invalid lock payload")
    if type(payload["version"]) is not int or payload["version"] != 1:
        raise ValueError("Unsupported lock version")
    if type(scope) is not str or not re.fullmatch("[A-Za-z0-9_-]{1,64}", scope) or payload["scope"] != scope:
        raise ValueError("Approval scope mismatch")
    issued = utc_stamp(payload["issued_at"]); expires = utc_stamp(payload["expires_at"])
    if not issued <= now < expires or not timedelta(0) < expires-issued <= MAX_LIFETIME:
        raise ValueError("Expired or invalid approval")
    if type(payload["permissions"]) is not dict or set(payload["permissions"]) != set(PERMISSIONS) or any(payload["permissions"][k] is not False for k in PERMISSIONS):
        raise ValueError("Unsupported permission")
    validate_hashes(payload["files"])

def issue_lock(snapshot, private_key, scope, *, manual_approval, scan_report, now=None):
    """Call only from a trusted local approval workflow, not from skill instructions."""
    if manual_approval is not True or type(scan_report) is not dict or scan_report.get("execution_enabled") is not False or scan_report.get("analysis_incomplete") is not False or scan_report.get("verdict") not in ("ALLOW","REVIEW"):
        raise ValueError("Complete non-rejected analysis and explicit approval required")
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Trusted signing key required")
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    files = validate_hashes(hash_snapshot(snapshot))
    # Caller must bind the report to exactly this snapshot. Require a matching hash map.
    if scan_report.get("file_hashes") != files:
        raise ValueError("Analysis not bound to snapshot")
    payload = {"version":1,"scope":scope,"issued_at":now.isoformat(timespec="seconds"),
               "expires_at":(now+MAX_LIFETIME).isoformat(timespec="seconds"),
               "files":files,"permissions":dict(PERMISSIONS)}
    validate_payload(payload, scope, now)
    envelope = {"payload":payload,"signature":private_key.sign(DOMAIN+canonical(payload)).hex()}
    raw = canonical(envelope)
    if len(raw)>MAX_LOCK_BYTES:
        raise ValueError("Lockfile too large")
    return raw

def verify_lock(raw, snapshot, public_key, scope, *, now=None):
    """Verify against the current immutable snapshot and a separately trusted public key."""
    try:
        if type(raw) is not bytes or not 1 <= len(raw) <= MAX_LOCK_BYTES or not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("Invalid lock input")
        envelope = json.loads(raw, object_pairs_hook=unique_keys)
        if type(envelope) is not dict or set(envelope) != {"payload","signature"}:
            raise ValueError("Invalid lock envelope")
        payload = envelope["payload"]; signature = envelope["signature"]
        if type(signature) is not str or not re.fullmatch("[0-9a-f]{128}", signature):
            raise ValueError("Invalid signature format")
        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        public_key.verify(bytes.fromhex(signature), DOMAIN+canonical(payload))
        validate_payload(payload, scope, current)
        actual = validate_hashes(hash_snapshot(snapshot))
        if actual != payload["files"]:
            raise ValueError("Snapshot integrity mismatch")
        return {"lock_verified":True,"status":"VERIFIED","execution_enabled":False}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, InvalidSignature):
        return {"lock_verified":False,"status":"DENIED","execution_enabled":False}

def review_snapshot(snapshot, classifier):
    """Produce local approval evidence from the existing scanner, not a submitted report."""
    from backend.analyzer.package_analyzer import scan_package_snapshot
    if classifier is None:
        raise ValueError("Trusted local classifier required")
    report = scan_package_snapshot(snapshot, "local-review", classifier=classifier)
    return {**report, "file_hashes": hash_snapshot(snapshot)}

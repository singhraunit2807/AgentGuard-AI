import json
import hashlib
from datetime import datetime, timezone, timedelta

from .file_integrity import generate_file_hashes


class LockfileError(ValueError):
    pass


def canonical_json(data):
    def validate(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise LockfileError("Invalid JSON key")
                validate(item)
        elif isinstance(value, list):
            for item in value:
                validate(item)
        elif value is not None and type(value) not in (
            str, int, bool
        ):
            raise LockfileError("Unsupported JSON value")

    validate(data)

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    ).encode("utf-8")


def generate_lockfile(package_path, key_id):
    if not isinstance(key_id, str) or len(key_id) != 64:
        raise LockfileError("Invalid key ID")

    if any(c not in "0123456789abcdef" for c in key_id):
        raise LockfileError("Invalid key ID")

    hashes = generate_file_hashes(package_path)
    skill_id = hashlib.sha256(
        canonical_json(hashes)
    ).hexdigest()

    now = datetime.now(timezone.utc)

    return {
        "schema_version": "1.0",
        "skill_id": skill_id,
        "file_hashes": hashes,
        "permissions": {
            "files": [],
            "commands": [],
            "domains": []
        },
        "resource_limits": {
            "memory_mb": 256,
            "cpu": 1,
            "max_processes": 32,
            "timeout_seconds": 30
        },
        "verdict": "REVIEW",
        "rule_version": "0.1",
        "model_version": None,
        "issued_at": now.isoformat(),
        "expires_at": (
            now + timedelta(hours=24)
        ).isoformat(),
        "key_id": key_id,
        "algorithm": "ECDSA-P256-SHA256",
        "signature": None,
        "execution_enabled": False
    }

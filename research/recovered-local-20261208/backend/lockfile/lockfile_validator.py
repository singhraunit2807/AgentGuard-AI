import hashlib
from datetime import datetime, timezone, timedelta

from .signature_manager import verify_signature
from .file_integrity import verify_file_hashes
from .lockfile_manager import canonical_json


def validate_lockfile(package_path, lockfile, trusted_public_key):

    def result(valid, reason):
        return {
            "valid": valid,
            "reason": reason,
            "execution_enabled": False
        }

    try:
        if not isinstance(lockfile, dict):
            return result(False, "Invalid lockfile")

        if not verify_signature(lockfile, trusted_public_key):
            return result(False, "Invalid or untrusted signature")

        if lockfile["schema_version"] != "1.0":
            return result(False, "Unsupported schema version")

        issued = datetime.fromisoformat(lockfile["issued_at"])
        expiry = datetime.fromisoformat(lockfile["expires_at"])
        now = datetime.now(timezone.utc)

        if issued.tzinfo is None or expiry.tzinfo is None:
            return result(False, "Invalid timezone")

        if issued > now:
            return result(False, "Invalid issue time")

        if expiry <= now:
            return result(False, "Lockfile expired")

        if not timedelta(0) < expiry - issued <= timedelta(hours=24):
            return result(False, "Invalid validity period")

        if lockfile["verdict"] not in ("ALLOW", "REVIEW", "REJECT"):
            return result(False, "Invalid verdict")

        if lockfile["execution_enabled"] is not False:
            return result(False, "Execution not supported")

        if lockfile["permissions"] != {
            "files": [], "commands": [], "domains": []
        }:
            return result(False, "Unsupported permissions")

        expected_id = hashlib.sha256(
            canonical_json(lockfile["file_hashes"])
        ).hexdigest()

        if lockfile["skill_id"] != expected_id:
            return result(False, "Skill ID mismatch")

        integrity = verify_file_hashes(
            package_path, lockfile["file_hashes"]
        )

        if not integrity["integrity_verified"]:
            return result(False, "Package tampering detected")

        return result(True, "Signature and integrity verified")

    except (ValueError, TypeError, KeyError, OSError, OverflowError):
        return result(False, "Lockfile validation failed")

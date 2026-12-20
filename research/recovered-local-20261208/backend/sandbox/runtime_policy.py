from backend.lockfile.lockfile_io import load_lockfile
from backend.lockfile.key_storage import get_trusted_public_key
from backend.lockfile.lockfile_validator import validate_lockfile


from .permission_enforcer import check_allowlist


def check_runtime_permission(
    package, lockfile_path, root=None,
    *, files=None, command=None
):

    def deny(reason):
        return {
            "authorized": False,
            "decision": "DENY",
            "reason": reason,
            "execution_enabled": False
        }

    try:
        lock = load_lockfile(lockfile_path)
        public_key = get_trusted_public_key(lock["key_id"], root)

        result = validate_lockfile(package, lock, public_key)

        if not result["valid"]:
            return deny(result["reason"])

        if files is not None or command is not None:
            permission_result = check_allowlist(
                lock.get("permissions"),
                files,
                command
            )

            if not permission_result["allowed"]:
                return deny(permission_result["reason"])

        if lock["verdict"] != "ALLOW":
            return deny("Skill not approved")

        return deny("Runtime authorization not enabled")

    except (ValueError, TypeError, KeyError, OSError, RecursionError):
        return deny("Invalid lockfile or untrusted key")

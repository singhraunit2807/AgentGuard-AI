import re


def valid_path(path):
    return (
        isinstance(path, str)
        and 0 < len(path) <= 512
        and all(
            re.fullmatch(r"[A-Za-z0-9_.-]+", part)
            and part not in (".", "..")
            for part in path.split("/")
        )
    )


def valid_command(command):
    return (
        isinstance(command, list)
        and 0 < len(command) <= 64
        and all(
            isinstance(arg, str)
            and len(arg) <= 4096
            and "\x00" not in arg
            for arg in command
        )
        and command[0].startswith("/")
        and valid_path(command[0][1:])
    )


def check_allowlist(permissions, files, command):

    def result(allowed, reason):
        return {
            "allowed": allowed,
            "reason": reason,
            "execution_enabled": False
        }

    if not isinstance(permissions, dict):
        return result(False, "Invalid permissions")

    if set(permissions) != {"files", "commands", "domains"}:
        return result(False, "Invalid permission schema")

    if not all(isinstance(v, list) for v in permissions.values()):
        return result(False, "Invalid allowlist")

    if permissions["domains"]:
        return result(False, "Network permissions unsupported")

    if not all(valid_path(p) for p in permissions["files"]):
        return result(False, "Invalid file allowlist")

    if not all(valid_command(c) for c in permissions["commands"]):
        return result(False, "Invalid command allowlist")

    if not isinstance(files, list):
        return result(False, "Invalid requested files")

    for path in files:
        if not valid_path(path):
            return result(False, "Unsafe file path")

        if path not in permissions["files"]:
            return result(False, "File access denied")

    if not valid_command(command):
        return result(False, "Invalid command")

    if command not in permissions["commands"]:
        return result(False, "Command denied")

    return result(True, "Allowlist matched")

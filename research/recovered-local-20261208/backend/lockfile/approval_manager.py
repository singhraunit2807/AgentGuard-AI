from backend.analyzer.package_analyzer import scan_package

from .file_integrity import generate_file_hashes
from .lockfile_manager import generate_lockfile
from .signature_manager import sign_lockfile
from .lockfile_validator import validate_lockfile
from .key_storage import get_private_pem, get_trusted_public_key


class ApprovalError(ValueError):
    pass


def prepare_approval(package_path, key_id, password, root=None):
    original_hashes = generate_file_hashes(package_path)

    report = scan_package(package_path)

    if report["verdict"] == "REJECT":
        raise ApprovalError("Unsafe skill rejected")

    lock = generate_lockfile(package_path, key_id)

    if lock["file_hashes"] != original_hashes:
        raise ApprovalError("Package changed during analysis")

    lock["verdict"] = "REVIEW"
    lock["risk_score"] = report["risk_score"]
    lock["review_reason"] = "AI classification and runtime approval pending"

    private_key = get_private_pem(key_id, password, root)
    public_key = get_trusted_public_key(key_id, root)

    signed = sign_lockfile(lock, private_key, password)

    validation = validate_lockfile(
        package_path, signed, public_key
    )

    if not validation["valid"]:
        raise ApprovalError("Lockfile verification failed")

    return {
        "status": "REVIEW_REQUIRED",
        "risk_score": report["risk_score"],
        "lockfile": signed,
        "execution_enabled": False
    }

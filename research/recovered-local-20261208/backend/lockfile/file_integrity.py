import hashlib
import hmac
from pathlib import Path

from backend.analyzer.folder_ingestion import (
    ingest_folder,
    IngestionError
)
from backend.analyzer.archive_ingestion import ingest_archive


class IntegrityError(ValueError):
    pass


def calculate_sha256(content):
    if not isinstance(content, bytes):
        raise TypeError("Expected bytes")

    return hashlib.sha256(content).hexdigest()


def generate_file_hashes(package_path):
    path = Path(package_path)

    if path.is_dir():
        snapshot = ingest_folder(path)

    elif path.suffix.lower() == ".zip":
        snapshot = ingest_archive(path)

    else:
        raise IngestionError("Unsupported package format")

    return {
        filename: calculate_sha256(content)
        for filename, content in snapshot["files"].items()
    }


def verify_file_hashes(package_path, expected_hashes):
    if not isinstance(expected_hashes, dict):
        raise IntegrityError("Invalid hash mapping")

    for name, digest in expected_hashes.items():
        if not isinstance(name, str):
            raise IntegrityError("Invalid filename")

        if not isinstance(digest, str):
            raise IntegrityError("Invalid hash")

        if len(digest) != 64 or any(
            char not in "0123456789abcdef"
            for char in digest
        ):
            raise IntegrityError("Invalid SHA-256 digest")

    actual_hashes = generate_file_hashes(package_path)

    expected_files = set(expected_hashes)
    actual_files = set(actual_hashes)

    added = sorted(actual_files - expected_files)
    removed = sorted(expected_files - actual_files)

    modified = sorted(
        name for name in expected_files & actual_files
        if not hmac.compare_digest(
            expected_hashes[name],
            actual_hashes[name]
        )
    )

    verified = not (added or removed or modified)

    return {
        "integrity_verified": verified,
        "status": "VERIFIED" if verified else "TAMPERED",
        "added_files": added,
        "removed_files": removed,
        "modified_files": modified,
        "execution_enabled": False
    }

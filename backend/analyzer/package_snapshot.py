
from pathlib import Path
from types import MappingProxyType

from .archive_ingestion import ingest_archive
from .folder_ingestion import IngestionError, ingest_folder


def capture_package_snapshot(package_path):
    path = Path(package_path)

    if path.is_dir():
        snapshot = ingest_folder(path)
    elif path.suffix.lower() == ".zip":
        snapshot = ingest_archive(path)
    else:
        raise IngestionError("Unsupported package format")

    files = dict(snapshot["files"])

    if not all(isinstance(data, bytes) for data in files.values()):
        raise IngestionError("Invalid snapshot content")

    return MappingProxyType({
        "files": MappingProxyType(files),
        "file_count": len(files),
        "total_size": sum(len(data) for data in files.values())
    })

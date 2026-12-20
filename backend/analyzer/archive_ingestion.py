import stat
import zipfile
from pathlib import Path

from .folder_ingestion import (
    MAX_DEPTH,
    MAX_ENTRIES,
    MAX_FILE_SIZE,
    MAX_TOTAL_SIZE,
    IngestionError,
)

MAX_ARCHIVE_SIZE = 2097152
MAX_COMPRESSION_RATIO = 100


def validate_archive_path(name):
    if not name or "\x00" in name or "\\" in name:
        raise IngestionError("Invalid archive path")

    parts = name.rstrip("/").split("/")

    if any(
        part in ("", ".", "..")
        or ":" in part
        or part.endswith((" ", "."))
        for part in parts
    ):
        raise IngestionError("Unsafe archive path")

    if len(parts) > MAX_DEPTH:
        raise IngestionError("Archive path depth exceeded")

    return "/".join(parts)


def ingest_archive(archive_path):
    path = Path(archive_path)
    files = {}
    seen = set()
    total_size = 0

    try:
        with path.open("rb") as source:
            content = source.read(MAX_ARCHIVE_SIZE + 1)

        if len(content) > MAX_ARCHIVE_SIZE:
            raise IngestionError("Archive size exceeded")

        from io import BytesIO

        with zipfile.ZipFile(BytesIO(content)) as archive:
            entries = archive.infolist()

            if len(entries) > MAX_ENTRIES:
                raise IngestionError("Archive entry limit exceeded")

            for entry in entries:
                name = validate_archive_path(entry.orig_filename)
                key = name.casefold()

                if key in seen:
                    raise IngestionError("Duplicate archive path")

                seen.add(key)

                mode = entry.external_attr >> 16
                file_type = stat.S_IFMT(mode)

                if file_type not in (
                    0, stat.S_IFREG, stat.S_IFDIR
                ):
                    raise IngestionError("Unsafe archive file type")

                if entry.flag_bits & 1:
                    raise IngestionError("Encrypted entry rejected")

                if entry.is_dir():
                    continue

                if entry.file_size > MAX_FILE_SIZE:
                    raise IngestionError("File size exceeded")

                remaining = MAX_TOTAL_SIZE - total_size

                if entry.file_size > remaining:
                    raise IngestionError("Package size exceeded")

                ratio = entry.file_size / max(
                    entry.compress_size, 1
                )

                if ratio > MAX_COMPRESSION_RATIO:
                    raise IngestionError("Compression ratio exceeded")

                limit = min(MAX_FILE_SIZE, remaining)

                with archive.open(entry) as handle:
                    data = handle.read(limit + 1)

                if len(data) > limit:
                    raise IngestionError("Extraction size exceeded")

                if len(data) != entry.file_size:
                    raise IngestionError("File size mismatch")

                files[name] = data
                total_size += len(data)

    except (
        OSError,
        zipfile.BadZipFile,
        RuntimeError,
        NotImplementedError,
        EOFError
    ) as exc:
        raise IngestionError("Invalid or unsafe ZIP archive") from exc

    if not files:
        raise IngestionError("Empty skill archive")

    return {
        "file_count": len(files),
        "total_size": total_size,
        "files": dict(sorted(files.items())),
        "execution_enabled": False
    }

import os
import stat
from pathlib import Path

MAX_TOTAL_SIZE = 1048576
MAX_FILE_SIZE = 65536
MAX_ENTRIES = 256
MAX_DEPTH = 16


class IngestionError(ValueError):
    pass


def validate_path(path):
    info = path.lstat()

    if stat.S_ISLNK(info.st_mode):
        raise IngestionError("Symbolic link rejected")

    attributes = getattr(info, "st_file_attributes", 0)

    if attributes & 0x400:
        raise IngestionError("Reparse point rejected")

    return info


def ingest_folder(folder):
    root = Path(folder).absolute()

    files = {}
    total_size = 0
    entries = 0

    def walk(directory, depth):
        nonlocal total_size, entries

        if depth > MAX_DEPTH:
            raise IngestionError("Directory depth exceeded")

        validate_path(directory)

        with os.scandir(directory) as children:
            for child in children:
                entries += 1

                if entries > MAX_ENTRIES:
                    raise IngestionError("Entry limit exceeded")

                path = Path(child.path)
                info = validate_path(path)

                if stat.S_ISDIR(info.st_mode):
                    walk(path, depth + 1)
                    continue

                if not stat.S_ISREG(info.st_mode):
                    raise IngestionError("Unsupported file type")

                if info.st_nlink > 1:
                    raise IngestionError("Hard link rejected")

                if info.st_size > MAX_FILE_SIZE:
                    raise IngestionError("File size exceeded")

                remaining = MAX_TOTAL_SIZE - total_size

                if info.st_size > remaining:
                    raise IngestionError("Package size exceeded")

                flags = os.O_RDONLY
                flags |= getattr(os, "O_BINARY", 0)
                flags |= getattr(os, "O_NOFOLLOW", 0)
                flags |= getattr(os, "O_NONBLOCK", 0)

                with os.fdopen(os.open(path, flags), "rb") as handle:
                    opened = os.fstat(handle.fileno())

                    if not stat.S_ISREG(opened.st_mode):
                        raise IngestionError("Invalid opened file")

                    if opened.st_nlink > 1:
                        raise IngestionError("Hard link rejected")

                    if not os.path.samestat(info, opened):
                        raise IngestionError("File changed during scan")

                    limit = min(MAX_FILE_SIZE, remaining)
                    content = handle.read(limit + 1)

                    if len(content) > limit:
                        raise IngestionError("Size limit exceeded")

                    after = os.fstat(handle.fileno())

                    if opened.st_mtime_ns != after.st_mtime_ns:
                        raise IngestionError("File modified during scan")

                    if opened.st_size != after.st_size:
                        raise IngestionError("File size changed")

                relative = path.relative_to(root).as_posix()
                files[relative] = content
                total_size += len(content)

    try:
        for parent in reversed(root.parents):
            validate_path(parent)

        info = validate_path(root)

        if not stat.S_ISDIR(info.st_mode):
            raise IngestionError("Expected skill directory")

        walk(root, 0)

    except OSError as exc:
        raise IngestionError("Unable to safely read package") from exc

    if not files:
        raise IngestionError("Empty skill package")

    return {
        "file_count": len(files),
        "total_size": total_size,
        "files": dict(sorted(files.items())),
        "execution_enabled": False
    }

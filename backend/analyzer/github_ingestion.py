"""Bounded public GitHub archive download and in-memory package snapshot."""
import http.client
import re
import ssl
import tempfile
import time
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

from .archive_ingestion import MAX_ARCHIVE_SIZE, ingest_archive
from .folder_ingestion import IngestionError

OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", re.ASCII)
REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}", re.ASCII)
HOST = "codeload.github.com"


class RepositoryError(ValueError):
    def __init__(self, status, detail):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def parse_repository_url(value):
    # Never use an input URL as a network destination.
    if not isinstance(value, str) or not value.isascii() or len(value) > 256 or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise RepositoryError(422, "Use a public https://github.com/owner/repository URL")
    try:
        p = urlsplit(value)
    except ValueError:
        raise RepositoryError(422, "Invalid GitHub repository URL") from None
    if p.scheme != "https" or p.netloc.lower() != "github.com" or p.query or p.fragment or "?" in value or "#" in value:
        raise RepositoryError(422, "Only HTTPS GitHub repository root URLs are supported")
    parts = p.path.removesuffix("/").split("/")
    if len(parts) != 3 or parts[0] != "":
        raise RepositoryError(422, "Use the repository root, not a branch or file URL")
    owner, repo = parts[1:]
    repo = repo.removesuffix(".git")
    if not OWNER.fullmatch(owner) or "--" in owner or not REPO.fullmatch(repo) or repo in (".", "..") or repo.endswith(".git"):
        raise RepositoryError(422, "Invalid GitHub owner or repository name")
    return owner, repo


def download_archive(owner, repo):
    # Revalidate components even when invoked outside the API route.
    owner, repo = parse_repository_url("https://github.com/"+owner+"/"+repo)
    conn = http.client.HTTPSConnection(HOST, timeout=5, context=ssl.create_default_context())
    deadline = time.monotonic()+15
    try:
        # Fixed TLS destination, no proxy, auth headers, redirects or retries.
        conn.request("GET", f"/{owner}/{repo}/zip/HEAD", headers={"Accept":"application/zip", "Accept-Encoding":"identity", "User-Agent":"AgentGuard-AI/Phase20"})
        response = conn.getresponse()
        if response.status == 404:
            raise RepositoryError(404, "Public repository not found or unavailable")
        if response.status in (403, 429):
            raise RepositoryError(503, "GitHub download unavailable or rate limited")
        if response.status != 200:
            raise RepositoryError(502, "GitHub archive unavailable; redirects are not followed")
        encoding = response.getheader("Content-Encoding", "identity").strip().lower()
        if encoding not in ("", "identity"):
            raise RepositoryError(502, "Unexpected archive encoding")
        declared = response.getheader("Content-Length")
        if declared is not None:
            if not declared.isascii() or not declared.isdecimal():
                raise RepositoryError(502, "Invalid archive content length")
            if int(declared) > MAX_ARCHIVE_SIZE:
                raise RepositoryError(413, "Repository ZIP exceeds 2 MiB")
        data = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise RepositoryError(504, "GitHub download timed out")
            chunk = response.read1(min(65536, MAX_ARCHIVE_SIZE+1-len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_ARCHIVE_SIZE:
                raise RepositoryError(413, "Repository ZIP exceeds 2 MiB")
        if declared is not None and len(data) != int(declared):
            raise RepositoryError(502, "Incomplete GitHub archive")
        if not data:
            raise RepositoryError(422, "Empty GitHub archive")
        return bytes(data)
    except RepositoryError:
        raise
    except TimeoutError:
        raise RepositoryError(504, "GitHub download timed out") from None
    except (OSError, http.client.HTTPException, ValueError):
        raise RepositoryError(502, "GitHub archive download failed") from None
    finally:
        conn.close()


def snapshot_repository(data):
    # Reuse all existing ZIP entry, size, type, traversal and compression limits.
    if not isinstance(data, bytes) or not data or len(data)>MAX_ARCHIVE_SIZE:
        raise RepositoryError(413, "Invalid or oversized repository archive")
    try:
        with tempfile.TemporaryDirectory(prefix="agentguard-github-") as directory:
            path = Path(directory)/"repository.zip"
            path.write_bytes(data)
            ingested = ingest_archive(path)
        files = ingested["files"]
        parts = [name.split("/",1) for name in files]
        if any(len(p)!=2 or not p[1] for p in parts) or len({p[0] for p in parts})!=1:
            raise IngestionError("Expected a single GitHub archive root")
        relative = {name.split("/",1)[1]: content for name,content in files.items()}
        return MappingProxyType({"files":MappingProxyType(relative), "file_count":len(relative), "total_size":sum(map(len,relative.values()))})
    except (IngestionError, OSError, ValueError, RuntimeError, KeyError):
        raise RepositoryError(422, "Repository exceeds supported package limits or contains unsafe entries") from None

"""Read-only monitoring of new/changed supported files in Windows Downloads."""
import ctypes
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
import uuid
import winreg
from datetime import datetime, timezone
from pathlib import Path
from queue import Empty
from watchdog.observers import Observer
from monitor.file_monitor import DownloadMonitor
from monitor import secure_reader_v4 as reader

ROOT = Path(__file__).resolve().parents[1]
PYTHON = Path.home() / "AgentGuard-AI" / ".venv" / "Scripts" / "python.exe"
WORKER = ROOT / "monitor" / "scanner_worker.py"
ZIP_WORKER = ROOT / "monitor" / "zip_worker.py"
LOG = ROOT / "logs" / "phase21_downloads.jsonl"
RUN_ID = uuid.uuid4().hex
SUPPORTED = {".md", ".txt", ".zip"}
MAX_PENDING = 1024


def safe_directory(path):
    if not path.is_absolute() or str(path).startswith("\\\\"):
        raise ValueError("Expected an absolute local directory")
    if ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor)) != 3:
        raise ValueError("Only local fixed drives are supported")
    for component in [*reversed(path.parents), path]:
        info = component.lstat()
        if (not stat.S_ISDIR(info.st_mode) or component.is_symlink()
                or getattr(info, "st_file_attributes", 0) & 1024):
            raise ValueError("Unsafe directory or reparse point")
    return path


def downloads_folder():
    key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    guid = "{374DE290-123F-4565-9164-39C4925E467B}"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
            value, kind = winreg.QueryValueEx(handle, guid)
        if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            raise ValueError("Unexpected Downloads registry type")
        path = Path(os.path.expandvars(value))
    except FileNotFoundError:
        path = Path.home() / "Downloads"
    return safe_directory(path)


def log_event(event, **fields):
    safe_directory(LOG.parent)
    if LOG.exists() or LOG.is_symlink():
        info = LOG.lstat()
        if (not stat.S_ISREG(info.st_mode) or LOG.is_symlink()
                or info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 1024):
            raise ValueError("Unsafe report log")
    row = {"timestamp": datetime.now(timezone.utc).isoformat(),
           "run_id": RUN_ID, "pid": os.getpid(), "event": event, **fields}
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=True) + "\n")
        handle.flush()


def configure_reader(folder):
    # Only this process points the existing reader at Downloads.
    # Keep the original reader source and the legacy quarantine scope unchanged.
    reader.INBOX = folder
    if not hasattr(reader, "os"):
        reader.os = os


def check_prerequisites():
    folder = downloads_folder()
    safe_directory(LOG.parent)
    for file in (PYTHON, WORKER, ZIP_WORKER):
        info = file.lstat()
        if (not stat.S_ISREG(info.st_mode) or file.is_symlink()
                or getattr(info, "st_file_attributes", 0) & 1024):
            raise ValueError("Missing or unsafe worker: " + str(file))
    if not callable(getattr(reader, "read_file", None)):
        raise ValueError("Existing secure reader unavailable")
    return folder


def scan_file(file, folder):
    status, verdict, digest = "SCAN_INCOMPLETE", "REVIEW", None
    error = None
    try:
        safe_directory(folder)
        if file.parent != folder or file.suffix.lower() not in SUPPORTED:
            raise ValueError("Outside supported monitored folder")
        data = reader.read_file(file.name)
        result = subprocess.run(
            [str(PYTHON), "-B", "-I", str(ZIP_WORKER if file.suffix.lower() == ".zip" else WORKER)],
            input=data, capture_output=True, timeout=60, check=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if len(result.stdout) > 2 * 1024 * 1024:
            raise ValueError("Worker output too large")
        report = json.loads(result.stdout)
        expected = "PACKAGE_SCAN_RETURNED" if file.suffix.lower() == ".zip" else "ANALYZED"
        if not isinstance(report, dict) or report.get("status") != expected:
            raise ValueError("Incomplete analysis")
        if reader.read_file(file.name) != data:
            raise ValueError("File changed during analysis")
        digest = hashlib.sha256(data).hexdigest()
        raw_verdict = report.get("verdict")
        verdict = raw_verdict if raw_verdict in ("ALLOW", "REVIEW", "REJECT") else "REVIEW"
        status = expected
    except Exception as exc:
        error = type(exc).__name__
    # Never move, delete, restore, install, or execute files from real Downloads.
    log_event("SCAN", filename=file.name, status=status, verdict=verdict,
              sha256=digest, error=error, action="REPORT_ONLY", execution_enabled=False)


def main():
    folder = check_prerequisites()
    if "--preflight" in sys.argv:
        print(str(folder))
        return
    configure_reader(folder)
    monitor = DownloadMonitor()
    observer = Observer()
    observer.schedule(monitor, str(folder), recursive=False)
    observer.start()
    pending = {}
    try:
        log_event("STARTED", folder=str(folder), mode="REPORT_ONLY", recursive=False,
                  supported=sorted(SUPPORTED))
        while True:
            if monitor.overflowed.is_set() or len(pending) > MAX_PENDING:
                raise RuntimeError("Event queue overflow; monitoring incomplete")
            if not observer.is_alive():
                raise RuntimeError("Observer stopped")
            try:
                _, file = monitor.events.get(timeout=0.25)
                file = Path(os.path.abspath(file))
                if file.parent == folder and file.suffix.lower() in SUPPORTED:
                    pending[file] = time.monotonic()
            except Empty:
                pass
            for file, changed in list(pending.items()):
                if time.monotonic() - changed >= 2:
                    pending.pop(file, None)
                    scan_file(file, folder)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        log_event("MONITOR_INCOMPLETE", error=type(exc).__name__)
        raise
    finally:
        observer.stop()
        observer.join(timeout=10)
        log_event("STOPPED")


if __name__ == "__main__":
    main()

import sys
import json
import time
import hashlib
import os
from pathlib import Path
from queue import Empty

base = Path.home() / "AgentGuard-AI-Live-Protection"
root = Path(__file__).resolve().parent
sys.path.insert(0, str(base))

from monitor import phase21_downloads as engine

folders = [root / "AI-Skills", root / "AI-Workspace"]

engine.safe_directory(root)
for folder in folders:
    engine.safe_directory(folder)
    engine.safe_directory(folder)

engine.LOG = root / "security-events.jsonl"
engine.check_prerequisites()

observer = engine.Observer()
monitors = {}

for folder in folders:
    monitor = engine.DownloadMonitor()
    monitors[folder] = monitor
    observer.schedule(monitor, str(folder), recursive=False)

pending = {}
expected = {}
verified = set()

def scan(path, folder):
    engine.configure_reader(folder)

    offset = engine.LOG.stat().st_size if engine.LOG.exists() else 0

    engine.scan_file(path, folder)

    with engine.LOG.open("rb") as handle:
        handle.seek(offset)
        rows = [json.loads(line) for line in handle if line.strip()]

    reports = [row for row in rows if row.get("event") == "SCAN"]
    if len(reports) != 1:
        raise RuntimeError("Expected one scan report")

    report = reports[0]
    verdict = report.get("verdict", "REVIEW")

    print(
        f"[{folder.name}] {path.name}: {verdict}",
        flush=True
    )

    if verdict in ("REVIEW", "REJECT"):
        print("SECURITY ALERT: Manual review required", flush=True)

    if report.get("error"):
        print("SCAN INCOMPLETE: Review required", flush=True)

    if path in expected:
        digest = expected[path]
        if (
            report.get("status") != "ANALYZED"
            or report.get("error")
            or report.get("sha256") != digest
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest
        ):
            raise RuntimeError("Fixture validation failed")

        verified.add(path)
        print(f"PASS: Live scan in {folder.name}", flush=True)

observer.start()

try:
    engine.log_event(
        "STARTED",
        mode="REPORT_ONLY",
        folders=[str(folder) for folder in folders]
    )

    while True:
        if not observer.is_alive():
            raise RuntimeError("Observer stopped")

        for folder, monitor in monitors.items():
            if monitor.overflowed.is_set():
                raise RuntimeError("Event queue overflow")

            for _ in range(128):
                try:
                    _, item = monitor.events.get_nowait()
                except Empty:
                    break

                path = Path(os.path.abspath(item))

                if (
                    path.parent == folder
                    and path.suffix.lower() in engine.SUPPORTED
                ):
                    pending[path] = (folder, time.monotonic())

        if len(pending) > 1024:
            raise RuntimeError("Pending event limit exceeded")

        for path, (folder, changed) in list(pending.items()):
            if time.monotonic() - changed >= 2:
                pending.pop(path, None)
                scan(path, folder)

        time.sleep(0.25)

except KeyboardInterrupt:
    print("\nPilot stopped by user.", flush=True)

finally:
    observer.stop()
    observer.join(timeout=10)
    engine.log_event("STOPPED")

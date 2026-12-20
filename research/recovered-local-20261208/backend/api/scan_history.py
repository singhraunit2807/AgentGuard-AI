import hmac
import json
import math
import os
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone, UTC
from pathlib import Path

DEFAULT_HISTORY = (
    Path(__file__).resolve().parents[2]
    / "logs" / "scan_history.sqlite3"
)


class ScanHistory:
    def __init__(self, path=None):
        path = Path(path) if path is not None else None

        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

        self.db = sqlite3.connect(
            str(path) if path is not None else ":memory:",
            check_same_thread=False,
            isolation_level=None
        )

        self.lock = threading.Lock()

        try:
            with self.transaction():
                self.db.execute(
                    "CREATE TABLE IF NOT EXISTS scans "
                    "(id INTEGER PRIMARY KEY AUTOINCREMENT, report TEXT)"
                )

                sealed = self.db.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type='table' AND name='history_integrity'"
                ).fetchone() is not None

                self.key = self.load_key(path, sealed)

                if sealed:
                    self.verify_integrity()
                else:
                    rows = self.rows()
                    legacy = rows[-1][0] if rows else 0

                    self.db.execute(
                        "CREATE TABLE history_integrity "
                        "(id INTEGER PRIMARY KEY CHECK(id=1), "
                        "legacy_through INTEGER NOT NULL, "
                        "mac TEXT NOT NULL)"
                    )

                    self.db.execute(
                        "INSERT INTO history_integrity VALUES (1, ?, ?)",
                        (legacy, self.digest(legacy, rows))
                    )
        except Exception:
            self.db.close()
            raise

    @contextmanager
    def transaction(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def load_key(self, path, sealed):
        if path is None:
            return secrets.token_bytes(32)

        key_path = Path(str(path) + ".integrity.key")

        if key_path.exists() != sealed:
            raise sqlite3.DatabaseError(
                "Audit integrity key or metadata missing"
            )

        if sealed:
            with key_path.open("rb") as f:
                key = f.read(33)

            if len(key) != 32:
                raise sqlite3.DatabaseError("Invalid audit key")

            return key

        key = secrets.token_bytes(32)

        fd = os.open(
            key_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )

        with os.fdopen(fd, "wb") as f:
            f.write(key)
            f.flush()
            os.fsync(f.fileno())

        return key

    def rows(self):
        return self.db.execute(
            "SELECT id, report FROM scans ORDER BY id"
        ).fetchall()

    def digest(self, legacy, rows):
        payload = json.dumps(
            [legacy, rows],
            ensure_ascii=True,
            separators=(",", ":")
        ).encode("utf-8")

        return hmac.digest(self.key, payload, "sha256").hex()

    def verify_integrity(self):
        metadata = self.db.execute(
            "SELECT legacy_through, mac FROM history_integrity"
        ).fetchall()

        if len(metadata) != 1:
            raise sqlite3.DatabaseError("Audit metadata invalid")

        legacy, mac = metadata[0]
        rows = self.rows()

        try:
            valid = isinstance(mac, str) and hmac.compare_digest(
                mac.encode("utf-8"),
                self.digest(legacy, rows).encode("utf-8")
            )
        except (ValueError, TypeError):
            valid = False

        if not valid:
            raise sqlite3.DatabaseError("Audit integrity check failed")

        return legacy, rows

    def record(self, result):
        static = result["static_report"]
        ai = result["ai_report"]

        score = ai.get("threat_score")

        if not isinstance(score, (int, float)) or not math.isfinite(score):
            score = None

        report = {
            "timestamp": datetime.now(UTC).isoformat(),
            "static_risk": static["risk_score"],
            "ai_score": score,
            "total_findings": static["total_findings"],
            "verdict": result["verdict"],
            "execution_enabled": False
        }

        with self.transaction():
            legacy, _ = self.verify_integrity()

            self.db.execute(
                "INSERT INTO scans(report) VALUES (?)",
                (json.dumps(report),)
            )

            self.db.execute(
                "DELETE FROM scans WHERE id NOT IN "
                "(SELECT id FROM scans ORDER BY id DESC LIMIT 500)"
            )

            self.db.execute(
                "UPDATE history_integrity SET mac=? WHERE id=1",
                (self.digest(legacy, self.rows()),)
            )

    def recent(self):
        with self.transaction():
            legacy, rows = self.verify_integrity()

            return [
                {
                    "id": i,
                    **json.loads(report),
                    "integrity_origin": (
                        "legacy_import" if i <= legacy
                        else "authenticated_record"
                    )
                }
                for i, report in reversed(rows[-100:])
            ]

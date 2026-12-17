"""Opt-in local aggregate security history. No content, names, paths or network I/O."""
import json
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

MAX_RECORDS = 256
MAX_BYTES = 65536
MAX_COUNT = 1024
FIELDS = ("new", "changed", "unchanged", "review", "reject", "incomplete", "removed", "skipped")

def summarize(rows, skipped):
    counts = dict.fromkeys(FIELDS, 0)
    for row in rows:
        change = row.get("change")
        if change == "NO_LONGER_DISCOVERED":
            counts["removed"] += 1
            continue
        if change in ("NEW", "CHANGED", "UNCHANGED"):
            counts[change.lower()] += 1
        if row.get("verdict") in ("REVIEW", "REJECT"):
            counts[row["verdict"].lower()] += 1
        if row.get("incomplete") is not False or change == "SCAN_INCOMPLETE":
            counts["incomplete"] += 1
    counts["skipped"] = len(skipped)
    return validate_record({"utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), **counts})

def validate_record(record):
    if type(record) is not dict or set(record) != {"utc", *FIELDS}:
        raise ValueError("Invalid history record")
    stamp = record["utc"]
    if type(stamp) is not str or len(stamp) != 25 or not stamp.endswith("+00:00"):
        raise ValueError("Invalid timestamp")
    parsed = datetime.fromisoformat(stamp)
    if parsed.isoformat(timespec="seconds") != stamp:
        raise ValueError("Invalid timestamp")
    if any(type(record[k]) is not int or not 0 <= record[k] <= MAX_COUNT for k in FIELDS):
        raise ValueError("Invalid event counts")
    return {"utc": stamp, **{k: record[k] for k in FIELDS}}

class SecurityHistory:
    def __init__(self):
        self.records = deque(maxlen=MAX_RECORDS)

    def add_scan(self, rows, skipped):
        self.records.append(summarize(rows, skipped))

    def export_new(self, filename):
        data = json.dumps({"version": 1, "records": list(self.records)}, separators=(",", ":")).encode("utf-8")
        if len(data) > MAX_BYTES:
            raise ValueError("History exceeds export limit")
        # Never overwrite an existing file.
        with Path(filename).open("xb") as out:
            out.write(data)

    def load(self, filename):
        with Path(filename).open("rb") as src:
            data = src.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("History exceeds import limit")
        value = json.loads(data)
        if type(value) is not dict or set(value) != {"version", "records"} or type(value["version"]) is not int or value["version"] != 1:
            raise ValueError("Invalid history format")
        records = value["records"]
        if type(records) is not list or len(records) > MAX_RECORDS:
            raise ValueError("Invalid history size")
        validated = [validate_record(r) for r in records]
        self.records = deque(validated, maxlen=MAX_RECORDS)

"""Offline tamper-evident audit primitive. No raw credentials or scan text."""
import hashlib
import hmac
import json
import re

EVENTS = frozenset(("AUTH_DENIED", "QUOTA_DENIED", "RATE_LIMITED",
                    "ARCHIVE_REJECTED", "REPORT_REJECTED"))
GENESIS = "0" * 64
_HEX = re.compile(r"[0-9a-f]{64}\Z")


def _key(key):
    if type(key) is not bytes or len(key) < 32:
        raise ValueError("Audit signing key must be at least 32 bytes")
    return key


def _mac(key, value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hmac.new(_key(key), canonical.encode(), hashlib.sha256).hexdigest()


def append_event(key, previous, sequence, timestamp, event, actor_ref, status):
    """Caller owns durable storage, trusted UTC timestamp and serialized writes."""
    if not isinstance(previous, str) or not _HEX.fullmatch(previous):
        raise ValueError("Invalid previous digest")
    if type(sequence) is not int or sequence < 1:
        raise ValueError("Invalid sequence")
    if type(timestamp) is not int or timestamp < 0:
        raise ValueError("Invalid timestamp")
    if event not in EVENTS or type(status) is not int or not 400 <= status <= 599:
        raise ValueError("Invalid event")
    if not isinstance(actor_ref, str) or not 1 <= len(actor_ref) <= 128:
        raise ValueError("Invalid actor reference")
    record = {"sequence": sequence, "timestamp": timestamp, "event": event,
              "actor": _mac(key, {"actor_ref": actor_ref}), "status": status,
              "previous": previous}
    return {**record, "digest": _mac(key, record)}


def verify_chain(key, records, expected_head, expected_count):
    """Detect alteration/reorder/truncation against an independently held head."""
    if type(expected_count) is not int or expected_count < 0:
        return False
    if type(records) is not list or len(records) != expected_count:
        return False
    previous = GENESIS
    try:
        for sequence, record in enumerate(records, 1):
            if type(record) is not dict or set(record) != {
                "sequence", "timestamp", "event", "actor", "status", "previous", "digest"
            }:
                return False
            body = {k: v for k, v in record.items() if k != "digest"}
            if (type(body["sequence"]) is not int or body["sequence"] != sequence
                or type(body["timestamp"]) is not int or body["timestamp"] < 0
                or body["event"] not in EVENTS or type(body["status"]) is not int
                or not 400 <= body["status"] <= 599
                or not isinstance(body["actor"], str) or not _HEX.fullmatch(body["actor"])
                or body["previous"] != previous):
                return False
            if not isinstance(record["digest"], str) or not hmac.compare_digest(
                record["digest"], _mac(key, body)
            ):
                return False
            previous = record["digest"]
        return isinstance(expected_head, str) and hmac.compare_digest(previous, expected_head)
    except (ValueError, TypeError, KeyError, UnicodeError):
        return False

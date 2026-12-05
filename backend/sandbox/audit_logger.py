import json
from pathlib import Path
from datetime import datetime, timezone


VALID_DECISIONS = {"ALLOW", "DENY", "REVIEW", "ERROR"}


def log_event(skill_id, layer, event, target, decision,
              owasp_id=None, log_path="logs/security_audit.jsonl"):

    if decision not in VALID_DECISIONS:
        raise ValueError("Invalid security decision")

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "skill_id": str(skill_id)[:128],
        "layer": str(layer)[:64],
        "event": str(event)[:128],
        "target": str(target)[:512],
        "decision": decision,
        "owasp_id": owasp_id
    }

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record, ensure_ascii=True) + "\n")

    return record


def read_audit_logs(log_path="logs/security_audit.jsonl"):
    path = Path(log_path)

    if not path.exists():
        return []

    with path.open("r", encoding="utf-8") as file:
        return [
            json.loads(line)
            for line in file
            if line.strip()
        ]

"""Bounded, fail-closed report contract; never execute submitted content."""
import math
import re
import json

MAX_DEPTH = 24
MAX_NODES = 100_000
MAX_REPORT_BYTES = 4 * 1024 * 1024
VERDICTS = frozenset(("ALLOW", "REVIEW", "REJECT"))
REDACTED = "[REDACTED]"
SENSITIVE_KEYS = frozenset(("password", "passwd", "secret", "api_key", "apikey",
                            "access_token", "refresh_token", "authorization",
                            "private_key", "client_secret", "credential"))
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b((?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret)\s*[:=]\s*)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;]+)"
)
BEARER = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")


class ReportContractError(ValueError):
    pass


def _require(condition):
    if not condition:
        raise ReportContractError("Invalid scanner report")


def _score(value):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 100


def _count(value):
    return type(value) is int and value >= 0


def redact_text(text):
    text = PRIVATE_KEY.sub(REDACTED, text)
    text = SECRET_ASSIGNMENT.sub(lambda m: m.group(1) + REDACTED, text)
    return BEARER.sub(lambda m: m.group(1) + REDACTED, text)


def _copy_json(value, depth, budget):
    budget[0] -= 1
    _require(depth <= MAX_DEPTH and budget[0] >= 0)
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is float:
        _require(math.isfinite(value))
        return value
    if type(value) is str:
        return redact_text(value)
    if type(value) is list:
        return [_copy_json(v, depth + 1, budget) for v in value]
    _require(type(value) is dict)
    output = {}
    for key, child in value.items():
        _require(type(key) is str)
        normalized = key.lower().replace("-", "_")
        if normalized == "execution_enabled":
            _require(child is False)
        safe_key = redact_text(key)
        _require(safe_key not in output)
        output[safe_key] = (
            REDACTED if normalized in SENSITIVE_KEYS
            else _copy_json(child, depth + 1, budget)
        )
    return output


def _findings(report):
    _require(_score(report.get("risk_score")))
    _require(type(report.get("verdict")) is str and report["verdict"] in VERDICTS)
    _require(type(report.get("findings")) is list)
    _require(_count(report.get("total_findings")))
    _require(report["total_findings"] == len(report["findings"]))
    _require(all(type(item) is dict for item in report["findings"]))


def _ai(report):
    _require(type(report) is dict)
    if report.get("threat_score") is not None:
        _require(_score(report["threat_score"]))
    if "flagged" in report:
        _require(type(report["flagged"]) is bool)


def validate_report(report, kind):
    """Validate public response envelope and redact recognized secret forms.
    This is a bounded core schema, not a guarantee of detecting every secret.
    """
    _require(type(report) is dict and kind in ("text", "zip", "github"))
    _require(report.get("execution_enabled") is False)
    _require(report.get("audit_persisted") is False)
    _require(type(report.get("verdict")) is str and report["verdict"] in VERDICTS)
    common = {"verdict", "ai_report", "hybrid_report", "audit_persisted", "execution_enabled"}
    if kind == "text":
        _require(set(report) == common | {"skill_name", "static_report"})
        _require(type(report["skill_name"]) is str)
        static = report["static_report"]
        _require(type(static) is dict and static.get("execution_enabled") is False)
        _findings(static)
    else:
        required = common | {"package", "files_scanned", "total_bytes", "manifests",
            "risk_score", "total_findings", "findings", "domains", "dependencies",
            "dependency_graph", "analysis_incomplete", "file_hashes"}
        if kind == "github":
            required |= {"scan_type", "repository_url", "source_ref"}
            _require(report.get("scan_type") == "github")
        optional = {"vulnerability_report", "vulnerability_review_required"}
        _require(required <= set(report) <= required | optional)
        _findings(report)
        _require(type(report["package"]) is str)
        _require(_count(report["files_scanned"]) and _count(report["total_bytes"]))
        _require(type(report["analysis_incomplete"]) is bool)
        for key in ("manifests", "domains", "dependencies"):
            _require(type(report[key]) is list)
        for key in ("dependency_graph", "file_hashes"):
            _require(type(report[key]) is dict)
        if "vulnerability_report" in report:
            _require(type(report["vulnerability_report"]) is dict)
        if "vulnerability_review_required" in report:
            _require(type(report["vulnerability_review_required"]) is bool)
    _ai(report["ai_report"])
    hybrid = report["hybrid_report"]
    _require(type(hybrid) is dict and hybrid.get("execution_enabled") is False)
    _require(type(hybrid.get("reason_codes")) is list)
    _require(type(hybrid.get("ai_result_valid")) is bool)
    _require(hybrid.get("verdict") in ("REVIEW", "REJECT"))
    sanitized = _copy_json(report, 0, [MAX_NODES])
    try:
        encoded = json.dumps(sanitized, ensure_ascii=True, allow_nan=False)
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise ReportContractError("Invalid scanner report") from None
    _require(len(encoded) <= MAX_REPORT_BYTES)
    return sanitized

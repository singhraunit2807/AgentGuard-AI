# Draft integration contracts (Day 1)

These are proposed interfaces for team review, following the technical requirements. Freeze after all four module owners agree. Version all JSON objects with schema_version: 1. Do not interpret scanner approval as authorization to execute.

| Output | Fields |
|---|---|
| Capability report | skill_id, name, format, files (relative paths and SHA-256), tools, commands, paths, domains, dependencies, findings (rule_id, message, location, OWASP ID or null), rule_version |
| Classifier result | skill_id, risk_score (0–1, null on unavailable), threshold, risky_spans (file, start, end), model_version, latency_ms |
| Policy result | skill_id, decision (allow/review/reject/error), reasons, rule_version, model_version |
| agent-lock.json | schema_version, skill_id, file_hashes, allowlists, resource_limits, verdict, rule_version, model_version, issued_at, expires_at, key_id, signature |
| Audit event | timestamp (UTC ISO 8601), skill_id, layer, event_type, target (redacted), decision, owasp_id (or null) |

Canonical serialization and trusted key handling must be agreed before signing implementation. A runtime launch must verify a trusted signature, expiration and all file hashes, bind to the exact verified snapshot, and enforce approved capabilities. Do not mount secrets or host home directories. Deny by default; failures stop execution.

Proposed CLI exit codes: 0 allowed, 1 rejected, 2 review, 3 error.

Implemented foundation: GET /health; authenticated POST /api/v1/scan with {name, format, text} JSON and 64 KiB text limit. This endpoint returns review, risk_score null, execution_enabled false. Archive ingestion, actual analysis and persistence are pending. It is not the final capability report endpoint.

Use the local API only (loopback), never Vercel. No model or sandbox work is implied by this foundation.

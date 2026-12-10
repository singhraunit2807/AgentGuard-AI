# Phase 18 — Real-Time Protection prototype

Status: 10 December 2026. Local Windows prototype, separate from the stable application and cloud deployments. Results below are user-reported terminal observations, not GitHub CI or a production certification.

## Architecture

Controlled test_downloads folder → Watchdog file events → bounded secure reader → existing static and AI workers → hybrid decision → security action and JSONL log.

Managed package staging independently rescans the bytes, verifies SHA-256 and requires explicit digest approval. REJECT, invalid scans and unapproved packages are blocked. No package execution is granted.

## Local implementation

- Separate workspace: AgentGuard-AI-Live-Protection; Watchdog 6.0.0 in its own environment. Scanner workers reuse the existing local application environment/model.
- Text (.md, .txt) limit 64 KiB; ZIP limit 2 MiB. Snapshot-based package analysis and individual file hashes.
- Windows-compatible reader v4, live scanner v4, single-instance launcher v2, quarantine manager v4.
- REJECT triggers quarantine in the controlled test folder; REVIEW remains for manual approval. Quarantine recovery checks integrity and refuses overwrite.
- Local JSONL activity logging, single-instance lock, silent monitoring, limited-user Windows logon scheduled task.

## Observed validation

| Check | Result |
| --- | --- |
| Text scan worker | ANALYZED; static 0, AI 37.04, REVIEW, execution disabled |
| ZIP engine | Snapshot, analysis, SHA-256 and engine checks passed |
| ZIP worker | Valid ZIP, integrity and invalid ZIP handling passed; 4/4 |
| Managed staging | Unapproved, invalid approval, approved staging, duplicate and invalid package tests; 5/5 |
| Quarantine recovery | Reader v4, quarantine, recovery and SHA-256 passed |
| End-to-end threat fixture | Static risk 100, REJECT, quarantine and logging passed |
| Windows scheduled task | Running; background scanning, logging, safe file handling and final startup validation passed |

A previous synthetic instruction fixture received REVIEW rather than REJECT; no quarantine was performed. The separate REJECT action test used a synthetic report; a subsequent actual scanner-to-quarantine test passed. These observations do not establish broad malware detection accuracy.

## Boundaries and pending work

- Controlled prototype only, not Windows-wide antivirus or generic installer interception. No real Downloads monitoring, actual reboot verification or production hardening claimed.
- Event-only monitoring may miss startup files or dropped events; overflow, retry, race handling, logging integrity and recovery edge cases require further engineering.
- Quarantine is not a sandbox; same-user file manipulation and concurrent changes remain relevant risks. JSONL logs are not tamper-proof.
- The local source is not yet synchronized here. Do not infer that a fresh clone can reproduce these results. Review an allowlisted source export before integrating, excluding environments, logs, quarantined payloads, secrets, keys, runtime data and model artifacts.
- Stable main branch, existing cloud deployment and paused Public Beta remain separate. No public activation or deployment is part of this update.

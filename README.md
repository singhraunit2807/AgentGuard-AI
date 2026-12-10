# AgentGuard-AI

**A Zero-Trust Framework for Securing Third-Party Skills in Agentic AI Ecosystems**

AI-assisted security research platform for inspecting agent skills, instructions and software packages before execution. B.Tech CSE seventh-semester team research project.

**Status (10 December 2026):** Working local research prototype, deployed cloud security console and separate validated Windows real-time protection prototype (Phase 18). Separate Public Beta deployed; public scans paused pending activation. This branch is **not yet a complete copy of the validated local source**. Results below are development observations, not GitHub CI results or a production security certification.

## Live resources

| Resource | Availability |
| --- | --- |
| [Security console](https://agentguard-ai-security.vercel.app/) | Online; scanning requires authentication |
| [Live API health](https://agentguard-ai-security.vercel.app/health) | Read-only health check |
| [Security console API docs](https://agentguard-ai-security.vercel.app/docs) | API reference |
| [Public Beta](https://agentguard-ai-public-beta.vercel.app/) | Deployed, token-free interface; scans paused |
| [Public Beta API docs](https://agentguard-ai-public-beta.vercel.app/docs) | API reference |
| [Portfolio case study](https://raunit-cybersecurity.vercel.app/#agentguard-ai) | Project overview |

## Implemented and evaluated in the local workspace

- Bounded text, folder and ZIP ingestion; static inspection of commands, file access, network activity and dependency references.
- Offline machine-learning skill classification and prompt-injection research; hybrid review/reject decisions.
- Dependency reachability, missing references and cycles; local Neo4j integration.
- SHA-256 integrity checking and ECDSA-signed permission verification.
- Restricted local gVisor read-only probe for an explicitly approved file; arbitrary execution disabled.
- Local CLI, FastAPI and HTML/CSS/JavaScript dashboard; authenticated local history and downloadable JSON reports.
- Separate cloud scanner with no persistent audit history, local key custody or runtime execution.

## Phase 18 — Real-time protection (local prototype)

- Automatic text/ZIP scanning of a controlled test folder, SHA-256 verification and managed staging with explicit approval.
- REJECT-triggered quarantine, recovery, activity logs, single-instance silent monitoring and Windows logon startup configuration.
- Actual scanner-to-quarantine test: static risk 100, REJECT; quarantine and logging passed. Scheduled task observed Running; background scan and safe-file validation passed.
- Real Downloads integration, reboot testing, production hardening and source synchronization remain pending. This is not a Windows-wide antivirus or installer interception system.

See [Phase 18 implementation and validation](docs/PHASE18_REALTIME_PROTECTION.md).

## Architecture and boundaries

```text
Skill text / ZIP package
    -> bounded ingestion and static inspection
    -> offline ML analysis
    -> hybrid REVIEW / REJECT decision
    -> findings, dependency graph, hashes and report

Local-only workflow:
    explicit operator approval -> signed permission verification
    -> restricted read-only gVisor probe -> audit
```

A scan does not grant execution permissions. The sandbox probe is not general untrusted-code execution. The current dashboard uses HTML, CSS and JavaScript; a React implementation is not claimed.

## Validation summary

| Check | Observed result |
| --- | --- |
| Latest full local pytest suite | 337 passed, 1 skipped, 0 failures |
| Local Neo4j integration | Connectivity, persistence and transitive query passed |
| Restricted signed gVisor probe | READ_VERIFIED; arbitrary execution disabled |
| Public Beta local tests | Default-off, token-free text/ZIP, origin check, history isolation passed |
| Public Beta live deployment | Health HTTP 200; scans disabled |
| Public Beta firewall | First five history requests HTTP 404; next two HTTP 403 |

The source-disjoint skill benchmark does not meet the intended F1 and false-positive targets. See [local validation](docs/LOCAL_VALIDATION.md) for results and limitations. Do not treat model scores as proof of safety.

## Repository layout

- `backend/`: API, analyzers, classifier, integrity/signature and sandbox modules
- `frontend/`: dashboard development
- `demo/`: earlier browser preview; newer cloud adapter is in the local release workspace
- `datasets/`: dataset metadata; restricted data is not committed
- `samples/`, `tests/`: inert fixtures and tests
- `docker/`, `docs/`: sandbox configuration and documentation

The latest integrated source and model artifacts are not fully synchronized to GitHub. A fresh clone is not guaranteed to reproduce the local test results.

## Project team

| Name | Team role |
| --- | --- |
| Arpit Raj Gupta | Leader |
| Raunit Singh | Co-Leader |
| Bittu Kumar | Team Member |
| Deepak Noniya | Team Member |

Technical module ownership and contribution records are subject to team review.

## Development and security

Use role-specific branches and reviewed pull requests. Keep the stable deployment and Public Beta isolated. Do not commit tokens, private keys, environment secrets, model weights, restricted datasets, runtime databases, private logs or real malicious samples. Do not expose local execution, signing or administrative services to the internet.

See [deployment guide](docs/DEPLOYMENT.md), [local validation](docs/LOCAL_VALIDATION.md) and [team workflow](docs/TEAM_WORKFLOW.md).

Licensing and external source release remain subject to team approval.

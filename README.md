# AgentGuard-AI

A Zero-Trust Framework for Securing Third-Party Skills in Agentic AI Ecosystems.

B.Tech CSE seventh-semester research project. Development target: 5–16 December 2026, subject to guide approval.

## Architecture

Skill ingestion → Static analysis → Offline NLP classifier → Policy decision → Explicit approval and signed permission lockfile → Verified restricted runtime → Audit and report.

## Project layout

- `backend/`: FastAPI, analyzers, classifier, lockfile, sandbox and monitoring
- `frontend/`: React dashboard
- `datasets/`: dataset metadata and preparation (licensed data stored locally)
- `samples/`: inert test fixtures
- `tests/`: unit and integration tests
- `docker/`: sandbox configuration
- `docs/`: requirements, interfaces and development notes

## Status — 11 December 2026 (IST)

**Public beta:** https://agentguard-ai-public-beta.vercel.app/ · [API documentation](https://agentguard-ai-public-beta.vercel.app/docs)

- Hosted static and baseline AI-assisted text scanning and ZIP package scanning were smoke-tested successfully. Scans do not authorize execution. Shared, manually renewed Redis scan budget remains in place.
- Official logo, favicon and web app manifest deployed; asset endpoints returned HTTP 200.
- Local Windows real-time protection prototype validated on a controlled test folder; real Downloads integration and reboot verification remain pending. The hosted site does not monitor local devices.
- Phase 22 authentication: Supabase organization/project and Vercel environment configuration created; database migration and initial account UI are user-reported development progress, not production-validated. Google OAuth, email delivery, account-linked scan recording, individual limits, admin authorization and end-to-end security testing are pending.
- Remaining order: authentication → GitHub repository scanner → CVE dependency scanner → real-time protection completion → final release.

The currently deployed public beta is distinct from the original repository scaffold. No unverified account features are claimed as live.

## Project team

| Name | Team role |
| --- | --- |
| Arpit Raj Gupta | Leader |
| Raunit Singh | Co-Leader |
| Bittu Kumar | Team Member |
| Deepak Noniya | Team Member |

Technical module owners and backups will be assigned separately by the team.

## Team workflow

Develop on role-specific branches and submit reviewed pull requests to main. Assign a primary and backup for each role. Do not commit secrets, private keys, real attack samples, restricted datasets, or private logs. Run security experiments only on authorized isolated systems with dummy credentials.

## Security

Local operation is the target. Fail closed on errors. A classifier's low-risk verdict is not proof of safety. No untrusted skill may execute on the host. Generate encrypted private keys outside the repository.

Licensing and external release to be decided by the team.

## Deployment and local development

The deployed public beta uses a separate FastAPI deployment under `demo/` with read-only analysis. The repository source may lag the deployed build; this progress update is not a source synchronization or a completed authentication release. The local framework remains separate. See [deployment guide](docs/DEPLOYMENT.md) and [team workflow](docs/TEAM_WORKFLOW.md).

The module folders are scaffolding, not completed security components. Only approved, reviewed changes should be merged to main. Never commit private keys, credentials, model weights, restricted data, or live malicious samples.

# AgentGuard-AI

**20 December 2026 checkpoint:** [Current source index and presentation verification](docs/PRESENTATION_SOURCE_INDEX.md). The original initialization notes below describe the historical main-branch scaffold, not the full current branch collection. Full integration remains pending.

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

## Status

Repository initialization. The full research architecture is not yet implemented or validated. The earlier browser preview is a separate limited demonstration and does not run Docker: https://agentguard-ai-preview-singhraunit2807.vercel.app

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

The browser-only demo in `demo/` is the sole public deployment artifact. It does not call a backend, execute skills, use trained models, or enforce runtime isolation. The real framework remains a local Linux application. See [deployment guide](docs/DEPLOYMENT.md) and [team workflow](docs/TEAM_WORKFLOW.md).

The module folders are scaffolding, not completed security components. Only approved, reviewed changes should be merged to main. Never commit private keys, credentials, model weights, restricted data, or live malicious samples.

# AgentGuard-AI

A Zero-Trust Framework for Securing Third-Party Skills in Agentic AI Ecosystems.

B.Tech CSE seventh-semester research project. Development target: 5–16 December 2026, subject to guide approval.


AgentGuard-AI (AgentGuard AI) is a cybersecurity research project for AI agent skill security.

**Development team:** Arpit Raj Gupta (Leader), Raunit Singh (Co-Leader), Bittu Kumar and Deepak Noniya.

[AgentGuard-AI Live Security Scanner](https://agentguard-ai-public-beta.vercel.app/) |
[Raunit Singh - AgentGuard-AI Project Case Study](https://raunit-cybersecurity.vercel.app/#agentguard-ai)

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

## Status — 14 December 2026 (IST)

**Public beta:** [Live security console](https://agentguard-ai-public-beta.vercel.app/) · [Login / Register](https://agentguard-ai-public-beta.vercel.app/auth) · [API health](https://agentguard-ai-public-beta.vercel.app/health) · [API documentation](https://agentguard-ai-public-beta.vercel.app/docs)

- Homepage and research information are public; text, ZIP and public GitHub repository scans require login, enforced on both frontend and backend. Email/password and Google sign-in are implemented.
- Private account scan history, admin authorization, atomic 10-scan daily user quotas (UTC), and shared Redis scan-budget safeguards are implemented. Anonymous scan rejection passed local and staged integration tests; live private endpoints returned HTTP 401. Scans never authorize execution.
- Google Search Console ownership and sitemap verification completed. The official URL Inspection API returned `PASS`, `Submitted and indexed`, `INDEXING_ALLOWED`, and the correct Google canonical URL on 14 December 2026. Keyword ranking is not yet verified.
- Technical SEO (title, description, canonical URL, robots.txt, sitemap.xml and structured data) is deployed. [Sitemap](https://agentguard-ai-public-beta.vercel.app/sitemap.xml).
- Phase 19: optional OSV batch advisory lookup for exact PyPI/npm dependency versions in ZIP and GitHub scans; one request for up to 32 package versions. Live OSV smoke test detected four known advisories. CVSS and complete transitive resolution are not implemented.
- Phase 20: bounded public GitHub default-branch archive scanning is live. No repository code execution, private repository support or GitHub token requirement; local archive download and integration tests passed.
- RAUNIT: account dashboard startup requests reduced from two to one; Supabase application requests from three to two in offline request-count tests. Provider-wide usage and billing savings are not verified.
- Official branding and the Phase 24 research section are deployed. Phase 21 Windows Downloads report-only monitoring is active on the tested local PC. A new benign file was analyzed with matching SHA-256 and no modification; the existing scheduled task reported running. A fresh restart on 14 December 2026 was followed by automatic task launch after 68 seconds, a new report-only observer session and a successful fresh benign-file scan with matching SHA-256 and unchanged file bytes. See [Phase 21 source and validation](windows_protection/README.md).
- Phase 23: all four offline integration suites passed (mandatory login, GitHub scanner, OSV scanner, account request counts). Frontend scripts were preserved and syntax checked; feature descriptions were aligned with verified local capabilities. The Phase 23 production deployment was promoted and the public homepage verified on 14 December 2026. Authenticated browser smoke tests for the latest hosted scanners remain outstanding.
- Phase 24: optimized ML candidate reached 74.78% on the reused 1,380-record test set versus 69.13% baseline; recall increased to 83.19%, but false positives rose from 144 to 207. The candidate failed its release gate and is comparison-only. A separate local text workbench integrates baseline ML, static analysis and the Qwen LoRA hybrid; the existing 16 curated regression cases passed and the combined endpoint smoke test passed. See [Phase 24 results](llm/README.md).

The deployed Public Beta is a research prototype, not a security guarantee. The separate custom LLM remains local. The release branch is synchronized with the hosted beta source; main remains subject to team review.

## Phase 25 — Windows desktop pilot (15 December 2026 IST)

- Independent Windows Server 2025 source rebuild and packaged self-test passed ([Actions run 49377537012](https://github.com/singhraunit2807/AgentGuard-AI/actions/runs/49377537012)). The original portable ZIP passed a fresh extraction and self-test on the user-reported system; clean-client independence remains unconfirmed.
- Local Ollama/Qwen2.5:0.5b generated the expected benign tool call; a project-scoped bridge mapped it into one analyzed AgentGuard adapter event. Native Claude Code integration remains unverified. Managed worker runtime tests passed and the local report-only Windows monitor was reported running; arbitrary third-party runtime monitoring is not implemented.
- Release preparation completed: 39 installed-environment dependency records, 21 exported bundled license notices, package inventory and consolidated status. These are evidence, not a complete binary SBOM or legal clearance.
- Public desktop download remains withheld pending team authorization, model/training-source rights, artifact-specific license compliance and independent clean-client validation. No new weights, executable or private logs distributed. See [release readiness](windows_protection/desktop/RELEASE_READINESS.md).

## Phase 24 — Local LLM research (13 December 2026)

Custom CPU LoRA fine-tuning of Qwen2.5-0.5B-Instruct, using 128 prompt-injection training examples. The model is fine-tuned, not trained from scratch.

| Metric | Original base | LoRA V1 | LoRA V2 |
| --- | ---: | ---: | ---: |
| Accuracy | 50.00% | 77.59% | 90.52% |
| Precision | — | 88.64% | 91.53% |
| Recall | — | 65.00% | 90.00% |
| F1 | — | 75.00% | 90.76% |
| False negatives | — | 21 | 6 |

Results reported from the reused 116-example test split. V2 improved accuracy by 40.52 percentage points over the base. The V2-only smoke test initially passed 7/12; after hybrid rule changes the local regression and additional challenge tests passed 24/24 (zero missed threats and zero benign flags in those cases). These curated cases include rule-development examples and are not independent security certification.

A separate local FastAPI prototype passed its regression checks. It uses local model weights and no external AI inference provider, with execution authorization disabled. The hosted public beta remains separate; the trained LLM is not running on Vercel. The local text workbench now has a combined endpoint and a localhost-only UI. Physical network-disconnection testing, independent evaluation of the combined engine, full ZIP/GitHub integration with the local LLM and synchronization of all Windows training files remain pending. Raw datasets, credentials and weights are excluded from this status update.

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

The deployed public beta uses a separate FastAPI deployment under `demo/` with read-only analysis. The current hosted beta source and authentication/SEO release are synchronized on the release branch. The original local framework and main branch remain separate pending team review. See [deployment guide](docs/DEPLOYMENT.md) and [team workflow](docs/TEAM_WORKFLOW.md).

The module folders are scaffolding, not completed security components. Only approved, reviewed changes should be merged to main. Never commit private keys, credentials, model weights, restricted data, or live malicious samples.

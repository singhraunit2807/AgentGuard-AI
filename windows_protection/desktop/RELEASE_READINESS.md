# Phase 25 — Windows desktop pilot

- Existing Windows portable build: SHA-256 `fdc4219e8b411dc83769b60f16cbb8cba2716a6ccc05b85c3a8a0e5febb0da17`.
- Source SHA-256: `622ecc7499674ccaa11ecde24d01284fd5998974b8a4cbd78b9131bdd4cd6c0a`.
- Verified by same-PC freshly extracted executable self-test, including bundled baseline model hashes and real fixed managed study worker.
- Folder discovery, offline static/ML scanning and optional periodic integrity rescans are supported. No automatic skill execution.
- Runtime decisions cover only the explicitly managed worker and its broker requests; arbitrary third-party agent runtime monitoring and OS-wide enforcement are not implemented.
- Independent Windows source-rebuild validation passed; independent execution of the original exact ZIP on a clean client PC and public redistribution clearance remain open.
- Training data: https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench (revision d4b42ce5766a6e0359c987cf59c1007cb3795a90). Benchmark code license alone does not clear the model or all source artifacts. Review project/team authorization, model/data provenance and frozen dependency notices before publishing.
- Public download intentionally withheld. Existing hosted scanner and GitHub scanner unchanged. No portable binary, dataset, model weights or local environment uploaded by this sync.

## Closeout evidence and release gates

- User-reported closeout: archive checksum and project-scoped host-event adapter fixture tests passed. Windows Sandbox unavailable; Claude CLI not detected. No independent clean client-PC test of the original ZIP or live third-party host test has passed yet.
- License evidence: [benchmark code](https://github.com/protectskills/MaliciousSkillBench) Apache-2.0; [current dataset card](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench) CC BY 4.0 with third-party artifact terms retained. Exact training revision license could not be reverified. This is preliminary evidence, not legal clearance. Confirm training-source rights, model provenance, team approval, and frozen dependency notices before distribution.
- Release gate: test the verified ZIP on an independent Windows PC without Python installed, then test real host events with an explicitly supported host. Publish only after permission review. No binary or weights uploaded here.
- The review-branch web page includes an accurate internal-pilot status, not a download link. Production deployment is unchanged.

## Independent Windows runner result

- [GitHub Actions run 49377537012](https://github.com/singhraunit2807/AgentGuard-AI/actions/runs/49377537012), job 151966924082, completed successfully on Windows Server 2025 on 2026-12-14 UTC. Build logs independently inspected.
- Passed local discovery, ML package analysis, integrity change detection and unchanged-file reuse, managed broker fixture test, real fixed managed study worker, packaged executable self-test and bundled model integrity.
- Independently rebuilt ZIP SHA-256: `6f1b76884f8756845426d3039584cc66263bc11b118de4d74d9dd81ce3062cb5`. This is not the original local ZIP. No public binary uploaded, and the runner has a Python build environment; no clean-client without Python claim.
- No further runner build required for this milestone. Live external AI host testing, arbitrary runtime monitoring, exact-ZIP clean-client testing and redistribution clearance remain open. Production unchanged.

## 15 December 2026 — Consolidated closeout

- User terminal evidence: original archive SHA-256 matched; 1,649 archive entries, 21 named license/notice files, and 39 installed-environment dependency records. A fresh extraction of the exact archive passed the packaged self-test (exit 0). The test machine's independence has not been confirmed.
- Local Ollama 0.40.22 / Qwen2.5:0.5b generated the expected benign study_notes tool call. The pilot explicitly translated that result into a project-local adapter event; one analyzed event was observed. This is a direct local bridge pilot, not a native Claude Code hook test or continuous OS-wide monitoring. Native Claude Code invocation produced no analyzed events in the reported test.
- Windows scheduled monitor was reported Running. The managed worker self-test passed. Neither result demonstrates arbitrary third-party process monitoring.
- Production domain and existing Windows rebuild notice were verified with HTTP 200, health online, execution disabled, account status HTTP 401 and sitemap HTTP 200. No new production promotion is asserted.
- Current MaliciousSkillBench dataset card lists CC BY 4.0; exact training revision remains unverified. The environment inventory is not a frozen-binary SBOM. Project/team permission, upstream rights and artifact-specific license notices remain open. Public distribution withheld.
- Do not repeat completed package or runner tests. Remaining gates: independent clean-client test of the exact ZIP, artifact-specific licensing/provenance and team authorization, and any additional runtime coverage required by the intended release scope.

## 16 December 2026 — Guarded router and remaining release gates

- User-reported Router V2 runtime verified on Windows: source integrity, 14 deterministic permission/parser checks, 8 mock-classifier approval checks, 6/6 effective routing cases, 3/3 explicitly approved model decisions, and one real MCP analysis with execution disabled. Three unapproved requests bypassed model and scanner. The earlier model-only routing test was 3/6; effective routing is not raw model accuracy. Verified source: [guarded_router.py](../guarded_router.py), commit fd68c6dd1b2d8e96337ccc7e1bc9bbfe974b75e8. This is an opt-in local CLI pilot, not continuous interception of external AI hosts. Unrestricted native tool calling was deferred by the project user.
- Third-party MCP SDK invocation passed with a valid benign fixture; Claude-specific live invocation remains unverified because account access is unavailable. Do not repeat successful MCP/router or restart checks.
- Authenticated hosted scans: health is online, but previous HTTP 400 and skipped sign-in do not establish authenticated text, ZIP or remote repository analysis. Use the existing account via the official UI, within the free quota; keep credentials and tokens private. Record only scan type, response status, analysis completeness, verdict and execution-disabled status.
- Independent LLM evaluation: use a separately labeled, previously unused dataset with documented provenance, both classes, and overlap checks against training, tuning and reused regression/test data. Record confusion matrix and precision/recall/F1, including incomplete analyses. Existing local package fixture classified benign material as PROMPT_INJECTION, so accuracy is not established by integration tests.
- Licensing: current upstream Qwen2.5-0.5B-Instruct and deepset/prompt-injections cards list Apache-2.0; exact local revision, applicable dataset/source terms, frozen artifact notices and team redistribution approval remain to be verified. Exact MaliciousSkillBench training revision could not be accessed in the latest review. Do not treat metadata or the 39 environment records / 21 archived notice paths as final redistribution clearance.
- Desktop release: exact original ZIP clean-client test on a separate Windows machine without installed Python, matching SHA-256, and team approval remain prerequisites. Do not publish binaries or weights until these gates pass. Existing independent source rebuild and same-PC extraction tests are already recorded.
- OS-wide runtime enforcement is outside the validated managed-worker and selected-folder pilot scope. No global Windows blocking, Defender or application-control policy changes were performed. Design any future enforcement for an explicitly authorized isolated test environment before considering deployment.
- No main branch merge, paid service, public binary release or production change is asserted by this documentation update.

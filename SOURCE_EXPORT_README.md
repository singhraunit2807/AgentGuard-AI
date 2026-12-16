# AgentGuard-AI — private source-code export

Prepared: 17 December 2026 (IST)

Main source snapshot: fix/execution-review-preference @ 1c8b7619797c12f55eb90d30b23590e22c043347.
This is a source export, not a tested desktop installer, full Git history, or production database backup. No live deployment or permissions were changed. This private export branch does not grant redistribution rights.

## Structure
- demo/: current web scanner frontend, FastAPI backend, static analysis, ML inference code, strict SKILL.md/plain-text modes, ZIP and GitHub analysis, authentication, history, quota and execution-preference UI.
- backend/: restricted sandbox prototype and project structure.
- llm/: local model training, evaluation and integration source.
- windows_protection/: Windows monitoring and desktop pilot source.
- supabase/: versioned SQL migrations and isolated test schema scripts, not production data.
- release/: versioned release scripts; some refer to earlier deployment state and local paths. They are archived for reference, not instructions to run unchanged.
- legacy/: earlier branch paths absent from the current source snapshot. These are separate historical modules/tests, not merged into the active app. Duplicate paths use the latest snapshot's versions.

## Exclusions and limitations
- Trained classifier/model binary demo/backend/classifier/model/skill_baseline.joblib omitted pending distribution clearance; the app's model-backed runtime requires a separately authorized model artifact. Model training/evaluation source and metrics retained.
- No untracked local files, virtual environments, live account records, production environment variables, database exports or credentials were retrieved for this package. Tracked configuration is retained; this export is not a certified secret scan.
- No public installer or arbitrary execution capability is enabled by this export. Admin dashboard and browser extension are not implemented in this snapshot.
- Only source files available from the repository branches were collected. Earlier local-only work is not included unless committed. No build or test was executed for this export.

## Historical additions
- legacy/software/backend/__init__.py (source: 78c08adb599d)
- legacy/software/backend/main.py (source: 78c08adb599d)
- legacy/software/backend/requirements-dev.txt (source: 78c08adb599d)
- legacy/software/backend/requirements.txt (source: 78c08adb599d)
- legacy/software/docs/INTERFACES.md (source: 78c08adb599d)
- legacy/software/tests/test_foundation.py (source: 78c08adb599d)
- legacy/static-lockfile/backend/analyzer/command_detector.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/analyzer/dependency_analyzer.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/analyzer/file_access_detector.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/analyzer/manifest_parser.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/analyzer/network_detector.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/analyzer/static_analyzer.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/sandbox/audit_logger.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/sandbox/network_policy.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/sandbox/permission_enforcer.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/sandbox/sandbox_manager.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/backend/sandbox/seccomp-probe.json (source: 0edfeb0ff92c)
- legacy/static-lockfile/docs/LOCAL_VALIDATION.md (source: 0edfeb0ff92c)
- legacy/static-lockfile/docs/PHASE18_REALTIME_PROTECTION.md (source: 0edfeb0ff92c)
- legacy/static-lockfile/docs/PUBLIC_BETA_RELEASE_READINESS.md (source: 0edfeb0ff92c)
- legacy/static-lockfile/tests/test_audit_logger.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/tests/test_network_policy.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/tests/test_permission_enforcer.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/tests/test_sandbox_manager.py (source: 0edfeb0ff92c)
- legacy/static-lockfile/tests/test_static_analyzer.py (source: 0edfeb0ff92c)
- legacy/windows-test/.github/workflows/phase25-windows-test.yml (source: 4d9e74f986b6)

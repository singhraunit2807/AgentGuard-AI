# Phase 21 — Windows Downloads report-only monitoring

Status as of 14 December 2026 (IST): local report-only implementation tested and running. This directory archives the exact generated Phase 21 monitor source from the tested Batch 1 installer; it is not a complete standalone Windows distribution or a copy of the entire local installation.

## Scope

- New or changed `.md`, `.txt` and `.zip` files at the top level of the Windows user's Downloads folder, resolved through the user's shell folder configuration. Local fixed drives only.
- Existing secure reader and local text/ZIP analysis workers; SHA-256 verification; local JSONL metadata reports.
- No automatic quarantine, deletion, installation, or execution of downloaded files. Previous controlled-folder quarantine and recovery implementation was retained unchanged.
- The existing Windows scheduled task and single-instance launcher were reused. The launcher now targets `monitor.phase21_downloads` in the local installation. No new scheduled task was created by this patch.
- Local runtime depends on the pre-existing `monitor.file_monitor`, `monitor.secure_reader_v4`, scanner workers, watchdog and local Python environments. Those local files and their exact current hashes were not collected in this sync.

## Validation evidence

The local Batch 1 terminal output reported successful preflight, the existing task starting the Downloads observer in report-only mode, a new benign Markdown test being analyzed with the correct SHA-256 and unchanged bytes, and the task remaining active. The task status subsequently returned `267009` (running). The reported last boot was 12:11:38 PM and task launch 1:54:16 PM on 14 December 2026; that first observation alone did not independently establish automatic launch. A subsequent fresh restart at 2:01:37 PM IST and task launch at 2:02:45 PM IST established post-boot startup in the user-reported test. The observer emitted a fresh STARTED record in report-only mode. Phase 23 Batch 2 subsequently confirmed a fresh benign Markdown scan in that session with matching SHA-256, no error and unchanged bytes. The benign-file result does not establish detection effectiveness across other files or malware families.

## Remaining validation

Fresh restart/sign-in, observer STARTED event and fresh benign file analysis have been verified through the reported local terminal output. Broader detection performance and integration with the separate local LLM are not established by this test. Keep report-only mode for real Downloads; this is not a system-wide antivirus or execution-blocking product. Runtime logs, filenames, quarantine contents, personal paths, secrets and credentials are intentionally excluded from the repository.

## 15 December 2026 — Advanced local protection closeout

The following results are from user-reported Windows terminal output, not an independent audit.

- Two dedicated skill/workspace folders produced fresh live scan events with verified SHA-256 and unchanged fixture bytes. Both the original Downloads monitor and the advanced background task were reported Running. Login startup was configured; a fresh restart of the new tasks remains unverified.
- Controlled fixture quarantine and restore passed with exact SHA-256 verification. This does not authorize automatic quarantine of personal files.
- The managed permission broker permitted a fixed approved tool and denied unapproved requests. An actual local Ollama tool call passed through that broker. This covers only managed calls, not arbitrary external processes.
- An actual background scan triggered creation of a desktop notification window; the companion was reported running with login startup configured. Visual confirmation remains pending.
- The existing local scanner returned an analysis through project-local MCP transport. Restricted tool-scope/protocol tests passed, and an isolated Claude Code project configuration was created. Live native host authentication, approval and end-to-end invocation remain unverified.
- Read-only Windows task, Defender and application-control log queries passed. These queries do not establish that application-control enforcement is active or that AgentGuard provides OS-wide blocking. System-wide AgentGuard runtime enforcement is not implemented.
- The reported batches did not modify the existing monitoring tasks, website, models or system security configuration, and did not call paid services. These are local pilot results, not release clearance or independent certification.

This update records validation status only. Local scripts, personal paths, runtime logs, binaries and model weights are not uploaded by this documentation change. Public desktop release gates remain unchanged. No main-branch merge or production deployment was requested by this documentation update.

## 16 December 2026 — Post-restart closeout evidence

User-reported Mega Closeout terminal output confirmed a new Windows boot, three running protection tasks, two fresh background scans with unchanged fixture hashes, and notification-window creation. The new tasks' post-restart gate passed; visual notification display is not independently confirmed. Local ZIP and GitHub-shaped inert archive fixture integration analyzed one SKILL.md per archive with execution disabled. A real remote repository and full-repository LLM coverage were not established. Both fixture LLM verdicts were PROMPT_INJECTION on the benign study-notes fixture, so transport success is not detection accuracy. Hosted authenticated scans remain pending: an initial HTTP 400 was reported and subsequent authentication was skipped. Independent evaluation data, reviewed local source synchronization, exact portable ZIP clean-client evidence, redistribution rights and team release approval remain open. No binary was published and no production deployment is asserted.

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

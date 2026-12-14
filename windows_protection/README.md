# Phase 21 — Windows Downloads report-only monitoring

Status as of 14 December 2026 (IST): local report-only implementation tested and running. This directory archives the exact generated Phase 21 monitor source from the tested Batch 1 installer; it is not a complete standalone Windows distribution or a copy of the entire local installation.

## Scope

- New or changed `.md`, `.txt` and `.zip` files at the top level of the Windows user's Downloads folder, resolved through the user's shell folder configuration. Local fixed drives only.
- Existing secure reader and local text/ZIP analysis workers; SHA-256 verification; local JSONL metadata reports.
- No automatic quarantine, deletion, installation, or execution of downloaded files. Previous controlled-folder quarantine and recovery implementation was retained unchanged.
- The existing Windows scheduled task and single-instance launcher were reused. The launcher now targets `monitor.phase21_downloads` in the local installation. No new scheduled task was created by this patch.
- Local runtime depends on the pre-existing `monitor.file_monitor`, `monitor.secure_reader_v4`, scanner workers, watchdog and local Python environments. Those local files and their exact current hashes were not collected in this sync.

## Validation evidence

The local Batch 1 terminal output reported successful preflight, the existing task starting the Downloads observer in report-only mode, a new benign Markdown test being analyzed with the correct SHA-256 and unchanged bytes, and the task remaining active. The task status subsequently returned `267009` (running). The reported last boot was 12:11:38 PM and task launch 1:54:16 PM on 14 December 2026; these do not independently establish that the task launched automatically after a reboot. The benign-file result does not establish detection effectiveness across other files or malware families.

## Remaining validation

Independently verify launch after a fresh Windows restart/sign-in without manually starting the task. Verify a fresh observer STARTED event and a new benign file scan afterward. Keep report-only mode for real Downloads; this is not a system-wide antivirus or execution-blocking product. Runtime logs, filenames, quarantine contents, personal paths, secrets and credentials are intentionally excluded from the repository.

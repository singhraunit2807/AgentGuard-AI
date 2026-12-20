# Backend source consolidation — 20 December 2026

The canonical `backend/` folder now includes 35 added source/configuration files copied by blob identifier from the existing `research/demo/` snapshot. This makes the analyzer, API support, classifier, and integrity code visible at their normal repository paths. The FastAPI application entry point and its original layout remain under `research/demo/app.py`. No deployment entry point or environment was changed. The model binary and generated frontend bundles are intentionally not copied.

A further 11 historical Python files were recovered from the user's 8 December terminal transcripts in `research/recovered-local-20261208/`. These are normalized UTF-8/LF text extractions from Get-Content output, not verified current laptop bytes. For duplicate historical paths, the later transcript is retained. These files are archived separately to avoid overwriting current code or mixing incompatible generations. Some imports refer to local modules that have not been recovered. No end-to-end testing, secret-scan certification, redistributable model, or release approval is asserted.

## Recovered source provenance

| Path | Original transcript |
|---|---|
| `backend/lockfile/file_integrity.py` | Pasted text(20261208-195300).txt |
| `backend/lockfile/approval_manager.py` | Pasted text(20261208-195300).txt |
| `backend/lockfile/lockfile_manager.py` | Pasted text(20261208-195300).txt |
| `backend/lockfile/lockfile_validator.py` | Pasted text(20261208-195300).txt |
| `backend/sandbox/sandbox_manager.py` | Pasted text(20261208-195300).txt |
| `backend/sandbox/runtime_policy.py` | Pasted text(20261208-195300).txt |
| `backend/analyzer/package_analyzer.py` | Pasted text(20261208-215212).txt |
| `backend/analyzer/dependency_graph.py` | Pasted text(20261208-194436).txt |
| `backend/analyzer/neo4j_integration.py` | Pasted text(20261208-194436).txt |
| `tests/test_package_analyzer.py` | Pasted text(20261208-194436).txt |
| `backend/api/scan_history.py` | Pasted text(20261208-215212).txt |

## Limits

The 19 December local inventory remains historical evidence, not a current source archive. Exact current local code, missing original modules/tests, and full integrated testing cannot be verified without the laptop source. Execution and live deployment settings were not modified.

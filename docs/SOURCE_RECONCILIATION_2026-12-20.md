# AgentGuard-AI — source reconciliation

Audit date: 20 December 2026 (IST).

## Scope and limitations

All 23 pre-existing branch refs (19 distinct heads) were inspected using recursive Git tree inventories. The local inventory is a 19 December reconciliation report; local file bytes and current Git status are not available. This is a path comparison, not a hash comparison, source security review, release approval or integrated build. No executable code was copied, no existing branch was overwritten, and no deployment was changed.

The previous source export explicitly omitted untracked local files and the model binary pending distribution clearance. Do not upload credentials, private records, logs, model weights or datasets without review. No secret scan or license clearance is claimed.

## Pinned remote snapshots
| Branch | Commit |
|---|---|
| `export/agentguard-source-20261217` | [`1e53dd121ce9`](https://github.com/singhraunit2807/AgentGuard-AI/tree/1e53dd121ce9d4f2f81027e3d0e0df2bd69545a9) |
| `export/team-source-package-20261217` | [`1e53dd121ce9`](https://github.com/singhraunit2807/AgentGuard-AI/tree/1e53dd121ce9d4f2f81027e3d0e0df2bd69545a9) |
| `feature/account-policy-display-review` | [`da924f5ac196`](https://github.com/singhraunit2807/AgentGuard-AI/tree/da924f5ac196c19e9e72b43de16083c12cacf6ed) |
| `feature/browser-extension` | [`03fae8aaa055`](https://github.com/singhraunit2807/AgentGuard-AI/tree/03fae8aaa05508daa85d8ef0efaeb0343af4d51f) |
| `feature/browser-extension-api-review` | [`cffa7ade4c2d`](https://github.com/singhraunit2807/AgentGuard-AI/tree/cffa7ade4c2dce5c2da96f06921e3ef613835d11) |
| `feature/classifier` | [`604e68331d2b`](https://github.com/singhraunit2807/AgentGuard-AI/tree/604e68331d2b2af827c85abca52b933f0bf0853c) |
| `feature/cloud-sandbox-policy-pilot` | [`f63342091fe9`](https://github.com/singhraunit2807/AgentGuard-AI/tree/f63342091fe985a7f4487d3cb36c4bff689561f9) |
| `feature/local-security-history` | [`7bb8281bc913`](https://github.com/singhraunit2807/AgentGuard-AI/tree/7bb8281bc9132eda988ded8e74413791e55702e5) |
| `feature/model-v2-shadow-evaluation` | [`9315302e842b`](https://github.com/singhraunit2807/AgentGuard-AI/tree/9315302e842bebe3009f2353a7fa679dc7907189) |
| `feature/model-v3-local-integration` | [`f823dabd0229`](https://github.com/singhraunit2807/AgentGuard-AI/tree/f823dabd0229e783742e989f139dd58ef744d1d3) |
| `feature/phase22-progress-sync` | [`e1b39ff20ad0`](https://github.com/singhraunit2807/AgentGuard-AI/tree/e1b39ff20ad0305f17fcd16534b76d765f9c4f3a) |
| `feature/sandbox` | [`604e68331d2b`](https://github.com/singhraunit2807/AgentGuard-AI/tree/604e68331d2b2af827c85abca52b933f0bf0853c) |
| `feature/signed-lock-runtime-gates` | [`a85bba169a76`](https://github.com/singhraunit2807/AgentGuard-AI/tree/a85bba169a76987109627f2f9ddf6728a0d7fedf) |
| `feature/software` | [`78c08adb599d`](https://github.com/singhraunit2807/AgentGuard-AI/tree/78c08adb599d66c88f40c02ed71e70c85fa96f86) |
| `feature/static-lockfile` | [`ebf40a880b1f`](https://github.com/singhraunit2807/AgentGuard-AI/tree/ebf40a880b1f6d970d784d7622e86b4a1f0379cd) |
| `fix/execution-review-preference` | [`1c8b7619797c`](https://github.com/singhraunit2807/AgentGuard-AI/tree/1c8b7619797c12f55eb90d30b23590e22c043347) |
| `fix/plain-text-scanner` | [`d2f33b0cd111`](https://github.com/singhraunit2807/AgentGuard-AI/tree/d2f33b0cd111fc3888f5f8a1fa7c7bd8061e0c20) |
| `fix/unified-account-workspace` | [`ea8a60c38d88`](https://github.com/singhraunit2807/AgentGuard-AI/tree/ea8a60c38d88c7643eb42d144bb2b67593abd101) |
| `fix/verified-admin-badge` | [`05f0b17ec50a`](https://github.com/singhraunit2807/AgentGuard-AI/tree/05f0b17ec50ac42b72132be0ef5d18c46a0865a3) |
| `main` | [`604e68331d2b`](https://github.com/singhraunit2807/AgentGuard-AI/tree/604e68331d2b2af827c85abca52b933f0bf0853c) |
| `phase25-windows-test-20261215-011949` | [`4d9e74f986b6`](https://github.com/singhraunit2807/AgentGuard-AI/tree/4d9e74f986b65bdadffdda700da14d0e294992be) |
| `release/mit-license-20261219-182321` | [`ebf40a880b1f`](https://github.com/singhraunit2807/AgentGuard-AI/tree/ebf40a880b1f6d970d784d7622e86b4a1f0379cd) |
| `test/benign-style-persistence` | [`63cafb16cfc3`](https://github.com/singhraunit2807/AgentGuard-AI/tree/63cafb16cfc31cad14511d0f60469cc5317960b0) |

## Local inventory reconciliation

Entries: 99. Exact remote path: 14; alternate-path candidate only: 17; no matching path found: 68. Even exact matches do not establish byte equality.
| Local relative path | Result |
|---|---|
| `backend/analyzer/command_detector.py` | Exact path found; content unverified |
| `backend/analyzer/dependency_analyzer.py` | Exact path found; content unverified |
| `backend/analyzer/manifest_parser.py` | Exact path found; content unverified |
| `backend/analyzer/network_detector.py` | Exact path found; content unverified |
| `backend/analyzer/static_analyzer.py` | Exact path found; content unverified |
| `backend/analyzer/archive_ingestion.py` | Alternate path candidate; content unverified |
| `backend/analyzer/ast_analyzer.py` | Alternate path candidate; content unverified |
| `backend/analyzer/dependency_graph.py` | Alternate path candidate; content unverified |
| `backend/analyzer/folder_ingestion.py` | Alternate path candidate; content unverified |
| `backend/analyzer/manifest_analyzer.py` | Alternate path candidate; content unverified |
| `backend/analyzer/neo4j_integration.py` | No matching path in inspected branch heads |
| `backend/analyzer/obfuscation_detector.py` | Alternate path candidate; content unverified |
| `backend/analyzer/package_ai.py` | Alternate path candidate; content unverified |
| `backend/analyzer/package_analyzer.py` | Alternate path candidate; content unverified |
| `backend/analyzer/package_dependencies.py` | Alternate path candidate; content unverified |
| `backend/analyzer/package_snapshot.py` | Alternate path candidate; content unverified |
| `backend/analyzer/structured_parser.py` | Alternate path candidate; content unverified |
| `backend/api/api_guard.py` | Alternate path candidate; content unverified |
| `backend/api/response_security.py` | Alternate path candidate; content unverified |
| `backend/api/scan_history.py` | No matching path in inspected branch heads |
| `backend/api/skill_scan_api.py` | No matching path in inspected branch heads |
| `backend/classifier/dataset_loader.py` | No matching path in inspected branch heads |
| `backend/classifier/evaluate_skill_model.py` | No matching path in inspected branch heads |
| `backend/classifier/hybrid_policy.py` | Alternate path candidate; content unverified |
| `backend/classifier/risk_scorer.py` | No matching path in inspected branch heads |
| `backend/classifier/skill_classifier.py` | Alternate path candidate; content unverified |
| `backend/classifier/threat_classifier.py` | No matching path in inspected branch heads |
| `backend/classifier/train_baseline.py` | No matching path in inspected branch heads |
| `backend/classifier/train_bilstm.py` | No matching path in inspected branch heads |
| `backend/classifier/train_deberta.py` | No matching path in inspected branch heads |
| `backend/classifier/train_skill_deberta.py` | No matching path in inspected branch heads |
| `backend/classifier/train_skill_model.py` | No matching path in inspected branch heads |
| `backend/classifier/train_skill_optimized.py` | No matching path in inspected branch heads |
| `backend/classifier/train_skill_regularized.py` | No matching path in inspected branch heads |
| `backend/cli.py` | No matching path in inspected branch heads |
| `backend/dashboard.py` | No matching path in inspected branch heads |
| `backend/lockfile/approval_manager.py` | No matching path in inspected branch heads |
| `backend/lockfile/crypto_workflow.py` | No matching path in inspected branch heads |
| `backend/lockfile/file_integrity.py` | Alternate path candidate; content unverified |
| `backend/lockfile/key_manager.py` | No matching path in inspected branch heads |
| `backend/lockfile/key_storage.py` | No matching path in inspected branch heads |
| `backend/lockfile/lockfile_io.py` | No matching path in inspected branch heads |
| `backend/lockfile/lockfile_manager.py` | No matching path in inspected branch heads |
| `backend/lockfile/lockfile_validator.py` | No matching path in inspected branch heads |
| `backend/lockfile/signature_manager.py` | No matching path in inspected branch heads |
| `backend/sandbox/audit_logger.py` | Exact path found; content unverified |
| `backend/sandbox/network_policy.py` | Exact path found; content unverified |
| `backend/sandbox/permission_enforcer.py` | Exact path found; content unverified |
| `backend/sandbox/read_probe_host.py` | No matching path in inspected branch heads |
| `backend/sandbox/runtime_policy.py` | No matching path in inspected branch heads |
| `backend/sandbox/sandbox_integration.py` | No matching path in inspected branch heads |
| `backend/sandbox/sandbox_manager.py` | Exact path found; content unverified |
| `backend/sandbox/seccomp-probe.json` | Exact path found; content unverified |
| `backend/sandbox/signed_read_policy.py` | No matching path in inspected branch heads |
| `backend/sandbox/signed_read_runner.py` | No matching path in inspected branch heads |
| `frontend/index.html` | Alternate path candidate; content unverified |
| `phase24_local_evaluation/` | No matching path in inspected branch heads |
| `tests/neo4j_live_check.py` | No matching path in inspected branch heads |
| `tests/test_api_cli.py` | No matching path in inspected branch heads |
| `tests/test_api_guard.py` | No matching path in inspected branch heads |
| `tests/test_approval_manager.py` | No matching path in inspected branch heads |
| `tests/test_archive_ingestion.py` | No matching path in inspected branch heads |
| `tests/test_ast_analyzer.py` | No matching path in inspected branch heads |
| `tests/test_audit_integrity.py` | No matching path in inspected branch heads |
| `tests/test_audit_logger.py` | Exact path found; content unverified |
| `tests/test_backend_performance.py` | No matching path in inspected branch heads |
| `tests/test_cli_security_workflow.py` | No matching path in inspected branch heads |
| `tests/test_crypto_workflow.py` | No matching path in inspected branch heads |
| `tests/test_dashboard_package_api.py` | No matching path in inspected branch heads |
| `tests/test_dataset_loader.py` | No matching path in inspected branch heads |
| `tests/test_dependency_graph.py` | No matching path in inspected branch heads |
| `tests/test_file_integrity.py` | No matching path in inspected branch heads |
| `tests/test_folder_ingestion.py` | No matching path in inspected branch heads |
| `tests/test_hybrid_policy.py` | No matching path in inspected branch heads |
| `tests/test_key_manager.py` | No matching path in inspected branch heads |
| `tests/test_key_storage.py` | No matching path in inspected branch heads |
| `tests/test_lockfile_io.py` | No matching path in inspected branch heads |
| `tests/test_lockfile_manager.py` | No matching path in inspected branch heads |
| `tests/test_lockfile_validator.py` | No matching path in inspected branch heads |
| `tests/test_network_policy.py` | Exact path found; content unverified |
| `tests/test_obfuscation_detector.py` | No matching path in inspected branch heads |
| `tests/test_package_ai.py` | No matching path in inspected branch heads |
| `tests/test_package_analyzer.py` | No matching path in inspected branch heads |
| `tests/test_package_dependencies.py` | No matching path in inspected branch heads |
| `tests/test_permission_enforcer.py` | Exact path found; content unverified |
| `tests/test_response_security.py` | No matching path in inspected branch heads |
| `tests/test_risk_scorer.py` | No matching path in inspected branch heads |
| `tests/test_runtime_policy.py` | No matching path in inspected branch heads |
| `tests/test_sandbox_end_to_end.py` | No matching path in inspected branch heads |
| `tests/test_sandbox_integration.py` | No matching path in inspected branch heads |
| `tests/test_sandbox_manager.py` | Exact path found; content unverified |
| `tests/test_scan_history.py` | No matching path in inspected branch heads |
| `tests/test_secure_snapshot.py` | No matching path in inspected branch heads |
| `tests/test_signature_manager.py` | No matching path in inspected branch heads |
| `tests/test_signed_read_policy.py` | No matching path in inspected branch heads |
| `tests/test_signed_read_runner.py` | No matching path in inspected branch heads |
| `tests/test_structured_parser.py` | No matching path in inspected branch heads |
| `tests/test_yaml_depth_security.py` | No matching path in inspected branch heads |
| `verify_signed_read.py` | No matching path in inspected branch heads |

## Required completion gates

1. Obtain a current source-only snapshot of the local project and related project folders; exclude secret-bearing settings, personal data, logs, environments and restricted artifacts.

2. Compare file bytes or hashes, review differences and license/secret checks.

3. Stage only reviewed source in an isolated integration branch and test it before merging.

4. Verify the resulting commit and retain rollback references. Until then, full upload and integration are not complete.
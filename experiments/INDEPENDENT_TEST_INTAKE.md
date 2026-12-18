# V3 independent evaluation intake — 18 December 2026

Status: BLOCKED on independent, rights-cleared test data. This is an intake contract, not an evaluation result or release approval.

## Dataset acceptance
- Provide a frozen, labeled static-text dataset with at least 50 benign and 50 malicious **eligible** records after screening. Prefer substantially larger and diverse independent source groups. No executable attachments, credentials, personal information or live targets are needed.
- A qualified reviewer must confirm text-level labels, provenance, permission for the intended evaluation and absence of training/tuning/test-source overlap. Package-only labels without corresponding text evidence are not acceptable.
- Use a private approved data location. Do not publish raw attack examples or sensitive source material in the repository. Keep only aggregate findings and permitted metadata in reports.
- Each record should have an opaque case ID, label, text hash, source-family ID, source revision, review evidence reference and rights status. Keep reviewed text separately under authorized access.
- Screen exact and approximate overlaps, conflicting labels, duplicates, missing/oversized text, and source families against all earlier benchmark material. Reject insufficient class support.

## Frozen comparison
Use the V3 recipe and exact frozen threshold from the verified training run 50113472604; require reproduction of validation counts before evaluation. Compare baseline and V3 on identical newly eligible records. No tuning, selection, data relabeling or threshold adjustment using this test. Report aggregate confusion counts, all four metrics, false-positive rate, class support, uncertainty and exclusions.

Minimum absolute targets: accuracy 79.13%, precision 89.46%, recall 76.39%, F1 82.34%. Require at least +10 percentage points for all four metrics versus baseline on the identical fresh rows and no increase in false-positive rate. Confirm regressions, rights and team release authorization separately. No automatic deployment.

## Prior candidate dispositions
- ATR: 498/498 excluded for overlap, CI 50117514779.
- SkillsBench-1650: 1,410 benign and 40 synthetic malicious text rows retained; minimum not met, source independence and text-label validity unresolved, CI 50118391211.
- SkillScreen-Data: inherits MaliciousSkillBench labels/text; not a fresh independent corpus.
- SkillTrustBench v1.1: retains prior case IDs from a registered contributing source; not established as independent.
- Skills Zoo: dataset access requires registration, contents, evaluation rights and source independence have not been verified.

## Release
Current public beta stays on its existing classifier with execution disabled. No model artifact has been authorized for publication. An intake checklist or successful CI diagnostic is not proof of independent performance.

## Private evaluator implementation
Use `python -m experiments.model_v3_independent_intake --data <reviewed-private-jsonl> --review <review-manifest-json>` from repository root with the pinned benchmark-input tables. The JSONL records require case_id, label (0/1), text, text_sha256, source_family, source_revision, review_reference, rights_status ("approved_for_evaluation"). The separate review JSON requires dataset_sha256, rights_reviewed, source_independence_reviewed, text_labels_reviewed, review_reference and approved_source_families. Do not commit actual evaluation data or unverified attestations. Metadata checks and text overlap screening do not independently establish source-family independence or legal rights. Compare both models only after minimum support is met. Output is aggregate metrics and a numerical gate, never deployment authorization. Fixture tests are not performance evidence.

## Cross-surface rollout gates
- Website/API: existing create_app accepts a classifier; the deployed default remains baseline. Replace only with a qualified, pinned artifact after regression and latency review; verify model identity in real responses and retain prior deployment for rollback.
- Desktop: the current engine explicitly selects baseline and packages skill_baseline.joblib and skill_metrics.json. Rebuild with approved V3 model and metadata, independently verify artifact integrity and Windows clean-client behavior, and obtain redistribution clearance before release.
- Browser extension: local heuristic review is not an ML model. Remote staging scanner explicitly uses baseline; switch only its authorized backend after qualification, retain the OAuth/quotas, report the true model ID and verify a real authenticated scan. No extension-side arbitrary execution.
- No release gate is relaxed. V3 local integration CI 50359786152 reproduced all validation confusion counts and passed four integration fixtures. Independent testing is not completed.

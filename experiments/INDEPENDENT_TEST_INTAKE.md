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

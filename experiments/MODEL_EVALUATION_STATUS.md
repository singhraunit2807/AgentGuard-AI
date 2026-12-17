# AgentGuard-AI model evaluation — 17 December 2026
## Paired V2 results (private CI 50104698973)
The original baseline and V2 candidate were scored on the same 1,384 rows.
| Metric | Baseline | V2 |
|---|---:|---:|
| Accuracy | 69.00% | 71.10% |
| Precision | 79.12% | 68.43% |
| Recall | 66.39% | 97.14% |
| F1 | 72.20% | 80.30% |
| False-positive rate | 26.97% | 68.99% |
V2 is not suitable for production replacement: recall increased but precision and false-positive rate deteriorated. Training/validation/test counts (7503/831/1384) differ from historical baseline metadata; same-row comparison is valid for this experiment only.
## V2.1
Precision-first selection chooses on validation only, with a recall constraint and optional baseline/candidate ensemble. Its reused test split is diagnostic, not fresh independent evaluation. See Actions run 50106281765.
## Release gate
Do not deploy candidate weights or change scanner decisions until fresh source-disjoint held-out evaluation, regression/latency tests, provenance and rights review, and team authorization. A successful CI job is not proof of targets or protection. Production baseline and execution-disabled policy remain unchanged.

## V2.1 result — CI 50106281765 (success)
Paired diagnostic test (1,384 previously evaluated rows): accuracy 74.13%, precision 75.13%, recall 85.70%, F1 80.07%, false-positive rate 43.67%. Validation: accuracy 90.13%, precision 98.66%, recall 88.82%, F1 93.48%, false-positive rate 4.73%. The selected ensemble used a 50% baseline probability contribution. None of the five diagnostic test targets were met. V2.1 is not approved for deployment: despite improvements in accuracy and precision compared with V2 and reduced false positives, its false-positive rate and precision remain worse than the baseline. Reused test data and historical split-count discrepancies require a fresh independent evaluation; do not tune to these diagnostic rows.
The website received a status-only section, verified production deployment dpl_CePzBERUL5EJepR8QQETxbxLtcyw. Only homepage source changed (66 other source files preserved); public health and authentication route checks passed. No production model replacement.

## V3 — user-approved simultaneous minimum improvement gate
| Metric | Original recorded baseline | Minimum target |
|---|---:|---:|
| Accuracy | 69.13% | 79.13% |
| Precision | 79.46% | 89.46% |
| Recall | 66.39% | 76.39% |
| F1 | 72.34% | 82.34% |
All four absolute targets must hold for the same candidate on the same fresh independent test. They are minimum targets, not reported measurements. On that fresh test, also compare the retained baseline and candidate on identical rows, require at least 10 percentage-point improvement for each metric, and reject increased false-positive rate. Use unrounded metric values for decisions. V3 training uses out-of-fold benign-example reweighting and validation-only selection; the previously inspected diagnostic test is not scored. Training CI 50113472604 does not establish independent test performance. A new labeled and source-disjoint evaluation set with documented provenance and rights is still required. Keep the existing production classifier, scanner policies and execution-disabled behavior unchanged unless the independent evaluation, regressions and release gates all pass.

## V3 external evaluation retry
Initial external evaluation CI 50114915817 stopped at the original-validation reproduction check. The primary and source-disjoint parquet SHA-256 hashes and installed dependency versions matched the preceding V3 training run. The external script had rounded the frozen threshold 0.3999999999999999 to 0.40; this difference is corrected but its causal role is not established. Retry CI 50116227253 verifies all three input SHA-256 hashes and logs expected and actual aggregate validation counts. The frozen operating point is retained without tuning on external samples. If validation targets fail, external scoring stops. If validation targets pass but exact reproduction fails, any external metrics are explicitly attributed to a separately retrained candidate, not the earlier model. Release authorization remains false regardless of numerical results, pending source independence, rights and regression checks. Production remains unchanged.

## External evaluation blocker confirmed
Retry CI 50116227253 reproduced the V3 validation confusion counts exactly (143 TN, 26 FP, 27 FN, 635 TP). The external sample overlap screen then left fewer than two classes. ATR is also a documented constituent source (SRC011) of the pinned MaliciousSkillBench corpus, so it cannot certify independent generalization. The evaluator now checks source provenance and eligible class counts before training, records a diagnostic-only BLOCKED status and does not score an ineligible corpus. This is not a passing external test. Fresh independently sourced and labeled data with documented provenance, rights and sufficient benign and malicious samples remain required. Production replacement is not authorized.

## Submission stability checkpoint — 17 December 2026
V3 validation CI 50113472604: accuracy 93.62%, precision 96.07%, recall 95.92%, F1 95.99%, false-positive rate 15.38% (831 validation rows; not independent test metrics). Exact confusion counts were reproduced in CI 50116227253. ATR screening CI 50117514779 rejected all 498 external rows (493 exact, 5 approximate overlap). SkillsBench-1650 screening CI 50118391211 retained 1,410 benign and 40 synthetic malicious text rows; excluded 200 rows (64 approximate overlaps, 128 conflicting text labels, 1 duplicate, 6 exact overlaps, 1 oversized). The predefined minimum of 50 per class was not met; no candidate was scored. Package-level labels are not necessarily text-visible labels. Source-family independence and rights remain unverified. Do not reduce the minimum, relabel cases to obtain a passing result, or use the earlier diagnostic split for release certification.
Live production deployment dpl_GdVNBPNWhMM6yew4dTjJnPQHwFq3 READY; homepage, health, authentication, client script and sitemap returned 200; unauthenticated account and admin status returned 401; health reported public scanning enabled and execution disabled. Compared against dpl_DknZ9sWvzMCRXJ3SjfAN1c7GJMaB: all 67 source paths preserved; only frontend/index.html changed in previous status-only updates. Error/fatal runtime log query for last 30 minutes found no entries (not an exhaustive error guarantee). No deployment, database write, model replacement or execution-policy change made during this checkpoint.
Additional CI evidence verified: signed approval/isolation 50090200814; account UI 50090300989; desktop history 50067813884; independent Windows source rebuild 49377537012, all succeeded. This does not establish native third-party host enforcement, OS-wide monitoring, clean-client validation of the original ZIP, or public binary redistribution rights. Preserve these as explicit limitations for submission. Required next inputs: genuinely independently sourced and rights-cleared labeled static texts with adequate class support; independent team review of release candidates; separate clean-client and authorized host tests. No release gate is relaxed.

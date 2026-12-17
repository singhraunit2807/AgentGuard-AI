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

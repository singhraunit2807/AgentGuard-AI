# Local implementation checkpoint — 2026-12-09

This document records development results reported from the local Windows/WSL workspace. It is not a CI report or certification of the remote branch. The source tree on GitHub is not yet synchronized with all of the local implementation.

## Verified local results

- Full pytest run after the scan-history changes: **261 passed, 1 skipped, 1 warning in 10.43 seconds**. The warning was a Starlette/AnyIO deprecation warning. A subsequent CLI integration change has not been independently confirmed by a new full test log.
- Local FastAPI dashboard: authenticated scan and history retrieval succeeded on loopback. A benign summarization example returned static risk 0, classifier score 31.9/100, flagged false, final verdict REVIEW and execution disabled. A scan history entry was persisted.
- Neo4j: live connectivity, graph persistence (3 nodes, 2 relationships), and transitive dependency query passed. WSL was kept active using a temporary keep-alive process. Integration into every package scan has not been verified.

## Skill classifier evaluation

Dataset: ProtectSkills/MaliciousSkillBench; revision `d4b42ce5766a6e0359c987cf59c1007cb3795a90`. Source-disjoint held-out evaluation, 1,380 records.

| Model | Accuracy | F1 | False positive rate |
| --- | ---: | ---: | ---: |
| Word TF-IDF baseline | 69.13% | 72.34% | 26.62% |
| Word + character TF-IDF | 73.77% | 77.65% | 28.10% |

The optimized model does not meet the intended F1 >= 90% and false positive rate <= 5% targets. The skill-specific frozen DeBERTa BCE/focal-loss experiment was deferred after a dtype mismatch. No successful final evaluation of that experiment is claimed.

## Release boundaries

- Local implementation includes static analysis, integrity/signature workflows, sandbox preflight, classifier training, API and dashboard, and scan history. Not all source files are present on this branch yet.
- Arbitrary skill execution remains disabled. File/network permission enforcement and full runtime isolation are not certified.
- The public prototype is not evidence of a deployed trained model.
- Audit history is not tamper-proof. Further API hardening, independent model evaluation and end-to-end security verification remain required.
- The remaining source must be synchronized from the actual local workspace and reviewed before merging. Do not commit tokens, credentials, private keys, model artifacts, raw datasets, runtime databases or logs.

This checkpoint deliberately distinguishes local observations from what is reproducible from the current repository.

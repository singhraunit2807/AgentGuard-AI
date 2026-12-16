# Local implementation and deployment validation — 2026-12-09

These are development observations from the Windows/WSL workspace and cloud release checks, not CI results or a certification of the remote branch. The complete current implementation has not yet been synchronized to GitHub.

## Local validation

| Check | Result |
| --- | --- |
| Final full pytest run | 337 passed, 1 skipped (Windows symlink creation unavailable), 0 failures, 12.80 s |
| Dependency consistency | pip check reported no broken requirements |
| Dependency vulnerability audit | No known vulnerabilities reported by the final audit; coverage is not a guarantee |
| Bandit static security scan | 0 high, 3 medium, 10 low findings; outstanding findings require disposition |
| Authenticated local API | Health 200, absent/invalid token and unauthorized history 401 |
| Benign text example | Static 0, AI 31.9, REVIEW, no execution |
| Synthetic malicious text example | Static 100, AI 64.28, 5 findings, REJECT, no execution |
| Package analysis fixture | 4 files, SHA-256 hashes matched, dependency graph 3 nodes / 2 edges, transitive reachability verified |
| Local Neo4j | Connectivity, graph persistence and transitive dependency query passed |
| Signed gVisor read probe | READ_VERIFIED, execution authorization false, audit recorded |

The restricted probe uses an approved file and fixed read command. It is not arbitrary skill execution or complete runtime enforcement. Local audit history uses integrity checks, not an independently anchored tamper-proof log.

### Small-input performance

100 warm repetitions of a short benign text: static mean 1.078 ms, p95 1.980 ms; AI mean 1.038 ms, p95 1.765 ms. Model initialization and first prediction: 5.877 s. These are local measurements, not production load or maximum-package benchmarks.

## Skill classifier evaluation

ProtectSkills/MaliciousSkillBench, revision `d4b42ce5766a6e0359c987cf59c1007cb3795a90`, source-disjoint held-out test set of 1,380 records (541 benign, 839 malicious).

| Model | Accuracy | F1 | False-positive rate |
| --- | ---: | ---: | ---: |
| Word TF-IDF baseline | 69.13% | 72.34% | 26.62% |
| Optimized word + character model | 73.77% | 77.65% | 28.10% |
| Experimental regularized model | 71.52% | 74.63% | 24.40% |

None meets both F1 >= 90% and false-positive rate <= 5% targets. The baseline remains the default model. The skill-specific frozen DeBERTa experiment did not produce a final validated model. An external ATR benchmark overlapped heavily with the training/evaluation corpus (493 of 498 records); the five non-overlapping examples were benign, so no independent malicious-class generalization result is claimed.

### Separate prompt-injection evaluation

Deepset prompt-injection dataset, 116 held-out examples. TF-IDF logistic regression accuracy 86.21%, F1 84.91%; BiLSTM attention accuracy 82.76%, F1 80.39%; frozen DeBERTa encoder + logistic regression accuracy 98.28%, F1 98.31%. These results apply to the prompt-injection dataset, not the skill benchmark or overall platform accuracy.

## Public Beta validation

- Isolated local workspace and separate Vercel project. Original release was not replaced.
- Local tests: default-disabled switch, token-free text scan, ZIP scan, origin check and history isolation passed. Example baseline AI score 29.06, REVIEW, execution disabled.
- Both original and Beta health endpoints returned HTTP 200. Beta health reported public_scans_enabled=false, audit_persistence=false and execution_enabled=false.
- Configured Beta firewall: five API requests per client IP per 60-second fixed window. Observed seven history requests: 404, 404, 404, 404, 404, 403, 403.
- Public scan activation remains pending. Live token-free text/ZIP scans after activation and total-quota safeguards have not yet been verified.

## Release limitations

- Cloud deployment does not expose local signing keys, database history or gVisor execution.
- Per-IP firewall blocking is not a global usage cap. Shared hosting quota can affect other projects.
- No production security certification, complete requirements coverage, independently verified hybrid accuracy, or full runtime enforcement is claimed.
- Keep raw datasets, model binaries, credentials, private keys, environment files and runtime artifacts out of Git. Sync and review actual source before merging. Results above cannot yet be reproduced from a fresh clone alone.

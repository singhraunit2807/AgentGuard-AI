# AgentGuard-AI local LLM research — Phase 24

- Base: Qwen2.5-0.5B-Instruct; custom CPU LoRA adapter (128 examples), not a model trained from scratch.
- On the reused 116-example prompt-injection test split: accuracy 90.52%, precision 91.53%, recall 90.00%, F1 90.76%; +40.52 percentage points versus the base model. Six false negatives remain on that split.
- Local hybrid regression and challenge checks: 24/24 after rule changes, zero missed threats in those cases. These are small, curated tests, including cases used to tune the rules; not independent certification.
- A separate local FastAPI text-classification prototype passed its API regression tests. It does not authorize execution. Bind to 127.0.0.1 only. Its fixed request header is not user authentication.
- External AI inference services are not required by this local implementation. Physical network-disconnection testing is not yet verified. The separate local text workbench now integrates the static analyzer, baseline classifier and local LLM; it does not integrate the LLM into hosted ZIP/GitHub scans.
- Public beta: https://agentguard-ai-public-beta.vercel.app/ — hosted scanner remains separate; no claim of hosted custom LLM inference.
- Dataset source: https://huggingface.co/datasets/deepset/prompt-injections ; review the applicable dataset/model licenses before redistribution. Raw datasets, model weights/adapters, virtual environments and credentials are excluded from this update.

## Phase 24 — combined integration (14 December 2026)

The exact generated local integration script is archived as `phase24_integrated.py`. Local terminal evidence reports that the candidate artifact hash, existing model paths and benchmark were verified; the combined endpoint smoke test passed and the script was installed. The workbench requires the existing Windows project folders, Python environments, local model files and the candidate artifact. This is not a standalone distribution. Run the installed script explicitly with `--serve` in the existing LLM Python environment; the listener binds only to `127.0.0.1:8765`, with UI `/phase24` and POST `/api/v1/local/combined-scan`. The fixed header is a local request guard, not authentication. No untrusted input executes.

### ML benchmark (reused test set)

MaliciousSkillBench, source-disjoint split, revision `d4b42ce5766a6e0359c987cf59c1007cb3795a90`; train 7,038, validation 769, test 1,380. Candidate selection used validation macro F1 and recall/false-positive constraints. Test data was reused, not a new independent benchmark.

| Metric | Baseline | Candidate |
| --- | ---: | ---: |
| Test accuracy | 69.13% | 74.78% |
| Precision | 79.46% | 77.13% |
| Recall | 66.39% | 83.19% |
| F1 | 72.34% | 80.05% |
| False positives | 144 | 207 |
| False negatives | 282 | 141 |

Candidate release eligibility: false. Candidate is shadow-only; the hosted baseline and conservative manual-review policy remain unchanged. Candidate model SHA-256: `d52f27ade6456c8fe88740ad951ddeba0bf0c5606dc7a9bc7dc55199eca52ed9`.

### Curated local regression

| Detector | Missed threats (8 threats) | Benign flagged (8 benign) |
| --- | ---: | ---: |
| Baseline ML | 7 | 0 |
| Candidate shadow | 3 | 0 |
| Local LLM hybrid | 0 | 0 |
| Conservative union of baseline ML and local LLM flags | 0 | 0 |

The 16-case result is regression evidence on existing curated fixtures, not a general 100% accuracy claim. The combined endpoint separately passed a benign smoke request and preserved execution-disabled/manual-review policy and static rejection. Candidate does not authorize or affect the final policy verdict. No external AI provider is configured. The public beta model is unchanged. No candidate weights, private runtime logs, raw training data or credentials are included. Further independent testing is needed before deployment or broad security claims.

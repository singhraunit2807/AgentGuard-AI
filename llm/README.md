# AgentGuard-AI local LLM research — Phase 24

- Base: Qwen2.5-0.5B-Instruct; custom CPU LoRA adapter (128 examples), not a model trained from scratch.
- On the reused 116-example prompt-injection test split: accuracy 90.52%, precision 91.53%, recall 90.00%, F1 90.76%; +40.52 percentage points versus the base model. Six false negatives remain on that split.
- Local hybrid regression and challenge checks: 24/24 after rule changes, zero missed threats in those cases. These are small, curated tests, including cases used to tune the rules; not independent certification.
- A separate local FastAPI text-classification prototype passed its API regression tests. It does not authorize execution. Bind to 127.0.0.1 only. Its fixed request header is not user authentication.
- External AI inference services are not required by this local implementation. Physical network-disconnection and main-application UI integration are not yet verified.
- Public beta: https://agentguard-ai-public-beta.vercel.app/ — hosted scanner remains separate; no claim of hosted custom LLM inference.
- Dataset source: https://huggingface.co/datasets/deepset/prompt-injections ; review the applicable dataset/model licenses before redistribution. Raw datasets, model weights/adapters, virtual environments and credentials are excluded from this update.

# AgentGuard-AI — presentation source index

Checkpoint: 20 December 2026. This is a navigation and verification index, not a merged or newly released build.

[Live public research prototype](https://agentguard-ai-public-beta.vercel.app/) · [API documentation](https://agentguard-ai-public-beta.vercel.app/docs)

## Source snapshots (existing GitHub commits)

| Component | Pinned source |
|---|---|
| Core software | [Source](https://github.com/singhraunit2807/AgentGuard-AI/tree/78c08adb599d66c88f40c02ed71e70c85fa96f86) |
| Static analysis and lockfile prototype | [Source](https://github.com/singhraunit2807/AgentGuard-AI/tree/ebf40a880b1f6d970d784d7622e86b4a1f0379cd) |
| Public beta, account controls and scanner | [Source](https://github.com/singhraunit2807/AgentGuard-AI/tree/05f0b17ec50ac42b72132be0ef5d18c46a0865a3) |
| Browser extension research | [Source](https://github.com/singhraunit2807/AgentGuard-AI/tree/cffa7ade4c2dce5c2da96f06921e3ef613835d11) |
| Local model V3 research | [Source](https://github.com/singhraunit2807/AgentGuard-AI/tree/f823dabd0229e783742e989f139dd58ef744d1d3) |
| Desktop and source export | [Source](https://github.com/singhraunit2807/AgentGuard-AI/tree/1e53dd121ce9d4f2f81027e3d0e0df2bd69545a9) |

See the [99-entry reconciliation report](https://github.com/singhraunit2807/AgentGuard-AI/blob/925b5e2d251d0082f2f702cca47e8ca0a65d5064/docs/SOURCE_RECONCILIATION_2026-12-20.md). Exact paths found: 14; alternate path candidates: 17; unmatched: 68. The report does not establish local byte equality.

## Backend optimization recovery

The deployment inventories on 20 December each returned 68 entries without truncation. Only the demo/app.py source identifier differed between the inspected production and preview deployments. The preview file is located, but the source download returned truncated data; its exact contents cannot be certified or safely reconstructed. The old local test_backend_performance.py source was not recovered.

## New standalone performance reporting code

- [Latency reporting utility](../backend/reports/latency_summary.py)
- [New offline unit tests](../tests/test_presentation_latency_summary.py)

Run from repository root with Python 3: `python -m unittest discover -s tests -p test_presentation_latency_summary.py -v`.

Independent execution of these new files in an isolated environment returned 14/14 passing tests. This is not the historical backend performance suite and does not test or accelerate the deployed backend.

## Observations and scope

Two user-supplied production browser measurements were previously read as 851 ms and 1290 ms; arithmetic mean 1070.5 ms. These two observations are not a representative benchmark. Production and preview runtime dependency setup observations were 2.00 s and 0.93 s, in different regions; this cannot establish a causal optimization or end-to-end scan improvement. Preview scanning was disabled during the health check. Production scanning was enabled. Execution was disabled in both health responses.

No source-code merge, model release, application configuration change, or live deployment is asserted by this checkpoint. Untracked local source, historical test files, final integration, and redistribution clearance still require review.

## Backend optimization reconstruction — 20 December 2026

The original deployed file could not be recovered in full. A separate [backend reconstruction](https://github.com/singhraunit2807/AgentGuard-AI/tree/423dfe7bb49b9c998464595f9cefd6a2e1682c16) implements deferred classifier loading while retaining its baseline scan routes. Seven isolated class-level tests passed using the retrieved class and a byte-matched test file. The standalone [lazy classifier](../backend/classifier/lazy_classifier.py) on main uses an explicit factory and has eight offline unit tests passing against inert fixtures. It is not yet wired into the main scaffold's application. These tests do not establish live scan latency improvement or full application security. Production deployment was not changed. Original local files and full integration remain unverified.

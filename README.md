# AgentGuard-AI

A Zero-Trust Framework for Securing Third-Party Skills in Agentic AI Ecosystems. B.Tech CSE research project.

[Live public beta](https://agentguard-ai-public-beta.vercel.app/) · [Presentation source index](docs/PRESENTATION_SOURCE_INDEX.md) · [Research source inventory](research/SOURCE_INVENTORY.md)

## Project source on main

The default branch contains actual source snapshots, tests and historical evaluation results, not just scaffolding. The `research/` directory preserves existing branch code as an isolated source collection. It is not a single integrated production build.

| Area | Source |
|---|---|
| FastAPI web scanner and analysis | [research/demo](research/demo) |
| Static analyzers and classifier | [research/demo/backend](research/demo/backend) |
| Optimization candidate | [research/demo/app.py](research/demo/app.py) |
| Standalone optimization | [backend/classifier](backend/classifier) |
| Browser extension | [research/browser_extension](research/browser_extension) |
| Local LLM training and evaluation | [research/llm](research/llm) |
| Model research | [research/experiments](research/experiments) |
| Windows protection research | [research/windows_protection](research/windows_protection) |
| Sandbox and earlier implementations | [research/backend](research/backend), [research/legacy](research/legacy) |
| Versioned database schema | [research/supabase](research/supabase) |
| Standalone unit tests | [tests](tests) |

**Backend source:** [canonical backend](backend), [recovered historical backend sources](research/recovered-local-20261208), and [backend consolidation notes](research/BACKEND_CONSOLIDATION.md). The recovered snapshots are not a verified unified runtime.

## Architecture

Skill ingestion → static analysis → AI-assisted classification → conservative policy review → explicit approval and signed permission design → restricted runtime research → reporting.

## Results and limitations

- [Historical local model comparison](research/llm/evaluation/model_comparison_v2.json): 116 test samples, reported fine-tuned accuracy 90.52%, F1 90.76%; 6 false negatives.
- [Hosted baseline metrics](research/demo/backend/classifier/model/skill_metrics.json): reported test accuracy 69.13% on 1,380 samples.
- [Curated combined regression report](research/llm/evaluation/phase24_combined_report.json): 16 cases; not an independent benchmark.
- [Fresh scoped policy check](research/POLICY_SMOKE_RESULT.md): six offline checks passed on the hash-matched hybrid policy source.

The recorded evaluation results are historical artifacts, not newly reproduced model runs. The original optimized deployment and laptop-only source remain unrecovered; the optimization candidate is a reconstruction. No full integration or release approval is claimed. Model binaries, datasets, live credentials, private logs, deployment automation and generated bundles are intentionally excluded from this source collection. Scanning does not authorize execution.

## Project team

| Name | Role |
|---|---|
| Arpit Raj Gupta | Team Leader |
| Bittu Kumar | Co-Leader |
| Deepak Noniya | Team Member |
| Raunit Singh | Team Member |

## Development safety

The original browser demo entry points remain unchanged. Keep local environments and credentials outside version control. Treat research snapshots as separate components; review dependencies and licenses before build or distribution. See [team workflow](docs/TEAM_WORKFLOW.md).

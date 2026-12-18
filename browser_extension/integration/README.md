# Step 5 — isolated extension API review candidate

This directory is **not** installed by the v0.2.0 browser package or mounted by the hosted scanner. It is a standalone, default-disabled API factory for review. It retains the existing exact-origin admission guard, authenticated account verification, shared global budget, per-account quotas and scan-history wrapper. Only bounded text scanning is exposed; no package downloads, execution, arbitrary URLs, or token storage. The existing website origin policy is unchanged.

The offline contract tests substitute fake identity, quota and classifier services. Static analysis and admission middleware are actual repository code. Results do not prove live authentication, deployment, or production model accuracy.

Before connecting the installed extension, review the service and approve a stable extension identity, a registered public OAuth client and authorization-code flow with PKCE through the official identity provider, scoped short-lived tokens, explicitly approved HTTPS service origin, and a no-secret extension client. Verify real sign-in, consent, revocation, token audience/scope, quota sharing, browser CORS, latency and production isolation in a dedicated preview. Never copy a token from website storage or relax website-origin protections. No OAuth provider configuration, live credentials, production deployment, or changes to the downloadable local pilot are part of this branch.

CI command (from repository root): PYTHONPATH=demo:. python -m unittest browser_extension.integration.test_api_candidate -v

# Public Beta release readiness — 10 December 2026

## Verified production state

- Public Beta dashboard and API health are online; public scans disabled.
- Phase 18 local Windows prototype information is displayed, without exposing local monitoring or execution.
- Production firewall rate limit is active: 5 requests per IP per 60 seconds on /api/v1/.
- Explicit production configuration created: AGENTGUARD_PUBLIC_BETA_ENABLED=false and AGENTGUARD_BETA_ORIGIN=https://agentguard-ai-public-beta.vercel.app. These settings apply to a subsequent deployment; the current deployment already defaults to disabled.
- Stable authenticated console remains on its existing production deployment.

## Activation gate

The existing WAF rule limits individual clients, not aggregate workload. A shared serverless quota can still be exhausted by many clients. An atomic, durable global scan budget, isolated hosting quota or explicitly approved controlled tester access is required before unrestricted activation. No installed marketplace integration for a quota store was found during the readiness review. Do not use an in-memory counter as a global limit. No paid service has been provisioned.

## Launch checklist

1. Verify actual account usage and hosting plan; choose an isolated quota or atomic fail-closed counter with a conservative budget and expiry.
2. Test token-free text and ZIP scans in a protected release candidate; check malformed input, request bounds, origin policy, rate limit, exhausted budget and store outage.
3. Verify no execution, persistent report history or private data exposure. Confirm the stable console remains unaffected.
4. Enable the production flag only after the gate passes and deploy the reviewed source.
5. Verify public endpoints and monitor usage. Emergency stop: set the flag false and redeploy, or roll back to the known disabled deployment.

The public homepage remains available. Unrestricted scanning is not activated and no claim of a full live scan test is made.

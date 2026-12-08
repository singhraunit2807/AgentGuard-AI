# Deployment guide — current release boundaries

## Active environments

| Environment | Purpose | Access |
| --- | --- | --- |
| Local Windows/WSL workstation | Full development, validation, local audit, signing and restricted gVisor probe | Loopback / authorized operators |
| [Stable cloud console](https://agentguard-ai-security.vercel.app/) | Stateless text and package security analysis | Authenticated scans |
| [Public Beta](https://agentguard-ai-public-beta.vercel.app/) | Separate token-free scanner interface | Deployed; public scans disabled pending activation |

The stable and Beta Vercel projects are independent deployments. Do not modify the stable project while working on Beta. Hosting quotas may still be shared.

## Cloud security boundary

- No skill execution, key custody, local database history or Docker socket exposed.
- Text input limit 64 KiB; ZIP upload limit 2 MiB, subject to bounded archive ingestion.
- Beta firewall applies five API requests per IP per minute. Live blocking returned HTTP 403.
- Public scan switch is disabled by default. Enable only on the isolated Beta project after quota safeguards and approved release testing.
- The browser origin check is not user authentication or a complete abuse defense.
- Do not upload sensitive or proprietary material without authorization. Cloud reports are downloadable; persistent audit history is not configured.
- Model scores and findings do not certify a package as safe.

## Release checklist

1. Confirm the intended project and independent deployment target.
2. Verify source backups, dependency manifest and exclusion of environment secrets, signing keys, databases and private logs.
3. Run local tests and verify fail-closed behavior, input limits and disabled execution.
4. Deploy a protected candidate; verify health, authorization boundaries, invalid inputs and firewall behavior.
5. Verify shared hosting quota protection. Keep public scans paused until approved activation.
6. Test the final release and preserve the previous stable deployment for rollback.

## API references

- Stable health: https://agentguard-ai-security.vercel.app/health
- Stable docs: https://agentguard-ai-security.vercel.app/docs
- Beta health: https://agentguard-ai-public-beta.vercel.app/health
- Beta docs: https://agentguard-ai-public-beta.vercel.app/docs

## Repository reproduction status

The checked-in `demo/` is the earlier static browser preview; it is not the newer deployed FastAPI cloud adapter. The full validated local workspace and isolated Beta source must be synchronized and reviewed before this branch can be used to reproduce the current releases. Do not deploy this incomplete branch over either working release.

The historical static preview can be inspected on loopback using:

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo
```

This preview is not evidence of live ML classification or runtime isolation. For current observed validation, see [LOCAL_VALIDATION.md](LOCAL_VALIDATION.md). Follow [TEAM_WORKFLOW.md](TEAM_WORKFLOW.md) for reviewed changes.

Keep credentials, private keys, model binaries, restricted datasets and local runtime artifacts outside Git. Never expose local execution or administrative services to the internet.

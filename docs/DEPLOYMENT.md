# Deployment guide

## Architecture boundary

- Vercel: deploy only `demo/` as a static site (Other framework, no install/build command, output directory default).
- Local workstation/authorized Linux VM: FastAPI, React, classifier, dependency graph, signing, SQLite, Docker/gVisor and enforcement. Do not expose execution, keys or logs to the internet.
- Browser demo is a separate heuristic preview, not evidence that the Python pipeline or sandbox works. It never executes supplied text. Signature keys are temporary browser-session keys.

## Run the browser demo locally

From repository root:

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo
````

Open http://127.0.0.1:8000. HTTPS or localhost is required for Web Crypto.

## Local development setup (Ubuntu)

Clone the private repository after receiving access. Install Git, Python 3.11+, Node.js LTS, and Docker/gVisor following the official documentation. Create a Python virtual environment. Install each module's reviewed dependencies when its owner commits the actual dependency manifest. The backend and frontend are scaffolds for now; there is not yet a runnable integrated service in this repository.

```sh
git clone https://github.com/singhraunit2807/AgentGuard-AI.git
cd AgentGuard-AI
python3 -m venv .venv
source .venv/bin/activate
```

Use only authorized isolated testing systems and fake credentials. The local API must bind to loopback, require authorization for sensitive actions, and fail closed if policy or signature verification fails. Never deploy the Docker socket, private keys or local execution APIs to Vercel.

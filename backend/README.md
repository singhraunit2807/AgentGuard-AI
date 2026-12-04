# Local backend foundation

Run from the repository root. Python 3.11+ is required. The API accepts bounded JSON text input, checks a locally configured bearer token, computes SHA-256 and returns review-only results. It does not parse package files, classify, approve or execute skills. Do not expose this service to the internet.

Linux:
```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements-dev.txt
python -m pytest -q tests/test_foundation.py
export AGENTGUARD_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Windows PowerShell (development only; sandbox requires Linux):
```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend/requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q tests/test_foundation.py
$env:AGENTGUARD_API_TOKEN = (.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))")
.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/health. Never share or commit the generated token. Keep execution disabled until full policy and sandbox enforcement is implemented and tested.

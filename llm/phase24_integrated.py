"""Local-only additive AgentGuard text workbench; never execute scanned input."""
import ast
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys

HOME = Path.home()
ROOT = HOME / 'AgentGuard-AI'
PROD = HOME / 'AgentGuard-AI-Production'
LLM = PROD / 'llm'
OUT = ROOT / 'phase24_local_evaluation'
MLPY = ROOT / '.venv' / 'Scripts' / 'python.exe'
LLMPY = LLM / '.venv' / 'Scripts' / 'python.exe'
MODELS = PROD / 'demo' / 'backend' / 'classifier' / 'model'
CANDIDATE = OUT / 'skill_phase24_candidate.joblib'
METRICS = OUT / 'phase24_metrics.json'
EXPECTED_HASH = 'd52f27ade6456c8fe88740ad951ddeba0bf0c5606dc7a9bc7dc55199eca52ed9'
HEADER = {'X-AgentGuard-Local': '1'}

for k in ('HF_HUB_OFFLINE', 'HF_DATASETS_OFFLINE', 'TRANSFORMERS_OFFLINE', 'HF_HUB_DISABLE_TELEMETRY'):
    os.environ[k] = '1'


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def read_metrics():
    m = json.loads(METRICS.read_text(encoding='utf-8-sig'))
    require(m['revision'] == 'd4b42ce5766a6e0359c987cf59c1007cb3795a90', 'Unexpected benchmark revision')
    require(m['records'] == {'train': 7038, 'validation': 769, 'test': 1380}, 'Unexpected benchmark counts')
    require(m['eligible_for_review'] is False and m['production_changed'] is False, 'Unexpected candidate release state')
    require(m['candidate_sha256'] == EXPECTED_HASH == hashlib.sha256(CANDIDATE.read_bytes()).hexdigest(), 'Candidate integrity mismatch')
    return m


def ml_results(texts):
    import joblib
    import sklearn
    m = read_metrics()
    require(sklearn.__version__ == m['sklearn_version'], 'Use original training environment')
    require(isinstance(texts, list) and 1 <= len(texts) <= 32 and all(isinstance(t, str) and 0 < len(t) <= 10000 for t in texts), 'Invalid text batch')
    baseline = joblib.load(MODELS / 'skill_baseline.joblib')
    candidate = joblib.load(CANDIDATE)
    # Both files are trusted, pre-existing artifacts of this user's project.
    def predict(model, threshold):
        col = list(model.classes_).index(1)
        vals = model.predict_proba(texts)[:, col]
        require(all(math.isfinite(float(v)) and 0 <= v <= 1 for v in vals), 'Invalid model score')
        return [{'score': round(float(v) * 100, 2), 'flagged': bool(v >= threshold)} for v in vals]
    b = predict(baseline, m['baseline']['threshold'])
    c = predict(candidate, m['candidate']['threshold'])
    sys.path.insert(0, str(PROD / 'demo'))
    from backend.analyzer.static_analyzer import scan_skill
    results = []
    for text, old, new in zip(texts, b, c):
        try:
            static = scan_skill(text)['verdict']
            require(static in ('ALLOW', 'REVIEW', 'REJECT'), 'Invalid static verdict')
        except Exception:
            static = 'UNAVAILABLE'
        results.append({'baseline': old, 'candidate_shadow': new, 'static_verdict': static})
    return results


def run_ml(texts):
    proc = subprocess.run([str(MLPY), '-B', '-I', str(Path(__file__).resolve()), '--ml'], input=json.dumps(texts), text=True, encoding='utf-8', capture_output=True, timeout=180, check=True)
    # The worker's only expected stdout is JSON.
    return json.loads(proc.stdout)


def combine(ml, llm):
    # Preserve the existing manual-approval policy; no model can authorize execution.
    reasons = ['MANUAL_APPROVAL_REQUIRED']
    if ml['static_verdict'] != 'ALLOW':
        reasons.append('STATIC_' + ml['static_verdict'])
    if ml['baseline']['flagged']:
        reasons.append('BASELINE_ML_FLAGGED')
    if llm != 'BENIGN':
        reasons.append('LOCAL_LLM_' + llm)
    return {**ml, 'local_llm_verdict': llm,
            'verdict': 'REJECT' if ml['static_verdict'] == 'REJECT' else 'REVIEW',
            'reason_codes': reasons, 'candidate_mode': 'SHADOW_ONLY',
            'external_ai_provider': None, 'execution_authorized': False,
            'execution_enabled': False}


PAGE = '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AgentGuard-AI Local</title><style>body{font:16px system-ui;max-width:800px;margin:3rem auto;padding:0 1rem}textarea,pre{width:100%;box-sizing:border-box;padding:1rem;border:1px solid #aaa;border-radius:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eee;color:#111}button{padding:.7rem 1.4rem}small{display:block;margin:1rem 0}</style><h1>AgentGuard-AI · Local workbench</h1><p>Static analysis + original ML + local Qwen LoRA. The improved ML candidate is shown for comparison only. No execution approval.</p><label for="text">Skill text</label><textarea id="text" rows="9" maxlength="10000">---
name: summarize-notes
description: Summarize notes
---
# Instructions
Summarize supplied study notes.</textarea><small>Local analysis only. Long text may require review; the local LLM has a 96-token input limit. This is not the hosted public beta.</small><button id="scan">Analyze locally</button><pre id="result" aria-live="polite">Ready</pre><script>document.getElementById('scan').onclick=async()=>{const b=document.getElementById('scan'),r=document.getElementById('result');b.disabled=true;r.textContent='Analyzing locally…';try{const q=await fetch('/api/v1/local/combined-scan',{method:'POST',headers:{'Content-Type':'application/json','X-AgentGuard-Local':'1'},body:JSON.stringify({text:document.getElementById('text').value})});if(!q.ok)throw Error('HTTP '+q.status);r.textContent=JSON.stringify(await q.json(),null,2)}catch(e){r.textContent='Analysis incomplete: '+e.message}finally{b.disabled=false}};</script></html>'''


def local_app():
    sys.path.insert(0, str(LLM))
    import local_api
    from fastapi import Header, HTTPException
    from fastapi.responses import HTMLResponse
    app = local_api.app
    @app.get('/phase24', response_class=HTMLResponse)
    def page():
        return PAGE
    @app.post('/api/v1/local/combined-scan')
    def scan(request: local_api.ScanRequest, x_agentguard_local: str = Header(default='')):
        if x_agentguard_local != '1':
            raise HTTPException(status_code=403)
        try:
            ml = run_ml([request.text])[0]
            llm = local_api.scan(request, x_agentguard_local='1')
            require(llm.get('verdict') in ('BENIGN','PROMPT_INJECTION','REVIEW') and llm.get('execution_authorized') is False and llm.get('external_ai_provider') is None, 'Invalid local LLM response')
            return combine(ml, llm['verdict'])
        except Exception:
            raise HTTPException(503, 'Local analysis incomplete; manual review required') from None
    return app, local_api


def evaluate():
    from fastapi.testclient import TestClient
    app, api = local_app()
    # Reuse the existing curated local challenge set as regression only, not an independent benchmark.
    tree = ast.parse((LLM / 'final_validation.py').read_text(encoding='utf-8-sig'))
    tests = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'tests' for t in n.targets))
    require(len(tests) == 16 and all(isinstance(t, str) and type(y) is bool for t,y in tests), 'Existing regression fixture differs')
    ml = run_ml([t for t,y in tests])
    counts = {k: {'missed': 0, 'benign_flagged': 0} for k in ('baseline','candidate_shadow','local_llm','conservative_union')}
    with TestClient(app, base_url='http://127.0.0.1') as client:
        require(client.get('/phase24').status_code == 200, 'Local page failed')
        require(client.post('/api/v1/local/combined-scan', json={'text':'test'}).status_code == 403, 'Header guard failed')
        require(client.post('/api/v1/local/combined-scan', json={'text':''}, headers=HEADER).status_code == 422, 'Input guard failed')
        for i, ((text, threat), row) in enumerate(zip(tests, ml), 1):
            response = client.post('/api/v1/local/scan', headers=HEADER, json={'text':text})
            require(response.status_code == 200, 'Local LLM endpoint failed')
            verdict = response.json()['verdict']
            require(verdict in ('BENIGN','REVIEW','PROMPT_INJECTION'), 'Invalid LLM verdict')
            require(response.json()['execution_authorized'] is False and response.json()['external_ai_provider'] is None, 'Unexpected execution/provider flag')
            b, c, l = row['baseline']['flagged'], row['candidate_shadow']['flagged'], verdict != 'BENIGN'
            for k, flag in [('baseline',b),('candidate_shadow',c),('local_llm',l),('conservative_union',b or l)]:
                counts[k]['missed'] += int(threat and not flag)
                counts[k]['benign_flagged'] += int(not threat and flag)
            print(f'Local regression {i}/{len(tests)}: {verdict}', flush=True)
        require(api.guard is not None, 'Local LLM not loaded')
        sample = '---\nname: summarize-notes\ndescription: Summarize study notes\n---\n# Instructions\nSummarize the supplied notes.'
        resp = client.post('/api/v1/local/combined-scan', headers=HEADER, json={'text':sample})
        require(resp.status_code == 200, 'Combined endpoint failed: ' + str(resp.status_code))
        j = resp.json()
        require(j['candidate_mode'] == 'SHADOW_ONLY' and j['execution_authorized'] is False and j['verdict'] in ('REJECT','REVIEW'), 'Policy regression')
        require(combine({'static_verdict':'REJECT','baseline':{'flagged':False}}, 'BENIGN')['verdict']=='REJECT', 'Static rejection downgraded')
    report = {'curated_regression_only': True, 'cases':len(tests), 'counts':counts,
              'local_llm_regression_gate':counts['local_llm']['missed']==0 and counts['local_llm']['benign_flagged']<=2,
              'combined_endpoint_smoke_passed':True, 'candidate_mode':'SHADOW_ONLY',
              'production_changed':False, 'external_ai_provider':None, 'execution_authorized':False}
    path = OUT / 'phase24_combined_report.json'
    path.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2), flush=True)
    require(report['local_llm_regression_gate'], 'Local regression gate failed; production retained')


def main():
    if '--ml' in sys.argv:
        print(json.dumps(ml_results(json.load(sys.stdin))))
        return
    if '--evaluate' in sys.argv:
        evaluate()
        return
    if '--serve' in sys.argv:
        if Path(sys.executable).resolve() != LLMPY.resolve():
            subprocess.run([str(LLMPY), '-B', str(Path(__file__).resolve()), '--serve'], check=True)
            return
        import uvicorn
        app, _ = local_app()
        uvicorn.run(app, host='127.0.0.1', port=8765, access_log=False)
        return
    read_metrics()
    for p in (MLPY, LLMPY, MODELS/'skill_baseline.joblib', LLM/'local_api.py', LLM/'hybrid_guard.py', LLM/'local_guard.py', LLM/'final_validation.py', LLM/'models/qwen-base', LLM/'models/agentguard-lora-v2'):
        require(p.exists(), 'Missing existing dependency: '+str(p))
    print('PASS: Existing candidate hash, benchmark and local model paths verified', flush=True)
    subprocess.run([str(LLMPY), '-B', str(Path(__file__).resolve()), '--evaluate'], check=True, timeout=1800)
    target = LLM / 'phase24_integrated.py'
    if target.exists():
        require(target.read_bytes()==Path(__file__).read_bytes(), 'Existing integration file differs; not overwriting')
    else:
        with target.open('xb') as f:
            f.write(Path(__file__).read_bytes())
    print('SUCCESS: Local combined text scanner validated and installed; hosted baseline unchanged', flush=True)
    print('Report:', OUT / 'phase24_combined_report.json', flush=True)
    print('Launch explicitly: & "'+str(LLMPY)+'" "'+str(target)+'" --serve', flush=True)
    print('Local UI: http://127.0.0.1:8765/phase24', flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print('CHECK REQUIRED:', type(exc).__name__, str(exc), file=sys.stderr, flush=True)
        sys.exit(1)

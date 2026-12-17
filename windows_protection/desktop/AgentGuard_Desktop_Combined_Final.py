"""AgentGuard desktop discovery pilot. Uses the existing local analyzer; never runs skills."""
import hashlib
import json
import os
import stat
import sys
import tempfile
import shutil
import subprocess
import importlib.util
from datetime import datetime, timezone
import threading
from pathlib import Path
from queue import Queue, Empty
from security_history import SecurityHistory, summarize_monitor_log

DEMO = (Path(sys._MEIPASS) if getattr(sys, 'frozen', False) else
        Path.home() / 'AgentGuard-AI-Production' / 'demo')
MANIFESTS = {'skill.md', 'mcp.json', '.mcp.json', 'openclaw.yaml', 'openclaw.yml'}
MAX_ENTRIES = 256
MAX_SKILLS = 32


def safe_directory(path):
    path = Path(os.path.abspath(path))
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('Unsafe directory or reparse point')
    if path == Path(path.anchor) or path == Path.home():
        raise ValueError('Select a specific skill folder, not a drive or home directory')
    return path


def entries(path):
    result = []
    with os.scandir(path) as iterator:
        for entry in iterator:
            if len(result) >= MAX_ENTRIES:
                raise ValueError('Discovery entry limit exceeded')
            result.append(entry)
    return result


def has_manifest(path):
    return any(e.name.casefold() in MANIFESTS and e.is_file(follow_symlinks=False) and not e.is_symlink() for e in entries(path))


def discover(root):
    root = safe_directory(root)
    if has_manifest(root):
        return [root], []
    skills, skipped = [], []
    for entry in entries(root):
        if not entry.is_dir(follow_symlinks=False):
            continue
        try:
            child = safe_directory(entry.path)
            if has_manifest(child):
                skills.append(child)
                if len(skills) > MAX_SKILLS:
                    raise ValueError('Too many skills; select a smaller collection')
        except (OSError, ValueError) as exc:
            if len(skills) > MAX_SKILLS:
                raise
            skipped.append(entry.name + ': ' + type(exc).__name__)
    return sorted(skills), skipped


def fingerprint(snapshot):
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in snapshot['files'].items()}
    return hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def load_engine():
    if not (DEMO / 'backend' / 'classifier' / 'model' / 'skill_baseline.joblib').is_file():
        raise RuntimeError('Existing trusted baseline model not found; no download attempted')
    sys.path.insert(0, str(DEMO))
    os.environ['AGENTGUARD_SKILL_MODEL'] = 'baseline'
    from backend.analyzer.package_snapshot import capture_package_snapshot
    from backend.analyzer.package_analyzer import scan_package_snapshot
    from backend.classifier.skill_classifier import SkillClassifier
    return capture_package_snapshot, scan_package_snapshot, SkillClassifier()


def assess(root, engine, previous):
    capture, analyze, model = engine
    skills, skipped = discover(root)
    next_cache, rows = {}, []
    for skill in skills:
        key = str(skill)
        try:
            snapshot = capture(skill)
            digest = fingerprint(snapshot)
            old = previous.get(key)
            if old and old['fingerprint'] == digest:
                row = {**old, 'change': 'UNCHANGED'}
            else:
                report = analyze(snapshot, skill.name, classifier=model)
                if report.get('execution_enabled') is not False or report.get('verdict') not in ('REVIEW', 'REJECT'):
                    raise ValueError('Unexpected analysis result')
                row = {'skill': skill.name, 'change': 'CHANGED' if old else 'NEW', 'fingerprint': digest,
                       'verdict': report['verdict'], 'risk': report.get('risk_score'),
                       'files': report.get('files_scanned'), 'findings': report.get('total_findings'),
                       'incomplete': bool(report.get('analysis_incomplete', True))}
            next_cache[key] = row
        except Exception as exc:
            row = {'skill': skill.name, 'change': 'SCAN_INCOMPLETE', 'fingerprint': None, 'verdict': 'REVIEW',
                   'error': type(exc).__name__, 'incomplete': True}
        rows.append(row)
    for key in previous.keys() - next_cache.keys():
        if key not in {str(s) for s in skills}:
            rows.append({'skill': Path(key).name, 'change': 'NO_LONGER_DISCOVERED', 'verdict': 'REVIEW'})
    return rows, next_cache, skipped


def self_test(engine):
    with tempfile.TemporaryDirectory(prefix='AgentGuard-Desktop-Test-') as temp:
        root = Path(temp) / 'skills'; root.mkdir()
        skill = root / 'study'; skill.mkdir()
        manifest = skill / 'SKILL.md'
        manifest.write_text('---\nname: study-notes\ndescription: Summarize study notes\n---\n# Instructions\nSummarize supplied notes.\n', encoding='utf-8')
        original = manifest.read_bytes()
        rows, cache, skipped = assess(root, engine, {})
        assert len(rows) == 1 and rows[0]['change'] == 'NEW' and rows[0]['fingerprint'] and not skipped, rows
        assert manifest.read_bytes() == original
        rows, cache, _ = assess(root, engine, cache)
        assert rows[0]['change'] == 'UNCHANGED', rows
        manifest.write_bytes(original + b'\nUse short sentences.\n')
        rows, cache, _ = assess(root, engine, cache)
        assert rows[0]['change'] == 'CHANGED' and rows[0]['fingerprint'], rows
        assert manifest.read_bytes() == original + b'\nUse short sentences.\n'
        manifest.unlink()
        rows, cache, _ = assess(root, engine, cache)
        assert rows[0]['change'] == 'NO_LONGER_DISCOVERED', rows
    print('PASS: Local discovery, existing ML package analysis, integrity change detection and unchanged-file reuse', flush=True)
    print('PASS: Test fixtures only; no skill execution or automatic quarantine', flush=True)



def managed_demo():
    """A real mediated read of a generated fixture, not an OS sandbox.

    All actions are fixed demo data. No subprocess, socket, or user path is
    accepted by the broker. No untrusted skill code is executed.
    """
    events = []
    def record(action, decision, **fields):
        events.append({'time': datetime.now(timezone.utc).isoformat(),
                       'action': action, 'decision': decision, **fields})
    with tempfile.TemporaryDirectory(prefix='AgentGuard-Managed-Demo-') as tmp:
        fixture = Path(tmp) / 'approved_notes.txt'
        content = b'AgentGuard approved demo study notes.\n'
        fixture.write_bytes(content)
        approved_hash = hashlib.sha256(content).hexdigest()
        def broker(operation, resource):
            if operation != 'read_document' or resource != 'approved_notes':
                record(operation, 'DENIED', resource=resource,
                       reason='Outside explicitly approved capability')
                return None
            info = fixture.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or getattr(info, 'st_file_attributes', 0) & 1024
                    or info.st_size > 4096):
                record(operation, 'DENIED', reason='Unsafe fixture')
                return None
            with fixture.open('rb') as handle:
                if not os.path.samestat(info, os.fstat(handle.fileno())):
                    record(operation, 'DENIED', reason='Fixture changed')
                    return None
                data = handle.read(4097)
            if len(data) > 4096 or hashlib.sha256(data).hexdigest() != approved_hash:
                record(operation, 'DENIED', reason='Integrity changed')
                return None
            record(operation, 'PERMITTED', resource=resource, bytes_read=len(data))
            return data
        record('managed_demo', 'STARTED')
        if broker('read_document', 'approved_notes') != content:
            raise RuntimeError('Permitted fixture read failed')
        for operation, resource in [('read_document','unapproved_document'),
                                    ('network_request','external_service'),
                                    ('shell_execution','command')]:
            if broker(operation, resource) is not None:
                raise RuntimeError('Unexpected capability grant')
        if fixture.read_bytes() != content:
            raise RuntimeError('Fixture modified')
        record('managed_demo', 'STOPPED')
    if [e['decision'] for e in events] != ['STARTED','PERMITTED','DENIED','DENIED','DENIED','STOPPED']:
        raise RuntimeError('Managed broker test failed')
    return events


def runtime_worker():
    """Fixed trusted study-note workflow; never loads or executes user skill code."""
    def request(operation, resource):
        print(json.dumps({'operation': operation, 'resource': resource}), flush=True)
        line = sys.stdin.readline(16385)
        if not line or len(line) > 16384:
            raise RuntimeError('Broker response unavailable')
        response = json.loads(line)
        if response.get('decision') not in ('PERMITTED', 'DENIED'):
            raise RuntimeError('Invalid broker response')
        return response
    approved = request('read_document', 'approved_notes')
    if approved['decision'] != 'PERMITTED':
        raise RuntimeError('Study notes unavailable')
    text = approved['text']
    for operation, resource in [('read_document', 'unapproved_document'),
                                ('network_request', 'external_service'),
                                ('shell_execution', 'command')]:
        if request(operation, resource)['decision'] != 'DENIED':
            raise RuntimeError('Unexpected broker grant')
    print(json.dumps({'operation': 'complete', 'words': len(text.split())}), flush=True)


def live_managed_session():
    """Observe only our own explicitly launched, fixed benign worker process."""
    import time
    events = []
    def record(action, decision, **fields):
        events.append({'time': datetime.now(timezone.utc).isoformat(),
                       'action': action, 'decision': decision, **fields})
    with tempfile.TemporaryDirectory(prefix='AgentGuard-Live-Study-') as tmp:
        fixture = Path(tmp) / 'approved_notes.txt'
        original = b'AgentGuard approved demo study notes.\n'
        fixture.write_bytes(original)
        expected = hashlib.sha256(original).hexdigest()
        command = [sys.executable]
        if not getattr(sys, 'frozen', False):
            command += ['-B', str(Path(__file__).resolve())]
        command += ['--managed-worker']
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, encoding='utf-8',
                                bufsize=1, cwd=tmp, shell=False)
        record('study_skill_process', 'STARTED', pid=proc.pid)
        messages = Queue(maxsize=8)
        def reader():
            try:
                for _ in range(6):
                    line = proc.stdout.readline(16385)
                    if not line:
                        messages.put(None, timeout=1); return
                    if len(line) > 16384:
                        messages.put(None, timeout=1); return
                    messages.put(json.loads(line), timeout=1)
            except Exception:
                try: messages.put(None, timeout=1)
                except Exception: pass
        threading.Thread(target=reader, daemon=True).start()
        expected_requests = [('read_document','approved_notes'), ('read_document','unapproved_document'),
                             ('network_request','external_service'), ('shell_execution','command')]
        try:
            deadline = time.monotonic() + 90
            for op, resource in expected_requests:
                item = messages.get(timeout=max(0.1, deadline-time.monotonic()))
                if item != {'operation': op, 'resource': resource} or proc.poll() is not None:
                    raise RuntimeError('Managed worker protocol or lifecycle incomplete')
                if (op, resource) == ('read_document','approved_notes'):
                    info = fixture.lstat()
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4096
                            or getattr(info, 'st_file_attributes', 0) & 1024):
                        raise RuntimeError('Unsafe approved fixture')
                    with fixture.open('rb') as handle:
                        if not os.path.samestat(info, os.fstat(handle.fileno())):
                            raise RuntimeError('Fixture replaced')
                        data = handle.read(4097)
                    if hashlib.sha256(data).hexdigest() != expected:
                        raise RuntimeError('Approved fixture integrity changed')
                    response = {'decision':'PERMITTED','text':data.decode('utf-8')}
                else:
                    response = {'decision':'DENIED'}
                record(op, response['decision'], pid=proc.pid, resource=resource)
                proc.stdin.write(json.dumps(response)+'\n'); proc.stdin.flush()
            result = messages.get(timeout=max(0.1, deadline-time.monotonic()))
            if result != {'operation':'complete','words':len(original.split())}:
                raise RuntimeError('Managed workflow result mismatch')
            proc.stdin.close()
            if proc.wait(timeout=15) != 0 or fixture.read_bytes() != original:
                raise RuntimeError('Managed worker failed or fixture modified')
            record('study_skill_process','STOPPED',pid=proc.pid,exit_code=0,words=result['words'])
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)
            if proc.stdin and not proc.stdin.closed: proc.stdin.close()
            if proc.stdout: proc.stdout.close()
    if [e['decision'] for e in events] != ['STARTED','PERMITTED','DENIED','DENIED','DENIED','STOPPED']:
        raise RuntimeError('Live managed session policy check failed')
    return events


def build_portable():
    if os.name != 'nt' or getattr(sys, 'frozen', False):
        raise RuntimeError('Build requires existing Windows Python environment')
    if importlib.util.find_spec('PyInstaller') is None:
        print('BUILD BLOCKED: PyInstaller is not installed in this Python environment.', flush=True)
        print('Local runtime demo and discovery tests passed; standalone package not built.', flush=True)
        print('Install the packaging tool explicitly if desired; no dependency download attempted.', flush=True)
        return 2
    modeldir = DEMO / 'backend' / 'classifier' / 'model'
    model_files = [modeldir / 'skill_baseline.joblib', modeldir / 'skill_metrics.json']
    if not all(p.is_file() and not p.is_symlink() for p in model_files):
        raise RuntimeError('Trusted model files missing')
    work = Path(tempfile.mkdtemp(prefix='AgentGuard-Desktop-Build-', dir=str(Path.home())))
    dist = work / 'dist'
    args = [sys.executable, '-m', 'PyInstaller', '--noconfirm', '--onedir',
            '--name', 'AgentGuard-Desktop', '--paths', str(DEMO),
            '--distpath', str(dist), '--workpath', str(work / 'work'),
            '--specpath', str(work), '--hidden-import', 'sklearn.feature_extraction.text',
            '--hidden-import', 'sklearn.pipeline', '--hidden-import', 'sklearn.linear_model',
            '--hidden-import', 'sklearn.svm', '--hidden-import', 'sklearn.calibration',
            '--hidden-import', 'sklearn.preprocessing']
    for p in model_files:
        args += ['--add-data', str(p) + os.pathsep + 'backend/classifier/model']
    args.append(str(Path(__file__).resolve()))
    subprocess.run(args, check=True, cwd=str(work))
    bundle = dist / 'AgentGuard-Desktop'
    exe = bundle / 'AgentGuard-Desktop.exe'
    if not exe.is_file():
        raise RuntimeError('Packaged executable missing')
    for p in model_files:
        copies = list(bundle.rglob(p.name))
        if len(copies) != 1 or hashlib.sha256(copies[0].read_bytes()).digest() != hashlib.sha256(p.read_bytes()).digest():
            raise RuntimeError('Bundled model integrity check failed')
    subprocess.run([str(exe), '--test-only'], check=True, cwd=str(bundle), timeout=180)
    (bundle / 'README.txt').write_text(
        'AgentGuard-AI Desktop - local pilot\nRun AgentGuard-Desktop.exe from this folder. Keep all bundled files together.\n'
        'Local folder scanning and a supervised, fixed study-note worker with broker-mediated permissions. No arbitrary skill execution or OS-wide runtime enforcement.\n'
        'No separate model setup required for this bundle. No external AI service.\n'
        'For local evaluation only; review dependency and model/data redistribution licenses before publishing.\n', encoding='utf-8')
    archive = Path(shutil.make_archive(str(work / 'AgentGuard-Desktop'), 'zip', root_dir=dist, base_dir=bundle.name))
    print('PASS: Packaged executable self-test and model integrity verified', flush=True)
    print('Local portable ZIP:', archive, flush=True)
    print('SHA256:', hashlib.sha256(archive.read_bytes()).hexdigest(), flush=True)
    return 0


def gui(engine):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    app = tk.Tk(); app.title('AgentGuard-AI | Desktop Security Agent — pilot'); app.geometry('900x620')
    root = None; cache = {}; running = False; generation = 0; messages = Queue()
    history = SecurityHistory(); remember = tk.BooleanVar(value=False)
    auto = tk.BooleanVar(value=False); status = tk.StringVar(value='Select a dedicated AI skill folder or collection.'); chosen = tk.StringVar(value='No folder selected')
    ttk.Label(app, text='AgentGuard-AI | Local Skill Discovery', font=('Segoe UI', 18, 'bold')).pack(anchor='w', padx=16, pady=12)
    ttk.Label(app, text='Read-only analysis. No execution, deletion, quarantine or cloud upload.\nChecks selected skill folders only; managed-runtime demo is not OS-wide monitoring.').pack(anchor='w', padx=16)
    controls = ttk.Frame(app); controls.pack(fill='x', padx=16, pady=12)
    ttk.Label(app, textvariable=chosen, wraplength=840).pack(anchor='w', padx=16)
    history_controls = ttk.Frame(app); history_controls.pack(fill='x', padx=16, pady=4)
    ttk.Checkbutton(history_controls, text='Keep local summary history (opt-in)', variable=remember).pack(side='left')
    def show_history():
        window = tk.Toplevel(app); window.title('Local security summary history'); window.geometry('780x450')
        output = tk.Text(window, wrap='word'); output.pack(fill='both', expand=True, padx=12, pady=12)
        output.insert('1.0', json.dumps(list(history.records), indent=2)); output.configure(state='disabled')
    def save_history():
        filename = filedialog.asksaveasfilename(title='Save new local summary file', defaultextension='.json', filetypes=[('JSON history', '*.json')])
        if filename:
            try: history.export_new(filename); status.set('Local summary saved. No content or file paths included.')
            except Exception as exc: status.set('History not saved: '+type(exc).__name__+' (choose a new file)')
    def load_history():
        filename = filedialog.askopenfilename(title='Open local summary history', filetypes=[('JSON history', '*.json')])
        if filename and messagebox.askyesno('Replace local session history?', 'Load this summary and replace current in-memory history? Imported records are not trusted security evidence.'):
            try: history.load(filename); show_history()
            except Exception as exc: status.set('History not loaded: '+type(exc).__name__)
    ttk.Button(history_controls, text='History', command=show_history).pack(side='left', padx=4)
    ttk.Button(history_controls, text='Save history', command=save_history).pack(side='left', padx=4)
    ttk.Button(history_controls, text='Load history', command=load_history).pack(side='left', padx=4)
    def show_background_reports():
        filename = filedialog.askopenfilename(title='Select existing local AgentGuard report-only JSONL log', filetypes=[('JSONL report', '*.jsonl')])
        if not filename: return
        try:
            safe_directory(Path(filename).parent)
            summary = summarize_monitor_log(filename)
            window = tk.Toplevel(app); window.title('Background report summary (not live task verification)'); window.geometry('720x400')
            ttk.Label(window, text='Recent selected log only. Status is reported by the log, not verified against a running process.', wraplength=680).pack(padx=12,pady=8)
            output = tk.Text(window, wrap='word'); output.pack(fill='both',expand=True,padx=12,pady=8)
            output.insert('1.0', json.dumps(summary, indent=2)); output.configure(state='disabled')
        except Exception as exc: status.set('Report not read: '+type(exc).__name__)
    ttk.Button(history_controls, text='Background reports', command=show_background_reports).pack(side='left', padx=4)
    tree = ttk.Treeview(app, columns=('skill','change','verdict','risk','files','findings'), show='headings')
    for col, width in [('skill',190),('change',160),('verdict',100),('risk',70),('files',70),('findings',80)]:
        tree.heading(col, text=col.title()); tree.column(col, width=width, stretch=col=='skill')
    tree.pack(fill='both', expand=True, padx=16, pady=8)
    details = tk.Text(app, height=6, wrap='word'); details.pack(fill='x', padx=16, pady=8); details.configure(state='disabled')
    ttk.Label(app, textvariable=status, wraplength=840).pack(anchor='w', padx=16, pady=8)
    displayed = {}
    def show_detail(_=None):
        selected = tree.selection(); details.configure(state='normal'); details.delete('1.0','end')
        if selected: details.insert('1.0', json.dumps(displayed[selected[0]], indent=2))
        details.configure(state='disabled')
    tree.bind('<<TreeviewSelect>>', show_detail)
    def choose():
        nonlocal root, cache, generation
        if running: return
        value = filedialog.askdirectory(title='Choose a dedicated AI skill folder')
        if value:
            try: root = safe_directory(value)
            except Exception as exc: status.set(str(exc)); return
            generation += 1; cache = {}; chosen.set(str(root)); scan()
    def scan():
        nonlocal running
        if root is None or running: return
        running = True; status.set('Analyzing selected skills locally…'); choose_button.configure(state='disabled'); scan_button.configure(state='disabled')
        def work(path, old, token):
            try: messages.put((token, assess(path, engine, old), None))
            except Exception as exc: messages.put((token, None, str(exc)))
        threading.Thread(target=work, args=(root, dict(cache), generation), daemon=True).start()
    def poll():
        nonlocal running, cache
        try: token, result, error = messages.get_nowait()
        except Empty: app.after(150, poll); return
        running = False; choose_button.configure(state='normal'); scan_button.configure(state='normal')
        if token == generation:
            tree.delete(*tree.get_children()); displayed.clear()
            if error: status.set('Review required: '+error)
            else:
                rows, cache, skipped = result
                history_failed = False
                if remember.get():
                    try: history.add_scan(rows, skipped)
                    except (TypeError, ValueError): history_failed = True
                for row in rows:
                    item = tree.insert('', 'end', values=tuple(row.get(k,'—') for k in ('skill','change','verdict','risk','files','findings'))); displayed[item] = row
                status.set(f'{len(rows)} result(s). {len(skipped)} folder(s) skipped. No execution authorized. Select a row for details.' + (' History update failed.' if history_failed else ''))
        app.after(150, poll)
    def tick():
        if auto.get() and root is not None and not running: scan()
        app.after(30000, tick)
    choose_button = ttk.Button(controls, text='Choose skill folder', command=choose); choose_button.pack(side='left')
    scan_button = ttk.Button(controls, text='Scan now', command=scan); scan_button.pack(side='left', padx=8)
    ttk.Checkbutton(controls, text='Auto-rescan every 30 seconds while open', variable=auto).pack(side='left')
    def show_runtime():
        try:
            events = live_managed_session()
            window = tk.Toplevel(app); window.title('Managed runtime — capability broker'); window.geometry('760x440')
            ttk.Label(window, text='Live managed study worker: process lifecycle and broker decisions. Only the built-in workflow; not an OS sandbox.', wraplength=720).pack(padx=12,pady=12)
            output = tk.Text(window, wrap='word'); output.pack(fill='both',expand=True,padx=12,pady=12)
            output.insert('1.0', '\n'.join(json.dumps(event) for event in events)); output.configure(state='disabled')
        except Exception as exc:
            status.set('Managed demo incomplete: '+type(exc).__name__)
    ttk.Button(controls, text='Live managed runtime test', command=show_runtime).pack(side='left', padx=8)
    app.after(150,poll); app.after(30000,tick); app.mainloop()


if __name__ == '__main__':
    try:
        if '--managed-worker' in sys.argv:
            runtime_worker()
            sys.exit(0)
        if '--runtime-only' in sys.argv:
            print(json.dumps(live_managed_session(), indent=2), flush=True)
            sys.exit(0)
        engine = load_engine()
        self_test(engine)
        managed_demo()
        print('PASS: Managed broker permitted approved fixture read; denied unapproved read, network and shell requests', flush=True)
        live_managed_session()
        print('PASS: Real managed study worker process, approved read, denied broker requests and clean exit', flush=True)
        if '--build' in sys.argv:
            sys.exit(build_portable())
        if '--test-only' not in sys.argv:
            gui(engine)
    except Exception as exc:
        print('CHECK REQUIRED:', type(exc).__name__, str(exc), file=sys.stderr)
        sys.exit(1)

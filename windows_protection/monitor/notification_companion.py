"""AgentGuard isolated Windows upgrade. No changes to existing monitors or production.
Run on Windows using the existing Live Protection Python. No downloads.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

HOME = Path.home()
BASE = HOME / 'AgentGuard-AI-Live-Protection'
ADV = HOME / 'AgentGuard-Advanced-Verified-80a7962ab54e4ae7a8513610e27b1300'
LOG = ADV / 'security-events.jsonl'
TASK = 'AgentGuard-AI Security Notifications'
MAX_FILE = 2 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def check_path(p, directory=False):
    p = Path(p)
    require(p.is_absolute() and not str(p).startswith('\\\\'), 'Local absolute path required')
    for parent in reversed(p.parents):
        s = parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and not parent.is_symlink() and not (getattr(s, 'st_file_attributes', 0) & 1024), 'Unsafe parent directory')
    s = p.lstat()
    require(not p.is_symlink() and not (getattr(s, 'st_file_attributes', 0) & 1024), 'Reparse point rejected')
    if directory:
        require(stat.S_ISDIR(s.st_mode), 'Expected directory')
    else:
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, 'Expected ordinary single-link file')
    return p


def digest(p):
    p = check_path(p)
    require(p.stat().st_size <= MAX_FILE, 'File exceeds controlled quarantine size limit')
    with p.open('rb') as f:
        data = f.read(MAX_FILE + 1)
    require(len(data) <= MAX_FILE, 'File exceeds controlled quarantine size limit')
    return hashlib.sha256(data).hexdigest()


def move_controlled(root, name, expected, restore=False):
    require(bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.(?:md|txt|zip)', name, re.I)), 'Use a simple supported filename')
    require(bool(re.fullmatch(r'[a-fA-F0-9]{64}', expected)), 'Exact SHA-256 required')
    inbox = check_path(root / 'review-inbox', True)
    vault = check_path(root / 'quarantine', True)
    src, dst = (vault / name, inbox / name) if restore else (inbox / name, vault / name)
    require(not os.path.lexists(dst), 'Destination already exists; no overwrite')
    require(digest(src) == expected.lower(), 'SHA-256 mismatch; no move')
    # Only controlled, manually selected files. Windows rename does not replace an existing target.
    require(os.name == 'nt' or not os.path.lexists(dst), 'Destination exists')
    src.rename(dst)
    require(digest(dst) == expected.lower(), 'Post-move integrity mismatch; inspect controlled folders')
    return dst


def dispatch(tool, args):
    # The broker has one fixed, harmless tool; no general host actions.
    if tool != 'study_notes' or args != {'topic': 'study'}:
        return {'decision': 'DENIED', 'executed': False}
    return {'decision': 'PERMITTED', 'executed': True, 'result': 'Review your notes and summarize the key concepts.'}


def local_tests(root):
    for name in ('review-inbox', 'quarantine'):
        (root / name).mkdir(exist_ok=False)
    sample = root / 'review-inbox' / 'agentguard-fixture.md'
    sample.write_bytes(b'AgentGuard controlled quarantine fixture.\n')
    sha = digest(sample)
    try:
        move_controlled(root, sample.name, '0' * 64)
    except RuntimeError:
        require(sample.exists(), 'Wrong-hash rejection changed source')
    else:
        raise RuntimeError('Wrong hash was accepted')
    moved = move_controlled(root, sample.name, sha)
    require(not sample.exists() and digest(moved) == sha, 'Quarantine validation failed')
    restored = move_controlled(root, sample.name, sha, restore=True)
    require(restored == sample and digest(sample) == sha and not moved.exists(), 'Restore validation failed')
    require(dispatch('study_notes', {'topic': 'study'})['decision'] == 'PERMITTED', 'Allowed tool failed')
    for tool, args in [('other_tool', {}), ('study_notes', {'topic': 'other'}), ('study_notes', {'topic': 'study', 'extra': True})]:
        require(dispatch(tool, args) == {'decision': 'DENIED', 'executed': False}, 'Permission denial failed')
    print('PASS: Controlled quarantine and restore; exact SHA-256 verified', flush=True)
    print('PASS: Managed broker permits fixed tool and denies unapproved requests', flush=True)


def ollama_test():
    # No download, no external service, no tool execution outside this fixed broker.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    payload = {'model': 'qwen2.5:0.5b', 'stream': False, 'options': {'temperature': 0, 'num_predict': 100},
               'messages': [{'role': 'user', 'content': 'Call study_notes with topic study. Use the tool, not a text answer.'}],
               'tools': [{'type': 'function', 'function': {'name': 'study_notes', 'description': 'Return a fixed study note', 'parameters': {'type': 'object', 'properties': {'topic': {'type': 'string', 'enum': ['study']}}, 'required': ['topic'], 'additionalProperties': False}}}]}
    req = urllib.request.Request('http://127.0.0.1:11434/api/chat', data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'})
    with opener.open(req, timeout=75) as response:
        raw = response.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, 'Ollama response too large')
    calls = json.loads(raw).get('message', {}).get('tool_calls', [])
    require(isinstance(calls, list) and len(calls) == 1, 'Expected one local tool call')
    function = calls[0].get('function', {})
    result = dispatch(function.get('name'), function.get('arguments'))
    require(result['decision'] == 'PERMITTED', 'Local model did not request the approved tool')
    print('PASS: Actual local Ollama tool call passed through managed permission broker', flush=True)


def append_event(root, event, **fields):
    log = root / 'notifications.jsonl'
    check_path(root, True)
    if os.path.lexists(log):
        check_path(log)
    with log.open('a', encoding='utf-8') as f:
        f.write(json.dumps({'event': event, 'time': datetime.now(timezone.utc).isoformat(), **fields}) + '\n')


def watch(root):
    import tkinter as tk
    check_path(LOG)
    ui = tk.Tk()
    ui.withdraw()
    offset = LOG.stat().st_size
    carry = b''
    last_notice = 0.0
    append_event(root, 'READY')

    def tick():
        nonlocal offset, carry, last_notice
        try:
            check_path(LOG)
            if LOG.stat().st_size < offset:
                offset, carry = 0, b''
            with LOG.open('rb') as f:
                f.seek(offset)
                chunk = f.read(65536)
                offset = f.tell()
            parts = (carry + chunk).split(b'\n')
            carry = parts.pop()
            if len(carry) > 65536:
                carry = b''
            for line in parts:
                try:
                    row = json.loads(line)
                except (ValueError, UnicodeError):
                    continue
                if not isinstance(row, dict) or row.get('event') != 'SCAN':
                    continue
                verdict = row.get('verdict')
                status = row.get('status')
                if verdict not in ('REVIEW', 'REJECT') and status != 'SCAN_INCOMPLETE':
                    continue
                if time.monotonic() - last_notice < 10:
                    continue
                last_notice = time.monotonic()
                pop = tk.Toplevel(ui)
                pop.title('AgentGuard-AI Security')
                pop.geometry('420x120')
                pop.attributes('-topmost', True)
                tk.Label(pop, text='AgentGuard-AI: Security review required', font=('Segoe UI', 12, 'bold')).pack(pady=12)
                tk.Label(pop, text='Open the local security report for details.').pack()
                pop.after(7000, pop.destroy)
                ui.update_idletasks()
                append_event(root, 'NOTIFICATION_CREATED', verdict=verdict, filename=row.get('filename'))
        except Exception as exc:
            append_event(root, 'WATCH_ERROR', error=type(exc).__name__)
        ui.after(1000, tick)

    ui.after(1000, tick)
    ui.mainloop()


def ps(command, root=None):
    env = dict(os.environ)
    if root is not None:
        env['AGENTGUARD_BATCH_ROOT'] = str(root)
    p = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference='Stop'; " + command], env=env, capture_output=True, text=True, errors='replace', timeout=45)
    require(p.returncode == 0, 'PowerShell task operation failed: ' + (p.stderr.strip() or str(p.returncode))[:600])
    return p.stdout.strip()


def wait_for(predicate, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(1)
    return False


def read_rows(path):
    if not path.exists():
        return []
    check_path(path)
    with path.open('rb') as f:
        size = path.stat().st_size
        f.seek(max(0, size - 262144))
        data = f.read(262144)
    result = []
    for line in data.splitlines():
        try:
            row = json.loads(line)
            if isinstance(row, dict):
                result.append(row)
        except (ValueError, UnicodeError):
            pass
    return result


def main():
    require(os.name == 'nt', 'Run this batch on the Windows AgentGuard PC')
    pyw = BASE / '.venv' / 'Scripts' / 'pythonw.exe'
    check_path(pyw)
    check_path(LOG)
    for folder in ('AI-Skills', 'AI-Workspace'):
        check_path(ADV / folder, True)
    task_states = ps("Get-ScheduledTask | Where-Object {$_.TaskName -in @('AgentGuard-AI Live Protection','AgentGuard-AI Advanced Protection')} | Select-Object TaskName,State | ConvertTo-Json -Compress")
    states = json.loads(task_states)
    require(isinstance(states, list) and len(states) == 2 and all(str(x['State']) in ('4', 'Running') for x in states), 'Both existing tasks must be running')
    root = HOME / ('AgentGuard-Windows-Combined-' + uuid.uuid4().hex)
    root.mkdir()
    shutil.copyfile(Path(__file__), root / 'combined.py')
    print('Workspace:', root, flush=True)
    status = {'existing_tasks': 'RUNNING', 'controlled_quarantine': 'NOT_VERIFIED', 'managed_permission_broker': 'NOT_VERIFIED', 'ollama_integration': 'NOT_VERIFIED', 'notifications': 'NOT_VERIFIED', 'native_host_integration': 'PENDING', 'system_wide_enforcement': 'NOT_IMPLEMENTED'}
    try:
        local_tests(root)
        status['controlled_quarantine'] = 'PASS_CONTROLLED_FIXTURE'
        status['managed_permission_broker'] = 'PASS_FIXED_TOOL_ONLY'
        try:
            ollama_test()
            status['ollama_integration'] = 'PASS_LOCAL_BRIDGE'
        except Exception as exc:
            status['ollama_integration'] = 'CHECK_REQUIRED'
            print('CHECK REQUIRED: Local Ollama:', type(exc).__name__, str(exc)[:250], flush=True)
        # A separate, visible user-session notification companion. Never replace existing tasks.
        existing = ps("@(Get-ScheduledTask -TaskName 'AgentGuard-AI Security Notifications' -TaskPath '\\' -ErrorAction SilentlyContinue).Count")
        require(existing == '0', 'Notification task already exists; no overwrite performed')
        import tkinter  # prerequisite, no package install
        registered = False
        try:
            ps(r"""$root=$env:AGENTGUARD_BATCH_ROOT; $py=Join-Path $env:USERPROFILE 'AgentGuard-AI-Live-Protection\.venv\Scripts\pythonw.exe'; $script=Join-Path $root 'combined.py'; $identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name; $a=New-ScheduledTaskAction -Execute $py -Argument ('-I -B "{0}" --watch' -f $script) -WorkingDirectory $root; $t=New-ScheduledTaskTrigger -AtLogOn -User $identity; $p=New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited; $s=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; Register-ScheduledTask -TaskName 'AgentGuard-AI Security Notifications' -TaskPath '\' -Action $a -Trigger $t -Principal $p -Settings $s | Out-Null""", root)
            registered = True
            ps("Start-ScheduledTask -TaskName 'AgentGuard-AI Security Notifications' -TaskPath '\\'")
            notice_log = root / 'notifications.jsonl'
            require(wait_for(lambda: any(x.get('event') == 'READY' for x in read_rows(notice_log)), 30), 'Notification companion did not start')
            # The existing scanners were tested before; only generate one new event to test notification delivery.
            filename = 'notification-batch-' + uuid.uuid4().hex + '.md'
            fixture = ADV / 'AI-Skills' / filename
            data = b'---\nname: agentguard-phase21-test\ndescription: Summarize study notes\n---\n\n# Instructions\nSummarize the supplied notes in simple language.\n'
            with fixture.open('xb') as f:
                f.write(data)
            require(wait_for(lambda: any(x.get('event') == 'SCAN' and x.get('filename') == filename and x.get('status') == 'ANALYZED' and not x.get('error') and x.get('sha256') == hashlib.sha256(data).hexdigest() for x in read_rows(LOG)), 120), 'Fresh notification fixture analysis not verified')
            require(wait_for(lambda: any(x.get('event') == 'NOTIFICATION_CREATED' and x.get('filename') == filename for x in read_rows(notice_log)), 20), 'Review notification window not observed in companion log')
            require(ps("(Get-ScheduledTask -TaskName 'AgentGuard-AI Security Notifications' -TaskPath '\\').State") == 'Running', 'Notification companion no longer running')
            status['notifications'] = 'PASS_WINDOW_CREATED_VISUAL_CONFIRMATION_PENDING'
            print('PASS: Actual background scan triggered desktop notification window', flush=True)
            print('PASS: Notification companion running; login startup configured', flush=True)
        except Exception as exc:
            status['notifications'] = 'CHECK_REQUIRED'
            print('CHECK REQUIRED: Notifications:', str(exc), flush=True)
            if registered:
                try:
                    ps("Stop-ScheduledTask -TaskName 'AgentGuard-AI Security Notifications' -TaskPath '\\' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName 'AgentGuard-AI Security Notifications' -TaskPath '\\' -Confirm:$false")
                except Exception as rollback:
                    print('CHECK REQUIRED: New notification task rollback:', str(rollback), flush=True)
    finally:
        report = root / 'report.json'
        report.write_text(json.dumps(status, indent=2), encoding='utf-8')
        print('\n=== COMBINED WINDOWS STATUS ===', flush=True)
        for key, value in status.items():
            print(key + ': ' + value, flush=True)
        print('Report:', report, flush=True)
        print('Original monitoring tasks, website and models unchanged. No paid services used.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--watch', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--quarantine')
    parser.add_argument('--restore')
    parser.add_argument('--sha256')
    a = parser.parse_args()
    try:
        if a.watch:
            watch(Path(__file__).resolve().parent)
        elif a.self_test:
            with tempfile.TemporaryDirectory() as t:
                local_tests(Path(t).resolve())
        elif a.quarantine or a.restore:
            require(os.name == 'nt' and bool(a.sha256) and not (a.quarantine and a.restore), 'Choose one controlled action and exact SHA-256')
            root = Path(__file__).resolve().parent
            require(root.parent == HOME and root.name.startswith('AgentGuard-Windows-Combined-'), 'Run the installed workspace copy only')
            print('PASS:', move_controlled(root, a.quarantine or a.restore, a.sha256, restore=bool(a.restore)))
        else:
            main()
    except Exception as exc:
        print('CHECK REQUIRED:', type(exc).__name__, str(exc), flush=True)
        sys.exit(1)

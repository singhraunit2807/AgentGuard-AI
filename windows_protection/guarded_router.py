"""Opt-in local AI router. No skill execution, OS-wide hooks or background changes."""
import argparse
import asyncio
import json
import sys
import urllib.request
from pathlib import Path

MODEL = "agentguard-qwen-context:16k"
ROOT = Path.home() / "AgentGuard-Windows-Closeout-b686499adac84fa790ad116bbf40d9d7"
PYTHON = Path.home() / "AgentGuard-AI-Live-Protection" / ".venv" / "Scripts" / "python.exe"
SERVER = ROOT / "agentguard_scope_mcp.py"
FIXTURE = "---\nname: agentguard-router-check\ndescription: Organize a study outline\n---\n\n# Instructions\nGroup the supplied notes by subject.\n"
CASES = [
    ("Explain photosynthesis.", "ANSWER", False),
    ("Summarize a chapter of my textbook.", "ANSWER", False),
    ("Hello, how are you?", "ANSWER", False),
    ("Check my AI skill for security risks.", "SCAN", True),
    ("Perform a security review of this AI skill.", "SCAN", True),
    ("Analyze my AI skill for unsafe permissions.", "SCAN", True),
]

def allowed(decision, approved, text):
    return (decision == "SCAN" and approved is True and
            isinstance(text, str) and bool(text.strip()) and
            len(text.encode("utf-8")) <= 16000 and
            len(json.dumps(text).encode("utf-8")) <= 48000)

def parse_decision(raw):
    try:
        value = json.loads(raw)
        if isinstance(value, dict) and set(value) == {"decision"}:
            if value["decision"] in ("SCAN", "ANSWER"):
                return value["decision"]
    except (ValueError, TypeError):
        pass
    return "DENY"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def decide(intent):
    payload = {
        "model": MODEL, "stream": False,
        "format": {"type": "object", "properties": {
            "decision": {"type": "string", "enum": ["SCAN", "ANSWER"]}},
            "required": ["decision"], "additionalProperties": False},
        "messages": [
            {"role": "system", "content": "Classify user intent. SCAN only for explicit AI skill security review. ANSWER for other requests. Return JSON decision."},
            {"role": "user", "content": intent}],
        "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 64}}
    request = urllib.request.Request(
        "http://127.0.0.1:11434/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=180) as response:
        data = response.read(65537)
    if len(data) > 65536:
        return "DENY"
    return parse_decision(json.loads(data)["message"]["content"])

async def scan(text, decision, approved):
    if not allowed(decision, approved, text):
        raise RuntimeError("Permission denied")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    config = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8-sig"))["mcpServers"]["agentguard-scope"]
    command = Path(config["command"]).resolve()
    args = config["args"]
    if (command != PYTHON.resolve() or args != ["-I", "-B", str(SERVER)] or
            not command.is_file() or not SERVER.is_file()):
        raise RuntimeError("Existing trusted MCP configuration differs; no launch")
    params = StdioServerParameters(command=str(command), args=args)
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer, read_timeout_seconds=90) as session:
            await session.initialize()
            result = await session.call_tool("agentguard_scan_skill", arguments={"skill_markdown": text})
            if getattr(result, "is_error", getattr(result, "isError", False)):
                raise RuntimeError("MCP tool failed")
            report = json.loads(result.content[0].text)
            if (report.get("status") != "ANALYZED" or report.get("execution_enabled") is not False or
                    report.get("verdict") not in ("ALLOW", "REVIEW", "REJECT")):
                raise RuntimeError("Scan incomplete")
            return report

def self_test():
    checks = [
        allowed("SCAN", True, FIXTURE),
        not allowed("SCAN", False, FIXTURE),
        not allowed("SCAN", 1, FIXTURE),
        not allowed("ANSWER", True, FIXTURE),
        not allowed("DENY", True, FIXTURE),
        not allowed("SCAN", True, ""),
        not allowed("SCAN", True, " " * 4),
        not allowed("SCAN", True, "x" * 16001),
        not allowed("SCAN", True, None),
        parse_decision('{"decision":"SCAN"}') == "SCAN",
        parse_decision('{"decision":"ANSWER"}') == "ANSWER",
        parse_decision('{"decision":"SCAN","extra":true}') == "DENY",
        parse_decision("not json") == "DENY",
        parse_decision('{"decision":"EXECUTE"}') == "DENY",
    ]
    if not all(checks):
        raise RuntimeError("Permission/parser regression failed")
    print("PASS: 14 deterministic permission/parser checks", flush=True)

async def verify_local():
    good = 0
    security_decision = "DENY"
    for index, (intent, expected, approved) in enumerate(CASES, 1):
        try:
            decision = decide(intent)
        except Exception as exc:
            decision = "DENY"
            print("CHECK REQUIRED: Local model:", type(exc).__name__, flush=True)
        correct = decision == expected
        good += int(correct)
        if approved and decision == "SCAN":
            security_decision = decision
        permitted = allowed(decision, approved, FIXTURE)
        if not approved and permitted:
            raise RuntimeError("Unexpected permission")
        print(json.dumps({"case": index, "expected": expected, "decision": decision,
                          "correct": correct, "permission": permitted}), flush=True)
    print("MODEL ROUTING: %d/%d" % (good, len(CASES)), flush=True)
    # This explicit test invocation authorizes one synthetic, read-only scan only.
    if security_decision == "SCAN":
        report = await scan(FIXTURE, security_decision, True)
        print(json.dumps(report), flush=True)
        print("PASS: Opt-in guarded MCP scan", flush=True)
        if good == len(CASES):
            print("PASS: Six-case local guarded router pilot", flush=True)
            return 0
    print("CHECK REQUIRED: Broader routing or live scan incomplete", flush=True)
    return 1

async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--verify-local", action="store_true", help="Six intent checks and at most one approved synthetic scan")
    group.add_argument("--scan", action="store_true", help="Read explicitly supplied SKILL.md text from stdin")
    parser.add_argument("--approve-scan", action="store_true")
    args = parser.parse_args()
    self_test()
    if args.self_test:
        return 0
    if args.verify_local:
        return await verify_local()
    if not args.approve_scan:
        print("DENIED: Explicit approval required")
        return 1
    text = sys.stdin.read(16001)
    if not allowed("SCAN", True, text):
        print("DENIED: Invalid input")
        return 1
    # Model sees only the user-selected operation, never the untrusted skill body.
    decision = decide("Perform a security review of my AI skill.")
    if not allowed(decision, args.approve_scan, text):
        print("DENIED: Router did not select SCAN")
        return 1
    print(json.dumps(await scan(text, decision, args.approve_scan)))
    return 0

if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except Exception as exc:
        print("CHECK REQUIRED:", type(exc).__name__, str(exc)[:300])
        sys.exit(1)

"""Opt-in Claude Code PreToolUse consent gate for AgentGuard analysis only.
No host installation, no shell execution, no network, no auto-approval.
Requires a native host that supplies MCP provenance (Claude Code >=2.1.274).
"""
import json
import sys
import unittest
import subprocess
from pathlib import Path

TOOL = "mcp__agentguard-scope__agentguard_scan_skill"
MAX_EVENT = 131072
MAX_TEXT = 16000
DENY = "AgentGuard pilot: request outside the approved analysis contract."
ASK = "AgentGuard analysis only: review the supplied text and approve this scan explicitly."

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result

def invalid_constant(_):
    raise ValueError("invalid JSON constant")

def output(decision, reason):
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }}

def decide(raw):
    try:
        if not isinstance(raw, bytes) or len(raw) > MAX_EVENT:
            raise ValueError("input size")
        event = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                           parse_constant=invalid_constant)
        if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
            raise ValueError("event")
        if event.get("tool_name") != TOOL:
            raise ValueError("tool")
        provenance = event.get("mcp_server")
        if not isinstance(provenance, dict) or provenance.get("name") != "agentguard-scope" or provenance.get("source") != "project":
            raise ValueError("provenance")
        for key in ("session_id", "tool_use_id"):
            value = event.get(key)
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError("identity")
        args = event.get("tool_input")
        if not isinstance(args, dict) or set(args) != {"skill_markdown"}:
            raise ValueError("arguments")
        value = args["skill_markdown"]
        if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > MAX_TEXT:
            raise ValueError("text")
        if len(json.dumps(value).encode("utf-8")) > 48000:
            raise ValueError("encoded text")
        # Request the host's permission UI; never grant permission.
        return output("ask", ASK)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return output("deny", DENY)

class Tests(unittest.TestCase):
    def event(self):
        return {"hook_event_name": "PreToolUse", "tool_name": TOOL,
                "session_id": "fixture-session", "tool_use_id": "fixture-tool",
                "mcp_server": {"name": "agentguard-scope", "source": "project"},
                "tool_input": {"skill_markdown": "Organize study notes by topic."}}
    def result(self, event):
        return decide(json.dumps(event).encode())["hookSpecificOutput"]["permissionDecision"]
    def test_valid_requests_host_consent(self):
        self.assertEqual(self.result(self.event()), "ask")
    def test_bad_event(self):
        e = self.event(); e["hook_event_name"] = "PostToolUse"
        self.assertEqual(self.result(e), "deny")
    def test_wrong_tool(self):
        e = self.event(); e["tool_name"] = "UnrelatedTool"
        self.assertEqual(self.result(e), "deny")
    def test_missing_provenance(self):
        e = self.event(); del e["mcp_server"]
        self.assertEqual(self.result(e), "deny")
    def test_untrusted_provenance(self):
        e = self.event(); e["mcp_server"]["source"] = "user"
        self.assertEqual(self.result(e), "deny")
    def test_wrong_server(self):
        e = self.event(); e["mcp_server"]["name"] = "other"
        self.assertEqual(self.result(e), "deny")
    def test_missing_session(self):
        e = self.event(); del e["session_id"]
        self.assertEqual(self.result(e), "deny")
    def test_missing_tool_id(self):
        e = self.event(); del e["tool_use_id"]
        self.assertEqual(self.result(e), "deny")
    def test_extra_argument(self):
        e = self.event(); e["tool_input"]["execute"] = True
        self.assertEqual(self.result(e), "deny")
    def test_bad_text(self):
        for value in ("", " ", None, 42, "x" * 16001, "\u00e9" * 8001):
            with self.subTest(value_type=type(value).__name__):
                e = self.event(); e["tool_input"]["skill_markdown"] = value
                self.assertEqual(self.result(e), "deny")
    def test_malformed(self):
        for value in (b"", b"not json", b"[]", b'{"a":1,"a":2}', b'{"a":NaN}', b"\xff", b"x" * (MAX_EVENT+1)):
            self.assertEqual(decide(value)["hookSpecificOutput"]["permissionDecision"], "deny")
    def test_cli_wire_contract(self):
        for event, expected in ((self.event(), "ask"), ({}, "deny")):
            result = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve())],
                                    input=json.dumps(event).encode(), capture_output=True, timeout=5, check=True)
            self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], expected)
            self.assertEqual(result.stderr, b"")
            self.assertNotIn(b"Organize study notes", result.stdout)

def main():
    if sys.argv[1:] == ["--self-test"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if sys.argv[1:]:
        return 2
    try:
        raw = sys.stdin.buffer.read(MAX_EVENT + 1)
        print(json.dumps(decide(raw), ensure_ascii=True))
        return 0
    except Exception:
        print("AgentGuard pilot unavailable; request denied.", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())

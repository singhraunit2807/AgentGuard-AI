# Native host consent pilot (opt-in; not installed)

This adapter implements the documented Claude Code PreToolUse JSON command-hook contract for the existing project-scoped agentguard-scope read-only analysis server. It never executes skills, grants permission, changes tool inputs, writes logs, accesses network or handles credentials. Invalid requests produce deny; structurally valid requests ask the host for user consent. A project provenance label is not cryptographic identity or a guarantee that the MCP implementation is trusted.

## Local activation boundary
Require Claude Code >= 2.1.274, a trusted disposable project, the previously reviewed MCP server configured in that project, and explicit operator approval. Inspect the exact MCP server configuration and executable path before activation. Use only a harmless study-notes fixture. Do not activate this hook globally or replace existing settings. The example below is intentionally not installed; substitute an operator-reviewed absolute Python executable and script path in the command, with correct shell quoting. Use a separate pilot project, not the production repository.

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "^mcp__agentguard-scope__agentguard_scan_skill$",
      "hooks": [{
        "type": "command",
        "command": "<reviewed absolute Python executable> -I -B <reviewed absolute consent_hook.py path>",
        "timeout": 5
      }]
    }]
  }
}
```

Never set automatic permission bypass or an unconditional allow rule. Use host interactive permission mode. No host install, native hook registration, execution enablement, or production update is performed here. A missing hook, host failure or an unmatched tool is outside this pilot's enforcement boundary. For a real host acceptance test, verify the host lists the expected exact tool and project provenance, a benign valid call prompts before dispatch, rejection prevents dispatch, malformed input is denied, approval dispatches only the read-only analysis operation, and the returned report has execution disabled. Record only pass/fail and host version, no raw inputs or secrets. If any expected hook or permission behavior is absent, stop and keep the pilot disabled.

## Offline verification
Run `python -I -B consent_hook.py --self-test`. CI covers the callback and stdin/stdout protocol only. It does not prove native host invocation or OS enforcement. Native Codex support is not implemented by this Claude-specific contract.

Reference: https://code.claude.com/docs/en/hooks (PreToolUse and MCP provenance).

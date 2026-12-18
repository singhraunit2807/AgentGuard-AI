# AgentGuard-AI browser extension (development preview)

## Architecture and boundary
Chrome/Edge Manifest V3 action popup -> user-reviewed text -> future explicit scan action -> displayed result.
Batch 1 is a local UI preview only. Scan is deliberately disabled. There is no network request, storage, telemetry, content script, page access, background worker, or execution capability. No production API or database is modified.

## Eight-step plan
1. Separate extension folder and architecture.
2. Manifest V3 with no permissions at this stage.
3. Branded popup with text input, count, clear and truthful status.
4. Explicit user-controlled selection and input validation.
5. Verify existing API contract and integrate only supported, authorized requests; do not bypass auth or quotas. If unsupported, use an explicit official-site handoff and disclose limitation.
6. Render risk and warnings safely; never render untrusted HTML or execute skill content.
7. Test security boundaries, failures and actual browser loading.
8. Package ZIP and update GitHub evidence after tests.

## Preview installation
Use chrome://extensions or edge://extensions, Developer mode, Load unpacked, and select the browser_extension folder. Do not use the production project root. This preview cannot scan yet. Browser installation and visual testing remain pending.

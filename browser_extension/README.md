# AgentGuard-AI browser extension (local pilot)

Chrome/Edge Manifest V3 popup -> user-pasted text -> bounded local preliminary rule review -> visible warnings. No page scraping, background monitoring, content storage, network requests, telemetry, automatic blocking or execution. No permissions requested.

## Eight-step plan
1. Separate extension architecture and folder.
2. Manifest V3 with no permissions.
3. Branded popup.
4. Manual text selection/paste, length and empty checks, preliminary local rules.
5. Existing API contract inspected. Direct scan requests are restricted to the official website origin. A fixed official scanner link implements an explicit manual handoff, not direct extension API scanning. Direct authenticated integration remains blocked by current production restrictions.
6. Rule score and warnings, safe text-only rendering. No-indicator result does not mean safe; score is not an AI probability.
7. Local and real browser tests.
8. Package ZIP and GitHub evidence.

## API evidence
Public /health returned HTTP 200; /openapi.json listed /api/v1/scan. Repository demo/backend/api/api_guard.py rejects mismatched origins with HTTP 403, "Use the beta website directly". No server, database, quota, origin policy or model changes. Users sign in and submit text manually on the official site; the extension transfers no text or credentials.

## Installation and tests
Use chrome://extensions or edge://extensions, Developer mode, Load unpacked, and select browser_extension. Run node --test browser_extension/tests/local-review.test.cjs with Node.js. No npm install is required. Browser installation testing remains pending. Local review does not inspect archives or dependencies and cannot detect every threat. Closing the popup discards its state.

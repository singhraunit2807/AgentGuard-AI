# Staging OAuth registration handoff

Testing project: AgentGuard-AI-Testing (gqkozhhhzeeoctxqvgbf), verified ACTIVE_HEALTHY. Existing production project is not targeted.

Review-only unpacked extension manifest now has a fixed development public key. Derived extension ID: `mnekihlggpfiknbcbkaipagpknebonnn`. Proposed exact redirect URI: `https://mnekihlggpfiknbcbkaipagpknebonnn.chromiumapp.org/oauth2`. The private key was not retained; this is a development identity, not a store-publishing or CRX signing identity. Do not register it as a production client.

Registration fields, when staging authorization UI and OAuth server are configured:
- Client name: AgentGuard-AI Browser Extension (Staging)
- Client type: Public (PKCE, no client secret)
- Redirect URI: exact URL above, no wildcard
- Dynamic registration: leave disabled
- No changes to production auth configuration.

The available Supabase connector exposes no OAuth-client registration or OAuth-server configuration action. The public discovery endpoint could not be verified; OAuth availability is unknown. Do not modify internal Auth tables or retrieve secret keys to work around the dashboard. A project admin must use the supported Authentication > OAuth Server / OAuth Apps interface in the TEST project. Do not enable it before a staging consent UI and approved Site URL are ready.

The separate API candidate's 14 offline contract tests passed (50324031990). They are not a live login or deployment. The extension still has zero permissions, no OAuth transport, and no token storage. Direct live connection additionally requires tested PKCE client and consent UI, extension-specific signed token authorization, independent staging quotas, and user sign-in/consent. The current candidate reuses production-bound account service code, so it must NOT be mounted against live services or staging tokens without a reviewed configuration isolation change. No public download or production changes.

Official docs: https://supabase.com/docs/guides/auth/oauth-server/getting-started
https://developer.chrome.com/docs/extensions/reference/api/identity

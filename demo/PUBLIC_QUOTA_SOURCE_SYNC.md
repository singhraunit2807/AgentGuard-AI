# Public quota source reconciliation — 23 December 2026

Review branch only. Four runtime files are byte-identical to the verified Vercel production deployment: account_security.py, index.html, auth.html and auth.bundle.js. The matching production quota migration is recorded using its existing database migration version; it must not be reapplied to production. The earlier source auth.entry.js is patched for policy compatibility, but its original bytes did not match the deployed build input. Exact build-source recovery and a reproducible full bundle rebuild remain pending. This branch is not a complete production source snapshot and must not be deployed or merged as-is. No model files, credentials or new dependencies are added.

The isolated database quota test allowed 25 public scans, rejected the 26th, allowed 100 administrator scans and rejected the 101st. Test usage and temporary function changes were rolled back. Authenticated live end-to-end scans were not performed.

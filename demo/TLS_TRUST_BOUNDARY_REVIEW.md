# Secure transport review — isolated pilot

This branch adds a mutual TLS wrapper to the existing loopback review fixture. It requires explicit CA trust, verifies the server IP identity, requires a client certificate, and binds each admitted worker certificate fingerprint to its ephemeral bearer credential. TLS 1.2 is the minimum; there is no plaintext fallback in the TLS client. Both the earlier plaintext fixture and the TLS fixture bind only to loopback and expose only read-only evidence verification, not an administrative endpoint. Execution remains disabled.

The certificates and keys in the tests are generated in temporary directories and used only during tests. They are not production credentials and must not be reused. The supervisor is trusted to supply the correct paths and bindings; no untrusted skill can select these. The TLS test uses a fixed benign snapshot and the existing checkpoint authority. The TLS tests exercise actual local sockets, not a deployment across machines.

## Production trust boundary (not qualified by this pilot)

Require separately administered production PKI, approved private-key custody, scoped workload identities and issuance, automated certificate expiry/rotation and effective certificate revocation, protected endpoint configuration, authenticated management and audit, network isolation and rate limits, and explicit team approval. Certificate pin changes must be authorized. The fixture does not implement live certificate revocation, expiry renewal, a remote listener, or hardware-backed keys. The SQLite authority still shares a local trust boundary; restoring both stores is outside its detected rollback model. For production, qualify the independently protected checkpoint authority, multi-host network partitions and fail-closed behavior, and actual host enforcement. Do not deploy this pilot as a production service.

Run from demo: python -m unittest -v test_tls_review_service test_worker_review_service. The latter is a targeted regression because the shared response and request handling changed.

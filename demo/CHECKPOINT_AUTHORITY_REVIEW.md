# Checkpoint authority and revocation synchronization — local review

A separate SQLite authority fixture holds scope, revision and the current public registry digest. Cooperating clients serialize verification and changes through its transaction and read the current checkpoint on every verification; they do not cache it or accept one from skill input. Existing signatures remain review evidence only. This is local multi-client synchronization, not verified distributed network enforcement.

## Fail-closed boundaries

Missing or unavailable authority, a mismatched registry digest or revision, or a failed checkpoint publication results in denied verification. A successful registry commit followed by failed authority publication intentionally stops verification of both old and replacement keys; do not repair it by trusting the local database. Require separately authorized reconciliation against independent records. Restoring both stores to a matching old version is not detected. The fixtures share one machine and administrative trust boundary and are not independent production custody. A successful verification is a point-in-time result, not a durable authorization or permission to execute.

## Production acceptance

Before deployment, require a separately administered authenticated checkpoint service with a protected monotonic revision, transactional compare-and-swap and independent audit, authenticated control-plane mutations, nonexportable or explicitly approved offline signing custody, and live multi-worker tests covering revocation, partition, stale state, service restart, crash recovery and backup restoration. Never allow an untrusted skill to select a trust root or provide the checkpoint. Do not introduce a public management endpoint or automatically provision keys.

## Test scope

Run from demo: python -m unittest -v test_checkpoint_authority. Tests use two independent client objects, temporary public-only SQLite stores and ephemeral keys. The new tests exercise propagation, publication failure, authority loss, revision mismatch, registry restore and concurrent mutation. A separate targeted Windows regression checks the corrected SQLite connection cleanup in test_persistent_review_keys. No production keys or live database changes.

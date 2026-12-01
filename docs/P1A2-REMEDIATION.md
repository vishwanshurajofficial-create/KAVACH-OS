# P1A.2 — Independent audit finding remediation

Baseline: `dda1b5b4b1409a0d35b522af34053b4fbeca3529` on `security/sr-2-remediation`.
This phase closes the Stage 2G-P1A.1 audit findings. Unprivileged only: no
account creation, no sudo, no LaunchDaemon, no service-identity key
provisioning, no production-state migration. All identity checks in the new
tests are mocked; real OS-principal verification remains NOT RUN.

## Findings closed

- **NEW-1 (P1) — verifier trust-material override.** The envelope spread
  (`{ anchor, ...envelope }`) let a caller replace the authoritative anchor and
  the archived historical public key. Exploit reproduced first
  (`proofs/phase-sr2g-p1a2/new1-verifier-override-repro.mjs`,
  `new1-repro-before-fix.txt`: both cases EXPLOITED), then closed: envelopes are
  allowlist-validated (`ENVELOPE_FIELDS`), trusted material is passed explicitly
  and never from the caller, historical verification selects an archive entry
  but cannot supply key material, and responses must carry an integer epoch so
  the legacy signing domain is a rejected downgrade
  (`new1-repro-after-fix.txt`: both cases REJECTED).
- **NEW-4 (P2) — admission revocation/expiry.** `bind()` on a consumed
  reservation now checks the session exists, is not revoked, has not expired and
  still belongs to the exact `uid:pid:start`; denials carry no capabilities;
  session ids cannot be reserved twice; expired sessions are swept.
- **NEW-3 (P2) — control-channel contradiction.** One direction, decided and
  made consistent across source, install plan, docs and tests: the Core connects
  to the spawner's listening socket (`root:_kavach 0660` in a `0710` directory;
  macOS `connect(2)` requires write on the inode, so the agent uid fails both
  layers), and the request plus the report travel on that connection. The
  ticket is minted into the request frame and echoed in the report. Peer and
  socket-node validators, defined stale-socket handling, resolved-path cwd
  validation, and `reduceLaunchState` make the admission order explicit: no
  `admitted` state before `consume()` binds the kernel identity. The held
  connection design (not a child launch gate) is what enforces "no usable
  authorization before registration": an early connection is HELD with no
  session and no capabilities.
- **NEW-5 (P2) — epochs on the real response path.** `IPCServer` takes a
  signing strategy and `createIPCClient` a response verifier; service mode
  constructs both from the authoritative trust record (`service-core.js`), so
  every managed response carries epoch, key id, connection, session, actor,
  sequence, request hash, response hash and timestamps. The legacy response
  domain is a downgrade the service verifier rejects. A1 keeps the historical
  domain unchanged.
- **NEW-2 (P2) — rotation.** Explicitly deferred (Option B):
  `SERVICE_KEY_ROTATION_UNSUPPORTED` is thrown before any state is touched;
  initial provisioning is the only supported key-establishment operation.
  Complete rotation requires key generation under the real service principal and
  cannot be validated unprivileged.
- **P3.** argv heuristic removed from `isTestProcess` (the `allowTestRoot`
  caller gate is the real boundary); provisioned trust records always carry
  `helpers`; the plist carries no dead `--service-mode` argument (env-activated);
  the 0555 spawner claim corrected; cwd traversal checked on the resolved path;
  session-map growth and session-id collisions handled.

## Evidence

- `proofs/phase-sr2g-p1a2/new1-verifier-override-repro.mjs` — before/after exploit.
- `proofs/phase-sr2g-p1a2/new1-repro-before-fix.txt`, `new1-repro-after-fix.txt`.
- `test/sr2-stage2g-p1a2.test.js` — 31 regression tests, including a real
  managed-channel round trip (ALLOW and signed DENY) verified by the service
  verifier over a real socket with real kernel peercred. Every identity is
  mocked; this is protocol evidence, not OS-principal evidence.

## Explicitly not claimed

No A2/A3/F1 closure. No real cross-UID separation. No publisher authenticity.
The legacy PSK channel remains available to PSK holders in service mode
(unchanged, documented). The spawner remains contract/validator/planner only.

## Open incident

One full-suite run failed 11 tests immediately after the NEW-5 closure; the
failing output was discarded by an over-narrow grep and the failure could not be
reproduced in 12 subsequent targeted and full runs (all green). The count
matches `test/ipc-trust.test.js` exactly (11), which exercises the client
verification path this phase modified. Cause unattributed; an independent
preflight should capture full output and treat any recurrence as a gate.

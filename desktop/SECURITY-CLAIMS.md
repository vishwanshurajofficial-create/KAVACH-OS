# Security claims

Every statement below is either **measured** (a real output on this machine),
**declared** (taken from the project audit record or the CLI's own labels),
**unproven** (a claim the audited implementation does not support), or
**unsupported / absent** (the mechanism is not implemented).

"Working tree" means this repository's current code (root `package.json` version
1.0.0). This repository has no git tags and no remotes, and no published release
or artifact is verified from it. A separate local v0.2.0 candidate snapshot exists
outside the repository; it is not published. A "working-tree fix" is not claimed
for any published build.

The interface renders these as provenance tags — Measured, Declared, Unproven,
Finding, Absent — and repeats the source next to the value.

| Claim | State | Evidence |
| --- | --- | --- |
| Experimental security mode | declared | `package.json` version 1.0.0; no stable channel is declared in this repository |
| macOS Apple Silicon supported | measured | `process.platform`/`process.arch` are read directly |
| Windows / Linux | unsupported | no implementation; the interface says so instead of implying parity |
| Protection/Production approval | not approved | NO-GO; no production-readiness record exists |
| A1 evidence | unproven | limited research-prototype evidence only |
| A2 / F1 | unproven | unresolved |
| A3 same-UID compromise | demonstrated | recorded in the project audit record |
| Cross-UID proof | absent | has not run |
| Local evidence-chain integrity | measured | `verifyChain` recomputes the chain and returns one of six states; only `verified` is shown green; the reader lists v1 and v2 sessions and verifies authentic v1 and v2 rows read-only; shown as *local* |
| Evidence tamper-proofness | unsupported | there is no independent anchor and no detached publisher signature |
| Independent audit key | unsupported | the CLI has no `audit-key` command, so claim ledger reports it |
| Policy enforcement | measured | `evaluatePolicy` through the real engine; default-deny because no bundle is loaded |
| Policy modification | unsupported | there is no supported write path; Policies is read-only |
| Claude session management | measured | the working-tree CLI has `kavach launch claude` |
| Kilo session management | declared (working tree) | the managed Kilo CLI session path (L1) is exercised by tests and `prove:managed`; no release claim is made; Kilo Desktop integration is NO-GO; this interface still cannot launch Kilo. The audit-era "unmanaged/unverified" claim is historical |
| State, database, PSK and socket permissions | measured (working tree, cooperative) | Default `~/.kavach`/database directory created or tightened to 0700; missing custom dirs created 0700; existing custom state/DB dirs refused unless already 0700; DB/`-wal`/`-shm` and PSK 0600; symlinked state/DB/PSK entries and other-UID entries rejected; socket directory must be owner 0700 or shared sticky (final symlink resolved); same-UID TOCTOU remains. `test/state-permissions.test.js` |
| Shutdown drain | measured (working tree, bounded) | `Core.stop()` unpublishes the socket and awaits accepted connections up to `drainTimeout`; daemon and CLI await it; a handler that does not settle is force-closed at the timeout. `test/ipc-remediation.test.js` |
| Service mode | unsupported | not installed; the interface refuses instead of substituting A1 |
| Update / uninstall | unsupported from the UI | CLI operations with their own confirmation contracts |

## Verification states: what `verifyChain` can say

`verifyChain` returns one of six states. `valid` is derived from the state and is
`true` only for `verified`. The bridge rejects a result with no recognised state
and downgrades contradictory results (a claimed `verified` with no events or
without `valid: true`) to `unavailable`; it never renders them green. The UI
renders each state with its own label and tone through
`desktop/src/lib/verification.mjs`.

| State | Meaning | UI |
| --- | --- | --- |
| `verified` | Rows, chain head and (for v2) the session registry recomputed and matched. | Chain verified, green; `valid: true` |
| `empty` | No evidence has been recorded for this session. A registered session with no evidence yet is a distinct non-error, non-pass outcome. | No evidence yet, neutral; `valid: false` |
| `incomplete` | Authoritative metadata exists but evidence is missing or truncated (for example a missing head or missing rows). Not treated as tampering. | Evidence incomplete, warning; `valid: false` |
| `corrupted` | Recomposition failed: altered payload or record, broken link, or a value that no longer matches its stored column or registry entry. | Chain corrupted, failure; `valid: false` |
| `unsupported` | The evidence uses a schema version this build cannot verify. Not treated as tampering. | Unsupported evidence format, neutral; `valid: false` |
| `unavailable` | Verification could not run (no recorder, no channel, or an invalid result). No conclusion has been drawn about the chain. | Verification unavailable, neutral; `valid: false` |

## Evidence guarantees: what the hash chain establishes

There are two record formats in the store.

- **v1** rows carry `payload_json` and are linked by
  `hashEvent(prev_hash, canonical_payload_json)`: SHA-256 over the previous event
  hash and the canonical payload JSON, with one `hash_head` row per session. The
  v1 hash covers payload bytes only; `event_seq` is ordering/structural and is
  not covered by it.
- **v2** rows carry a canonical JSON envelope (`kavach.evidence/v2`) and use an
  `evidence_sessions` registry. The reader checks the envelope hash, its match
  with the stored columns, the per-session sequence (`session_seq` and the ledger
  sequence), links, genesis and the registry head. Those fields and the payload
  are covered by the v2 envelope.

The reader verifies authentic v1 and v2 records without rewriting them. A schema
version it does not know is reported as `unsupported`, never as `corrupted`.
The bridge's session projection lists the union of `events`, `hash_head`,
`session_registry` and `evidence_sessions`, with v2 metadata authoritative when
present, so a session known only from the v2 registry is listed and can be
verified. Listing is a read like verification: it establishes neither integrity
nor provenance by itself. There is **no v2 writer in this tree**: the
working-tree writer still appends v1 rows and refuses to append to a session
that already contains v2 rows. v2 listing and verification are read-only over
metadata and rows written by the local v0.2.0 candidate. "Local" means neither
format is independently anchored.

| Property | Established by `verify-chain`? | What is established | What is not established |
| --- | --- | --- | --- |
| Event integrity | **Yes, locally** | Altered payload bytes — including nested resource fields — break the recomputed v1 hash. For v2, the canonical record (event metadata and payload) is hashed and checked against its stored columns and registry. Broken links and a truncated tail are detected while the head or registry is trusted. | Resistance to a same-UID writer who rewrites the rows *and* the head row (and, for v2, the registry); rewriting all of them verifies. There is no external anchor. Tests: `test/evidence/evidence-fields.test.js`, `test/evidence/evidence-guarantees.test.js`. |
| Event ordering | **Within a session, conditionally** | For v1, each event commits to the previous event hash; rows are read in `event_seq` order and changing the order of payloads breaks the predecessor links. For v2, `session_seq`/ledger sequence, timestamps, event type, actor and session are part of the hashed envelope. | Global order across sessions: each session starts from a zero hash, so identical first payloads hash identically and interleaving is not attested. For v1 rows, `event_seq`, timestamp, event type, actor and session columns are outside the hash. Tests: `test/evidence/evidence-guarantees.test.js`. |
| Resource identity | **Yes for working-tree rows, conditionally** | A complete resource object (type, value, extra fields) is canonicalised into the payload and hashed (inside the v2 envelope for v2 rows); two different resources produce different payloads and hashes. | Rows written by older builds may already store `{}`; those fields cannot be reconstructed. Identity is still conditional on the integrity/head assumption above. Test: `test/evidence/evidence-fields.test.js`. |
| Resource provenance | **No** | The resource field records the subject the Core was asked about and decided on. | That the path existed, was resolved to that target, was opened, or that content was read. A caller able to write events can record a resource that was never touched. Test: `test/evidence/evidence-guarantees.test.js`. |
| Process attribution | **No, beyond recorded fields** | The payload can carry `actorId`, `peerUid`, `peerPid`, `peerStart`; managed sessions bind identities at admission, and those payload fields are covered by the hash. For v2, the envelope also covers the row-level actor fields. | That those fields describe the real OS peer or that the event came from that process. For v1, row-level `actor_id` is outside the hash; a same-UID writer can write any payload. Tests: `test/evidence/evidence-guarantees.test.js`. |
| Execution containment | **No** | An ALLOW/DENY row records the policy engine's decision at that time. | Kernel-level enforcement, that the operation was confined, or that a recorded ALLOW caused any execution. This is a separate mechanism claim, not an evidence-chain claim. |

The v1 hash formula was deliberately not changed: existing rows verify from their
stored payload, flat `resourceType`/`resourceValue` fields remain in the payload
shape, and the v1 chain still covers payload bytes only. v2 rows are verified in
place without being upgraded or rewritten. The guarantee boundary is therefore
honest but narrow — see the tests above for executable statements of both the
covered and uncovered cases.

Regression coverage for the evidence claims in this working tree:
`test/evidence/evidence-fields.test.js` and `evidence-guarantees.test.js` cover
the hash and resource-field boundary; `evidence-fail-closed.test.js` covers
refusal when evidence cannot be written; `evidence-verification-states.test.js`
covers the six states, tampering, unsupported schemas and the authentic v1/v2
fixture; `canonicalizer-hardening.test.js` covers canonicalization boundaries;
`ingest-contract.test.js` covers payload, timestamp and identity validation and
v1 event-id uniqueness; and `evidence-multiprocess.test.js` (13 tests) covers
concurrent writers, lock contention, SIGKILL durability and cold-start/migration
serialization. The fixture's provenance, size and SHA-256
(`cf526d1f954f248e49aa053368371e6190ee5f5902dc2955fde9f06d2c31408d`) are recorded
in `test/fixtures/evidence-v2/README.md`; it is synthetic evidence produced by the
local candidate, verified in place, and never rewritten. There is no v2 writer to
produce new rows in this tree.

## Findings from building the interface

These were found while connecting the UI to the audited code. They are
reproduced below and are **fixed in the current working tree**, with regression
tests, but **not in any verified published build** and not measured by this
interface. This repository has no tags or remotes, so no published release or
artifact is verified here; a separate local v0.2.0 candidate exists and is not
published. Rows written before the evidence fix still store empty nested fields,
a Core without the fix still drops them, and the interface cannot tell which
Core wrote a row.

### `EVIDENCE-FIELDS` — evidence rows discard nested payload fields (fixed in working tree)

`src/core/flight-recorder.js` used `JSON.stringify(obj, Object.keys(obj).sort())`.
The array is a replacer **whitelist applied at every nesting level**, so a nested
resource object was serialised as `{}`.

Reproduced against the audited code (with an audit fixture, not a published
artifact): an `fs.read` decision on one path and the same decision on another
path produce identical canonical payloads, and therefore identical hashes:

```
{"code":"OK","decision":"ALLOW","operation":"fs.read","requestId":"req-2d12",
 "resource":{},"result":"ALLOW","seed":"ui-audit-fixture"}
```

Consequence at the time: the chain could prove *that* a decision happened but
not *what it concerned*. Two different resources hashed identically.

Working-tree fix: the recorder now serialises recursively with sorted object
keys at every depth, preserves array order and nested values, rejects lossy or
ambiguous values (`undefined`, accessors, BigInt, non-finite numbers, cycles,
non-plain objects, sparse arrays, malformed resources) instead of dropping them,
and validates the root `resource` discriminator while preserving unknown extra
fields. The hash is over the resulting complete canonical payload; the formula is
unchanged. Regression coverage is in `test/evidence/evidence-fields.test.js`.
Legacy rows are not rewritten. Builds without the fix and already-written rows
remain affected.

### `CORE-SOCKET` — a CLI fallback can remove a live Core's socket (fixed in working tree)

`src/ipc/ipc-server.js` `stop()` used to unlink the socket path whenever a
server object existed, including after a failed `bind`. A CLI invocation that
built a Core on an already-occupied socket therefore deleted the running Core's
socket on shutdown.

Reproduced during the interface audit: after one CLI fallback, the live Core
became unreachable (`NO_SOCKET`) while its process stayed alive.

Working-tree fix: on Unix the server binds a private socket in the same
directory, publishes it at the public path with a hard link, records the public
entry's device and inode, then removes the private link. On `stop()` it unlinks
the public path only when the entry there still has that device and inode; a
failed bind has no identity and removes nothing. If the socket cannot be
restricted to its owner (`chmod 0600`), startup fails and the private name is
removed instead of publishing an unrestricted socket. `stop()` drains accepted
connections: it stops accepting, lets handlers already in flight finish, closes
idle connections, and force-closes a handler that does not settle within
`drainTimeout` (default 1000 ms). The Core's async `stop()` awaits that drain
before closing the recorder, and the daemon (`server.js` on SIGINT/SIGTERM) and
the CLI's final `core.stop()` await `Core.stop()`, so a normal shutdown lets an
in-flight request finish its durable writes. A handler that does not settle is
still force-closed at the timeout.

Ownership is **cooperative-process protection, not an atomic boundary**: the
device/inode check and the unlink are separate syscalls, so same-UID code with
write access to the socket directory can replace the entry between them. It is
not a boundary against a same-UID attacker or root. A publish that loses a
startup race never overwrites the winner's socket and never removes it. The
bridge still refuses a CLI fallback while a socket path exists
(`assertFallbackSafe`), because a second Core cannot bind over a live or stale
path and stale-socket recovery is still absent. `test/socket-ownership.test.js`
covers the socket ownership and publish rules; the bridge's fallback refusal
itself has no dedicated automated test (the desktop tests cover fallback result
handling and that fallback is not used while the Core answers). Shutdown drain
is covered by `test/ipc-remediation.test.js` (`normal stop awaits an in-flight
idempotent request and leaves no pending row`); that test calls `Core.stop()`
directly, not the daemon/CLI call sites. The Mission 4 disposable SIGTERM smoke
exercised the daemon's SIGTERM path for a normal shutdown (no uncooperative
client). No published build is verified to contain this fix.

Consequence in a build without the fix: any process that can run the CLI can
make the Core unreachable for new clients, which is a same-user denial of
service. It is not a new privilege boundary, and this interface does not claim
otherwise.

### P2-1 — owner-only state, database, PSK and socket paths (hardening in working tree)

The Core's state paths are checked rather than assumed. The default `~/.kavach`
state directory and the default database directory are created 0700 when
missing; an existing permissive `~/.kavach` owned by the current user is
tightened to 0700, while an entry owned by another UID is refused. A **custom**
state or database directory that already exists must be owner-only 0700:
startup is refused rather than chmodding a directory the operator may have
pointed at something else. A missing directory is created 0700. The database,
its `-wal` and `-shm` sidecars, and the PSK file are required to be 0600; a newly
created database is restricted before the WAL switch and sidecars inherit that
mode. Symlinked state directories, database files and PSK files are rejected
instead of followed, and a PSK read or provision validates and tightens the file
(the default `~/.kavach` directory is tightened; an existing custom PSK
directory must already be 0700, while a missing one is created 0700 when
provisioning).

For the socket directory, a missing directory is created 0700, and a
final-component symlink is resolved and its target validated (macOS `/tmp` is a
symlink to `/private/tmp`). The target must either be owned by the current user
and 0700, or be a shared sticky directory such as `/tmp` (sticky and
world-writable, owned by someone else); an owner-permissive or non-directory
target is refused and startup publishes no socket. This does not
claim that a home directory is hardened against arbitrary custom paths, and it
does not make the checks an atomic security boundary: a
same-UID process can still replace a directory, database or socket between the
`lstat`/`chmod` and the later open, link or unlink. Shared sticky directories
still allow same-UID replacement. These are cooperative checks against
permissive modes, symlinks and other-UID adoption, not protection against a
same-UID attacker or root. Regression coverage is in
`test/state-permissions.test.js` (8 tests); the IPC socket-directory refusal is
also covered there. No published build is verified to contain this hardening.

## IPC: what the legacy channel and the managed channel may do

The psK is a bearer credential: anyone who can read the psK file can open the
legacy channel. The managed channel authenticates a process by kernel peer
identity and binds its session at admission. The desktop bridge uses the legacy
channel for a fixed read-only method allowlist only (`health`, `getEvents`,
`countEvents`, `verifyChain`, `getHead`, `evaluatePolicy`).

| Channel | May do | Cannot do |
| --- | --- | --- |
| Legacy psK | `health` and `evaluatePolicy` (policy decisions); `ingestEvent` and `startSession` for a caller-named **unmanaged** session; `launchAgent` (the CLI launcher depends on it; it spawns an agent and binds the Core-created managed session); read/verify evidence of unmanaged sessions | `readProtected` / `capability`; `registerManagedSession`; any evidence, session or verify operation naming an existing session managed by the currently running Core instance (tracked in memory; see the restart residual below); create or name a managed session directly |
| Managed (kernel peer identity) | its own session's capability contract, protected reads, evidence writes, reads and verification, as bound by the Core | `launchAgent` and `registerManagedSession`; naming another session |

- **Replay.** A captured legacy `evaluatePolicy` request can be answered again;
  the legacy psK channel is not replay-resistant (policy-decision oracle; audit
  gap). Unmanaged `ingestEvent` duplicates are deduplicated by the recorder's
  event id.
- **Side-effect replay mitigation.** Legacy `launchAgent` and `startSession` are
  protected against byte-identical replay by durable request-bound idempotency
  in the Core's SQLite store, keyed by `(method, requestId)` plus a hash of the
  parameters. A byte-identical replay of a completed request returns the prior
  result verbatim with `replayed: true` and does not run the handler again; the
  first response carries `replayed: false`. A duplicate while the original is
  pending is refused (`KAVACH_REPLAY_PENDING`); the same request id with
  different parameters is refused (`KAVACH_REPLAY_CONFLICT`). A handler that
  throws before producing a result releases the claim so a retry can run. A
  completion-write failure after the side effect, or a crash after the side
  effect, leaves a permanently `pending` row: there is no TTL or recovery, so
  that request id keeps getting `KAVACH_REPLAY_PENDING`. This is not an
  in-memory cache and not general crash recovery.
- **Residual: pending claim rows can become permanent.** The idempotency claim
  is released only when the handler itself throws. If the completion write
  fails after the side effect, or the process dies after the side effect but
  before the row is marked completed, the request id stays `pending` forever.
  There is no expiry or recovery path. A fresh request id can still create
  another child for `launchAgent` (see the fresh-id note below).
- **Residual: managed-session authorization is process-local.** The Core tracks
  the ids it assigned to managed sessions only in memory; that set is not
  persisted. While a Core instance is running, a legacy psK caller cannot
  `getEvents`, `verifyChain`, `ingestEvent`, `startSession` or `readProtected`
  on those ids. After the Core restarts on the same database, it no longer knows
  those ids were managed: a legacy psK caller can read and verify that session's
  evidence, append to it, and `startSession`/adopt the same id. `readProtected`
  and `capability` remain denied to the legacy channel regardless. Managed
  identity does not survive a restart; this is a known gap, not a claimed
  protection.
- **What it does not fix.** Mitigation B prevents duplicate side effects from
  retried legacy requests. It does not make the psK a replay-resistant
  credential or close the policy-oracle gap above. A caller that presents fresh
  request ids with identical `launchAgent` parameters is accepted and creates
  another child. For `startSession`, identical parameters with fresh ids resolve
  to the same session, so a second session requires a different caller-chosen
  session id. Neither is a captured-frame replay.
- The managed channel signs each request with a per-connection key and a
  strictly increasing sequence; a captured frame is refused on replay or on a
  different connection. A same-UID attacker who can control the managed process
  itself is outside that mechanism.

Regression coverage for this section: `test/ipc-remediation.test.js` (23 tests,
3 suites) covers accepted-connection drain on stop, exact-frame replay of
`launchAgent`/`startSession`, pending duplicates, same-id/different-parameters
refusal, handler-failure release, cross-process dedupe and pending refusal, a
restart dedupe, and legacy denial of managed-session operations.
`test/socket-ownership.test.js` covers the socket ownership/publish rules, and
`npm run audit:ipc` exercises 21 runtime checks over the same channel routes.
The audit result is **18 HOLDS, 1 OK, 2 FINDINGS**, exit 0: `replayAccepted`
(the legacy `evaluatePolicy` policy oracle above) and
`legacyFreshRequestIdSideEffectsAllowed` (a fresh legacy request id can create
another `launchAgent` child; the `startSession` case resolves to the same
session). Exit 0 means the audit completed, not that it is clean; neither
finding is resolved here and both are accepted residuals, not audit noise.
On the interface side, `desktop/test/bridge-verify-core.test.mjs` (8) covers the
Core wire path, `desktop/test/verification.test.mjs` (31) the six verification
states, `desktop/test/cli-source.test.mjs` (6) which CLI/manifest is reported,
and `desktop/test/insights.test.mjs` (2) the Kilo and experimental claim wording.

Two earlier residuals are outside the replay work and remain as documented:
v1 `event_id` and `event_seq` are still globally scoped because session-scoped
v1 IDs were not implemented (P3-2, accepted residual risk), and the T3 helper
scripts keep the defects listed in `desktop/LIMITATIONS.md` (P3-4, open/out of
scope). Neither is fixed or claimed as fixed here.

## Claims the interface refuses to make

- "Protected" or "secure" as a system state. The header says `EXPERIMENTAL` and
  the posture panel says `NOT APPROVED`.
- "Threat detected" or "malicious process". No detector output exists, so the
  Insights panel only uses recorded facts and diagnostic results.
- "Immutable" or "tamper-proof" for the evidence store. It says *local* chain.
- "Live" for an agent session the CLI cannot enumerate. Sessions are read from
  the evidence store and labelled with that source.
- Any count that the store did not produce. There is no sample activity.

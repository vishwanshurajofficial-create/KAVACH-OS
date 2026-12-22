# KAVACH OS — Submission Readiness Report

**Mission 4 closeout — controlled experimental submission**

| Field | Value |
| --- | --- |
| Report date | 2026-12-20 (IST) |
| Deliverable | This report plus the final working tree and the synchronized documents under `desktop/` |
| Branch / HEAD | `feat/kavach-desktop-ui` / `ad696309e81cfbe9b281368f8418d04c0055af14` |
| Verdict | **READY FOR CONTROLLED EXPERIMENTAL SUBMISSION** |

> **Not production ready.** This submission does not establish production-grade
> containment, host protection, or release readiness. A1 is supported only by
> limited research-prototype evidence, A2 and F1 remain unresolved, and A3 is
> demonstrated. The two IPC audit findings remain open as accepted residual
> risk. Read section 16 before running or demonstrating anything.

This report replaces the earlier SR-0 submission-audit text. That text assessed a
different revision (`p1-time-travel` at `9e40620`) and must not be used as
evidence for the current working tree.

## 1. Scope of this submission

Mission 4 was a closeout pass: replace the stale readiness report, synchronize the
test/claims/limitations documents with the final measurements, perform two
submission smoke checks, and package the result. It added no features, changed no
architecture, and removed no tests or claims. The only non-documentation working
tree changes in this pass were two truthfulness fixes, both under `desktop/`:

- `desktop/src/lib/claims.ts` — the CORE-SOCKET statement now says the bridge
  fallback refusal has no dedicated automated test, and points to the socket
  ownership regression test for the socket rules.
- `desktop/scripts/seed-demo.mjs` — prefers `~/.kavach/events.db` (legacy
  `kavach.db` fallback) when copying a recorded database, and uses the canonical
  `network` resource type required by hardened evidence ingestion. The first
  seed-demo run exposed the old `host` fixture value; the fixture was corrected
  and the seed/bridge smoke then passed.

`desktop/dist` was rebuilt at 17:19 IST after the claims-text change, and the
desktop tests were re-run. Those two source/script edits are the exceptions to
the earlier documentation-only freeze and are included in the accounting below.

This is **not a release**. No artifact, tag, push, release note, installer, or
publication was produced. The pre-existing local branch
`release/v1.0.0-rc1` (at `9e40620`, checked out in `../kavach-rc1`) predates this
work, does not contain `ad69630` or the 34 modified files, and was not touched.
Do not use that branch, its worktree, or a clone of it as evidence for the
current results. All measurements below describe this uncommitted working tree.

## 2. Git safety record

Recorded at the end of Mission 4 with read-only Git commands:

| Item | State |
| --- | --- |
| Branch | `feat/kavach-desktop-ui` |
| HEAD | `ad696309e81cfbe9b281368f8418d04c0055af14` |
| Commits in repository | 4 (`56cdc5c`, `f9612a9`, `9e40620`, `ad69630`) |
| Modified tracked files | 34 |
| Untracked entries (`git status`) | 67 (includes `node_modules/` as one entry, `package-lock.json`, generated/helper material and documents) |
| Staged files | 0 |
| Deleted / renamed tracked files | 0 / 0 |
| Tags / remotes | 0 / 0 |
| Git operations not performed | `add`, `commit`, `push`, `tag`, `reset`, `clean`, `stash`, branch switch, worktree change |

Pre-existing uncommitted work was left in place. No destructive Git operation or
history rewrite was performed. The 34 modified tracked files include all work
reviewed in Mission 3 and this closeout; nothing was reverted to make the tree
look cleaner. The count rose from the auditor's intermediate 33 when closeout
updated `desktop/VISUAL-AUDIT.md` (and a matching `desktop/TEST-REPORT.md`
pointer) to record that the ad-hoc Playwright screenshots and scripts under
`/tmp` are no longer retained.

Packaging consequences that follow from the uncommitted state:

- `package-lock.json` is **untracked** but was present for the clean-copy check.
  It must be included in any future commit if `npm ci` is to remain reproducible.
- `desktop/dist` is generated and ignored; it is not part of the committable
  change. It was rebuilt locally for the UI check.
- The root repository has no top-level `.gitignore`, `README.md` or `LICENSE`.
  Untracked material includes `node_modules/` and large proof/helper artifacts.
  Any future commit must stage explicit paths, never a blanket `git add .`.
  Licensing, public README and artifact-hygiene decisions were not made in this
  closeout and remain part of the separate release review.

Other local branches and worktrees, including the two pre-existing worktrees
under `/Users/vishwanshuraj/Desktop/kavach-rc1` and `.../kavach-sr2`, were not
modified. The `kavach-sr2` worktree is a separate local v0.2.0 candidate; it is
not published and is not this submission's HEAD. Existing prunable worktrees
under `/private/tmp/kavach-r4-verify/` were also left alone.

## 3. Project overview

KAVACH OS is a local, macOS-first research prototype for observing and
constraining AI coding agents and for recording what happened in a verifiable
local ledger. It combines:

- a Core process that owns policy evaluation, protected reads, evidence
  recording and IPC authority;
- runtime adapters and a managed-execution supervisor (Seatbelt isolation on
  macOS) with a capability protocol and an isolation backend;
- a Flight Recorder and SQLite evidence store with hash-chained events,
  idempotent request handling and multi-process access;
- an authenticated local IPC interface (legacy PSK channel and a managed
  per-channel protocol);
- a React/TypeScript desktop Security Command Centre that projects the evidence
  store and talks to Core through a loopback bridge.

The submission is the **working tree** described in section 2, tested on macOS
27.2.1 (build 26B131), Apple Silicon arm64, Node.js v24.21.0. The root package
declares `kavach-os` 1.0.0 and the desktop package declares
`kavach-command-centre` 0.1.0; neither declares an `engines` field. Windows and
Linux were not tested. There is no cloud backend. This is experimental security
research software, not an endpoint-security product.

## 4. Threat model and containment status

The audit labels below are the project's own; they are used consistently in
`desktop/SECURITY-CLAIMS.md`, `desktop/LIMITATIONS.md`, and the finding ledger.
They are the gate for the verdict and are not closed by the passing test matrix.

| Label | Attack path | Current status |
| --- | --- | --- |
| **A1** | A managed agent and its descendants stay inside the Seatbelt profile; protected reads/writes and stage writes are denied. | Only **limited research-prototype evidence**. It is not a general containment guarantee for every harness, descendant or configuration. |
| **A2** | An independent process that the agent causes the operating system to launch. | **Not contained.** Demonstrated in the audit: a native LaunchServices call launched a reader with `ppid=1` and the reader could read protected bytes. Unresolved. |
| **A3** | An unrelated same-UID process (or debugger) accesses state directly. | **Not isolated.** Demonstrated: it can read or rewrite the stage, evidence database, policy, trust material and active marker. Permissions and socket ownership do not stop a same-UID actor. |
| **F1** | A concrete LaunchServices/`NSWorkspace` pivot for A2. | **Reproduced and unresolved.** `/usr/bin/open` was denied; the `NSWorkspace openURL` path was not. |

A production-grade cross-UID containment claim has **not** been established, and
no such claim is made here. A1 evidence is limited; A2, A3 and F1 are known open
threat-model items. The controlled-experimental verdict accepts these limits
explicitly; it does not reinterpret them as fixed.

## 5. Core architecture

| Part | Role |
| --- | --- |
| Core (`src/core/kavach-core.js`) | Owns policy decisions, protected-read orchestration, evidence append/verification, sessions, checkpoints, replay and idempotency. |
| CLI and IPC (`src/cli.js`, `src/server.js`, `src/ipc/`) | Local commands and Unix-domain socket service. `src/server.js` requires `KAVACH_IPC_SOCKET` and `KAVACH_DB_PATH`; the CLI defaults its socket to `~/.kavach/kavach-core.sock` unless `KAVACH_IPC_SOCKET` is set. |
| Policy and protected reads | `src/core/policy-engine.js`, `protected-read.js`, `read-broker.js` and related modules. A protected read is gated on a durable evidence write (section 8). |
| Evidence and replay | `src/core/flight-recorder.js`, `evidence-v2.js`, `replay-engine.js`, `checkpoint-engine.js`, `action-context.js`, `channel-policy.js`; recorder state lives in SQLite under the operator home. |
| Runtime and isolation | `src/runtime/` (capability protocol, contract, supervisor, isolation and compatibility) and `src/native/` for macOS-specific checks. Kilo is integrated as an L1 managed path (section 10). |
| Desktop | `desktop/bridge/` (loopback HTTP bridge and read-only projection) and `desktop/src/` (React 19 + TypeScript + Vite). The interface is a view and control surface, not an additional security engine. |

The Core is the authority for evidence, policy and protected reads. Adapters and
runtime requests cannot grant themselves access, supply identity, read secrets,
create a session without Core, launch without the isolation backend, or become
“protected” through an environment label (`KAVACH_MANAGED=1` is a label, not
proof). The desktop cannot start Core, launch Kilo, or modify policy.

State is local: the evidence store is SQLite (WAL) with durable idempotency
records; state/socket/DB/PSK ownership rules landed under P2-1. Details and
residuals are in sections 6, 7 and 15.

## 6. Evidence integrity design

- **Storage.** SQLite evidence database (`~/.kavach/events.db` by common
  convention), WAL mode, owner-only state permissions, and a durable
  `idempotent_requests` table. Multi-process opens and appends use
  `BEGIN IMMEDIATE` with busy retry; migrations are additive.
- **v1 chain.** A v1 record is chained as
  `sha256(previousHash + payloadJson)`. The v1 writer remains the default writer
  in this tree.
- **v2 chain.** A v2 record uses schema `kavach.evidence/v2`, ledger schema
  `kavach.evidence.ledger/v1`, and is hashed as
  `sha256("kavach.evidence/v2\n" + recordJson)`. v2 is **read/verify only** here.
- **Verification contract.** Verification returns
  `{ valid, state, known, events, lastValidSeq, corruptedSeq, reason, headSeq,
  headHash, schemaVersions }`, with states `verified`, `empty`, `incomplete`,
  `corrupted`, `unsupported` and `unavailable`. `valid` is true **only** for
  `verified`. A missing or uninitialized session is reported as `empty` and
  `known:false`, distinct from a registered-but-empty session
  (`known:true`); a missing row or head is `incomplete`; a broken chain is
  `corrupted`; an unknown schema is `unsupported`, not tampering; an
  unavailable store is never valid.
- **No verification rewrite.** Verification does not rewrite the records it
  reads. The authentic candidate v1/v2 fixture is verified in place, its hash
  digest matches the recorded candidate artifact, and tampering with a v2 record
  is detected. An unknown schema is reported as unsupported rather than
  corrupted.
- **Idempotency.** Request-bound idempotency records durably cover managed and
  legacy idempotent requests. Repeated request IDs are answered or refused with
  pending/conflict errors rather than repeating side effects. This does not
  remove the P2-3 legacy residual (fresh IDs can still launch; see below).
- **Fail-closed evidence.** Protected bytes are released only after the
  corresponding evidence row is durably inserted. This is covered by four
  adversarial tests; see section 8.
- **Multi-process behavior.** The multiprocess suite (13 tests) exercises
  concurrent opens, including serialized additive migration of a pre-v2 ledger.
  The tests do not prove correctness on NFS or under soak, and they do not
  distinguish `BEGIN IMMEDIATE` from a plain `BEGIN` by themselves; correctness
  rests on the transaction discipline plus these tests.

What the chain does **not** prove: it does not prove that the recorded resource
was actually the source of the data, that no other process read it, that the
recorded execution was contained, or that the ledger has an independent anchor.
A same-UID actor can read or rewrite the database and the policy/trust files
(A3). Section 15 lists these limits in full.

## 7. IPC architecture and audit posture

- **Transport.** A Unix-domain socket owned by the operator. The bridge is
  loopback-only (`127.0.0.1`). The socket and its directory are protected by the
  P2-1 ownership rules: missing state dirs are created 0700, existing permissive
  custom dirs are refused rather than silently chmodded, files are 0600, and
  symlink/foreign-UID targets are rejected. Shared sticky socket directories are
  allowed within those rules.
- **Legacy channel.** PSK-authenticated legacy IPC remains available. The PSK is
  a bearer credential under same-UID access, and the legacy path retains the P2-3
  replay surface. The two audit findings below are about this path.
- **Managed channel.** Managed sessions use the kernel peer identity plus a
  per-channel MAC key, HMAC-SHA256 authentication, a strictly increasing
  sequence number, and no legacy fallback. Session authorization is held in
  memory in Core.
- **Request handling.** Idempotent requests are durably recorded; shutdown drain
  (P2-A) awaits accepted in-flight work before Core exits. Normal daemon SIGTERM
  was exercised once in Mission 4; the CLI/SIGINT process paths and a
  drain-timeout with an uncooperative client were not.
- **Bridge fallback.** The desktop bridge may fall back to the CLI on some reads
  only when no Core socket path is present. Refusal when a socket path is set is
  a bridge decision; the socket ownership rules have a regression suite, but the
  bridge refusal itself has no dedicated automated test. Stale-socket recovery
  is not implemented.

`npm run audit:ipc` reports 21 runtime checks: **18 HOLDS, 1 OK, 2 FINDINGS**,
with exit code 0. The findings are:

1. `replayAccepted` — the legacy `evaluatePolicy` path is a policy oracle: a
   captured legacy request can be replayed to obtain a decision.
2. `legacyFreshRequestIdSideEffectsAllowed` — a legacy request with a fresh
   request ID can still create side effects, including additional `launchAgent`
   children.

Exit code 0 means the audit ran, not that the implementation is clean. These two
findings are accepted residual risk under P2-3 and are not hidden by the
idempotency work. This is a project self-audit, not an independent third-party
security audit or certification.

## 8. Protected-content fail-closed behavior

The enforceable invariant in this tree is specific: **protected content is
released only after its specific evidence row has been durably inserted**. A
blocked INSERT, a returned non-inserted status, a rejected append, or a
corrupted result must withhold the bytes and leave an observable failure.

`test/evidence/evidence-fail-closed.test.js` (4 tests, all passing) exercises
the invariant adversarially:

1. a blocked INSERT yields FAILED, returns no bytes, leaves no forged evidence,
   and records a security failure;
2. a blocked security-event write is counted, warned about, and never silently
   lost;
3. a blocked direct `readProtected` write withholds bytes instead of returning
   ALLOW;
4. `_recordSecurityEvent` reports rejected promises and returned corruption
   separately.

This is a fail-closed **evidence-path** property. It is not a claim that the
protected file cannot be read by a same-UID process directly (A3), and the
evidence chain does not prove that no read occurred. Verification of missing
evidence is covered separately by P1-2 and never becomes an affirmative `valid`;
the verification contract and bridge/UI states are covered by the evidence
verification-state tests and desktop tests.

## 9. v1/v2 evidence compatibility

| Aspect | v1 | v2 |
| --- | --- | --- |
| Writer in this tree | Yes; remains the default writer | **No v2 writer** |
| Reader/verifier | Yes | Yes (read/verify only) |
| Chain hash | `sha256(previousHash + payloadJson)` | `sha256("kavach.evidence/v2\n" + recordJson)` |
| Schema markers | Legacy records | `kavach.evidence/v2`; ledger `kavach.evidence.ledger/v1` |
| Authentication | Established v1 behavior | Authentic candidate fixture verifies; tamper is detected; unknowns are `unsupported` |

The v2 reader was exercised with a genuine candidate fixture: an authentic
candidate v1/v2 fixture verifies without rewriting and matches the recorded
artifact digest; tampering with an authentic v2 record is detected, and an
unknown schema is unsupported rather than tampered. The tree ships no v2 writer; a
separate local v0.2.0 candidate worktree (branch
`fix/kavach-v020-publication-defects` at `e3db2b7`, checked out under
`../kavach-sr2`) supplied the candidate records. That candidate is not published
and is not this submission's HEAD. The v2 read path is outside the P3-1 input
bounds hardening, so it is not a hardened parser guarantee.

## 10. Kilo integration

The Kilo path is L1 managed execution on macOS. `npm run test:kilo` passes
**8 tests / 1 suite** and exercises the plugin/tool wiring against Core with a
fixture child; it is not the proof of the real-CLI path. The declared
`@kilocode/plugin@7.8.17` npm dependency resolves the plugin so the root clean
clone does not require a `.kilo/node_modules` checkout. PSK verification was not
weakened for these tests. The real Kilo CLI plus `sandbox-exec` path is exercised
by `npm run test:managed`, which passes **1 test / 1 suite** on this host but is
host-conditional and skips where the real Kilo CLI or `sandbox-exec` is absent
(it needs both). Kilo Desktop is **NO-GO**; the desktop interface has no Kilo
launch path and makes no such claim. No Kilo production containment claim is
made, and the measured L1 tests are not a substitute for the unresolved A2/F1
paths.

## 11. Desktop interface

The Security Command Centre is a seven-screen desktop console (Overview, Agent
Sessions, Security Activity, Policies, Evidence, Diagnostics, Settings) served by
a loopback bridge and a Vite renderer. It reads the evidence store and calls Core
for live chain verification and policy evaluation through the bridge. It cannot
start Core, launch Kilo, or modify policy or evidence. An instance label
(`demo` in the seed) is rendered in the header so a seeded store cannot be
mistaken for the operator's real store. The interface carries the same A1/A2/A3/F1
and NO-GO claims as this report; its CORE-SOCKET caveat was corrected in this
closeout.

Verification for this pass: desktop tests **80 pass, 0 fail** across 7 files;
typecheck passes; Vite build succeeds at 1694 modules, 323.06 kB JS / 35.71 kB
CSS (gzip 96.35 / 9.44 kB), 581 ms. The build was re-run at 17:19 IST after the
claims-text change; the earlier 322.99 kB measurement is superseded.

Coverage boundaries that remain visible:

- there is no browser regression suite; the visual checks were ad-hoc Playwright
  work, and accessibility/contrast and VoiceOver checks are not complete;
- the bridge fallback refusal is not covered by a dedicated automated test;
- the demo seed and bridge API were smoke-tested (section 12), not a live
  browser session;
- the UI's browser rendering and click-through behavior were not re-verified in
  Mission 4; the demo smoke covers the seed, the API surface and clean shutdown.

The seed fixture contains 22 chained events across three sessions
(`claude-4f2a1c9e`, `claude-7c1b0d42`, `kilo-9b7d2e41`); it uses the `demo`
instance and fixture payloads. A live policy evaluation is a Core call through
the Policies screen; the seed does not invent policy decisions. The seeded
`PROTECTED_ROOT` denial is an illustrative record; byte withholding is proven by
the fail-closed tests in section 8, not by that record.

## 12. Verification results

Platform: macOS 27.2.1 (26B131), Apple Silicon arm64, Node.js v24.21.0. Counts
are per command; suites overlap between commands, so they must not be added to a
unique total. Root preflight discovers 41 test files, one of which
(`test/evidence/t3-bridge-direct.test.js`) is a manual diagnostic rather than a
`node:test` suite. Root `npm test` runs a fixed subset of suites; the Kilo,
managed-session and read-broker suites and the additional T3/evidence-pipeline
suites run under their own commands (see `desktop/TEST-REPORT.md` for command
scope).

| Check | Result |
| --- | --- |
| Root `npm test` | **301 pass, 0 fail**, 38 suites |
| Evidence `npm run test:evidence` | **173 pass, 0 fail**, 33 suites |
| Broker `npm run test:broker` | **39 pass, 0 fail**, 3 suites |
| Managed `npm run test:managed` | **1 pass, 0 fail**, 1 suite (host-conditional: real Kilo CLI + `sandbox-exec`) |
| Kilo `npm run test:kilo` | **8 pass, 0 fail**, 1 suite |
| Replay / drain `npm run test:replay` | **23 pass, 0 fail**, 3 suites |
| Multiprocess `npm run test:multiprocess` | **13 pass, 0 fail**, 1 suite |
| Desktop `npm test` | **80 pass, 0 fail**, 7 files |
| Desktop typecheck | pass |
| Desktop build | pass; 1694 modules, 323.06 kB JS / 35.71 kB CSS, 581 ms |
| IPC audit `npm run audit:ipc` | **18 HOLDS, 1 OK, 2 FINDINGS**; exit 0. Not a clean result. See section 7. |
| Clean-copy reproducibility (Mission 4) | **PASS** — root copy without `.git`, `node_modules`, `.kilo`, generated caches/logs; `npm ci` exit 0 (46 packages); `npm test` **301/301, 38 suites**; `.kilo` absent |
| SIGTERM shutdown smoke (Mission 4) | **PASS** — `src/server.js` on disposable home/db/socket; authenticated health returned `{"status":"ok","recorder":true}`; `SIGTERM` exit 0; socket removed; state dir 0700; PSK/DB 0600; log ended `[KAVACH] Core stopped.`; the operator's normal instance was not used |
| Demo seed/bridge smoke (Mission 4) | **PASS at seed/API level** — the seed was run twice, the first run exposing the stale `host` fixture and the corrected run passing. Disposable `HOME`, `provision-psk`, `seed-demo`: 22 chained events / 3 sessions, all `valid=true`; bridge `/api/health` OK; `/api/sessions` listed all three IDs; `/api/state` served; bridge and demo Core stopped cleanly, socket removed. No browser session. |

Mission 4 ran the two required smokes (clean-copy reproducibility and SIGTERM)
once each. The additional demo seed/bridge check ran the seed twice: the first
run exposed the fixture defect and the corrected run passed. Mission 4 did not
re-run the full matrix. After the frozen matrix, the only source/script edits
were the desktop claims text and the demo fixture/path; desktop
tests/typecheck/build were re-run after the claims edit, and the corrected seed
was used for the demo smoke. The root suite was not re-run because no root source
changed after its frozen matrix and clean-copy run. The desktop clean-install and
demo browser path were not re-run in Mission 4 (desktop tests used the installed
`node_modules`). As an independent closeout check, the auditor also ran fresh
`npm ci` (46 packages) and `npm run test:kilo` (8/8, exit 0) in its own clean
no-`.kilo` copy; it did not re-run the other suites there.

## 13. Security audit results

The security record is the Mission 2 finding set (12 items, carried in the
ledger below) plus the IPC runtime audit and the desktop claim review. The
runtime audit's two findings are real and remain accepted under P2-3; the audit's
exit code must never be presented as a clean result. The project has not had an
external third-party penetration test or certification. Mission 4 included an
independent read-only verification pass over test counts, P2-1 behavior,
clean-copy and SIGTERM evidence; that is internal verification, not external
certification.

Earlier security-audit work that produced this state included the P1 fail-closed
and verification-state fixes, the P2-1/P2-2/P2-3/P2-4/P2-5/P3 remediation, and
the two UI audit findings (EVIDENCE-FIELDS and CORE-SOCKET). The IPC audit is
scoped to IPC runtime checks; it is not proof that no other issue exists. The
threat-model statuses in section 4 and the accepted/open residual list in
section 15 are part of the audit result, not caveats outside it.

## 14. Finding ledger (12 Mission 2 findings)

Status vocabulary: **FIXED AND TESTED**, **ACCEPTED RESIDUAL RISK**, **OPEN**,
**OUT OF SCOPE**. “Fixed” refers to the finding as scoped; the residual column
records what remains.

| ID | Finding | Status | Evidence and remaining limitation |
| --- | --- | --- | --- |
| P1-1 | A failed evidence insert must not release protected bytes. | **FIXED AND TESTED** | `evidence-fail-closed.test.js` 4/4: blocked INSERT, blocked security-event write, blocked direct `readProtected`, and rejected/corrupted `_recordSecurityEvent` results withhold bytes and leave observable failures; no forged evidence. Remaining: same-UID direct reads are outside this path (A3). |
| P1-2 | Missing evidence must never verify affirmatively; empty and uninitialized must be distinguished. | **FIXED AND TESTED** | `evidence-verification-states.test.js` 16/16: intact → verified; uninitialized vs registered-empty; missing head/rows/tail → incomplete; wrong hash/sequence or changed payload → corrupted; unsupported schema; query error → unavailable; `valid` true only for verified. Remaining: no independent anchor; no v2 writer. |
| P1-3 | Verify genuine v1/v2 with original hashing; verify without rewriting; unsupported is not tampering. | **FIXED AND TESTED** | Canonicalizer 14/14; ingest contract 10/10; multiprocess 13/13; authentic candidate v1/v2 fixture verified with matching recorded digest; v2 tamper detected; unknown unsupported. Remaining non-blocking review note: `_readProtectedWithEvidence` lacks an `eventHash` shape check. No v2 writer. |
| P2-1 | Owner-only state, socket, DB and PSK permissions. | **FIXED AND TESTED** | `test/state-permissions.test.js` 8/8: missing dirs created 0700; existing permissive custom dirs refused (`KAVACH_STATE_PERMISSIONS`); default home tightened; files 0600; symlink/foreign-UID targets rejected; shared sticky socket dirs allowed. Remaining: same-UID TOCTOU; existing custom dirs must already be 0700. |
| P2-2 | Cross-process SQLite serialization. | **FIXED AND TESTED** | Multiprocess 13/13, including concurrent opens and additive migration serialization; `BEGIN IMMEDIATE`, busy retry, WAL. Limits: tests do not by themselves distinguish `BEGIN IMMEDIATE` from `BEGIN`; no NFS/soak coverage; cold-start timing is scheduling-dependent. |
| P2-3 | Legacy replay can repeat side effects. | **ACCEPTED RESIDUAL RISK** | Durable request-bound idempotency is implemented and replay-tested (23/23), with pending/conflict handling. Not fully eliminated: fresh legacy request IDs can still cause additional launches; the preferred legacy denial for `launchAgent`/`startSession` was not adopted (CLI `kavach launch` and tests depend on the legacy path; no managed launcher); legacy PSK remains a bearer credential; `evaluatePolicy` remains a replay oracle; a failed completion write can leave an idempotency record permanently pending; managed-session authorization is in-memory across Core restart. The two IPC audit findings are this residual. |
| P2-4 | Kilo tests must be dependable without weakening PSK. | **FIXED AND TESTED** | 8/8; `@kilocode/plugin@7.8.17` declared; clean clone works without `.kilo/node_modules`; PSK verification unchanged; `test:managed` 1/1 here, host-conditional. Remaining: Kilo Desktop NO-GO; L1 only. |
| P2-5 | CLI version claims must match the actual CLI/source. | **FIXED AND TESTED (labeling)** | CLI provenance and UI report the active CLI version/source. A separate local v0.2.0 candidate (`kavach-os` at `e3db2b7`, in the `kavach-sr2` worktree) is not published; there is no release artifact, tag, push or published-executable claim here. Release packaging was not performed. |
| P3-1 | Input budgets, safe-integer handling, single-read, root shape and ingestion. | **FIXED AND TESTED, with limits** | Canonicalizer-hardening 14/14, ingest contract 10/10, evidence-fields tests. Known limits: no Unicode normalization; no JS Proxy detection; v2 path is outside these bounds. |
| P3-2 | Session-scoped v1 event IDs and ingestion validation. | **ACCEPTED RESIDUAL RISK** | Ingest validation/field hardening landed. Session-scoped v1 `event_id` / `event_seq` were not implemented: v1 IDs remain globally unique in the DB schema, so cross-session uniqueness behavior is not available. |
| P3-3 | Shutdown drain, fixture README/reproducibility and test registration. | **FIXED AND TESTED** | Replay 23/23 covers normal `Core.stop()` awaiting accepted in-flight idempotent work; `scripts/check-test-files.js` enforces test registration; fixture README/docs corrected. Remaining: no dedicated timeout/uncooperative-client process test; CLI process/SIGINT shutdown not exercised. The Mission 4 daemon SIGTERM smoke passed once. |
| P3-4 | T3 helper scripts. | **OPEN / OUT OF SCOPE** | Left unedited and not claimed as correct: `scripts/sync-deepai-t3.mjs` yields NaN for unsupported/unavailable (only corrupted is fatal); `scripts/t3-anchor-closure.js` hardcodes verified, ignores append results, and leaks temp dirs. Covered T3 binaries/regressions still pass; these helper defects are disclosed in `desktop/LIMITATIONS.md` and `desktop/NEXT-ITERATION.md`. |

## 15. Additional fixes outside the 12-finding ledger

| Item | Status | Notes |
| --- | --- | --- |
| EVIDENCE-FIELDS (UI audit) | **FIXED AND TESTED** | Evidence-field canonical/shape validation and ingest coverage; no clean-claim beyond the tested shapes. |
| CORE-SOCKET (UI audit) | **FIXED AND TESTED** | Socket ownership regression in `test/socket-ownership.test.js`; the bridge fallback-refusal caveat was corrected in the UI claim text. A dedicated test of the bridge refusal itself is still missing. |
| P2-A shutdown early exit | **FIXED AND TESTED** | Normal stop awaits accepted in-flight idempotent work before Core exits; covered in replay/drain testing. Mission 4 confirmed a normal daemon SIGTERM shutdown. A slow/uncooperative client and drain timeout are still untested as a process. |

## 16. Known residual risks and limitations

The following are explicit parts of the submission record. None is cleared by
the green count, and none should be omitted from a demo or review.

1. **P2-3 is not fully eliminated.** The legacy path still accepts fresh request
   IDs that can create additional `launchAgent` launches; the preferred legacy
   denial was not adopted. Legacy PSK remains a bearer credential, and the
   legacy `evaluatePolicy` route remains a policy oracle (audit finding
   `replayAccepted`).
2. **Idempotency failure permanence.** A failed completion write after a side
   effect can leave the request record permanently pending; the retry contract
   is pending, not automatic recovery. This is residual P3-D.
3. **Managed authorization is in memory.** Managed-session authorization state
   is lost on Core restart; a restart requires re-authorization. This is
   residual P2-C.
4. **P3-2 remains.** v1 `event_id` and `event_seq` are globally constrained;
   session-scoped v1 IDs were not implemented.
5. **P3-4 remains open.** The T3 helper scripts have the defects listed in the
   ledger. They are out of this closeout and were not repaired.
6. **No v2 writer.** The tree reads and verifies v2 but has no v2 append path.
   The v2 read path is outside the P3-1 bounds hardening.
7. **Same-UID TOCTOU and A3.** State/socket/DB permissions reduce accidental
   exposure but do not isolate one same-UID process from another; the same user
   can still read or rewrite the stage, evidence database, policy, trust
   material and active marker. Shared sticky socket directories remain allowed.
8. **No production-grade containment.** A1 has limited research-prototype
   evidence only; A2, A3 and F1 are unresolved/demonstrated as stated in
   section 4. A cross-UID containment claim has not been established. Evidence
   hash chains prove record integrity only within their scope; they do not prove
   resource provenance, that no other read happened, or execution containment,
   and they have no detached publisher signature or independent anchor.
9. **P1-3 minor note.** `_readProtectedWithEvidence` does not shape-check
   `eventHash`; this is a non-blocking review item but is recorded rather than
   dropped.
10. **Verification gaps.** The bridge fallback refusal has no dedicated test;
    CLI process shutdown and SIGINT, an uncooperative drain timeout, NFS/soak
    database behavior, Windows/Linux, and a full clean-copy run of every suite
    were not exercised. Managed tests are host-conditional. The Mission 4
    clean-copy check covered the root suite only and included the untracked
    lockfile; the auditor's independent clean copy additionally ran `test:kilo`
    (8/8), but the other suites were not re-run there. `npm run test:watch` is
    not a supported validation command (it lacks the isolate-home preload).
11. **Interface limits.** The UI cannot start Core, launch Kilo, or modify
    policy; the bridge fallback and stale-socket recovery remain limited; there
    is no browser regression suite, accessibility/contrast review is incomplete,
    and browser rendering was not re-tested in Mission 4. Kilo Desktop is NO-GO.
12. **Delivery hygiene.** Everything measured here is an uncommitted working
    tree. `package-lock.json` is untracked; `desktop/dist` is generated/ignored.
    The root has no top-level `README.md`, `LICENSE` or `.gitignore`, and no
    `engines` field constrains Node; untracked `node_modules/` and proof/helper
    artifacts are large. Any future commit must stage explicit paths. No commit,
    tag, push, release artifact, installer or publication was made. A public
    release would need a separate packaging/licensing/release review and
    independent security validation; none has been performed. The pre-existing
    `release/v1.0.0-rc1` branch and the separate v0.2.0 candidate worktree do not
    represent this tree.
13. **Demo scope.** The demo seed uses synthetic fixture events and may copy a
    recorded database if one is present; use the disposable `HOME` sequence below
    to avoid that. The demo smoke verified the seed and bridge API, not a
    browser session. A seeded `PROTECTED_ROOT` record is illustrative; the
    fail-closed tests are the evidence for byte withholding.

## 17. Installation, launch and demo

### Prerequisites

- macOS (tested: 27.2.1 build 26B131, Apple Silicon arm64) and Node.js v24.21.0
  with `node:sqlite`; no `engines` constraint is declared, so other versions are
  unverified.
- A working tree of this repository at branch `feat/kavach-desktop-ui`; the
  measurements were taken before any commit. Include the untracked
  `package-lock.json` when copying.

### Install and check the root

```bash
cd "/Users/vishwanshuraj/Desktop/KAVACH OS"
npm ci
npm test
npm run audit:ipc
```

`npm ci` was verified in the clean root-only copy (46 packages). The other
maintained checks are:

```bash
npm run test:evidence
npm run test:broker
npm run test:managed   # host-conditional
npm run test:kilo
npm run test:replay
npm run test:multiprocess
```

### Start a local Core

Create the operator PSK once, then start the server with explicit paths (the
Mission 4 SIGTERM smoke used this same shape with disposable paths):

```bash
cd "/Users/vishwanshuraj/Desktop/KAVACH OS"
node src/cli.js provision-psk
KAVACH_IPC_SOCKET="$HOME/.kavach/kavach-core.sock" \
KAVACH_DB_PATH="$HOME/.kavach/events.db" \
KAVACH_WORKSPACE="$PWD" \
node src/server.js
```

Do not use the operator's real home or database for a first demo; the sequence
below keeps the demo in a disposable `HOME` and the seeded `/tmp` store.

### Install and check the desktop

```bash
cd "/Users/vishwanshuraj/Desktop/KAVACH OS/desktop"
npm install
npm run typecheck
npm test
npm run build
```

This is the documented desktop install/check path. Mission 4 ran the desktop
tests, typecheck and build against the installed dependencies; a fresh desktop
install from a clean copy was not repeated.

### Demo sequence (short, controlled)

The seed starts its own demo Core. Run from the repository root:

```bash
cd "/Users/vishwanshuraj/Desktop/KAVACH OS"
export DEMO_HOME="$(mktemp -d /tmp/kavach-demo-home.XXXXXX)"
export HOME="$DEMO_HOME"
node src/cli.js provision-psk
node desktop/scripts/seed-demo.mjs
cd desktop
KAVACH_UI_INSTANCE="demo" \
KAVACH_DB_PATH=/tmp/kavach-ui-audit/demo-home/events.db \
KAVACH_IPC_SOCKET=/tmp/kavach-ui-audit/demo-home/core.sock \
npm run dev
```

Open `http://127.0.0.1:5273`. On this path `seed-demo` wrote **22 chained events
across 3 sessions** and printed `valid=true` for each; Mission 4 verified the
same seed and the bridge `/api/health`, `/api/sessions` and `/api/state`
endpoints. The browser rendering of these screens was checked in the earlier
ad-hoc visual audit, not re-run in Mission 4. The `demo` label is visible in the
header.

A short walkthrough, with the evidence for each step:

1. **Core startup** — the seed's demo Core (socket
   `/tmp/kavach-ui-audit/demo-home/core.sock`) or the standalone `src/server.js`
   launch above. The Mission 4 SIGTERM smoke verified the daemon path.
2. **Agent/session visibility** — Overview/Sessions show the three seeded
   sessions (`claude-4f2a1c9e`, `claude-7c1b0d42`, `kilo-9b7d2e41`); the bridge
   sessions endpoint listed all three during the smoke.
3. **Policy decision** — Security Activity/Evidence show the seeded decision
   records (for example `PATH_OUTSIDE_ROOT`, `CAPABILITY_NOT_GRANTED`,
   `APPROVAL_REQUIRED` and the seeded network denial). The Policies screen can
   evaluate a request live through Core; that click-through was not re-run in
   Mission 4.
4. **Protected-content denial** — the seeded `PROTECTED_ROOT` event for
   `~/.kavach/ipc-psk` illustrates the decision. The byte-withholding guarantee
   itself is proven by the fail-closed tests, not by the fixture:
   `node --test --import ./test/fixtures/isolate-home.mjs test/evidence/evidence-fail-closed.test.js`
   (4 passing).
5. **Evidence generation** — this is the 22-event, hash-chained seeded store.
6. **Verification** — the seed's per-session verdicts (`valid=true`), and the
   Evidence screen's chain verification through Core. A non-verified state must
   render as unverified, not as evidence of a valid chain; that state handling
   is covered by the verification-state and desktop tests.
7. **Failed-evidence fail-closed** — the four-test command in step 4 is the
   demonstration that blocked evidence writes withhold bytes; it is not a UI
   button claim.
8. **Desktop visualization** — the seven-screen console; the bridge and demo
   Core stop cleanly when killed. Mission 4's smoke did not open a browser.

To stop the seed's Core:

```bash
kill "$(cat /tmp/kavach-ui-audit/demo-home/core.pid)"
```

The seed points at `/tmp/kavach-ui-audit/demo-home`; it stops a previous demo
Core recorded there. If the disposable `HOME`/`provision-psk` step is omitted,
`seed-demo` uses the operator's PSK and can copy a recorded `events.db` into the
demo store. Use the disposable sequence for any outward-facing demo.

## 18. Experimental release verdict

**READY FOR CONTROLLED EXPERIMENTAL SUBMISSION.**

The engineering gate is green for the stated scope: the root suite (301/301, 38
suites) and the evidence, broker, replay, multiprocess, Kilo, managed (on this
host) and desktop checks pass; the two required smoke checks passed; the
clean-copy check reproduced the root result; the demo seed and bridge API work;
and the documentation now reports the final counts, the two IPC findings, and the
residuals without describing them as clean. The boundary is explicit and
documented rather than hidden. The two IPC findings are accepted residual risk
under P2-3, not closed findings; they are the main reason this is not a clean
security result.

This is **not** `PRODUCTION READY`: A1 is only supported by limited
research-prototype evidence, A2/F1 are unresolved, A3 is demonstrated, the
cross-UID containment claim has not been established, and P2-3's replay surface
remains. It is not `NOT READY` for a controlled experimental handover because the
submission package is complete, the tests and smoke evidence are reproducible in
the stated environment, and the unresolved issues are disclosed and bounded for
experimental use.

Use it only as controlled experimental software, with the operator accepting the
residuals in section 16. Any public release, publication, production deployment
or claim of containment requires a separate review after commit, a clean-copy
run of all suites, resolution or formal acceptance of the P2-3/P3-2/P3-4 items,
and independent security validation. Nothing in this closeout authorizes a
commit, tag, push, release or publication.

## 19. Document map

| Document | Purpose |
| --- | --- |
| `KAVACH-SUBMISSION-READINESS-REPORT.md` | This report; replaces the stale SR-0 text. |
| `desktop/TEST-REPORT.md` | Final test matrix, command-scope notes, clean-copy/SIGTERM/demo smokes. |
| `desktop/SECURITY-CLAIMS.md` | Claim-by-claim security posture, including the IPC audit findings and residuals. |
| `desktop/LIMITATIONS.md` | Threat-model, operational and verification limitations. |
| `desktop/ARCHITECTURE.md` | Architecture, trust boundaries and P2-1 socket/state rules. |
| `desktop/NEXT-ITERATION.md` | Uncommitted state, remaining fixes and the explicit release path. |
| `desktop/README.md` | Installation, normal launch and the disposable-HOME demo steps. |

A reviewer should read sections 4, 7, 14 and 16 before relying on any green count.

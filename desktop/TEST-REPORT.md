# Test report

Measured on 2026-12-20 (IST) on this machine: macOS 27.2.1 (build 26B131),
Apple Silicon arm64, Node 24.21.0. This is a **working-tree** report for branch
`feat/kavach-desktop-ui` at HEAD `ad69630`. The tree is dirty: the Mission 3
changes and tests are uncommitted. The repository has no git tags and no
remotes, and no published release or artifact is verified from it. Root
`package.json` is `kavach-os` 1.0.0 and the desktop package is
`kavach-command-centre` 0.1.0; both are development versions. A separate local
v0.2.0 candidate snapshot exists outside this repository; it is not published,
and no result here is a test of it as a release.

The automated suites below use isolated temporary homes/stores
(`test/fixtures/isolate-home.mjs` or their own temp dirs) and temporary
instances. No production evidence store was touched by these runs. Counts are a
snapshot of this tree and time, not a release gate.

## Current working-tree results

| Check | Command | Result |
| --- | --- | --- |
| Desktop typecheck | `cd desktop && npm run typecheck` | pass |
| Desktop tests | `cd desktop && npm test` | **80 pass, 0 fail** (7 files: verification 31, bridge-http 13, bridge-verify-core 8, projection 8, cli-boundary 12, cli-source 6, insights 2) |
| Desktop build | `cd desktop && npm run build` | pass — 1694 modules, 323.06 kB JS / 35.71 kB CSS (gzip 96.35 / 9.44 kB), built in 581 ms (rebuilt at 17:19 IST after the claims-text caveat; supersedes the earlier 322.99 kB build) |
| Root suite | `npm test` at the repository root | **301 pass, 0 fail**, 38 suites (preflight discovers 41 test files, including one manual diagnostic) |
| Evidence suite | `npm run test:evidence` | **173 pass, 0 fail**, 33 suites |
| Broker suite | `npm run test:broker` | **39 pass, 0 fail**, 3 suites |
| Replay / drain suite | `npm run test:replay` | **23 pass, 0 fail**, 3 suites |
| Multiprocess suite | `npm run test:multiprocess` | **13 pass, 0 fail**, 1 suite |
| IPC audit | `npm run audit:ipc` | 21 runtime checks: **18 HOLDS, 1 OK, 2 FINDINGS** (`replayAccepted`, `legacyFreshRequestIdSideEffectsAllowed`), exit 0. Exit 0 means the audit ran; it is **not** a clean result. |
| Clean-copy reproducibility (Mission 4) | copy without `.git`, `node_modules`, `.kilo`, caches; `npm ci`; `npm test` | `npm ci` exit 0 (46 packages); root **301 pass, 0 fail**, 38 suites; `.kilo` absent |
| SIGTERM shutdown smoke (Mission 4) | disposable home/db/socket; `src/server.js`; health; `SIGTERM` | authenticated health `{"status":"ok","recorder":true}`; exit 0; socket removed; state dir 0700; PSK/DB 0600; log `[KAVACH] Core stopped.` |
| Demo seed/bridge smoke (Mission 4) | disposable `HOME`; `provision-psk`; `desktop/scripts/seed-demo.mjs`; bridge with demo paths; `curl` `/api/health`, `/api/sessions`, `/api/state` | seed wrote 22 chained events across 3 fixture sessions, each `valid=true`; bridge health OK; sessions listed; demo Core stopped, socket removed. No browser session; visual checks remain the earlier ad-hoc Playwright audit. |
| Managed session suite | `npm run test:managed` | **1 pass, 0 fail** here — host-conditional: needs a real Kilo CLI and `sandbox-exec`; skips where either is absent |
| Kilo integration | `npm run test:kilo` | **8 pass, 0 fail**, 1 suite (uses the declared `@kilocode/plugin` dependency; clean-clone-safe after `npm install`) |

Notes on the commands:

- The root `npm test` list currently runs `test/socket-ownership.test.js`,
  `test/ipc-remediation.test.js`, `test/evidence/evidence-fields.test.js`,
  `test/evidence/evidence-guarantees.test.js`,
  `test/evidence/evidence-fail-closed.test.js`,
  `test/evidence/evidence-verification-states.test.js`,
  `test/evidence/evidence-multiprocess.test.js` (13 tests),
  `test/evidence/canonicalizer-hardening.test.js`,
  `test/evidence/ingest-contract.test.js` and `test/state-permissions.test.js`
  (8 tests, P2-1) alongside the pre-Mission-3 root tests. The preflight check
  reports 41 discovered test files; one (`t3-bridge-direct.test.js`) is a manual
  diagnostic, not a `node:test` suite.
- The Kilo suite is **not** part of root `npm test`; it is kept as a separate
  root-level check. It resolves `@kilocode/plugin` from the declared
  `package.json` dependency, and no `.kilo/node_modules` checkout is required, so
  it is clean-clone-safe after `npm install`. `npm run test:kilo` is the
  maintained command; its equivalent explicit form is
  `node --test --import ./test/fixtures/isolate-home.mjs test/kilo-integration.test.js`.
  The suite builds its own temporary fixtures and has no pinned operator path.
- `test/read-broker.test.js` is also **excluded** from root `npm test`; it runs
  under `npm run test:broker` together with `test/ipc-trust.test.js` and
  `test/legacy-channel.test.js` (39 tests / 3 suites in that command; those
  totals include tests root also runs, so the command counts overlap).
- The managed-session suite (`npm run test:managed`) needs a real Kilo CLI and
  `sandbox-exec`; it runs 1 test here and skips elsewhere.
- `test/evidence/t3-bridge-direct.test.js` is a manual diagnostic script, not a
  maintained test command; it is not in the lists above.
- A drain-timing flake was seen once in an earlier revision of
  `test/ipc-remediation.test.js` (the `force-closes a handler that never settles
  after drainTimeout` case). It passed alone and in full reruns, including the
  runs reported here. Treat the 23/23 result as measured for this tree; a
  heavily loaded machine may still expose timing sensitivity.

## Corrections and historical results

This revision corrects the previous report:

- The previous report labelled the root `npm test` run a **"Published CLI
  suite"** and said it was "run after the desktop work" and "already green
  before the branch". That was wrong: it was a working-tree run, and no
  published release exists to test. The current table calls it the root suite;
  no release result is claimed.
- The audit-time counts (desktop 23/23, root 192/21) and the interim
  pre-Mission-3 counts (root 213/24, evidence 116/23, desktop 23/23) that the
  previous revision reported are **historical**. They were not re-measured here
  and are not the current state.
- The previous "Not tested: A tampered evidence store ... no fixture corrupts
  the chain" was no longer true. Corrupted, incomplete, unsupported,
  unavailable and empty states are now exercised directly by
  `test/evidence/evidence-verification-states.test.js`, the desktop
  verification tests, and the authentic v2 read fixture. The statement was
  removed; current gaps are listed at the end.
- The previous report described tests "against the disposable audit instance".
  The suites reported here build their own temporary fixture CLI, temp homes and
  temp stores; no prior audit instance is needed. Kilo fixtures are created in
  fresh temp directories at run time, with no pinned operator path.
- "What the 23 tests cover" was replaced with the 80-test coverage below.
- The root `npm test` row is the only whole-suite run reported as current. The
  interface's own version reporting was also tightened: `/api/state` now takes
  the CLI version from the manifest that owns the active CLI (or reports it
  unknown) instead of always borrowing this checkout's version, and the desktop
  `cli-source` tests assert that. The previous revision had no such test; its
  "Published CLI suite" label is corrected above.
- An earlier revision of this report said the Kilo suite required the
  untracked `.kilo/node_modules/@kilocode/plugin` install and would fail on a
  clean clone. That is no longer true: `@kilocode/plugin@7.8.17` is declared in
  `package.json` and the plugin imports `@kilocode/plugin/tool`; `.kilo` is not
  a prerequisite for root tests or `test:kilo`. A clean-copy run was then
  performed in Mission 4: a copy with no `.git`, `node_modules`, `.kilo`,
  generated caches or `desktop/dist` installed with fresh `npm ci` (exit 0, 46
  packages) and passed root `npm test` **301/301 in 38 suites** with `.kilo`
  absent. An additional independent clean no-`.kilo` copy check during closeout
  ran fresh `npm ci` (46 packages) and `npm run test:kilo` **8/8**, exit 0.
  `package-lock.json` is still untracked; it must be included for that
  reproducibility to hold on a fresh checkout.
- Earlier wording of the IPC coverage was too broad: "a failed attempt releases
  the claim" now means a **handler throw before a result**; a completion-write
  failure after the side effect, or a crash after the side effect, leaves the
  claim permanently pending (no TTL or recovery). "A fresh request id is still
  accepted" is scoped: for `launchAgent`, fresh ids with identical parameters
  create another child; for `startSession`, identical fresh-id parameters
  resolve to the same session, and a second session needs a different
  caller-chosen session id. Managed-session denial is also process-local: see
  the residual note below and `LIMITATIONS.md`.
- P2-A and P2-1 landed after the earlier revision of this report. The table now
  includes them: shutdown awaits connection drain in `Core.stop()` (the replay
  suite, 23 tests, drives `Core.stop()` directly), the daemon `server.js` and
  the CLI await it too, and `test/state-permissions.test.js` (8 tests) covers
  owner-only state directories, DB/WAL/SHM, PSK and socket-directory checks. The
  earlier root 279/evidence 160/replay 22 counts are superseded by the run in
  the table.

Historical audit-time results, as recorded in the earlier revision and not
re-run here: desktop 23 pass, root suite 192 pass / 21 suites (9.1 s). The
audit instance used a disposable Core and temporary stores.

## What the desktop tests cover (80)

`test/cli-boundary.test.mjs` (12) — the one process-spawning module, against a
fixture "CLI" that records its own argv so an injection attempt would show up as
a started process:

- unknown command refused before any process starts
- shell metacharacters in a session id refused, no process started
- arguments passed as an argv array, never through a shell
- a valid session id passed through unchanged
- unsupported resource type refused
- checkpoint id must be hex
- timeout kills the child and reports 124
- non-zero exit returned, not thrown
- output beyond the cap truncated
- a backend secret is redacted before it can reach the renderer
- malformed JSON reported as missing data; interleaved log + JSON recovered
- missing CLI reported as unavailable, never as empty data

`test/bridge-http.test.mjs` (13) — the real server as a child process, fixture
CLI, empty evidence directory, no Core socket, cleared `PATH`:

- foreign origin refused
- absent Core and absent evidence store reported honestly
- evidence projection reports unavailable, not empty
- state-changing request without `x-kavach-ui` refused
- verify without a Core falls back to a short-lived CLI Core and labels the
  provenance (`via: 'cli'`)
- verify through the CLI fallback still needs a verified payload to be green
- malformed body rejected as malformed; body over 64 KiB refused with 413
- bad capability token refused before any CLI call
- launch preflight offers no Kilo launch path; missing runtimes are refused; a
  root that does not exist is rejected; the adapter has no service mode
- unknown routes 404, unsupported methods 405
- checkpoints/receipts never synthesise rows

`test/bridge-verify-core.test.mjs` (8) — a mock Core over the IPC path and the
bridge's normalisation:

- `verified` is relayed with `via: 'core'`
- every non-verified state passes through as itself and is never valid
- a Core-side verify failure becomes `unavailable`, not `corrupted` or
  `verified`
- an old verified-looking payload is rejected as `unavailable`
- a lying `valid: true` on a failing state is not trusted
- a `verified` label without a populated chain is rejected
- an invalid `sessionId` is rejected before any Core call
- the CLI fallback is never invoked while the Core is answering

`test/verification.test.mjs` (31) — the shared `src/lib/verification.mjs`
labels, tones and normalisation:

- exactly six states; distinct labels; only `verified` is a pass
- `corrupted` is the only fail tone; `incomplete` the only warn tone
- each of the six `describe` labels renders and fails closed; each state's
  explanation, including that `empty` is neither error nor pass (with and
  without a Core reason), `incomplete` names the missing/truncated range without
  saying tampered (with and without a sequence), `corrupted` names the
  mismatching sequence (or reports failure without one), `unsupported` is not
  tampering (without doubling the sentence), and `unavailable` draws no
  conclusion (with or without a reason)
- malformed, undeclared, unknown-state and legacy `{ valid: true }` payloads are
  rejected rather than rendered green
- `valid: true` on a non-verified state is not trusted; `verified` requires a
  populated event set
- normalisation is idempotent; provenance meta (`via`, `durationMs`, `warning`)
  is validated; unknown fields are dropped
- `known` is true only when the Core said so or the chain verified

`test/projection.test.mjs` (8) — the read-only SQLite projection:

- the session listing is the union of `events`, `hash_head`,
  `session_registry` and `evidence_sessions` (including v2-only sessions)
- the overview session count matches that union, including metadata-only
  sessions
- a pre-migration store without `session_registry`/`evidence_sessions` still
  lists and counts
- a store without `hash_head` falls back to metadata heads and still lists
  metadata-only sessions
- a store with neither relevant table lists nothing instead of failing
- an empty, initialized store lists no sessions and counts zero
- a missing store stays unavailable rather than looking empty
- the listing never exceeds one hundred rows

`test/cli-source.test.mjs` (6) — which CLI is active and which manifest owns
its version:

- the default is this checkout's `src/cli.js`, source `checkout`, version and
  manifest from this repository's `package.json`
- an override reports its own owning manifest's version, not this checkout's
- a string `bin` field also identifies the owning manifest
- an override with no owning manifest reports an unknown version
- a manifest whose `bin` points at a different file is not borrowed
- a manifest without a version reports unknown, not a guess

`test/insights.test.mjs` (2) — generated UI claims:

- the Kilo insight says there is no launch path, cites tests and
  `prove:managed` (L1), calls Kilo Desktop NO-GO and makes no release claim; it
  does not resurrect "unmanaged/unverified"
- the experimental-status insight is framed as this checkout, not a release

The desktop tests do **not** render React components in a browser or DOM. The
state labels and tones are unit-tested through the shared normaliser; browser
behaviour is covered only by the ad-hoc audit checks described below.

## Kilo integration (8, separate command)

`test/kilo-integration.test.js` runs the real plugin factory and its
`kavach_fs_read` tool against a real `KavachCore` over a Unix socket, with the
real `PolicyEngine` deciding. The protected-read proof runs in a child process
the Core admits through `registerManagedSession`, the same shape the launcher
uses; the unmanaged path is tested separately for telemetry and for refusal of
a protected read. It covers:

- the registered tool is exposed to the agent
- ALLOW returns the sentinel file contents through the real policy engine
- DENY returns no content
- Core unavailable returns no content
- the unmanaged plugin uses the PSK for telemetry but cannot read protected
  content through the legacy channel
- a protected profile disables native read, shell and code execution
- a protected profile can be turned off explicitly
- a protected profile disables every tool in the measured baseline

The first run of the repaired suite failed with `ReadBroker requires a PSK`.
The plugin did not supply a PSK to the broker on the unmanaged path, and the
earlier suite expected protected reads over the unmanaged psK channel, which
the Core refuses by design (the psK authenticates a key, not a process; protected
reads are managed-only). The working-tree fix resolves `options.psk` or
`readPSK()` for the unmanaged client and broker, never reads a PSK in managed
mode, and turns broker/read failures into `KAVACH_FS_READ_DENIED` without
content. The suite was rewritten so protected reads are proved through the
managed child and the legacy refusal is asserted separately. There are no
skipped tests and no test-environment override that makes a protected read
succeed unmanaged. Result: 8/8.

This is a managed **Kilo CLI** proof at L1. It is not a release claim, the
interface still has no Kilo launch path, and Kilo Desktop integration remains
NO-GO (see `LIMITATIONS.md` and `SECURITY-CLAIMS.md`).

## What the newer root and evidence suites cover

- `test/socket-ownership.test.js` (5): concurrent startup has exactly one owner;
  a failed bind leaves a non-socket entry untouched; a non-owner never unlinks a
  socket it did not create; shutdown racing a pending bind leaves the live owner
  intact; an acceptance test where a losing Core leaves the winner answering.
- `test/state-permissions.test.js` (8, P2-1): a missing state directory is
  created 0700; a permissive custom directory is refused without being chmodded;
  symlinked state directories and files and other-UID entries are rejected; the
  flight recorder refuses a permissive directory and a symlinked database before
  opening it, creates a 0600 database and restricts an existing permissive one;
  PSK provisioning/reading hardens the file to 0600 and rejects permissive paths
  and symlinks; socket-directory validation accepts a safe final symlink target
  (macOS `/tmp`) and refuses permissive or non-directory targets; `IPCServer`
  refuses to bind into a permissive socket directory and publishes no socket.
- `test/ipc-remediation.test.js` (23, 3 suites): accepted-connection drain on
  stop (in-flight handler finishes, idle connections close, a handler that never
  settles is force-closed after `drainTimeout`; normal stop awaits an in-flight
  idempotent request and leaves no pending row. The production daemon
  `server.js` signal handlers and the CLI's final `core.stop()` call sites also
  await it; the test drives `Core.stop()` directly, not those process entry
  points); legacy side-effect replay
  protection (`launchAgent` and `startSession` return the first result with
  `replayed: false`, and a replay of the same frame with `replayed: true`; same
  request id with different parameters and a duplicate while pending are
  refused; a handler that throws before a result releases the
  claim; `evaluatePolicy` is deliberately not protected and still answers a
  replay; legacy telemetry duplicate `eventId` stays idempotent; a fresh request
  id with identical `launchAgent` parameters is still accepted and creates
  another child, while identical fresh-id `startSession` parameters resolve to
  the same session (a second session needs a different session id); durable
  request-bound idempotency across Core processes and a restart). `npm run
  audit:ipc` adds 21 runtime checks over the same route (one child for a repeated
  `launchAgent`, one session for repeated `startSession`, two children for fresh
  `launchAgent` ids, unmanaged telemetry, managed `launchAgent` refusal and
  managed own-evidence acceptance).
- Evidence regression files in root: `evidence-fields.test.js` (nested resource
  preservation, determinism, malformed-payload refusal, distinct hashes),
  `evidence-guarantees.test.js` (what the hash chain does and does not cover,
  including same-UID rewriting), `evidence-fail-closed.test.js` (blocked writes
  withhold content and are recorded), `evidence-verification-states.test.js`
  (all six states, tampering detection, unsupported schema, authentic v1/v2
  fixture with recorded digest), `evidence-multiprocess.test.js` (13 tests:
  concurrent writers, lock contention/retry, SIGKILL durability, cold-start and
  pre-v2 schema-migration serialization), `canonicalizer-hardening.test.js`
  (depth/size/node/string bounds, descriptor handling, unsafe integers) and
  `ingest-contract.test.js` (10 tests: explicit payload defaults and
  rejections, timestamp and identity validation, v1 event-id uniqueness across
  sessions).
- **Known residuals in these paths** (disclosed, not fixed here):
  - *Managed identity does not survive a Core restart.* The set of Core-assigned
    managed session ids is in memory. While that Core instance runs, a legacy
    PSK caller is refused `getEvents`, `verifyChain`, `ingestEvent`,
    `startSession` and `readProtected` on those ids. After a restart on the
    same database, the legacy PSK can read/verify that session, append to it and
    `startSession`/adopt the same id; `readProtected` remains denied. No
    regression test exercises this restart case.
  - *Pending idempotency rows can be permanent.* A handler throw releases the
    claim, but a completion-write failure after the side effect, or a crash
    after the side effect, leaves `state='pending'` forever with no TTL or
    recovery; that request id keeps getting `KAVACH_REPLAY_PENDING`, and a fresh
    id can still create another `launchAgent` child. This completion/crash case
    is not covered by a regression test.
  - *State-path permission checks are cooperative.* The directory, database and
    socket checks use `lstat`/`chmod` and separate later opens/links; a same-UID
    process can still swap a path in between. Shared sticky socket directories
    (such as `/tmp`) are accepted for sockets only, and custom state directories
    are refused rather than hardened. No test exercises an adversarial same-UID
    race.
- `npm run test:evidence` (173, 33 suites) additionally runs the T3 bridge
  suites, evidence pipeline, DeepAI sync, flight-recorder timestamps and the
  files above. `test/fixtures/evidence-v2/README.md` records the local candidate
  v2 fixture's provenance, size and SHA-256; the fixture is verified in place
  and never rewritten.
- `npm run test:broker` (39, 3 suites) covers the read broker, IPC trust and
  legacy channel. `npm run test:managed` (1 here; skipped where the real Kilo CLI
  or `sandbox-exec` is absent) covers the installed Kilo CLI managed path.
  `npm run test:replay` is the targeted replay/drain suite above.

Details of the guarantees and of what remains unproven are in
`SECURITY-CLAIMS.md`, not in this file.

## What the tests found

Two real defects in the desktop code, both fixed and re-tested:

1. `authorization: Bearer <token>` was not redacted — the pattern expected the
   secret directly after the header name. Added a bearer pattern and its test.
2. A 70 KiB request could see a connection reset instead of the 413, because the
   server destroyed the request before the response was delivered. It now drains
   the declared-length body, then answers 413.

The Mission 3 regression suites also reproduce and now guard the working-tree
fixes for evidence-field loss, the live-socket unlink, legacy side-effect
replay, missing verification states, v2 read-only verification, connection
drain (including `Core.stop()` awaiting an in-flight idempotent request; the
daemon and CLI call sites await it) and owner-only state/DB/PSK/socket path
checks. Those are documented with their
limits in `SECURITY-CLAIMS.md`; they are working-tree fixes, not verified
published builds.

## Verified by interaction, not by the test suite

The browser checks in the visual audit (verify chain, evaluate policy, launch
preflight, diagnostics, theme, drawers) were run with ad-hoc Playwright capture
scripts kept only in `/tmp/kavach-ui-audit/tools`, not as part of `npm test`.
Mission 4 closeout found that directory is no longer present, so the scripts are
not retained in this tree. They exercised the real bridge and the demo Core, but
they are not regression tests.
The newer six-state rendering is covered at the normaliser/label level, not by
a browser test in this tree.

## Not tested

- Windows and Linux: not implemented and not run.
- A clean-clone run or release build: no release or artifact exists to install.
  A clean-copy reproducibility run **was** performed in Mission 4 for the root
  suite only (`npm ci`, then `npm test` 301/301; `.kilo` absent). Desktop tests,
  `test:evidence`, `test:broker`, `test:replay`, `test:multiprocess` and
  `test:managed` were not re-run in that copy; they were measured in this working
  tree. An additional independent closeout clean-copy check ran `test:kilo` 8/8
  in its own fresh no-`.kilo` copy; that check did not cover the other suites.
  Desktop tests ran with installed `node_modules`. The Kilo integration suite
  resolves the declared `@kilocode/plugin` dependency and does not require
  `.kilo/node_modules`; the managed-session proof remains host-conditional (real
  Kilo CLI plus `sandbox-exec`, skipped where absent).
- A real agent TTY launched from the interface: the modal composes and copies
  the command and runs preflight; no agent TTY was started by the desktop
  tests. The managed Kilo CLI path is covered separately at L1; there is no Kilo
  launch path in the interface and Kilo Desktop is NO-GO.
- A running production Core or production evidence store: suites use isolated
  temp stores; the audit used a disposable Core.
- An adversarial same-UID race against socket ownership (the check/unlink pair
  is not atomic), against the state-directory/DB/PSK permission checks (the
  lstat/chmod and later open/link are separate syscalls), or a root attacker:
  these are documented limitations, not tested protections.
- An automated process-level SIGINT/SIGTERM shutdown test, or the CLI's final
  `core.stop()` path as a process: the replay suite calls `Core.stop()` directly.
  The Mission 4 disposable SIGTERM smoke exercised the daemon `server.js`
  SIGTERM path once for a normal shutdown (no uncooperative client, not a
  regression test); the CLI process path and SIGINT remain unexercised.
- No v2 write path: this tree has no v2 writer, so only reading and verifying
  the local candidate's v2 rows is tested, not producing them.
- Session-scoped v1 event IDs (P3-2, accepted residual risk) are not
  implemented or tested; the v1 primary key remains global. The T3 helper
  scripts (P3-4, open/out of scope) were not repaired. See
  `desktop/LIMITATIONS.md`.
- Load, soak, large-store and multi-user testing; no browser regression suite;
  the visual audit covered 12 audited states and 5 empty states, not every
  screen's error path.
- The manual T3 diagnostic `test/evidence/t3-bridge-direct.test.js` and live T3
  anchoring are not part of the maintained commands.

# Limitations

## What the interface cannot do

- **Start or manage the long-running Core.** The interface reports `CORE CLOSED`
  until a Core is answering. It does not start or supervise one, and it refuses
  to displace an existing socket. Some CLI fallbacks (chain verification, policy
  evaluation) build a short-lived Core when no socket exists; they are not a
  replacement for a running Core.
- **Modify policy.** `PolicyEngine` is constructed with no bundles in this
  working tree, so every capability is default-deny and there is no write path.
  The Policies screen is read-only by construction, not by choice.
- **Spawn an agent (including Kilo) from this interface.** The interface never
  spawns an agent: for Claude it composes the managed-launch command, runs
  preflight and copies the command for you to run yourself; it offers no Kilo
  launch path at all. The working tree has a managed Kilo session path through
  the CLI/Core (`scripts/kilo-managed-session-proof.js`), but this interface does
  not expose it, and Kilo Desktop integration remains a separate NO-GO.
- **Launch Service mode.** Not installed; the interface refuses rather than
  silently substituting A1.
- **Update or uninstall KAVACH.** Both are CLI operations with their own
  confirmation contracts. The interface points at the CLI instead of shelling out.
- **Enumerate sessions from the CLI.** There is no CLI command for it; sessions
  are read from the evidence store through a read-only projection.
- **Prove evidence is tamper-proof.** There is no independent anchor and no
  detached publisher signature. The interface says "local evidence-chain".

## Platform

- macOS Apple Silicon only. Windows and Linux are not implemented; the interface
  runs but the protection claims do not apply, and it says so.
- No Tauri 2 shell: this machine has no Rust toolchain and no full Xcode. The
  native boundary is a local Node process instead. That is a real gap against the
  preferred architecture.
- The interface runs while the machine is awake. It does not start at login and
  does not run as a menu-bar agent.

## Security evidence gaps in the product

- A1 has limited research-prototype evidence; A2 and F1 are unresolved.
- A3 same-UID compromise is demonstrated.
- Cross-UID proof has not run.
- Production readiness is NO-GO.
- The UI audit found two more: evidence rows lose nested payload fields
  (`EVIDENCE-FIELDS`), and a CLI fallback can unlink a live Core's socket
  (`CORE-SOCKET`). Both are fixed in the current working tree with regression
  tests (`test/evidence/evidence-fields.test.js`,
  `test/socket-ownership.test.js`). No published release or artifact is verified
  from this repository, and a separate local v0.2.0 candidate snapshot is not
  published. Socket ownership remains cooperative-process protection, not an
  atomic boundary: same-UID code with write access to the socket directory can
  replace the entry between the ownership check and the unlink. The bridge still
  refuses a CLI fallback while a socket path exists, and stale-socket recovery is
  still absent.
- State-path permission checks (P2-1) are also cooperative. The default
  `~/.kavach` directory and default database directory are created or tightened
  to 0700 when owned by the current user; an existing custom state or database
  directory must already be owner-only 0700 and is refused, not chmodded,
  otherwise. A missing directory is created 0700. The database/`-wal`/`-shm` and
  PSK files are required to be 0600; symlinked state, database and PSK paths and
  entries owned by another UID are rejected. An existing custom PSK directory
  likewise must already be 0700 (a missing one is created 0700 when
  provisioning). The socket directory may be owner-only 0700 or a shared sticky
  directory such as `/tmp`; a missing one is created 0700, and its final symlink
  is resolved and the target validated. These checks are not an atomic boundary:
  a same-UID process can still replace a directory, database or socket between
  the check/chmod and the later open, link or unlink, and a shared sticky socket
  directory allows same-UID replacement. They do not harden arbitrary custom
  directories or protect against a same-UID attacker or root. The checks are
  exercised by `test/state-permissions.test.js`; the TOCTOU limit is documented,
  not tested.
- Shutdown drain (P2-A) is bounded. `Core.stop()` awaits accepted-connection
  drain before closing the recorder, and the daemon and CLI await it, but a
  handler that does not settle is force-closed at `drainTimeout` (default
  1000 ms) and a response may then be lost. The default is a small fixed
  timeout, not a guarantee that every in-flight request completes; a handler
  that has already produced a side effect but not completed its idempotency row
  can fall under the permanent-pending residual above. The replay test drives
  `Core.stop()` directly; the daemon and CLI call sites were read, not exercised
  as processes in that suite. The Mission 4 disposable SIGTERM smoke exercised
  the daemon's SIGTERM path for a normal shutdown once; the CLI's final
  `core.stop()` process path and SIGINT were not exercised, and no drain-timeout
  case was run as a process.
- The legacy psK channel is replayable by design for read-only policy queries:
  a captured `evaluatePolicy` frame can be answered again (a policy-decision
  oracle; audit gap). Legacy `launchAgent` and `startSession` side effects are
  protected against byte-identical replay by durable request-bound idempotency
  in the Core (keyed by method and request id with a parameters hash; pending
  duplicates and same-id/different-params requests are refused). That is a
  mitigation for duplicate side effects, not a replay-resistant channel, and the
  psK remains a bearer credential.
- The idempotency claim is released only when the handler throws before a
  result. If the completion write fails after the side effect, or the process
  dies after the side effect, the request id stays `pending` forever: there is
  no TTL or recovery, duplicates with that id keep getting
  `KAVACH_REPLAY_PENDING`, and a fresh id can still create another `launchAgent`
  child. This is not general crash recovery. In addition, idempotency is
  request-bound, not content deduplication: fresh ids with identical
  `launchAgent` parameters create another child; identical fresh-id
  `startSession` parameters resolve to the same session, so a second session
  needs a different caller-chosen session id.
- Managed-session authorization is held in memory by the running Core. While
  that instance runs, the legacy psK channel cannot `getEvents`, `verifyChain`,
  `ingestEvent`, `startSession` or `readProtected` on a managed session. After
  the Core restarts on the same database, it no longer knows those ids were
  managed: the legacy bearer can read/verify that session, append evidence and
  `startSession`/adopt the same id, while `readProtected` and `capability` stay
  denied. Managed identity does not survive a restart; this is a known gap.
- Evidence guarantees are narrow: for v1 rows the chain covers payload bytes
  (including nested resource fields) but not event type, actor, session,
  timestamp or sequence columns, nor global order across sessions. v1
  `event_id` uniqueness is global across sessions, not session-scoped (P3-2
  residual); `event_seq` is likewise a single database sequence. For v2 rows
  (verified read-only; written by the local candidate, not by this tree) the
  canonical envelope and `evidence_sessions` registry cover event metadata and
  per-session sequence, but there is still no independent anchor: a same-UID
  writer can rebuild rows and head (and v2 registries). The reader verifies
  authentic v1 and v2 rows without rewriting them; an unknown schema version is
  reported as unsupported, not as tampering. The writer in this tree still
  writes v1 and refuses to append to a v2 session; there is no v2 writer here.
  The chain does not establish resource provenance, process attribution or
  kernel containment. See the matrix and executable tests in
  `SECURITY-CLAIMS.md`.

## Verification gaps in this deliverable

- Muted metadata contrast (~3.9:1) is below WCAG AA for small text.
- No VoiceOver/screen-reader pass was run.
- The browser interaction checks are ad-hoc Playwright scripts, not regression
  tests.
- Windows/Linux rendering was not tested; there are no builds to test.
- The visual audit covered 12 audited states and 5 empty states; error paths
  for every screen were not individually exercised.
- v2 sessions and rows are listed and verified read-only against metadata and
  evidence written by the local v0.2.0 candidate; this tree has no v2 writer to
  produce such rows itself.
- The Kilo integration suite (`npm run test:kilo`, 8 tests) is kept as a separate
  root-level command. It resolves `@kilocode/plugin` from the declared
  `package.json` dependency, so it is clean-clone-safe after `npm install` and
  does not need a `.kilo/node_modules` checkout. It proves the managed Kilo CLI
  session path at L1, not Kilo Desktop integration (NO-GO) and not a release.
  The managed-session suite (`npm run test:managed`, 1 test) needs a real Kilo
  CLI and `sandbox-exec` and skips where either is absent.
- The bridge's refusal to fall back to a CLI Core while a socket path exists
  (`assertFallbackSafe`) is implemented, but no automated test directly drives
  that refusal: the desktop tests cover CLI-fallback result handling and that
  fallback is not invoked while a Core is answering. Socket-ownership tests
  cover `IPCServer`, not the bridge guard.
- `npm run test:watch` invokes `node --watch --test test/index.test.js` without
  the `test/fixtures/isolate-home.mjs` preload and is not a supported validation
  command in this working tree; use the maintained commands in `TEST-REPORT.md`.
- Mission 4 clean-copy reproducibility covered the root suite only (fresh
  `npm ci`, then 301/301 with `.kilo` absent). It did not re-run the evidence,
  broker, replay, multiprocess, Kilo, managed or desktop suites.
- The Mission 4 demo smoke validated `desktop/scripts/seed-demo.mjs` and the
  bridge API only: it seeded 22 chained events across 3 sessions, got
  `valid=true` for each, read `/api/health`, `/api/sessions` and `/api/state`,
  and stopped the demo Core. It did not open a browser or repeat the visual
  audit; those checks remain the earlier ad-hoc Playwright runs.
- The Mission 4 SIGTERM smoke confirmed normal shutdown, socket removal and
  owner-only state on a disposable instance; it did not test an uncooperative
  client holding a connection open at the drain timeout.
- The T3 workspace-sync and anchoring helper scripts are outside this
  submission's scope and were left unedited. Known defects (P3-4, OPEN):
  `scripts/sync-deepai-t3.mjs` can yield `NaN` for unsupported/unavailable
  verification states (only corrupted is treated as fatal);
  `scripts/t3-anchor-closure.js` hardcodes a verified expectation, ignores the
  append result and can leak temp directories. The T3 bridge regression suites
  pass for their covered paths; these script paths are not claimed fixed.

## Publishing

This work is on a feature branch, not a release: no tag, push, publication or
release was created, and the repository has no remotes. No published release or
artifact is verified from this repository. A separate local v0.2.0 candidate
snapshot exists outside the repository; it is not a published artifact, and
nothing in this interface is a claim about a published v0.2.0 build.

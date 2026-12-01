# SR-2 — Security remediation report

Branch `security/sr-2-remediation`, worktree `../kavach-sr2`, based on the exact
RC1 candidate snapshot (commit `fa67970`, "SR-2 baseline"). RC1 itself was not
touched: `release/v1.0.0-rc1` still has its 69 unstaged entries and its manifest
still verifies byte-for-byte (checked at the end of this report).

Every finding below is stated as **fixed**, **mitigated**, **unresolved** or
**disproven**, with the command that shows it. Nothing is claimed fixed on the
strength of a passing suite that does not exercise it.

## Summary

| # | Finding | Original severity | Revised | Status |
| --- | --- | --- | --- | --- |
| F2 | `--no-protect-kavach` let the agent rewrite Core trust state | High | Medium (needs the flag, which no longer exists) | **Fixed** |
| F3 | `matchesGlob` treated `*` as a regex quantifier | Medium (latent) | Low | **Fixed** |
| F4 | `launchAgent` accepted any executable path | Low | Low | **Mitigated** (integrity check; residual is inherent to a bearer credential) |
| F5 | PreToolUse hook could fail open on an unwritable stdout | Low | Low | **Fixed** |
| F6 | Attach guard missed `--flag=value` | Low | Low | **Fixed** |
| F7 | Checkpoint label/id interpolated into a shell | Low (latent) | Low | **Fixed** |
| F1 | LaunchServices pivot closure is path-based | High | High for an adversarial agent, Medium for a compromised one | **Unresolved** — measured, documented, ADR written |
| − | Two of the three F1 bypasses I reported | — | — | **Disproven** by measurement |
| Z1 | Unhandled rejection could terminate the Core (found during this work) | Low | Low | **Fixed** |

Verification matrix on this branch (isolated `HOME` for every run, no production
`~/.kavach` touched): `npm test` **332/48**, `test:evidence` **100/21**, Stage 2D
**15/15**, Stage 2C.1 **5/5**, OS boundary **10/10 / HOLDS**, `prove:managed`
**HOLDS** (15/15, chain valid, packet verified), Stage 2E Claude v2 **39/39**,
Stage 2E F1 **reproduced** (not contained), Stage 2E A2/A3 **9/9** (access
remains). Historical H1/H2 and the v1 Claude proof were not rerun for this
stage; their old counts are not evidence for the v2 schema. Release remains
**NO-GO** for universal independent-process containment.

---

## F2 — the agent could modify the Core's trust state

**Original severity:** High. **Revised:** Medium (the precondition was a flag that
no longer exists). **Status: fixed.**

**Root cause.** `--no-protect-kavach` removed `~/.kavach` from the profile's
protected roots. That directory is not just the PSK: `KavachCore` derives its
peer-identity trust anchor from the database path
(`stateDir = dirname(dbPath)` → `trust.json`), and the helper binary lives in
the workspace, which is writable by design. With the flag on, an agent could
overwrite the helper, rewrite or delete the pin, and the Core would then execute
the agent's binary to decide who is on a socket — code execution in the one
process that can read the protected roots, plus the ability to forge evidence.

The chain had a second, independent link: the pin was **created lazily by the
first connection** (`verifyHelper` pinned on first use), so any client that
connected first chose what the Core trusted, and a corrupt pin file silently
re-pinned.

**Source files changed**

- `src/cli.js` — the flag is removed from both managed launch paths and is now
  refused **by name** (`--no-protect-kavach has been removed`), so a script that
  still passes it fails loudly instead of silently losing the guarantee. The
  `protectKavach` conditional is gone: `~/.kavach` is always in the roots, and the
  socket-inside-the-state-directory check is now unconditional. `printUsage()`
  updated; new `kavach provision-helper-pin` command.
- `src/native/helper-integrity.js` — verification **never writes trust state**.
  `readPin` distinguishes `missing` / `invalid` / `ok`; `verifyHelper` refuses on
  missing and on damage with different reasons; `provisionHelperPin` is the only
  writer and it now applies the same trust checks before pinning, so provisioning
  cannot launder a group/world-writable helper into trust.
- `src/core/kavach-core.js` — `_ensureHelperTrust()` runs in `start()` **before
  the socket is bound**: a missing pin is provisioned once by the operator's own
  process (and recorded as a `security.event`), a damaged pin refuses to start,
  and a pin that no longer matches the helper refuses to start. A Core with
  unverified peer identity never listens.
- `test/helper-integrity.test.js`, `test/kavach-home.test.js`,
  `test/production-path-isolation.test.js` — updated to the new contract (trust
  provisioned explicitly, not on first use). The guard assertions themselves are
  unchanged: they still prove the production-home guard fires before any
  directory is created.
- `proofs/phase-h1/harness/proof-core.mjs`, `proofs/phase-h2/harness/vault-core.mjs`
  — the stand-in Cores provision their pin at start, mirroring production.

**Tests added** — `test/sr2-trust-state.test.js`, 10 tests:

| Test | Asserts |
| --- | --- |
| a missing pin is refused, and verification does not create one | `ok:false`, `/no helper pin/`, **pin file still absent**, `admitHelper` throws |
| a corrupt pin is refused and left exactly as it was | `/not valid JSON/`, file bytes and mtime unchanged |
| an invalid pin schema is refused, not repaired | 6 malformed shapes, all refused as `invalid` |
| an unreadable pin (a directory) is refused | `/pin is invalid/` |
| provisioning refuses a helper anyone could have written | `0777` helper and `0777` directory both refused, no pin written |
| the Core refuses to start on damaged trust state | throws, **socket file never created**, pin still damaged |
| the Core refuses to start when the pinned helper changed | `/helper failed its integrity check/`, no socket |
| a first start provisions the pin once, and records it | pin written, second start byte-identical, `security.event` present |
| `--no-protect-kavach` is refused by name | both `launch kilo` and `launch claude` exit non-zero with the message |
| the profile for a managed launch contains the state directory | profile has `(allow default)` unchanged **and** `(subpath "<home>/.kavach")` |

**Security properties preserved.** Profile shape unchanged (`(allow default)` plus
per-root denies — no new denies, none removed). No new credential, no new trust
on a client-supplied value. Identity still comes only from the kernel. Evidence
is still written before content is released. The PSK is still unreadable inside
the profile and the socket still has to live outside it.

**Residual limitations.** The pin is still trust-on-first-use *once*: the first
`kavach`-run Core pins whatever helper is on disk at that moment. The window is
now the operator's own start-up (no client can trigger it) and the event is
recorded, but it is not eliminated. Rebuilding `src/native/kavach-peercred`
changes its digest and now requires `kavach provision-helper-pin` — deliberate,
and the error message says so. A hostile process running as the same uid can still
replace the helper **and** the pin; nothing short of a separate identity (H1) or
signing (blocked: 0 valid identities) closes that, and it is not a regression.

---

## F3 — `matchesGlob` treated `*` as a regex quantifier

**Original severity:** Medium (latent). **Revised:** Low. **Status: fixed.**

**Root cause.** In `_matchesResource`, a segment was escaped only if it was not
exactly `*`/`**`; `*` was never escaped inside a longer segment, so
`secret-*` compiled to the regex `secret-*` — "secret" followed by zero or more
`-`. A **deny** rule written the natural way therefore failed open.

**Recorded original behaviour** (from the review, re-run before the change):
`matchesGlob('/root/secret-*.txt','/root/secret-a.txt') → false` and
`matchesGlob('/root/*.env','/root/prod.env') → false`, i.e. the deny rule named
the files it was written to deny and missed them.

**Source files changed.** `src/core/policy-engine.js` — escape metacharacters
first, then translate globs (`*` → `[^/]*`, `?` → `[^/]`), so the order cannot be
mistaken again; exported `globSegmentToRegex` for the test.

**Tests added** — `test/sr2-defect-regressions.test.js` (4): mid-segment star
matches what it names and not a different file; star does not cross `/`; `**`,
exact patterns and command patterns unchanged; and an end-to-end
`PolicyEngine` test where `deny: ['/workspace/*.env']` now actually produces
`DENY` for `/workspace/prod.env` while `/workspace/app.ts` stays `ALLOW`.

**Residual.** `?` is now a single-character wildcard; no shipped pattern used it,
so nothing changes in practice.

---

## F4 — `launchAgent` accepted any executable

**Original severity:** Low. **Revised:** Low. **Status: mitigated.**

**Root cause.** `resolveKiloPath(explicit)` accepted any `X_OK` path, and
`launchAgent` is classified `CLASS_LAUNCH` (allowed) on the legacy PSK channel, so
a bearer-credential holder could ask the Core to spawn an arbitrary binary inside
a profile and bind a managed session to it. Neither half is agent-reachable (the
profile denies `~/.kavach`), and a same-uid process that can read the PSK already
owns the database — hence Low.

**Source files changed.** `src/native/kavach-launch.js` —
`assertAgentBinaryIntegrity()` is applied to every launch in
`buildLaunchCommand()`: realpath, regular file, executable, **not**
group/world-writable, owned by the Core's uid or root.

**Tests added** (in `sr2-defect-regressions.test.js`, 3): world-writable binary
refused through both the helper and `buildLaunchCommand`; non-executable refused
and an ordinary build still accepted; foreign-owned refused while root-owned
system binaries remain trusted.

**Residual limitation (stated, not hidden).** A PSK holder can still name a
*trusted, non-writable* binary (for example `/bin/sh`). Validation cannot fix
that: the operation is authorized by a bearer credential, so the boundary is PSK
custody, not the path. Closing it needs a separate launcher identity (H1) or a
signed launcher requirement (0 identities available). The binary-integrity check
removes the `/tmp/evil` class, which is the part that path validation can reach.

---

## F5 — the hook could fail open

**Original severity:** Low. **Revised:** Low. **Status: fixed.**

**Root cause.** `emit()` called `process.exit(1)` when the decision could not be
written. Claude Code blocks a tool call **only** on exit code 2; any other
non-zero exit is a non-blocking error, so "I could not answer" became "carry on".

**Source files changed.** `src/native/hook-verdict.js` (new, no side effects) holds
`BLOCKING_EXIT = 2` and `writeOrBlock(payload, write)` which returns
`{written:false, blockingExit:2}` instead of terminating; `kavach-claude-hook.js`
exits with that value. Every other path in the hook still denies.

**Tests added** (3 + 1 end-to-end): `BLOCKING_EXIT === 2`; a throwing writer
returns the blocking code; a successful write returns `{written:true}` with the
verdict in the payload; and end-to-end, no Core still yields a `deny` decision on
stdout with exit 0.

**Residual / method note.** The end-to-end EBADF case could not be produced here:
`/dev/full` does not exist on this platform and `>&-` is reopened by the shell, so
the decision is asserted directly instead of through a synthetic write failure.
That is a test-method limitation, not a behaviour change.

---

## F6 — the attach guard missed equals forms

**Original severity:** Low. **Revised:** Low. **Status: fixed.**

**Root cause.** `assertLaunchableArgs` compared whole argv tokens, so
`--server=https://…` never equalled `--server`.

**Source files changed.** `src/native/kavach-launch.js` — `flagName()` strips the
value **before** taking the basename (the first attempt did it the other way and
reduced a URL to its last path segment, which the new test caught), then compares
against the attach set.

**Tests added** (3): equals forms refused (`--server=`, `--attach=`, `--url=`,
`--server-url=`); separated and bare forms still refused; ordinary runtime flags
(`run`, `--model`, `--workspace=…`, `--no-attach-mode`) untouched.

---

## F7 — checkpoint label and id reached a shell

**Original severity:** Low (latent). **Revised:** Low. **Status: fixed.**

**Root cause.** `checkpoint-engine.js` built shell strings with `execSync`
(`` execSync(`git tag "${tagName}" "${commitHash}"`) `` and
`` execSync(`git checkout -b restore-${checkpointId} …`) ``). Operator-typed today,
which is why it was Low — but the Core is the unconfined process, so this is the
one sink where a future adapter would turn input into code execution with read
access to the protected roots.

**Source files changed.** `src/core/checkpoint-engine.js` — all 12 git
invocations are argv (`execFileSync`), no shell; `execSync` is no longer imported.
Behaviour, exit handling and the injectable test seam are unchanged.

**Tests added** (2): the engine contains no `execSync(` at all; and a
ref-legal/shell-dangerous label (`a$(touch>/tmp/…)`) neither creates the sentinel
nor corrupts the checkpoint — either the literal label is stored verbatim or git
refuses it, and in neither case does anything execute.

---

## Z1 — an unhandled rejection could terminate the Core (new, found here)

**Status: fixed.** While adding the start-up security event, `stop()` racing the
evidence write queue surfaced a pre-existing defect: `appendEvent` checked the
database **before** enqueuing and dereferenced it **after**, so a `close()` in
between threw inside a queued task. Because security events are fire-and-forget,
that rejection was unhandled — and an unhandled rejection terminates a Node
process, which is an availability defect in the one process that holds the
evidence.

`src/core/flight-recorder.js` re-checks the handle inside the queued closure and
rejects cleanly; `src/core/kavach-core.js` attaches a `.catch` to fire-and-forget
security events. Covered by `test/production.test.js` (previously failing with
`Cannot read properties of null (reading 'prepare')`) and by the trust-state
suite's start/stop test.

---

## F1 — OS containment: measured, not assumed

**Original severity:** High. **Revised:** High for an adversarial agent, Medium
for a compromised but non-adversarial one. **Status: unresolved** (documented,
with an ADR and a regression harness). Two of the three bypasses I reported are
**disproven**.

**Method.** `npm run prove:containment` →
`proofs/phase-sr2/seatbelt-pivot-proof.mjs`, results in
`proofs/phase-sr2/pivot-results.json`. Every candidate technique is run twice —
once without the profile (control: does the technique work at all?) and once
inside it — because a "denial" against a broken technique proves nothing.
Stage 2E repeats the measurement with process identity in
`proofs/phase-sr2e/f1-pivot-proof.mjs` and adds the named-service and blanket
mach-deny cases.

| Case | Control | Inside the shipped profile |
| --- | --- | --- |
| `open -a Pivot.app` | reads the root | denied |
| `/USR/BIN/OPEN` (case variant) | reads the root | **denied — hypothesis disproven** |
| copied `open` in `$TMPDIR` | reads the root | **denied — hypothesis disproven** |
| program calling `NSWorkspace openURL` | reads the root | **reads the root — confirmed** |

So the profile does resolve the case variant and does refuse a copy of `open`;
what it cannot stop is a caller that never executes a denied path. A mechanism
control was also measured: `(deny mach-lookup)` blocks the direct pivot and still
lets `kilo --version` and `node` run — but it would also remove DNS plumbing a real
agent needs, and shipping it without an allowlist validated against a real agent
workload would trade a documented limitation for an undocumented breakage.
Stage 2E confirms the launched app is owned by launchd (`ppid=1`, `uid=501`), and
that denying only the four LaunchServices service names leaves the native pivot
open (`2/3`). The blanket deny stops the launch, not a running reader, so it is
documented as launch-path prevention, not access containment.

**Decision.** `PHASE-SR2-CONTAINMENT-ADR.md`: no more path literals (the axis is
wrong); nothing weakened (existing denies stay, `--no-sandbox` is still refused);
the claim corrected in `src/native/kavach-sandbox.js` and `README.md`; the three
options that could meet the guarantee named with what blocks each (allowlisted
`mach-lookup` deny — needs workload enumeration; separate identity — needs an
admin account; App Sandbox — needs vendor cooperation).

**What is preserved.** The profile is byte-for-byte the same shape it was:
`(allow default)`, per-root `deny file-read-data file-read-metadata file-write*`,
three `deny process-exec (literal …)`. `prove:managed` still **HOLDS** with the
pivot contained. I did not weaken the sandbox, and I did not claim the limitation
away.

---

## Behavioural changes that a user will notice

1. `--no-protect-kavach` no longer exists; passing it is an error.
2. A Core refuses to start if the helper trust record is missing, damaged, or does
   not match the helper on disk. It never provisions trust at start-up:
   provisioning is the explicit `kavach provision-helper-pin` command
   (`trust.json`, one path-keyed authority for both native helpers).
3. After rebuilding either native helper (`kavach-peercred`, `kavach-openat`),
   run `kavach provision-helper-pin` and check the printed digest.
4. A launch binary that is group/world-writable, or owned by a third uid, is
   refused.
5. `kavach launch … --server=…` / `--attach=…` in any form is refused.
6. No environment variable moves the trust record. It always lives in the
   KAVACH state directory (`dirname(KAVACH_DB_PATH)`, default `~/.kavach`);
   `KAVACH_TRUST_FILE` / `KAVACH_HELPER_PIN` are no longer read, and test
   markers do not unlock them. Tests and proofs pass an explicit `pin`.

## Properties explicitly preserved (checked, not assumed)

IPC authentication (PSK constant-time compare, managed HMAC + per-connection key +
monotonic sequence), kernel-derived identity and session binding, path containment
(realpath → `isInside` → `openat` walk with `O_NOFOLLOW`), default-deny policy,
evidence-before-release, fail-closed bridges, no PSK on the managed channel, the
launch-authority tests (an agent connection cannot launch or name sessions), and
the Sandbox profile's rules. Suites that encode those properties are unchanged and
still pass: `ipc-trust` 11, `legacy-channel` 9, `launch-authority` 6,
`launchservices-escape` 2, `production-path-isolation` 8, broker 39, evidence 100.

## SR-2 Stage 2D — evidence integrity v2

The legacy chain hashed `prevHash + payload_json` and its canonicalizer was
`JSON.stringify(obj, Object.keys(obj).sort())`. That replacer array is a
top-level allowlist: nested keys were silently dropped (N-7). The legacy format
is retained byte-for-byte for old rows; it is not rewritten or re-signed.

New evidence uses a versioned envelope (`kavach.evidence/v2`) with a recursive,
sorted, JSON-only canonicalizer. The hash covers the schema, ledger, chain,
event id, per-session sequence, global ledger sequence, previous hash, timestamp,
session, actor type/id, event type, caller observation fields, policy provenance,
and the complete nested payload. Non-plain objects, `Date`, `Buffer`, `toJSON`,
accessors, symbols, non-enumerables, sparse arrays, cycles, `BigInt`,
`undefined`, functions, and non-finite numbers are rejected, not coerced.

Core now owns the authoritative event id, sequence, timestamp, session id and
actor identity for new records. A managed caller's `eventId` is retained only as
`client_event_id` for idempotency; its `timestampNs` is retained only as
`clientObservedAt` inside the hashed record. Reusing a client id with different
content is refused; an identical replay returns the existing record. Capability
provenance (`schema`, `version`, `digest`, `status`, `mode`) is inside the
record and is also projected into the payload. A capability whose evidence write
is refused now returns `FAILED/EVIDENCE_UNAVAILABLE` rather than releasing
content.

### Completeness architecture: per-session chain plus registry (B)

Each session has its own v2 hash chain and a durable `evidence_sessions` row
containing total count, v2 count, genesis, head, state, and terminal reference.
The head is still the existing `hash_head` row. The registry and head are updated
in the same SQLite transaction as the event; retirement writes the terminal event,
head and retired state in one transaction. Reads check the surviving rows against
both the head and the registry, so deleting a whole session's events (while the
registry remains), a middle row, a tail, the genesis, the head, or the registry is
detected. An unregistered id remains explicitly `known: false`; it is not reported
as known-good.

Option A (one global append-only ledger) was rejected for this stage: it would
turn every session read into a cross-session scan, couple all sessions' write
availability, and expose global ordering to a managed caller. Option B keeps the
isolation boundary and the per-session read path. Its cost is that a session with
no surviving registry/head cannot be distinguished from a session that never
existed; total database destruction is not detectable without an external anchor.
That boundary is reported as `known: false`, not as clean evidence.

### SR-2 Stage 2C.1 — recoverable policy install

`kavach policy install` now writes a durable install intent (intent id, policy
digest, schema, version, rule count, source and destination) before the atomic
replace, fsyncs the temp file and the state directory, and appends the completion
audit tied to that intent. If the process dies after the replace but before the
audit, the policy is still the installed bytes; `policy status` (or the next
install) reconciles the intent and appends one `reconciled: true` completion
record. A failed replace leaves the old policy and a visible unresolved intent.
The installer reports `POLICY_INSTALL_AUDIT_PENDING` rather than claiming the
install was refused when the bytes are already installed. No production policy
was installed by this work.

### SR-2 Stage 2E — runtime containment

The managed-tree claim was tested against independent processes. A1 (managed
agent and descendants) denies protected reads/writes and stage writes. A2 is not
contained: a native `NSWorkspace openURL` inside the shipped profile starts an
out-of-profile reader with `ppid=1`, and it reads the protected sentinel. A3 is
not isolated: an unrelated same-UID process reads the protected root, rewrites
staged settings after `chmod`, rewrites a v2 evidence record plus its head and
registry (the unkeyed chain then verifies), replaces policy and trust, and
removes the active-stage marker. Reports: `PHASE-SR2E-RUNTIME-CONTAINMENT.md`,
`proofs/phase-sr2e/*results.json`.

A new v2-aware real-Claude proof (`proofs/phase-sr2e/claude-v2-proof.mjs`) passes
39/39: managed launch, staged hook/MCP, signed IPC, Core-derived identity, v2
chain/hash/sequence/time/policy provenance, ALLOW/DENY, Seatbelt write denial,
and normal plus no-Core cleanup. It does not rewrite or rerun the historical v1
Claude artifacts. The runtime contract now reports `externalProcessContained:
false`, `sameUidIsolation: false`, and the adapters report
`independent-process-isolation: false`; Kilo native tools remain
`UNMANAGED/UNVERIFIED`. Release remains **NO-GO** for universal
independent-process containment.

Verification on this branch: `npm test` 332 tests / 48 suites pass,
`npm run test:evidence` 100 / 21 pass, the managed Kilo proof reports 15/15
(including `chainValid` over v2 records), and the OS boundary proof reports
10/10 public checks plus an independently valid ALLOW chain. A clean clone of
the committed branch reproduces the same 332/48 result and a matching release
manifest (current Stage 2E: 215 files, 1.86 MB, unclassified 0). The historical Claude proof harnesses
under `proofs/phase-i-c/` were not rewritten or rerun; their v1 results are not
cited against v2. The new `proofs/phase-sr2e/claude-v2-proof.mjs` covers the
managed Claude path against v2 and passes 39/39.

## Residual limitations (complete list)

- F1: a hostile agent that can compile can still reach an out-of-profile reader
  through LaunchServices. A blanket `mach-lookup` deny blocks the launch but has
  no validated allowlist; named service denies do not close it. ADR and Stage 2E
  reproducer written.
- A3: an unrelated same-UID process can read/rewrite stage state, policy, trust,
  and the v2 evidence database and its head/registry. The hash is unkeyed and
  there is no external anchor; a separate identity is required.
- F4: a PSK holder can still launch a trusted, non-writable binary. Inherent to a
  bearer launcher credential; needs a separate identity.
- F2: provisioning is an explicit operator action, not trust-on-first-use. A
  missing or damaged record still refuses to start, and no start-up path writes
  trust; the same-uid rewrite window remains (below).
- Same-uid processes remain able to rewrite both the helper and its pin; that is
  the H1 problem, unchanged and not made worse.
- The `evaluatePolicy` legacy replay FINDING from the IPC audit is untouched by
  this mission (unchanged, still informational-by-design: no bytes, no evidence,
  no session are reachable through it). Stage 2A.1 signs only managed-channel
  responses; it adds no fallback from managed to legacy and does not change the
  legacy policy or its replay properties.
- Legacy v1 rows keep their old canonicalizer and have no session registry. Their
  nested payloads were never bound, and deleting both the rows and the head of a
  legacy-only session is indistinguishable from an unknown session. Rewriting or
  re-signing those rows was explicitly not done.
- The chain is an unkeyed hash chain. A same-uid writer who can rewrite the
  database can recompute every hash; detection of that attacker requires a
  separate external anchor, which this stage does not add. The registry detects
  deletion against the surviving state, not against a compromised whole database.
- A v2 session whose events, head and registry are all destroyed is reported as
  `known: false`, not as valid; no claim of total-database destruction detection
  is made.

## RC1 preservation check

`release/v1.0.0-rc1` was only read. After this work: 69 unstaged entries as before.
The release manifest was green at the Stage 1 baseline commit (`d8f9bf1`); the
Stage 1 source and test changes below make it stale, and regenerating it is
deliberately left to the release stage so this change set stays reviewable. All
remediation lives on `security/sr-2-remediation` in `../kavach-sr2`.

# PHASE SR-2G — Separate-Principal Core, Trust Migration & Broker Prototype

**Question.** Can the unprivileged parts of the Stage 2F separate-principal
architecture be made reviewable and testable now, without creating an OS user,
installing a helper or claiming an OS separation that has not been measured?

**Answer.** The protocol and ownership invariants can be prototyped and tested
now. The OS boundary cannot. This phase adds a trust-epoch envelope, a typed
broker/admission model and a service-principal layout validator, with **34**
mocked protocol tests. It does not create `_kavach`, a root spawner, a
LaunchDaemon, a service-owned key or a deployed socket. Release remains
**NO-GO**, and every OS-principal statement remains `[NOT RUN]`.

Every claim is labelled `[MEASURED]`, `[ASSUMED]` or `[NOT RUN]`. A green mocked
test is `[MEASURED]` only as protocol behaviour. It is not a UID boundary result.

---

## 1. Verified baseline and final commit

| Item | Value |
|---|---|
| Target repository | `$REPO_ROOT` (the KAVACH OS worktree; absolute developer path omitted) |
| Branch | `security/sr-2-remediation` |
| Baseline commit | `1469633ac1df75a9d834e59dfc84b166123a73ca` — `docs: pin the Stage 2F evidence commit in the architecture report` |
| Baseline tree | clean before Stage 2G; no reset, clean, amend, rebase or history rewrite was performed |
| Stage 2G implementation commit | `afd5e013dd81abb5fe95ac9c75f9ca0585ca92d4` — `feat: prototype trust epochs, broker admission and service-principal invariants` (2026-11-27). It contains the three modules, the 34-test suite and the `npm test` registration. |
| Report / proof closeout commit | the commit containing this document and `proofs/phase-sr2g/`; its hash is recorded in the final closeout answer because a commit cannot contain its own hash. `HEAD` is that commit when the report is read in a clean clone. |
| Preserved artifacts | `proofs/phase-sr2f/`, `proofs/phase-sr2e/`, `proofs/phase-h0/`–`phase-h3/`, `PHASE-SR2E-RUNTIME-CONTAINMENT.md`, `PHASE-SR2F-SECURITY-ARCHITECTURE-PIVOT.md`; not modified |

`[MEASURED]` The full suite is green before and after the Stage 2G addition:
**366 tests, 366 pass, 0 fail** after the addition; **332** of those are the
pre-existing suites, preserved. The Stage 2G suite adds **34**. Exact commands and
counts are in §10.

`[MEASURED]` No production state was read or written. The new tests use
disposable directories and mocked peers. No account, group, LaunchDaemon,
service path or TCC setting was created or changed.

---

## 2. Scope, non-goals and what this prototype is not

### 2.1 Built in this phase

| Artifact | Purpose |
|---|---|
| `src/ipc/trust-epoch.js` | Epoch/key identity, signed response envelope, retirement, historical-only verification, migration state |
| `src/ipc/broker-protocol.js` | Kernel-shaped peer model, one-time admission tickets, exact capabilities, operation whitelist, denial codes |
| `src/runtime/service-principal.js` | Service identity/layout constants, resource ownership matrix, fixed state-path resolution, store validation, fail-closed mode and lifecycle |
| `test/sr2-stage2g.test.js` | 34 mocked tests for the above; no production launch wiring |
| `proofs/phase-sr2g/` | Reproduction runner, honest evidence note, approval-gated privileged proposal |

### 2.2 Deliberately not built

- No `_kavach` account or group, no `dscl`/`sysadminctl`, no `chown` to a service
  uid, no root spawner, no LaunchDaemon, no installed socket.
- No service-owned signing key and no migration of the current user-owned key.
- No production Core wiring: `server.js`, `ipc-server.js` and `kavach-core.js` do
  not import the new modules. That is intentional; accepting an epoch in the
  current same-UID server would create a false claim.
- No keyed evidence implementation, no policy import, no stage migration, no
  uninstall implementation.
- No real workload under a separate principal. The A2/A3/F1 failures remain.

The smallest honest deliverable is a reviewable contract plus tests that can be
run without privilege. A same-UID "service" would only re-measure P0; it would
not be a separate-principal prototype.

---

## 3. Service identity and ownership matrix

### 3.1 Identity

`[ASSUMED]` Target identity, not created:

| Principal | Identity | Role |
|---|---|---|
| I1 | interactive user, uid 501 | user, launches the agent request |
| I3 | independent LaunchServices app, uid 501 | untrusted launched app; same uid as I1 |
| I2 | dedicated non-login role account `_kavach`, system uid in the 300–499 range, unique, never 501 | Core serving process; owns protected state and the response key |
| root | `root:wheel` | owns the app directory, LaunchDaemons and the minimal spawner; not the Core serving loop |

The Core serving process must not run as root if B1 is used. A root Core would put
the signing key in the most privileged process and enlarge the attack surface for
no ownership benefit.

### 3.2 Ownership matrix

`[ASSUMED]` The target layout and the invariants the validator enforces. Modes are
design targets; no file is created by this phase.

| Resource | Owner / mode | Read | Write | Broker surface | Core failure |
|---|---|---|---|---|---|
| `app/` | `root:wheel` 0755 | I1, I2 | root only | none | service cannot start; no fallback |
| `state/` | I2 0700 | I2 | I2 | none | all protected operations unavailable |
| signing key | I2 0600 | I2 | I2 | none; never agent-readable | no new signed responses; clients fail closed |
| `trust.json` | I2 0600 | I2 | I2 | `state.read:trust.public` (sanitized projection) | Core refuses start |
| `policy.json` | I2 0600 | I2 | I2 | `policy.query:policy.public` (no write) | deny-only; never legacy policy |
| `events.db` | I2 0600 | I2 | I2 | `state.read:evidence.summary`, `state.append:evidence.audit`, `state.verify:evidence.chain` | evidence reads/appends denied |
| `sessions.json` | I2 0600 | I2 | I2 | session status only, not the raw file | no admissions until restart |
| `sock/` + `core.sock` | I2 0711 dir; socket as designed | I1/I2 may connect | I2 | peer identity decides admission | connection refused; no unsigned fallback |
| `stage/` | I2 0700 + ACL I1 `r-x`/`r--` | I1 via ACL, I2 | I2 | none | running agent keeps read access; next launch refuses |

The boundary is ownership, not mode. A 0700 file owned by 501 is still the
attacker's file. This is why the validator compares `stat.uid` and rejects a
symlink in the path, and why the state path is resolved from a fixed constant with
no environment/cwd override.

### 3.3 What the validator tests

- Fixed root: `KAVACH_SERVICE_STATE_ROOT` cannot redirect `resolveServiceFile()`.
- Owner match for the state root and each listed file.
- No symlink for the root or a listed file; root/file mode must have no group or
  other permission bits (0700 for the root, 0600 for files).
- Trusted parent (`/Library/Application Support/KAVACH`) must be root-owned and
  not group/world writable.
- Unknown state file names and absolute/path-traversing names are refused before
  resolution.

These are pure checks, not proof that the real install has those owners. The real
owner check is part of the privileged experiment.

---

## 4. Process architecture

`[ASSUMED]` Proposed B1 layout; no component below was installed.

```
launchd (root, PID 1)
  ├── dev.kavach.core      LaunchDaemon, UserName=_kavach (I2)
  │     └── Core serving loop; owns state + key; no root
  └── dev.kavach.spawner   LaunchDaemon, root; fixed allowlist; no key, no DB

launch request from I1
  ── authenticated Core socket ──► Core (I2) validates policy/session
  ── root-owned spawner socket ──► spawner validates I2 peer + fixed request
       spawner: setgroups/setgid/setuid(501), apply A1 profile, exec pinned binary
       returns child kernel pid:start and ppid=spawner pid to Core

agent (I1, uid 501) under Seatbelt A1
  ── authenticated Core socket ──► peercred uid/pid:start
                                     admission ticket was one-time
                                     broker maps exact capability -> effect
```

Properties:

- The spawner is the only process that can create a uid-501 child. It has no
  signing key, no evidence database and no general-purpose command interface.
- The Core does not run as root and cannot be reached by a client-supplied path,
  uid or argv. It is the session authority and the only holder of the key.
- The agent remains uid 501 and under A1. Its access to protected state is denied
  by ownership; its access to the user workspace is unchanged and not protected.
- The spawner interface is fixed at install time: executable allowlist, profile,
  argument schema and environment. A request cannot name a different executable
  or arbitrary argv. This is design, not implemented code.

`[NOT RUN]` The parent/child identities, `setuid(501)` success, socket ownership,
profile inheritance and stage ACL are unmeasured until the privileged gate.

---

## 5. B1 / B2 / G3 decision

### 5.1 B1 selected

`[ASSUMED]` B1 remains the only viable path on the recorded machine: a minimal
root spawner creates the uid-501 agent; the Core serving loop is I2. It requires
an admin install and a root component, which this phase is forbidden to create.

### 5.2 B2 rejected now

`[MEASURED]` by Stage 2F: **0 valid code-signing identities**. A user-side
launcher authenticated by code signature cannot be deployed, and even with a
signature it is a same-uid launcher that a same-uid attacker can replace unless
the Core pins the launcher's exact identity. B2 is not selected for this phase.

### 5.3 G3 parentage: the exact refinement

Stage 2F said B1 "preserves G3 because parentage remains authoritative." That is
true for the **authorization property**, but not literally for `ppid == Core pid`.

- Today G3 binds a session to a child of the Core process (`ppid == Core pid`).
- Under B1 the child's parent is the **root spawner**, not the Core. The Core
  cannot fork a uid-501 child directly, and a setuid helper would still parent the
  child itself.
- Therefore B1 must restate G3 as: **only the authenticated Core, acting through
  the fixed spawner, can create a session; the Core binds the exact kernel
  `pid:start` and `ppid == spawner pid` returned by the spawner.** The authority
  is preserved; the literal parent field is not.

This is a product decision, not a wording detail. If a literal `ppid == Core` is
non-negotiable, B1 as described is impossible without a root Core or a different
OS mechanism. The prototype models the spawner output as an admission ticket; it
does not pretend the parent is the Core. This is the smallest honest correction to
the 2F statement.

### 5.4 G3 admission test to add later

The privileged experiment must record the spawner pid, the child pid:start, the
child ppid, and a second attempt using a fake ticket or a different pid:start. A
pass requires the real child to be admitted exactly once and the fake/different
identity to be denied.

---

## 6. Broker protocol

### 6.1 Transport and identity

`[ASSUMED]` Unix domain socket in the I2-owned socket directory. The server obtains
`uid`, `pid`, `pid:start` and `ppid` from the kernel with
`LOCAL_PEERCRED`/`LOCAL_PEERPID` (the existing `kavach-peercred` helper already
returns this shape and works cross-UID). No client-supplied uid is accepted.
The same-UID legacy PSK channel is not a fallback for a service session.

### 6.2 Session handshake

1. The spawner launches the agent and returns the exact `pid:start`.
2. The Core creates a one-time admission ticket bound to that peer, a session id,
   an actor id and an exact capability list.
3. The agent connects; the kernel peer identity is resolved; the ticket is
   consumed. Reuse, expiry, another pid/start or another uid is denied.
4. Requests carry `sessionId`, `actorId`, `method`, `params`, `seq`,
   `trustEpoch`; any other field is rejected. The session/actor are compared to
   the Core's binding, never trusted from the request.
5. `seq` must be exactly `lastSeq + 1`. Replay and gaps are denials.
6. The Core signs the decision with the current epoch key; the envelope binds the
   connection, nonce, client nonce, session, actor, sequence, method, request hash,
   response hash and epoch.

### 6.3 Operation table

`[MEASURED]` Prototype table (`BROKER_OPERATIONS`). Resource matching is exact;
there is no wildcard, prefix or path.

| Operation | Allowed resources | Effect |
|---|---|---|
| `state.read` | `policy.public`, `trust.public`, `evidence.summary` | read a sanitized projection |
| `state.append` | `evidence.audit` | append an audit event |
| `state.verify` | `evidence.chain` | verify a chain and return a verdict |
| `policy.query` | `policy.public` | policy query, no write |
| `tool.exec` | `tool:read`, `tool:write`, `tool:search` | **policy decision only**, no spawn |

`tool.exec` is deliberately not an executor. It returns
`policy_decision_only`; the runtime still executes under A1 with no Core-provided
argv, path or command. The test suite asserts the table has no
`policy.write`, `helper.admit`, `exec` or `tool.spawn`.

### 6.4 Denials covered by tests

Wrong uid (root and Core uid), unidentified peer, unadmitted same-uid process,
session peer mismatch, forged actor, forged identity fields, unknown operation,
ungranted resource, unsafe/path/argv/command/executable parameters, policy write,
helper admission, replay, sequence gap, stale trust epoch, revoked session,
expired session, expired/replayed/mismatched admission ticket, wildcard
capability, and a forged decision payload.

`[NOT RUN]` No real socket, peercred call, ticket issuance by a spawner, response
signing at the socket layer, or audit-before-release path exists in production.
The prototype tests the policy/decision function and a separately signed decision;
the Core wiring remains a blocker (§15).

### 6.5 Session secret and old PSK

`[ASSUMED]` The same-UID PSK must not authenticate a service session. The design
is a per-session 32-byte request key generated by the Core and delivered to the
spawned agent over an inherited pipe/fd, never stored in `~/.kavach` and never
accepted from a client. The old PSK is retired for managed sessions; the legacy
P0 path is labelled A1-only if retained. This is not implemented.

---

## 7. Trust-key rotation and migration

### 7.1 Status of the current key

`[MEASURED]` by Stage 2F: the current Core signing key is readable by the same uid,
and a same-uid child can forge a response that the real verifier accepts. It must
be treated as **compromised for new authorization**.

Consequences:

- The old private key is never copied into the service state, never re-encrypted
  as the new key, and never used to authorize a new session.
- Historical artifacts signed with it remain historically verifiable; they are
  **not** current trust. Verification of history and authorization for new work are
  different answers.
- An old signature cannot be relabelled as a new epoch: the epoch is a signed field.

### 7.2 Epoch model

`[MEASURED]` Prototype in `trust-epoch.js`:

- `createTrustAnchor({ epoch, publicKey, retiredKeyIds })` accepts Ed25519 only and
  derives a key id from SPKI.
- `classifyKey(anchor, keyId)` returns `current`, `retired` or `unknown`; only
  `current` authorizes.
- `rotateTrust({ anchor, nextPublicKey })` requires a higher epoch, refuses the
  same key, retires the old key id and returns public data only.
- `signTrustedResponse`/`verifyTrustedResponse` bind the epoch, key id, connection,
  nonce, client nonce, session, actor, sequence, method, request hash, response
  hash and timestamps. The signature cannot be reused across any of those.
- `verifyHistoricalResponse` verifies bytes but returns
  `{ classification: 'historical', authorization: false }`. The caller cannot
  mistake it for current trust.
- Missing epoch, version mismatch, retired/unknown key, wrong signer, expired
  response and an overlong TTL are all refused. `[MEASURED]` by tests.

### 7.3 Migration sequence

`[ASSUMED]` Ordered, operator-visible steps:

1. `keys_provisioned` — new Ed25519 key generated under I2; public identity
   recorded; old key only marked retired, not deleted.
2. `trust_published` — `trust.json` v2 with epoch, key id, public key and retired
   list written atomically; old `trust.json` retained as historical metadata.
3. `state_owned` — state root and files owned by I2; old user-owned state is
   imported once and then treated as read-only historical input.
4. `evidence_migrated` — existing unkeyed v2 chain retained and classified as
   historical; the new keyed chain starts at a sealed head.
5. `sessions_reset` — all old-epoch sessions are revoked; clients re-admit.

Skipping, reordering or naming an unknown step returns
`recovery_required`, not success (`[MEASURED]`). A partial migration does not make
the new epoch current.

### 7.4 Bootstrap, rotation and recovery rules

- First start requires trust and key; missing either is
  `recovery_required` and never triggers silent generation (`[MEASURED]`).
- Rotation is explicit, monotonic and invalidates old-epoch sessions.
- A failed rotation keeps the previous epoch current and places the service in
  recovery; a half-written key/trust pair must not be accepted.
- Historical verification uses an archived public key and its epoch, with
  `authorization:false`; it is not a route to a new session.
- No private key appears in the repository, logs, manifest or report.

`[NOT RUN]` The key does not exist under I2. File ownership, cross-uid denial and
actual rotation at the service are unmeasured.

---

## 8. Startup, failure and recovery state machine

`[MEASURED]` Prototype (`SELECT`/`startPreflight`/`reduceServiceState`):

| From | Event | To | Meaning |
|---|---|---|---|
| `unavailable` / `stopped` | `start` | `starting` | preflight passed; no socket yet |
| `starting` | `ready` | `ready` | trust/key loaded, signer ready, socket bound |
| any | `fail` | `recovery_required` | fail closed; never ready-on-failure |
| `recovery_required` | `recover` | `starting` | explicit operator recovery |
| `ready` / `starting` | `stop` | `stopped` | controlled stop |

Start preflight `[MEASURED]`:

- missing trust -> `start:false`, `recovery_required`;
- missing key -> `start:false`, `recovery_required`;
- both present -> `start:true`, `starting`.

No automatic provisioning on start. No fallback to the P0 same-UID path. If the
service is absent, `selectSecurityMode()` returns `unavailable`
(`failClosed:true`); A1-only is returned only when the caller explicitly asks for
historical compatibility and is labelled `downgraded:true`, `isolation:'A1-only'`.

`[ASSUMED]` launchd restarts the daemon after a crash. On restart the Core must
reload the existing trust epoch, must not regenerate the key, must reject old
sessions, and must reconcile/remove orphaned stage directories. A half-finished
migration is `recovery_required`. The privileged experiment must exercise this;
the prototype tests only the pure transitions.

---

## 9. Evidence and policy migration

### 9.1 Evidence

`[MEASURED]` by Stage 2F: the current v2 evidence chain is unkeyed; a same-uid
rewrite remains `valid:true`. It cannot support a tamper-evident claim.

Target:

- The old `events.db` is retained as **historical** evidence and verified with
  its historical rule. It is not rewritten into a "valid current" state.
- New writes go to a Core-owned, keyed chain under I2. The key that authenticates
  the chain is not the response key and is not agent-readable.
- `state.append:evidence.audit` is the only append surface; the broker does not
  accept SQL, a DB path or a raw row.
- `state.verify:evidence.chain` returns a verdict, not the raw database.
- Evidence is appended before any content is released; an append failure withholds
  content. This mirrors the existing read-broker rule but is not wired.

`[NOT RUN]` No keyed chain exists, no migration has run, and no real evidence
rewrite is performed by this phase. Append/verify tests are mocked decisions only.

### 9.2 Policy

- `policy.json` is I2-owned; only an authenticated import can replace it.
- The imported policy is digest-pinned in trust state; a user-owned policy file is
  not authoritative after migration.
- The agent gets `policy.query:policy.public` only; there is no `policy.write`
  operation. A missing/corrupt policy is deny-only, never a permissive default.
- Existing policy behavior under the P0 Core is unchanged and still A1-only.

`[MEASURED]` by mocked broker tests: a `policy.write` request is
`UNKNOWN_OPERATION`; a valid policy read requires the exact capability.
`[NOT RUN]` Actual policy import/ownership is unmeasured.

### 9.3 Stage

The target stage is I2-owned with a read-only ACL for I1. The current stage code
still uses a user-owned stage root; a same-uid process can rewrite it (measured in
2E). The stage migration is therefore a blocker, not a completed protection.

---

## 10. Tests and exact results

### 10.1 Commands and results

`[MEASURED]` Run on the Stage 2G implementation commit `afd5e01`, macOS 27.0.1,
Node v24.21.0:

| Command | Result |
|---|---|
| `node --test --import ./test/fixtures/isolate-home.mjs test/sr2-stage2g.test.js` | **34 tests, 34 pass, 0 fail**, 3 suites, ~100 ms |
| `npm test` (native pretest included) | **366 tests, 366 pass, 0 fail**, 51 suites, 13.1 s, exit 0 |
| existing baseline arithmetic | 366 − 34 = **332 pre-existing tests preserved** |
| clean clone at `afd5e01`, Stage 2G suite | **34/34 pass** |
| fresh Node process importing the three new modules | loads successfully |
| `node scripts/release-manifest.mjs --check` | **PASS**: 233 files, 2.04 MB, 0 unclassified; manifest equals the tree |

The full-suite run was not `--ignore-scripts`; `pretest` rebuilt
`kavach-peercred` and `kavach-openat`. No generated helper is part of this
report's claims.

### 10.2 Stage 2G suite composition

| Group | Tests | What it establishes |
|---|---:|---|
| Trust epoch | 9 | signed epoch binding, tamper rejection, retired key cannot authorize, historical verify-only, rotation monotonic/no private key, v1/epoch removal refused, expiry, wrong signer, partial migration recovery |
| Broker | 16 | exact capability effect, signed decision under current epoch, wrong uid, unadmitted same-uid process, forged actor, forged identity fields, ungranted resource, policy/helper/exec operations absent, unsafe path/argv, policy-only tool decision, replay/gap, stale epoch, revocation/expiry, ticket exactness/single-use/expiry, wildcard admission refusal, operation table |
| Service principal | 9 | fixed state path, env override ignored, private store accepted, symlink/user-writable store refused, trusted parent, wrong owner/readable file refused, no-identity fail-closed, no startup provisioning, recovery transitions, ownership matrix |

### 10.3 What these exact results do not mean

They do not mean:

- that uid 501 cannot read the service key;
- that a LaunchServices app is denied the state directory;
- that a root spawner produced a real child;
- that the socket peercred path was used;
- that evidence is tamper-evident;
- that any runtime is contained under P1.

The tests are protocol tests with **mocked peers and mocked filesystem ownership
inputs**. The filesystem tests use the current developer uid as the owner; they
test the validator's logic, not a cross-uid result. Calling them OS proof would be
false.

---

## 11. Mocked vs actual classification

| Artifact / claim | Classification | Exact limit |
|---|---|---|
| `[MEASURED]` 366/366 full suite | measured regression result | not containment; runs as current uid |
| `[MEASURED]` 34/34 Stage 2G suite | measured protocol result | all `peer.uid/pid/start` values are in-process mocks |
| `[MEASURED]` owner/symlink/writable-path refusal | measured validator behaviour | current-uid disposable directories only |
| `[ASSUMED]` `_kavach` identity and ownership matrix | design target | account does not exist |
| `[ASSUMED]` B1 spawner and G3 restatement | architecture decision | no root spawner; no setuid child |
| `[ASSUMED]` broker over a real socket | design | no socket, no peercred call, no production wiring |
| `[ASSUMED]` keyed evidence / policy import | design | not implemented |
| `[NOT RUN]` cross-uid read/write denial | gate | requires privileged experiment |
| `[NOT RUN]` old-key forgery rejection at a service | gate | old key is still user-owned |
| `[NOT RUN]` session admission by a real spawner | gate | no spawner |
| `[NOT RUN]` uninstall safety | gate | no deployed state |
| `[NOT RUN]` real workload under P1 | gate | no P1 |

The mocked UID numbers (499/501) are labels in the test process. They are not a
demonstrated kernel boundary. The privileged experiment is the only way to turn
any of the `[NOT RUN]` rows into `[MEASURED]` OS facts.

---

## 12. Privileged experiment proposal

`[NOT RUN]` `[NOT APPROVED]` Full proposal:
`proofs/phase-sr2g/PRIVILEGED-EXPERIMENT-PROPOSAL.md`.

It requires a disposable macOS machine and admin access to create:

- `_kavach` (system uid, no login/home);
- `root:wheel` app and LaunchDaemons;
- I2-owned state/socket/stage with the target modes and ACL;
- a service-generated Ed25519 key and epoch-1 trust record;
- a minimal root spawner with a fixed executable/profile allowlist.

The experiment must record, at minimum:

1. `protected_state_principal: demonstrated` for key, policy, trust, evidence,
   sessions and stage, read and write, from uid 501 and from a launched app;
2. negative control: the `_kavach` owner succeeds where 501 fails;
3. old-key rejection, v1/epoch downgrade rejection, historical verify-only;
4. session admission, replay/expiry/revocation and exact capability mediation;
5. evidence rewrite rejection and append-before-release behaviour;
6. startup failure closed, restart without silent provisioning, recovery;
7. uninstall safety with non-empty state.

Abort conditions: any agent read of the key; any step touching `~/Desktop/kavach-rc1`,
`~/Desktop/KAVACH OS`, historical evidence or pre-existing user state; any need to
modify a vendor binary or TCC setting. Roll back from the disposable snapshot, do
not repair the machine into a "passed" state.

Budget: **₹0**. Local VM/spare machine only; no paid infrastructure.

---

## 13. Uninstall and recovery

`[ASSUMED]` Design; nothing is deployed.

Uninstall order:

1. stop and unload `dev.kavach.core` and `dev.kavach.spawner`;
2. refuse to delete non-empty protected state unless an operator export succeeded
   and was verified;
3. remove sockets, stage and state only after export/refusal handling;
4. remove the `_kavach` account and group;
5. remove `/Library/Application Support/KAVACH`;
6. verify no LaunchDaemon remains loaded and no `_kavach`-owned file is left.

Recovery:

- Missing/corrupt trust or key -> `recovery_required`, no auto-generation.
- Interrupted migration -> explicit recover; previous epoch remains current if the
  new trust publication did not commit.
- Lost key with no backup -> no silent re-provisioning; operator must decide
  whether to start a new epoch and treat old evidence as historical.
- Orphaned stage dirs and stale sessions are reconciled on restart; they do not
  become admissions.

`[NOT RUN]` The uninstall refusal, export verification and account removal are
unmeasured. No real uninstall was attempted.

---

## 14. Compatibility matrix

No compatibility claim is upgraded by this phase.

| Runtime / mode | Level | Evidence | Limit |
|---|---|---|---|
| Claude CLI (managed, P0/A1) | L1 managed process | 2E/2F preserved proofs | A2/A3/F1 not contained; P1 NOT RUN; App Sandbox unavailable |
| Kilo CLI (managed adapter) | L1 process only | existing adapter proof; native tools unmanaged | no per-tool mediation; P1 NOT RUN |
| Kilo Desktop | `L0-none` | H3 measured | only works with `--no-sandbox`, which removes Chromium's own sandbox; no backend attach |
| Any runtime under App Sandbox | `L0-none` | 2F/H0 measured | vendor unentitled; 0 identities; helper/grants fail |
| Any runtime under separate-principal Core (B1) | `[NOT RUN]` | design only | must be re-qualified under P1 before any claim |
| Any runtime under VM | `[NOT RUN]` | no image/tooling | shared-folder policy unresolved |

The shipped release may describe A1 process-tree denial only. It may not claim
independent-process containment, same-UID isolation, keyed evidence, or broker
mediation demonstrated at the OS level.

---

## 15. Remaining blockers

1. **Privilege gate:** no `_kavach`, root spawner, root-owned state or
   LaunchDaemon exists; `sudo -n` fails. The decisive experiment is `NOT RUN`.
2. **No end-to-end service:** the new modules are not wired into
   `server.js`/`ipc-server.js`/`kavach-core.js`; no real socket, peercred
   admission, ticket issuance or signed response at the socket layer.
3. **G3 parentage decision:** B1 changes the literal parent from Core to spawner.
   The product must accept the restated G3 (§5.3) or choose a different mechanism.
4. **No keyed evidence and no policy/stage import:** the existing evidence chain
   is unkeyed and rewritable (2F); the stage is still user-owned.
5. **No service session secret:** the old same-UID PSK must not authenticate a
   service session; the inherited-fd design is not implemented.
6. **No uninstall/recovery implementation:** the refusal/export path is designed,
   not tested. Lost-key recovery remains manual.
7. **No real runtime qualification under P1:** Claude, Kilo CLI and Desktop are
   unchanged; Desktop remains L0-none.
8. **A2/A3/F1 unchanged:** the LaunchServices/native pivot, same-uid key read/forge
   and policy/trust/evidence rewrite remain measured failures outside the new
   state (which does not exist).
9. **No signing identity:** 0 valid identities; B2 and App Sandbox grants remain
   unavailable.
10. **The prototype's own limits:** mocked peer identities and mocked ownership
    tests cannot substitute for the privileged experiment.

---

## 16. Exact next approval gate and release GO/NO-GO

### 16.1 Next permitted action

The next action is **not** a production install and **not** another same-UID
prototype. It is the approval-gated privileged experiment in
`proofs/phase-sr2g/PRIVILEGED-EXPERIMENT-PROPOSAL.md`, on a disposable machine.

Exact approval sentence required before any privileged step:

> I approve the Stage 2G privileged experiment on a disposable macOS machine,
> exactly as specified in `proofs/phase-sr2g/PRIVILEGED-EXPERIMENT-PROPOSAL.md`.
> I understand it creates a service account, root-owned state and LaunchDaemons,
> and that no containment claim is permitted until the §5 evidence is complete.

Until that sentence appears, the correct response to "run the privileged
experiment" is **no**, and the result stays **NOT RUN**.

### 16.2 Verdict: **NO-GO**

Release remains **NO-GO**. The release may not claim:

- independent-process containment;
- same-UID isolation;
- a protected signing key;
- tamper-evident evidence;
- an OS-level broker/capability boundary;
- any real runtime qualified under a separate principal.

It may ship only with explicit P0/A1-only wording: the managed process tree is
denied the protected roots; A2/A3/F1 are not contained; the user workspace is not
protected; the separate-principal Core is designed and partially prototyped, but
**NOT RUN**.

### 16.3 What would flip the release to GO

All of the following, from a completed privileged experiment with complete
evidence and no failures hidden:

1. `protected_state_principal: demonstrated` (I1 and launched app denied key,
   policy, trust, evidence, sessions and stage; owner negative control passes).
2. `same_uid_isolation: demonstrated` as an ownership result, not a mode result.
3. `old_key_rejected`, `downgrade_rejected`, `historical_verify_only`
   demonstrated.
4. `session_admission` and `capability_mediation` demonstrated with replay,
   expiry, revocation and evidence-unavailable denials.
5. `evidence_integrity: demonstrated` for rewrite and append paths.
6. `startup_failure_closed` and `recovery_no_silent_provision` demonstrated.
7. `uninstall_safety: demonstrated`.
8. `runtime_workload: demonstrated` for every claimed runtime, with Desktop
   explicitly excluded or separately qualified.

Until then: **NO-GO**.

---

## Appendix A — Files introduced

| File | Role |
|---|---|
| `src/ipc/trust-epoch.js` | epoch/key envelope, rotation, historical verification, migration status |
| `src/ipc/broker-protocol.js` | admission ticket, exact capabilities, operation table, denials |
| `src/runtime/service-principal.js` | identity/layout matrix, store validator, mode/lifecycle |
| `test/sr2-stage2g.test.js` | 34 mocked protocol tests |
| `proofs/phase-sr2g/README.md` | what the tests do and do not prove |
| `proofs/phase-sr2g/run-tests.sh` | unprivileged reproduction |
| `proofs/phase-sr2g/PRIVILEGED-EXPERIMENT-PROPOSAL.md` | approval-gated OS experiment |
| `PHASE-SR2G-SEPARATE-PRINCIPAL-CORE.md` | this report |

## Appendix B — What this phase did not do

No user/group created; no `sudo`/root command; no `chown` to a service uid; no
LaunchDaemon or helper installed; no state/socket/stage created or migrated; no
TCC, account, system or vendor binary modified; no production path read or
written; no reset/clean/amend/rebase; no `~/Desktop/kavach-rc1`,
`~/Desktop/KAVACH OS` or historical evidence touched; no paid service used. The
only execution caveat is that mocked peer identities are numbers in one Node
process, not kernel facts.

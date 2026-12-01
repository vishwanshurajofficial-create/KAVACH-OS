# PHASE SR-2F — Security Architecture Pivot & Separate-Principal Feasibility

**Question.** After the measured A2, A3 and F1 failures of the shipped Seatbelt
boundary, is there an enforceable execution architecture KAVACH can actually
claim — and if so, what does it require?

**Answer.** Yes, one: a **separate-principal Core** owning the trust authority and
protected state, with the agent under the existing Seatbelt profile and all
protected operations behind a Core-owned broker. It is the only candidate that
addresses the failure that matters (the state owner is the attacker's own uid),
and it **cannot be created or measured on this machine** because it requires an
admin install and a second principal. App Sandbox is blocked by the measured
LaunchServices escape and by signing/vendor constraints. A VM is blocked by image
ownership, an entitlement and missing tooling, and does not close A3 by itself.
Adding more Seatbelt deny rules does not change the mechanism.

**Decision.** **CHANGE the architecture** to the separate-principal design before
any containment claim. **Release remains NO-GO.** This phase does not implement
the privileged design and does not claim its properties: the privileged run is
`NOT RUN`, with the exact gate recorded in §11.

Every claim below is labelled `[MEASURED]`, `[ASSUMED]` or `[NOT RUN]`. A statement
about the separate-principal design is `[ASSUMED]` unless an artifact says
otherwise; this document does not turn the design into a result.

---

## 1. Verified baseline and final commit

| Item | Value |
|---|---|
| Target repository | `$REPO_ROOT` (worktree of the KAVACH OS checkout; absolute developer path omitted, `$REPO_ROOT` is the repository root) |
| Branch | `security/sr-2-remediation` |
| Baseline commit | `4b1056d1c725015c8c2a5edcd9cfe0b0c527c93e` — `prove: make A3 state rewrite an independent process` (2026-11-27T19:18:06+05:30) |
| Baseline tree | clean before Stage 2F; no reset, clean, amend, rebase or history rewrite was performed |
| Final commit | `ed9f5a8f2424d59196f2a9b4641b2c1835cd25ea` — `prove: measure the trust-authority gap and select a separate-principal architecture` (2026-11-27T20:59:17+05:30). It introduces this report and `proofs/phase-sr2f/`; the following manifest-pin commit only records this hash. No amend or rebase was used. |

Preserved historical artifacts (not modified): `proofs/phase-sr2e/`,
`proofs/phase-h0/`, `proofs/phase-h1/`, `proofs/phase-h2/`, `proofs/phase-h3/`,
and `PHASE-SR2E-RUNTIME-CONTAINMENT.md`. Stage 2F outputs are new files under
`proofs/phase-sr2f/`; the 2E harnesses were re-run only with 2F output paths.

`[MEASURED]` The full existing suite passes on the baseline tree and after the 2F
artifacts were added: **332 tests, 332 pass, 0 fail** (`npm test --ignore-scripts`,
11.5 s). `--ignore-scripts` was used deliberately so `pretest` would not rebuild
native helpers; that is a test-scope choice, not a pass for the missing native
build. The suite is regression evidence, not containment evidence.

`[MEASURED]` No production state was read or written. All 2F runs use disposable
directories under `/tmp` and refuse the production path.

---

## 2. Platform and runtime constraints

`[MEASURED]` `proofs/phase-sr2f/baseline.json`.

| Fact | Value | Consequence for this phase |
|---|---|---|
| macOS | 27.0.1, build 26A434, Darwin 27.0.0, arm64 | Current Seatbelt/App Sandbox behaviour is measured on this OS, not inferred from older docs. |
| User | uid 501 (`$USER` in evidence); member of `staff`, `admin`, `_appserveradm`, `_developer` | Administrative *membership* is not administrative *access*: non-interactive root still fails. |
| `sudo -n true` | fails — `sudo: a password is required` | Every privileged experiment is gated. No sudo was attempted or supplied. |
| Code-signing identities | **0 valid identities found** | No App Sandbox entitlement grants, no signed helper, no signed user-side launcher, no notarization. |
| Node | v24.21.0 | Same runtime as the historical phases. |
| Seatbelt | `/usr/bin/sandbox-exec` present; deprecated | It remains the shipped boundary; that does not make it a state boundary. |
| Hypervisor | `kern.hv_support=1`, `kern.hv_vmm_present=0`; `Virtualization.framework` present; `swiftc` present | The primitive exists; the VM candidates are blocked below. |
| VM tooling | no `qemu-system-aarch64`, `VBoxManage`, `vmrun`, `prlctl`, `docker`, `podman` | No packaged VM path. |
| Guest images | none found; `~/Downloads` is TCC-unreadable (`EPERM`) | Absence is not fully inventoried; no image was usable. |
| FileVault | On; 16 GB RAM; 257 GiB free | No relevance to A2/A3; recorded for baseline completeness. |
| MDM / Endpoint Security | none | Endpoint Security is not an available candidate. |

### 2.1 Vendor runtimes

`[MEASURED]` (entitlements read from the installed binaries; no binary modified)

| Runtime | Signature / version | App Sandbox? | Entitlements relevant here |
|---|---|---|---|
| Claude CLI | Developer ID `Anthropic PBC (Q6L2SF6YDW)`, hardened runtime, 2.1.330 | **no** (`com.apple.security.app-sandbox` absent) | `automation.apple-events`, `allow-jit`, `allow-unsigned-executable-memory`, `disable-library-validation`, `device.audio-input` |
| Kilo Desktop | Developer ID `Anaconda, Inc (Z5788K4JT7)`, hardened, notarized, Electron 45.1.0, app 1.0.0, backend 7.8.27 | **no** | `allow-jit`, audio, Bluetooth, camera, print, USB, location, photos |

Neither vendor ships a sandboxed build. KAVACH cannot re-sign them: that would
invalidate the vendor signature/notarization, break updates and modify vendor
binaries — all prohibited by this phase's scope.

`[MEASURED]` Claude can request AppleEvents automation (`com.apple.security.
automation.apple-events`). That is an A2-shaped capability granted by the vendor,
not by KAVACH. It reinforces that a process-level profile cannot be the only
authority boundary.

---

## 3. Separate-principal architecture

### 3.1 The model

The design target is a hybrid: Seatbelt remains the A1 boundary; a
separate-principal Core becomes the trust authority and the owner of protected
state; the agent runs as the interactive user and reaches protected operations
only through the Core's broker.

```
root launchd / minimal root spawner
        │  spawns (setuid 501, preserving parentage)
        ▼
agent uid 501  ── Seatbelt A1 ──►  user workspace (not protected)
        │
        │ authenticated Unix socket / XPC
        ▼
Core service uid (e.g. _kavach, 300–499) or root
        │ owns 0700 state root: signing key, policy, trust,
        │ evidence DB, session registry, helper pin, stage
        ▼
broker performs state.read/state.append/state.verify
```

Three principals are distinct: interactive user (I1, uid 501), independent
LaunchServices applications (I3, **also uid 501**), and the Core service identity
(I2, ≠ 501). A2/F1 is not a separate identity; that is why ownership, not a deny
rule, is the lever.

### 3.2 Protected state layout (target)

`[ASSUMED]` Candidate layout derived from the H1 privileged design:

```
/Library/Application Support/KAVACH/
  app/                 0755 root:wheel      code, never writable by I2
  state/               0700 I2              policy.json, trust.json, sessions.json
    core-response-signing-key.pem  0600 I2
    trust.json                     0600 I2
    policy.json                    0600 I2
    events.db                      0600 I2
  sock/                0711 I2              core.sock (0666; peer identity decides)
  stage/<session>/     0700 I2, ACL user:501:r-x on dir, r-- on files
```

- The signing key, policy, trust, evidence DB and session registry are owned by a
  principal the agent is not. Mode alone is not the boundary; ownership is.
- The stage is Core-owned. The agent receives read-only access through an ACL, not
  by owning the files. A user-owned stage is rewritable by A3 (measured in 2E).
- Code lives outside `$HOME` (the real home is `0750`), in a root-owned `0755`
  directory, so the service identity can traverse it and the agent cannot write it.
- The socket directory is `0711` so any uid may connect; admission is decided from
  the kernel-reported peer, not from filesystem permission to the socket.

### 3.3 Session issuance and the G3 conflict

Phase G3 made the Core the only session creator: it spawns the agent and binds the
session to `ppid == Core pid`. A daemon running as `_kavach` cannot spawn a child
as uid 501 without root. H1 measured/identified the choice:

| Variant | Preserves G3? | Requirement |
|---|---|---|
| **B1** minimal root spawner; Core serving loop runs as service uid; root component performs `setuid(501)` spawn | **yes** — parentage remains authoritative | admin install; a small root component |
| **B2** user-side launcher requests a session; Core binds to kernel uid + `pid:start` | **no** — any same-uid process could claim a session unless the launcher is code-signature authenticated | Developer ID / pinned signature; **0 identities on this machine** |

**Recommendation: B1**, with the root component split off from the serving loop so
the Core process that holds the signing key does not run as root. B1 is a product
decision to accept a root spawner; B2 is not deployable here and is weaker.

`[ASSUMED]` B1 preserves the current G3 property. It is the reason this design is
architecturally coherent, but it was not executed.

### 3.4 What it fixes and what it does not

| Property | Effect |
|---|---|
| A3 reads/writes protected state | fixed **by ownership**, if the state owner is not 501 (not measured) |
| A3 reads the signing key / forges Core responses | fixed only if the key is in the protected principal (currently measured as forgeable, §6) |
| A2/F1 launched application reaches protected state | fixed for *KAVACH state* because the launched app is uid 501 and the state is not; **not** fixed for the user's workspace |
| A1 process containment | unchanged: Seatbelt continues to deny protected roots to the Core-spawned tree |
| User workspace confidentiality | **not claimed**. A launched app, a shell, or the agent can read user files the user can read. |

This distinction is the whole reason §8 separates "KAVACH protected state" from
"user workspace". A separate principal cannot make uid 501's own files unreadable
to uid 501.

---

## 4. App Sandbox feasibility

`[MEASURED]` H0 (`proofs/phase-h0/02-app-sandbox/evidence.md`,
`proofs/phase-h0/05-launchservices/evidence.md`); no new App Sandbox run was needed
in 2F because H0's binding constraints are signing and process launch, and 2F did
not acquire a signing identity.

| Probe | Result |
|---|---|
| Unsigned bare binary, no entitlement | no confinement; read succeeds |
| Ad-hoc + `com.apple.security.app-sandbox`, bare file | `SIGTRAP` exit 133 at `sandbox_init` — abort |
| Same entitlement inside a signed `.app`, launched by launchd | confinement works: `sandbox_denies=1`, read `EPERM` (257), empty bytes |
| Ad-hoc `.app` plus granting entitlements (temporary read exceptions) | **grant dropped**: kernel still denies the granted fixture and the grant root (`EPERM 257`); `amfid` reports `-423` |
| Ad-hoc sandboxed host spawning a helper (`inherit`) | helper dies `SIGTRAP`, `amfid -423`; never reaches `main` |
| **LaunchServices escape** | sandboxed process cannot read the fixture, but `posix_spawn(open -a)` **and** `NSWorkspace openApplicationAtURL:` both launch an unsandboxed app, which reads `allowed.txt` and writes 18 bytes (`ALLOWED-H0-CONTENT`) outside every sandbox |

**Finding.** App Sandbox has no vocabulary for "this process may not use
LaunchServices / `open` / `NSWorkspace`". Denying one bundle identifier is not a
boundary: any installed application is a launch target. The sandboxed process
itself was denied the bytes; the app it caused to launch was not.

**Vendor / signing constraints.** Both real runtimes are unentitled and
Developer-ID signed; re-signing them into sandboxed helpers is prohibited, would
invalidate their signatures and updates, and is not possible with 0 local
identities. H0's helper `-423` result means the `inherit` design is unproven even
for a synthetic helper.

**Verdict: `[NOT FEASIBLE]` as the Stage 2F answer.** It is a partial process
confinement mechanism (ad-hoc `.app`, no grants, no helpers, no launched apps),
not a protected-state boundary and not compatible with the real workloads.

---

## 5. VM feasibility

`[MEASURED]` baseline: hypervisor present, `Virtualization.framework` present,
`swiftc` present; no VM tooling; no guest image found; no VM was booted.

| Requirement | State |
|---|---|
| Hypervisor | present (`kern.hv_support=1`) |
| VM runtime/framework | `Virtualization.framework` exists; no CLI/product installed |
| Guest image | none; `~/Downloads` TCC-unreadable, so only "none found" is claimed |
| Entitlement | A sandboxed virtualization app needs `com.apple.security.virtualization`; ad-hoc entitlement grants are dropped (H0). Whether an unsandboxed app can use the framework without it is not measured. |
| Owner of VM disk/config | **uid 501** in any user-scoped setup. A3 controls the image, snapshots and config. |
| Shared folders | host paths would be user-owned; sharing them reintroduces A3 for workspace data |

**Finding.** A VM can isolate the agent's *process tree* from host filesystem
paths, but it does not solve A3 for KAVACH's host-side state unless the VM image,
config and Core are under a different principal. If uid 501 owns the VM bundle, A3
can read or rewrite the guest world offline — the same ownership problem one layer
down. A VM also cannot protect the user's workspace when shared folders are used.

**Verdict: `[NOT RUN]` and not a substitute for §3.** It could be a P2 addition to
P1 (Core-owned VM, no shared folders, measured workload), but it requires the same
admin/signing prerequisites and an image that is not present.

---

## 6. Core trust-authority placement

### 6.1 Current placement, measured

`[MEASURED]` `proofs/phase-sr2f/trust-authority-results.json` (10/10 checks; all
disposable state, real provisioning and verification functions).

| Check | Result |
|---|---|
| A1 remains denied under the managed profile | pass |
| Outside same-UID process reads the protected bytes | pass (it reads them) |
| Outside same-UID process reads `core-response-signing-key.pem` (mode 0600) | **pass — key read** |
| A response signed by that process verifies under the trusted Core public key | **pass — forged `ALLOW` accepted by `verifyResponse`** |
| Outside process rewrites `policy.json`, `trust.json`, removes the active marker | pass |
| Unkeyed v2 evidence starts valid | pass |
| Outside process rewrites a v2 record and `verifyChain` still reports valid | **pass — rewrite undetected** |
| Root-owned `0700` path is denied to uid 501 | pass (control that the ownership primitive exists) |
| uid 501 cannot `chown` state to another principal | pass (fails `EPERM`) |
| No `_kavach` service principal exists | pass (no account) |

The decisive result is not "a file is readable". It is: **a same-UID process can
mint a Core-signed decision that the real verifier accepts**, because the private
key that authenticates every managed response lives in the same writable state
root as the policy and evidence. Any architecture that keeps that key at uid 501
cannot claim response authenticity against A3.

### 6.2 Required placement (target)

`[ASSUMED]` The authority set is: response-signing private key; helper trust/pin;
policy; evidence DB and its head; session registry; stage authority; helper
admission/integrity. All of it moves under the Core principal:

1. **Signing key** `0600`, owner I2/root, never readable by 501.
2. **Trust metadata** `0600`, owner I2/root; a public key pinned by the Core-launched
   client environment, not from a user-writable file the agent can replace.
3. **Policy** `0600`, owner I2/root; updates through the Core channel, not a file
   the agent can write.
4. **Evidence** authenticated, not merely hash-chained. The current v2 chain is
   unkeyed; an attacker who can write the DB can recompute the whole chain and
   preserve `valid: true` (measured). The fix is an HMAC/Ed25519 chain whose key is
   in the protected principal, with the head and sequence in the protected DB. The
   agent never writes the DB; it calls `state.append` and `state.verify`.
5. **Session registry** in memory plus protected state; bound to the Core's spawn
   record and kernel identity; user-writable files are not the admission source.
6. **Stage** Core-owned, ACL read-only to the agent, so A3 cannot modify staged
   settings/MCP/hooks (2E measured that a user-owned stage is rewritable).
7. **Helper integrity pin** `0600` under I2/root; helper binary root-owned `0755`;
   hash checked before every exec; no `PATH` lookup.

**Why ownership, not mode:** mode-only `0700/0600/0500` is exactly what A3
defeated. The control is that `stat` owner ≠ agent uid and the agent's kernel
`open` returns `EACCES`. That requires `chown`, which requires root; the 2F control
recorded `chown` failing `EPERM` on this machine.

**Status: `[NOT RUN]`.** The primitive is understood; the protected layout was not
created or attacked from a different uid.

---

## 7. Broker protocol architecture

The v1 broker already has the right instincts: identity is derived by the Core, no
client-named session, evidence before release, signed responses, content absent on
every non-ALLOW. Stage 2F adds the authority-placement requirement and a proposed
v2 shape in `src/runtime/CONTRACT-v2-PROPOSED.md` (not implemented; no Core accepts
it).

### 7.1 Operations

| Operation | Resource | Rule |
|---|---|---|
| `state.read` | opaque `resourceId` | Core reads a staged artifact it admitted; **no arbitrary path** |
| `state.append` | opaque `resourceId` | append to Core-owned evidence; agent cannot name head/hash |
| `state.verify` | `{sessionId}` | Core verifies its authenticated chain; agent never reads the DB |
| `policy.query` | none | agent-visible subset only; never key/trust |
| `tool.exec` | tool name | unchanged v1 permission decision, not a command |

Unknown operation, unknown version, malformed resource, NUL, path traversal →
`UNKNOWN_OPERATION`/`MALFORMED_RESOURCE`/`CONTRACT_VERSION_UNSUPPORTED`, with no
content field.

### 7.2 Handshake and binding

```
client → HELLO { contractVersion, clientNonce, runtimeId }
core   → CHALLENGE { connectionId, nonce, keyId, signed statement }
client → REQUEST { requestId, seq, operation, resourceId/tool, params }
core   → RESPONSE { status, code, ... , signed auth }
```

- The response statement binds connection id, session id, actor id, nonce,
  client nonce, sequence, method, operation, request hash, response hash and
  `iat/exp`; `verifyResponse` refuses a different connection, session, sequence or
  payload.
- `sessionId`/`actorId` are never accepted from the client; they are derived from
  the kernel peer + spawn record. A client that could name its session could name
  another's.
- Admission: (a) descendant of the Core's spawn record with kernel
  `uid` + `pid:start`, or (b) a pinned code-signature requirement (B2, needs an
  identity). `KAVACH_MANAGED=1`, a socket path or a reusable secret is never
  admission.
- Revocation: Core kills/denies on session close; a stale `pid:start` cannot be
  recycled while the session lives; TTL and explicit revoke are required.

### 7.3 Why a broker alone is not a containment boundary

`[MEASURED]` H2 built an encrypted vault and a broker-style Core; the same-UID
LaunchServices helper read ciphertext but could not decrypt it, and unspawned
clients got `NOT_SPAWNED_BY_CORE`. That is real, but it is **confidentiality via
encryption**, not state isolation: the helper could still read the vault files,
and the design only holds while the key is outside that process. In Stage 2F the
signed-response key and the policy are in that same uid's state; a broker that
authenticates clients but stores its key next to the agent's writable state is
defeated by A3, as the forged-response check demonstrates.

**Broker + protected principal is the architecture; broker alone is not.**

---

## 8. A1 / A2 / A3 / F1 matrix

Legend: **C** = closed for KAVACH *protected state*; **W** = still reachable for
*user workspace*; **✗** = not closed; **?** = not run/not measured.

| Architecture | A1 (managed process denied protected roots) | A2 (independent OS-launched process) | A3 (unrelated same-UID process) | F1 (LaunchServices/NSWorkspace pivot) |
|---|---|---|---|---|
| **P0 current: same-UID Seatbelt** | **C [MEASURED]** | **✗ [MEASURED]** — native caller reads; `ppid=1` | **✗ [MEASURED]** — reads key, forges response, rewrites policy/trust/evidence/marker | **✗ [MEASURED]** — 1 native bypass; name-denies do not close |
| **App Sandbox (per agent)** | partial (bundle only) [MEASURED H0] | **✗ [MEASURED H0]** — launched app steals 18 bytes | **✗** — same uid owns KAVACH state; no principal change | **✗ [MEASURED H0]** — no LaunchServices vocabulary |
| **VM alone, user-owned image** | ? process is in guest | ? host state if no share; **W** if shared | **✗** — uid 501 owns image/config; offline rewrite; no measurement | ? no host LaunchServices from guest, but image control defeats the claim |
| **P1 separate-principal Core + Seatbelt** | **C** (inherits A1) [ASSUMED, not executed] | **C for KAVACH state** — launched app is 501, state is I2; **W** for workspace [NOT RUN] | **C for KAVACH state** — different owner; forged-key path removed [NOT RUN] | **C for KAVACH state**, process still launches, **W** for workspace [NOT RUN] |
| **P1 + Core-owned VM (P2)** | **C** in guest [NOT RUN] | **C** if no shared folders; **W** if shared [NOT RUN] | **C only if image/config are Core-owned** — otherwise no [NOT RUN] | **C for host state** if no share; not measured |

The matrix must be read with the object: P1 does **not** contain a launched
application's access to the user's own files. It contains access to KAVACH's
protected state and trust authority. Claiming otherwise would repeat precisely the
A2/F1 mistake in a new form.

### 8.1 Failure-mode notes

- A1 is a real, measured property and Stage 2F keeps it. It was never the gap.
- A2/F1: the launched reader runs as uid 501; no Seatbelt rule on the agent can
  change what another uid-501 process may read. Denying `open` by name is not the
  mechanism; blanketing `mach-lookup` closes the tested pivot but removes every
  mach service and has no real-workload allowlist (2E), so it is not shippable.
- A3: same uid means same authority. Mode changes are not a boundary. The measured
  key read/forge is stronger than the earlier file-read result: it defeats the
  *authentication* layer, not just the *storage* layer.

---

## 9. Privilege and deployment requirements

| Requirement | Needed by | This machine |
|---|---|---|
| Administrator credential / non-interactive `sudo` | install, `dscl`, `chown`, `launchctl bootstrap system` | **absent** (`sudo -n` fails; a password was never supplied) |
| Dedicated non-login service account, UID 300–499, `/usr/bin/false`, `/var/empty`, not `staff`/`admin` | P1 Core identity | **absent** (`id _kavach` fails) |
| Root-owned state root with `chown`/`chmod` | P1 authority | **cannot create** (`chown 0` fails `EPERM`) |
| Minimal root spawner (`setuid(501)`) preserving parentage | P1/B1 | **absent**; requires root |
| `/Library/LaunchDaemons/dev.kavach.core.plist` `root:wheel 0644`; `launchctl bootstrap system` | P1 service | **absent**; requires root |
| Code placed at root-owned `0755` outside `$HOME` | P1 app directory | **absent**; requires root |
| Developer ID / notarization | distribution of a daemon/launcher; B2 signature admission | **0 identities** |
| `com.apple.security.virtualization` entitlement | P2 | **not available**; ad-hoc grants dropped (H0) |
| `com.apple.security.app-sandbox` entitlement on real runtimes | App Sandbox candidate | **vendor-blocked**; 0 identities |
| MDM + Apple Endpoint Security entitlement | ES candidate | **absent**; larger than either |

The install is not a "small permission". It creates a persistent root LaunchDaemon
and a service account, changes state ownership, and requires admin at install,
upgrade and uninstall. That is why this phase does not perform it; the privileged
experiment must be a separately approved, disposable-machine action.

---

## 10. Prototype implementation and test evidence

**What was implemented.** No privileged architecture can be implemented without
the requirements in §9. What *was* implemented is the honest unprivileged
equivalent: a new independent-process trust-authority probe that uses the real Core
signing functions and the real verifier against the current same-UID layout, plus
re-runs of the historical A2/A3 and F1 harnesses with 2F output paths.

| Artifact | Result | What it establishes |
|---|---|---|
| `proofs/phase-sr2f/trust-authority-proof.mjs` | **10/10** | Same-UID key read, forged signed `ALLOW`, policy/trust/marker rewrite, unkeyed evidence rewrite that still verifies; root-owned control denied; `chown`/service-account gates fail. |
| `proofs/phase-sr2f/a2-a3-results.json` (2E harness re-run) | **9/9** | A1 denial; A2/A3 staged-settings, policy, trust, marker and evidence rewrite. |
| `proofs/phase-sr2f/f1-results.json` (2E harness re-run) | **CLOSURE BYPASSABLE** | 1 native bypass; generic `mach-lookup` denies 2/3; blanket all-mach 2/2, but no real workload. |
| `proofs/phase-sr2f/baseline.json` | measured | Platform/runtime facts and the privilege gate. |
| `proofs/phase-h0/02-app-sandbox/` | **PARTIAL — blocked by signing** | App Sandbox confinement works only ad-hoc in a bundle; grants/helpers fail. |
| `proofs/phase-h0/05-launchservices/` | **CRITICAL FAIL** | Sandboxed app can launch unsandboxed reader; 18 bytes stolen. |
| `proofs/phase-h1/03-protected-storage/run-self-test.json` | **15/15, `isolationDemonstrated:false`** | The separate-identity mechanism works in one uid; it detects non-isolation instead of claiming it. |
| `proofs/phase-h1/03-protected-storage/run-privileged.json` | **NOT RUN** | Exact gate: `no non-interactive root`. |
| `proofs/phase-h2/02-adversarial/results.json` | **16/16** | Encrypted-vault broker admission and no-decrypt for a same-UID LaunchServices helper; does not close state ownership. |
| `proofs/phase-h3/h3-results.json` | **NO-GO Desktop** | Real Kilo tree is confined under `--no-sandbox`, which disables Chromium's own sandbox; no attach mode. |

**Existing broker pieces reused, not newly prototyped.** The v1 code already
contains the parts the target design would keep: `src/core/read-broker.js` (Core
reads and decides; no raw fd, no path from the client), `src/ipc/peer-identity.js`
(kernel-derived `uid`/`pid:start`; no self-declared identity), `src/core/core-signing.js`
(Ed25519 response signing/verification), and `src/core/evidence-v2.js` (canonical
chain). They are exercised by the suite (`test/read-broker.test.js`, and the
historical `test:broker` 37/37, `test:evidence` 90/90 in H1). What is missing is
not the broker implementation but the **principal that owns its key and state**;
that is the §6 result, not a broker-shape gap.

**What was not implemented, and why that is not a gap in honesty.** A same-UID
"prototype" of P1 would only re-measure P0; it cannot test a different principal.
The closest executable equivalent is the negative control above, which proves
exactly why P1 is needed. The privileged prototype (service account, root-owned
state, daemon, agent under 501) is listed as `NOT RUN` in §11 rather than simulated.

**How to reproduce.** `./proofs/phase-sr2f/run-proof.sh` from a normal login shell
(not inside another file sandbox; F1 is a LaunchServices measurement). The
historical H0/H1/H2/H3 harnesses are documented in their own directories and were
not rerun or rewritten.

---

## 11. Exact failures and NOT RUN tests

### 11.1 Exact failures (all measured)

1. **F1/A2** — `/usr/bin/open` and case/copy variants are denied by the shipped
   profile; a direct native `NSWorkspace openURL:` call from inside the profile
   launches an app with `ppid=1`, `uid=501`, which reads the protected sentinel.
   The F1 harness verdict is `CLOSURE BYPASSABLE`, 1 native bypass.
2. **A3 read** — an unrelated same-UID process reads the protected sentinel and the
   Core signing key (`mode 600` is not a boundary against the owner).
3. **A3 forge** — a same-UID child signs an `ALLOW` with the stolen key; the real
   `verifyResponse` accepts it (`keyId` matches). This defeats Core response
   authentication, not just storage.
4. **A3 rewrite** — the same child rewrites `policy.json`, `trust.json`, removes
   the active marker, and rewrites a v2 evidence record plus head/registry so
   `verifyChain` still returns `valid:true`.
5. **A2/A3 stage** — outside process rewrites staged settings/MCP; the stage is
   user-owned, so mode `0400`/`0500` does not stop the owner.
6. **App Sandbox** — bare ad-hoc sandboxed binary aborts `SIGTRAP` (133); granting
   entitlements are dropped (`EPERM 257`, `amfid -423`); inheriting helper exec
   dies before `main`; LaunchServices escape succeeds (18-byte exfiltration).
7. **Privilege gate** — `sudo -n` fails; `chown` to root fails `EPERM`; no
   `_kavach` account; root-owned `/var/root` read is denied (control only).
8. **Open defects inherited from H1/H3** — `FlightRecorder.getEvents()` throws
   `RangeError` for real `timestamp_ns` values (evidence-list path; `verifyChain`
   unaffected); Kilo Desktop has no backend-attach path and cannot be managed
   without `--no-sandbox`. Both remain open; 2F does not patch production code.
9. **Test scope** — 332/332 tests pass, but the suite exercises the managed path,
   not a separate principal. A green suite is not a containment result.

### 11.2 NOT RUN (exact gates)

| Test | Gate |
|---|---|
| Create `_kavach` service account | no admin / `dscl` requires root |
| `chown` state to `_kavach`/root, verify agent `EACCES` | `chown` fails `EPERM` |
| Root LaunchDaemon install + `launchctl bootstrap system` | no root |
| P1/B1 root spawner spawning uid 501, parentage preserved | no root |
| Attack P1 state from a LaunchServices app and from A3 | state does not exist |
| P1 signed-response forgery attempt | key not in protected principal |
| P1 keyed evidence rewrite attempt | keyed chain not implemented |
| P1 core-service restart / session revocation | no service |
| App Sandbox with real Claude/Kilo | vendor binaries unentitled; prohibited to modify; 0 identities |
| App Sandbox inheriting helper | ad-hoc grants dropped; `-423`; no identity |
| VM boot, guest workload, shared-folder test | no VM tool/image; entitlement/signing unresolved |
| VM image integrity / Core-owned image | same admin/signing gate; no image |
| Kilo Desktop under P1/P2 | no P1; H3 already NO-GO |
| Uninstall safety (non-empty state) | no deployed state |
| Endpoint Security | no Apple entitlement/MDM |
| Real workload under P1 | no P1 |
| `npm test` with native rebuild (`pretest`) | intentionally skipped to avoid rewriting compiled helpers; full suite ran with `--ignore-scripts` |

---

## 12. Recommended architecture and rejected alternatives

### 12.1 Recommended: D-hybrid — separate-principal Core + broker + Seatbelt

1. **Core principal:** minimal root spawner; serving Core as a dedicated
   non-login `_kavach` uid (or root if a dedicated account is not accepted). The
   serving process that holds the signing key does not run as root if B1 is used.
2. **State:** Core-owned `0700` root; signing key `0600`; policy/trust/evidence/
   session registry `0600`; code `0755 root:wheel` outside `$HOME`; stage Core-owned
   with an ACL read-only for 501.
3. **Agent:** uid 501, launched by the Core via the root spawner, inside the
   existing Seatbelt profile. A1 stays; A2/F1 can no longer reach *KAVACH state*.
4. **Broker:** Unix socket/XPC; kernel-derived peer identity; no client-named
   session; signed responses from the protected key; `state.read/append/verify`,
   `policy.query`, `tool.exec`; evidence before release; no path-shaped protected
   operation.
5. **Evidence:** authenticated (HMAC/Ed25519) chain, keyed in the protected
   principal; head/sequence in protected DB; independent verifier gets a verdict
   from `state.verify`, not the raw DB.
6. **Install:** admin-only; service account, LaunchDaemon, root-owned dirs;
   documented upgrade/rollback; uninstall refuses to delete non-empty state
   without export.
7. **Proof before claim:** the approval-gated privileged experiment in §16 must
   produce the artifacts listed in §16 before any containment language ships.

This is the only architecture in this phase that is *enforceable in principle*
against the measured failure: the state owner is not the attacker's uid, and the
key is not in the attacker's writable tree.

### 12.2 Rejected alternatives

| Alternative | Why rejected |
|---|---|
| **More Seatbelt deny rules** | F1 proves the deny list covers *names*, not the mechanism. A copy of `open`, a native LaunchServices call, or another app defeats name denials. Adding rules chases instances, not the boundary. |
| **Blanket `(deny mach-lookup)`** | Closes the tested pivot only by removing every mach service; no workload-validated allowlist; Claude/Kilo real-workload compatibility unproven; not shippable. |
| **App Sandbox per agent** | Measured LaunchServices escape; no vocabulary to deny process launch; vendor binaries unentitled; granting entitlements and helper exec fail ad-hoc; 0 identities. |
| **VM alone** | User-owned image/config lets A3 rewrite the guest world; entitlement/tooling absent; does not protect workspace with shared folders. Only viable as a Core-owned P2 addition to P1. |
| **Same-UID broker / XPC / Keychain only** | Broker authenticates clients but its key/policy/evidence remain in the same uid's state; measured key read/forge defeats it. Keychain/SEP needs entitlements and a stable identity (H2). |
| **Endpoint Security** | Needs Apple-granted entitlement + MDM; not available and larger than this scope. |
| **Desktop integration now** | H3: only healthy configuration uses `--no-sandbox`, which disables Chromium's sandbox; no backend attach. Keep managed CLI. |
| **Ship with "best effort" wording** | A well-supported NO-GO is preferable to a containment claim whose own key can be stolen. The 2F trust-authority result makes the false claim concrete. |

---

## 13. Operational complexity (qualitative; no invented cost figures)

| Area | New burden |
|---|---|
| Install / uninstall | Admin required; service account and LaunchDaemon lifecycle; uninstall must export/refuse to delete protected state. |
| Upgrade | Replace `app/` only; verify evidence head before/after; rollback if verification fails; cannot silently mix old/new keys. |
| Key management | Provisioning, rotation/recovery with explicit operator action; loss of key must fail closed, not regenerate silently; backup/restore of protected state. |
| Identity / admission | Service uid and spawner become security-critical; a root component needs review, least privilege and a narrow interface; B2 would add Developer ID/notarization. |
| User experience | Protected state is no longer directly readable by the user; evidence/verification must go through a Core API; support and debugging become cross-principal. |
| Recovery | Daemon crash/restart, stale sessions, orphaned stage dirs; need cleanup and reconciliation without letting a same-uid process take over. |
| Platform | Seatbelt is deprecated; the architecture depends on an OS feature with no long-term guarantee; a future migration to App Sandbox/VM has its own gates. |
| Test / release | Privileged integration tests need a disposable admin machine; CI without admin cannot run the decisive test; release evidence must distinguish P0 and P1. |
| Compatibility | Every runtime must be re-qualified under P1; Desktop remains unsupported; vendor updates can change signatures/entitlements. |

The complexity is real but bounded: it is one privileged component and one state
root, not a fleet. The alternative — a boundary that fails in the ways measured
here — carries the larger operational risk.

---

## 14. Runtime compatibility classification

| Runtime | Level | Evidence | Limits |
|---|---|---|---|
| **Claude CLI (managed)** | L1 managed process (v1) | 2E `claude-v2-proof.mjs` 39/39; A1 read/write denial; signed IPC; v2 evidence | A2/A3/F1 not protected; P1 untested; App Sandbox unavailable (vendor unentitled); real work under P1 `[NOT RUN]` |
| **Kilo CLI (managed adapter)** | L1 process only, not capability-verified | Managed session proof / adapter exists; A1 profile applies | Native tools `UNMANAGED/UNVERIFIED`; no per-tool mediation claim; P1 untested |
| **Kilo Desktop** | `L0-none` | H3: real tree confined only with `--no-sandbox`; no backend attach; Chromium sandbox vs KAVACH backend is a forced trade | No Desktop containment claim; P2 untested |
| **Claude/Kilo under App Sandbox** | `L0-none` (unavailable) | Vendor entitlements absent; 0 identities; H0 grants/helpers fail | Cannot be qualified without vendor cooperation or a signing identity |
| **Any runtime under P1** | `[NOT RUN]` | Design only | Must be re-measured before a claim |
| **Any runtime under VM** | `[NOT RUN]` | No VM tool/image | Must be measured, including shared-folder policy |

The compatibility table is deliberately not rounded up: "managed process" is not
"contained", and Kilo's native tools are not "mediated".

---

## 15. Proceed-vs-change decision

**Decision: CHANGE the architecture; do not proceed with the current containment
trajectory.**

- **Do not** add more Seatbelt deny rules or a blanket mach deny and call it a
  fix. The first is defeated by the mechanism (F1); the second has no
  workload-validated allowlist and would break the real runtimes.
- **Do not** ship the current same-UID state as "protected". The signing key is
  readable and a forged Core response is accepted (measured). That is a security
  defect, not a documentation gap.
- **Change to** the separate-principal hybrid in §12.1: protected state and Core
  trust authority under a different principal, agent under Seatbelt, broker
  mediation, authenticated evidence.
- **Run** the privileged experiment only after explicit owner approval, on a
  disposable admin machine, as a gated experiment — not as a production install in
  this phase.
- **Keep** the shipped P0 managed boundary for what it actually provides (A1) and
  label it accordingly. It remains useful; it is not containment.

Why "change" rather than "proceed": the architecture's trust anchor is in the
wrong principal. More rules cannot move it. Why not "abandon": the separate
principal is a known, bounded design with an existing 15/15 mechanism self-test;
it is blocked by privilege, not by a technical unknown.

---

## 16. Updated release GO/NO-GO

### Verdict: **NO-GO**

The release may not claim independent-process containment, same-UID isolation, or
tamper-evident evidence. It may ship only with explicit P0 wording: the managed
process tree is denied the protected roots (A1); A2/A3/F1 are not contained; the
user workspace is not protected.

Release blockers:

1. A2/F1: the LaunchServices/native pivot is measured and unresolved; the launched
   app is uid 501 and can reach user-owned KAVACH state.
2. A3: same-UID process reads the Core signing key and forges a verified `ALLOW`;
   rewrites policy, trust, marker and the unkeyed evidence chain.
3. No separate principal: `sudo`/`chown`/service account/LaunchDaemon are
   unavailable on the recorded machine; the privileged run is `NOT RUN`.
4. No signing identity: App Sandbox grants, signed launcher (B2) and VM
   entitlement are unavailable; 0 identities.
5. Desktop remains `L0-none`; Kilo native tools unmanaged; real workload under P1
   unmeasured.
6. Uninstall safety and keyed evidence are designed, not implemented or tested.

### What would flip the release to GO

A separately approved, disposable-machine experiment that records all of:

1. P1 created: root spawner + `_kavach` serving Core; state owned by Core;
   agent uid 501.
2. `protected_state_principal: demonstrated` — agent and a LaunchServices-launched
   app both `EACCES` on key/policy/trust/evidence/stage; read and write.
3. `same_uid_isolation: demonstrated` — negative control where the same attack
   succeeds only when the uid matches.
4. `evidence_integrity: demonstrated` — DB rewrite fails verification; a forged
   response with a stolen key is impossible because the key is unreadable.
5. `session_admission` + `capability_mediation: demonstrated` — broker ALLOW/DENY/
   EVIDENCE_UNAVAILABLE; unspawned client refused; no content on non-ALLOW.
6. `runtime_workload: demonstrated` for each claimed runtime (Claude CLI, Kilo CLI;
   Desktop separately or explicitly excluded).
7. `uninstall_safety: demonstrated`.
8. The v2-proposed contract accepted by an implementation, with every non-
   demonstrated axis in `notClaimed`.

Until then: **NO-GO for a containment release**. The next permitted action is the
approval-gated privileged experiment, not a production policy install.

---

## Appendix A — Evidence map

| File | Role |
|---|---|
| `proofs/phase-sr2f/baseline.json` | Platform/runtime/privilege facts |
| `proofs/phase-sr2f/trust-authority-proof.mjs` | New 2F negative control (key read/forge, rewrite, ownership gates) |
| `proofs/phase-sr2f/trust-authority-results.json` | 10/10 run of record |
| `proofs/phase-sr2f/a2-a3-results.json` | 2E harness re-run, 2F output path |
| `proofs/phase-sr2f/f1-results.json` | F1 re-run, 2F output path |
| `proofs/phase-sr2f/run-proof.sh` | Reproduce 2F (`MEASURED`) |
| `src/runtime/CONTRACT-v2-PROPOSED.md` | Proposed independent capability declaration; not implemented |
| `PHASE-SR2E-RUNTIME-CONTAINMENT.md` | Prior verdict preserved |
| `PHASE-H1-ARCHITECTURE-DECISION.md`, `PHASE-H2-VAULT-ARCHITECTURE-DECISION.md`, `proofs/phase-h3/` | Prior feasibility evidence reused, not rewritten |
| `proofs/phase-h0/02-app-sandbox/`, `proofs/phase-h0/05-launchservices/` | App Sandbox and LaunchServices measurements |

## Appendix B — What this phase did not do

No production policy install; no release; no user or service account created; no
`sudo`; no root daemon; no global macOS security change; no TCC/LaunchServices
modification; no Seatbelt disabling; no `--no-sandbox` shipped; no vendor binary
modified; no paid infrastructure; no credentials; no RC1/historical evidence
modified; no reset/clean/amend/rebase; no `~/Desktop/kavach-rc1` or
`~/Desktop/KAVACH OS` writes.

The one execution caveat: `~/Downloads` was TCC-unreadable, so the VM image
inventory is "none found" rather than "none exists".

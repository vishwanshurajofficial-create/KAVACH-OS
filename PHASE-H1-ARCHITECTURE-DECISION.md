# PHASE H1 — Architecture Decision Record

**Question.** Can macOS user-identity separation give stronger protection against
the LaunchServices escape than the rejected App Sandbox candidate, while preserving
KAVACH's Core-mediated authorization model?

**Answer.** The mechanism is sound and is now demonstrated end to end — but not with
two identities, because this machine has no root and no second account. The
decisive run is gated, so the decision rule is not satisfied: **NO-GO for
implementation.** Keep Seatbelt shipped; adopt the hybrid as the design target.

Milestone scope: feasibility and proof harness only. No `~/.kavach` access, no
credentials or production evidence, no user or LaunchDaemon created, no SIP change,
no ES entitlement request, no Desktop integration, no live T3 call, no git
operations beyond reading state, and no change to production sources.

---

## 1. Threat model (H1.1)

Three identities, and the measured fact that makes the whole question decidable:

| identity | uid | note |
|---|---|---|
| **I1** interactive user | 501 | runs Kilo, shell, editor, git |
| **I2** Core service identity | dedicated non-login account (`_www` in the proof) | owns the vault and the evidence DB |
| **I3** independently launched applications | **501 — measured** | `open -a Calculator` → `ps -o uid=` reports 501; the proof escape app reports `uid: 501` |

I3 is not a separate identity, it is I1's identity applied to a new process. That is
why H0's escape worked, and it is the reason a service-owned store defeats it: the
denial is on the inode, not on the process tree.

Protected storage is defined narrowly: the Core-owned **vault** and the Core-owned
**evidence database**. Everything else — workspace, `~/.kilo`, git repos — is the
user's data and is explicitly *not* claimed as protected.

## 2. Process-identity map

| process | uid | measured |
|---|---|---|
| agent (probe) | 501 | `agent.uid = 501` |
| child (`/bin/sh -c cat`) | 501 | same uid, read succeeds in the control |
| grandchild | 501 | same uid |
| LaunchServices app | 501 | `escape.uid = 501` |
| Core | configured service uid | proof Core asserts `process.getuid() === KAVACH_SERVICE_UID` at startup and reports `serviceUid` in every authorized reply |
| evidence DB owner | Core uid | `stat -f %u events.db` recorded as `dbOwnerUid` |

In the privileged run the judge asserts `coreUid != agentUid` and
`dbOwnerUid == coreUid != agentUid`; in the single-uid control it asserts the
opposite so that the harness proves it can tell the difference.

## 3. Storage ownership model

```
vault/            0700  I2         protected.txt 0600 I2
data/             0700  I2         events.db     0600 I2
sock/             0711  I2         core.sock     0666 (any uid may connect; peer identity decides)
app/              0755  root:wheel  code, never writable by I2
```

Consequence measured on this machine: `chown` to another uid fails as 501
(`Operation not permitted`), and a root-owned `0700` path is denied to 501
(`Permission denied`). The primitive exists; creating it needs root.

A second, independent consequence: `$HOME` is `0750` and `~/Desktop`
is `0700`, so a service identity cannot traverse into the repo at all. A real install
must place code in a root-owned `0755` directory — the harness stages it before
switching uid, and `02-launchd/feasibility.md` records the exact layout.

## 4. LaunchServices attack results

| run | vault owner | LaunchServices app result |
|---|---|---|
| H0 (`proofs/phase-h0/05-launchservices/`) | 501, world-readable | **read succeeded** — plaintext escaped the sandbox |
| H1 self-test (`run-self-test.json`) | 501, `0600` | **read succeeded**, `errno 0`, `uid 501` — same-uid modes cannot separate I1 from I3 |
| H1 privileged | I2, `0600` | **not run** — `run-privileged.json`: `privilegeGate.reason = "no non-interactive root"` |

The self-test is a genuine negative control: identical harness, identical attack,
vault owned by the interactive user, escape succeeds and `isolationDemonstrated` is
`false`. The privileged run must flip those four reads to `EACCES` while leaving the
authorized IPC read working.

**No privilege-denial claim is made** for a separate identity, because it was not
measured.

## 5. IPC and evidence compatibility (H1.4)

Preserved and measured in the self-test: managed protocol v2 wire format, per-connection
HMAC, strictly increasing sequence, replay refusal (`replayed request`), Core-assigned
sessions (`kavach-<16 hex>`, actor `agent:<uid>:<pid>`), unknown-method refusal,
session-mismatch refusal, evidence written before content release
(`protected.read.requested` → `protected.read.released`), and independent chain
verification outside the Core (`valid: true`, 7 events).

Kernel-derived peer identity already carries what a uid boundary needs:
`LOCAL_PEERCRED` → `cr_uid`, `LOCAL_PEERPID`, plus process start time, parsed by the
production `peerIdentity()` into `{uid, pid, start, ppid, key}`. No protocol change.

### The G3 conflict — the milestone's most important finding

Phase G3 made the Core the only session creator, by spawning the agent and binding
the session to `ppid == Core pid`. A daemon running as `_kavachcore` **cannot spawn a
child as uid 501** without root. So identity separation forces a choice:

| variant | G3 preserved | cost |
|---|---|---|
| **B1** Core runs as root, spawns the agent with `setuid(501)` | yes | a root component; needs a small privileged spawner split off from the serving loop |
| **B2** user-side launcher requests a session; Core binds to kernel uid + pid:start | **no** | any process of the same uid can claim a session unless the launcher is authenticated by a **code signature**, which needs an identity this machine does not have (H0: 0 identities) |

The proof implements B2 because it is the only variant runnable without root, and it
is explicitly weaker than G3. This is a product decision, not a technical unknown,
and it must be settled before any GO.

### Two production defects surfaced (not fixed here)

1. `FlightRecorder.getEvents()` throws `RangeError: Value is too large to be
   represented as a JavaScript number` for real `timestamp_ns` values (~1.79e18),
   because `node:sqlite` will not materialise them as `Number`. `verifyChain()` is
   unaffected (it selects hashes only). The evidence-read path is therefore broken
   for any UI/export that lists events.
2. Service-owned evidence buys tamper resistance (the agent cannot rewrite its own
   audit trail) and costs user-side readability; independent verification then needs
   root or a Core `verifyChain` operation. That operation already exists as a
   `CLASS_EVIDENCE_READ` method and should be the supported path.

Both are recorded, not patched: H1 is a feasibility milestone and must not change
production behaviour.

## 6. Alternative comparison (H1.6)

| axis | A Seatbelt | B separate-UID Core | C Endpoint Security | D hybrid |
|---|---|---|---|---|
| defeats measured escape | yes (G4, measured) | yes by construction (pending privileged run) | yes via `AUTH_EXEC` | yes, twice over |
| protects bytes outside the profile | no | yes | only hooked events | yes |
| preserves G3 exactly | yes | no (B1 needs root, B2 needs an identity) | n/a | same as B |
| install cost | none (shipped) | root daemon + service account | root + Apple entitlement + extension + MDM | root |
| runnable/provable on this machine | yes | no | no | no |

**No universal winner.** A wins on deployability and on preserving the current trust
boundary; B and D win on the one axis A cannot cover — bytes that a process can reach
once it is outside the profile. C is larger than either and cannot be evaluated
without an Apple-granted entitlement.

**Recommendation:** keep A shipped; adopt **D (Seatbelt containment + service-owned
vault)** as the design target, because the two controls fail independently; keep C as
an externally gated future option.

## 7. Exact installation privileges (H1.7)

**Root (or an admin credential) is required**, with no user-space variant:

- `dscl` creation of a hidden, non-login service account (UID in the 300–499 range,
  `/usr/bin/false`, `/var/empty`, `IsHidden 1`, **not** a member of `staff`/`admin`);
- `chown`/`chmod` of the vault and evidence directories;
- code placement under root-owned `0755` (outside the `0750` home);
- `/Library/LaunchDaemons/dev.kavach.core.plist` owned `root:wheel 0644`;
- `launchctl bootstrap system …` / `bootout system/…`.

`man 5 launchd.plist` is decisive on why this cannot be a user agent: `UserName` is
"only applicable for services that are loaded into the privileged system domain", and
for agents "the UserName key is ignored". A signing identity is additionally required
only for the B2 (signed launcher) variant. Full Disk Access would be required only if
the Core read the user's TCC-protected folders — the vault model deliberately avoids
it, which is one of the four reasons an imported vault is the only workable shape.

## 8. Upgrade and rollback

Upgrade replaces only `app/`; vault and DB are untouched, and `verifyChain` on the
last session must return the same head before and after. Rollback restores the
previous `app/` and re-bootstraps. **Uninstall must refuse to delete a non-empty
vault without a confirmed export** — otherwise removing the daemon destroys the only
copy of the protected data. That is a release blocker for any B/D build.

## 9. Acceptance (H1.7)

- Mechanism: **15/15** in `03-protected-storage/run-self-test.json`, with
  `isolationDemonstrated: false` — the harness detects non-isolation rather than
  asserting protection.
- Separate-identity isolation: **NOT RUN**, `run-privileged.json` records the exact
  gate.
- Phase F/G suites unchanged: `npm test` 138/138, `test:broker` 37/37,
  `test:evidence` 90/90.
- Working tree: the same 45 pre-existing dirty entries, plus `proofs/` and the two
  ADRs. Nothing staged, committed, reset or cleaned.

## 10. Decision

**NO-GO for implementing B or D now.** The decision rule — *a different user identity
must demonstrably prevent the measured LaunchServices attack while allowing
Core-mediated authorized operations* — is **not met**, because the identity separation
itself could not be created or exercised here.

What would convert this to GO, in order:

1. Run `sudo ./harness/run-proof.sh` where root is available; require
   `isolationDemonstrated: true`, `coreUid != agentUid`, 15/15.
2. Settle session issuance: B1 (root spawner, preserves G3, adds a root component) or
   B2 (signed launcher, needs a Developer ID). This is a product decision about
   accepting a root component, not a technical unknown.
3. Fix `FlightRecorder.getEvents()` independently.
4. Only then design vault import/export with evidence-before-release.

Until then Seatbelt remains the only enforcement boundary whose properties have been
measured under adversarial test, and the H0/H1 pair now documents why each
alternative fails to replace it today: App Sandbox cannot express the process
control, and identity separation cannot be deployed or proven without root.

## Residuals

- A separate-identity store does not protect the user's own workspace, and the
  product must not imply it does.
- B2's "uid + pid:start" binding is weaker than G3's parentage check; it is recorded
  as a regression, not a substitute.
- The LaunchServices pivot is closed for the *vault* by ownership, but any
  unprotected path the agent can reach is still reachable through a launched app —
  which is exactly why D keeps Seatbelt's `process-exec` denial as well.
- Desktop app coverage is unaddressed (unchanged from H0).
- `getEvents()` defect and the user-side verifiability gap are open.
- Seatbelt remains deprecated; this milestone records a path and a cost, not a
  replacement.

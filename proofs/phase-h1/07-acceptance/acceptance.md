# H1.7 — Acceptance

## Deliverables

| requirement | where |
|---|---|
| architecture decision record | `../../../PHASE-H1-ARCHITECTURE-DECISION.md` |
| threat model | `../01-threat-model/threat-model.md` |
| process-identity map | `../01-threat-model/threat-model.md` (identities) + `../03-protected-storage/run-self-test.json` (`agentUid`, `coreUid`, `dbOwnerUid`) and the privileged-run fields of the same shape |
| storage ownership model | `../01-threat-model/threat-model.md` (resource map) + `../03-protected-storage/design.md` |
| LaunchServices attack results | H0: `../../phase-h0/05-launchservices/evidence.md` (escape succeeds, same uid). H1: the same attack with a service-owned vault — **not run**, gated (`../03-protected-storage/run-privileged.json`) |
| IPC and evidence compatibility | `../04-ipc-evidence/compatibility.md` |
| exact installation privileges | `../02-launchd/feasibility.md` + below |
| upgrade and rollback plan | below + `../05-compatibility/product-compatibility.md` |
| go/no-go | **NO-GO** for implementation, below |

## Checks

| | status |
|---|---|
| mechanism: managed v2, uid attribution, session issuance, replay, ALLOW, evidence-before-release, independent chain | **15/15 PASS** (`../03-protected-storage/run-self-test.json`) |
| harness detects a non-isolated vault | **PASS** — `isolationDemonstrated: false` in the single-uid control |
| different identity denies the LaunchServices app | **NOT RUN** — no root (`../03-protected-storage/run-privileged.json`) |
| Phase F/G suites unchanged | re-run at the end of this milestone: `npm test` 138/138, `test:broker` 37/37, `test:evidence` 90/90 |

## Exact privileges required

1. **Root** (or an admin credential) for:
   - creating the hidden non-login service account (`dscl`),
   - `chown` of the vault and evidence directory,
   - placing code in a root-owned directory the service uid can traverse,
   - installing and bootstrapping the LaunchDaemon.
2. **A signing identity** (Developer ID, team anchor) is required for the *signed
   launcher* variant of session issuance (B2). Not required for the root-spawner
   variant (B1), which uses kernel parentage instead.
3. **Full Disk Access** (machine-wide, usually MDM) would be required *only* if the
   Core were to read the user's TCC-protected folders. The vault model deliberately
   avoids it.

## Upgrade and rollback

**Upgrade** (code only):
1. `launchctl bootout system/dev.kavach.core`
2. replace `/Library/Application Support/KAVACH/app` (root:wheel 0755)
3. `launchctl bootstrap system /Library/LaunchDaemons/dev.kavach.core.plist`
4. verify `verifyChain` on the last session before and after — the chain head must be
   identical.

**Rollback**:
1. bootout + remove the plist, restore the previous code directory, bootstrap.
2. The vault and DB are never modified by an upgrade, so rollback is safe.
3. **Uninstall requires an explicit export first**: deleting a non-empty vault is
   irreversible. The removal path must refuse to `rm -rf` a non-empty vault without
   a confirmed export, and the ADR treats this as a release blocker for any B/D build.

**If the Core is crash-looping**: `bootout`, inspect `data/events.db` with the
independent verifier as the service uid, then bootstrap. The agent's IPC fails closed
in the meantime, which is the intended failure mode.

## Decision rule

> Only proceed to implementation if a different user identity demonstrably prevents
> the measured LaunchServices attack while allowing Core-mediated authorized
> operations.

**Not satisfied.** The mechanism is demonstrated; the identity separation is not,
because this machine cannot create or assume a second identity. Therefore:

## GO / NO-GO

**NO-GO** for implementing option B or D now.

The path to GO is short and concrete:

1. Run `sudo ./harness/run-proof.sh` on a machine where the operator can authenticate
   as root. It must produce `isolationDemonstrated: true` with `coreUid != agentUid`
   and 15/15 checks.
2. Decide the session-issuance variant: B1 (root spawner, preserves G3, adds a root
   component) or B2 (signed launcher, needs an identity). This is a product decision,
   not a technical unknown.
3. Fix `FlightRecorder.getEvents()` (`RangeError` on `timestamp_ns`) independently of
   this milestone.
4. Only then design the vault import/export operations with
   evidence-before-release.

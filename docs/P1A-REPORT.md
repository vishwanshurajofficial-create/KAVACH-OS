# P1A — Privileged implementation readiness closure

Baseline: `4b969d28099a2cdcb1350f90c72875ac292b6a07` on
`security/sr-2-remediation`. Final commit: the commit containing this report
(`git log -1 --format=%H`), with the baseline untouched.

Mode: autonomous defensive engineering. No `sudo`, no account or group creation,
no LaunchDaemon install/bootstrap, no ownership/permission change, no service-key
provisioning, no TCC change, no persistent privileged process, no production-state
migration, and no execution of the experiment. Every plan in this phase is data;
the only executable additions are user-space functions.

## 1. Service identity decision

`_kavach` account and group; uid/gid allocated at install time from `300–499`,
`gid == uid`, shell `/usr/bin/false`, home `/var/empty`, no login. The allocator
skips taken ids, root and the agent uid. A collision is a refusal, not a rename.
No source file hard-codes a uid. See `docs/P1A-02-SERVICE-IDENTITY.md`.

## 2. Resource ownership matrix

`OWNERSHIP_MATRIX` and `RESOURCE_MATRIX` in
`src/runtime/service-principal.js`. Root owns the app and spawner (`0444`/`0555`);
the service owns `state` (`0700`), the signing key and trust (`0600`), and the
socket directory (`0711`). The socket node is `0666`: a Unix socket's file mode
is not its authorization decision, the kernel peer credential is. Evidence WAL
and SHM sidecars are owned and mode-checked separately. The stage is `0700` plus
a read-only ACL for uid 501.

## 3. Service-mode Core

`src/runtime/service-core.js` validates principal, store, trust epoch, rotation
journal and PSK before constructing `KavachCore` with `stateDir`,
`socketPath` and `socketMode`. `src/service-server.js` is the privileged-state
entrypoint: it refuses root and the agent uid, requires
`KAVACH_SERVICE_MODE=1`, and emits one readiness line. `KavachCore` and the IPC
server now accept those three options instead of resolving user-home paths.

## 4. Trust-epoch integration

`src/ipc/service-trust.js`: one trust record, one private key, one retired-key
archive. Current-key responses authorize; retired-key responses verify only as
historical (`authorization:false`); unknown keys are refused. Provisioning
refuses an existing trust store: a missing key is operator recovery, never
regeneration. **Rotation is explicitly deferred** (`SERVICE_KEY_ROTATION_UNSUPPORTED`):
the earlier journal-based rotation republished a keyId without any path to
install the matching private key, and a complete rotation can only be validated
under the real service principal. `rotateServiceEpoch` refuses before touching
any state, so repeated attempts cannot partially mutate trust. The
`trust-rotation.json` journal check remains as a fail-closed guard for any
artifact an older build left behind. `trust.json` carries `helpers` (always,
including empty) and `coreSigning` so the existing helper-integrity check can
consume it without a second schema.

## 5. Broker protocol and launch race

`src/ipc/service-admission.js` orders the facts: spawner reports kernel
`uid/pid/start/ppid`; Core reserves a one-time 64-hex ticket bound to
`uid:pid:start`; a connection that arrives early is held; consume flushes it;
replay, expiry, wrong pid/start, revocation and disconnect deny. The stored peer
deliberately omits `ppid`, because the spawner exits and the child is reparented
to launchd. Five broker operations remain (`state.read`, `state.append`,
`state.verify`, `policy.query`, `tool.exec`), each exact-resource.

## 6. Spawner interface and review

`src/runtime/spawner.js`: fixed executable list, exact managed entrypoint, fixed
argv template, stage-only cwd, constructed environment, loader denylist, bounded
concurrency and timeout, and a report that binds request id and ticket to the
kernel-observed child. Only the service principal may call it (kernel peer
credential over `root:_kavach 0660` in a `0710` directory); only uid 501 is
created.
`docs/P1A-05-SPAWNER-SECURITY-REVIEW.md` records the review and its residual
risks. No binary was built.

## 7. Parentage/admission decision

Option B: one-time launch admission. The spawner forks, drops to uid 501,
execs, reports, and exits. `ppid == spawner` is checked at report time, while it
is still true; admission later binds the stable `uid:pid:start`. There is no
persistent root supervisor, so there is no long-lived privileged process to
compromise. A compromised root process can still replace the spawner; that is a
property of privileged launch, not a defect this design removes.

## 8. App integrity and packaging

`src/runtime/install-plan.js` builds the release manifest, install plan,
launchd templates, uninstall plan and export document. The spawner is bootstrapped
before the Core because the Core connects to it during startup. Hashes and byte
counts are recorded; no Developer ID exists on this host, so closure signing is
`[NOT RUN]` and the manifest says hash-only. Export verification recomputes file
digests and the document digest; it is integrity, not a signature, and the code
and docs say so.

## 9. Fresh state vs historical migration

`classifyStateGeneration` distinguishes `fresh_state`,
`existing_service_state`, `partial_state` and `historical_migration_required`.
A legacy `~/.kavach` tree is never copied, trusted or started by service mode.
P1A therefore narrows the first experiment to a fresh service store; migration
is a separate offline step that remains unimplemented and explicitly blocked.

## 10. Install dry run

`buildInstallPlan` returns ordered data with `dryRun: true`, allocated
uid/gid, collision result, required preconditions, operations for directories,
account, app copy, spawner, plists, trust provisioning (as a dropped-uid step),
policy, socket and posture verification. It performs no filesystem or account
change. A rerun is idempotent by declared rules, except trust provisioning, which
refuses rather than regenerates.

## 11. Recovery

`preflightServiceCore` refuses before opening a socket if the principal, store,
trust, rotation journal or PSK is wrong. `startPreflight` distinguishes missing
trust/key and returns `recovery_required`; `reduceServiceState` allows
`recovery_required → starting` only after recovery. No code path mints a new key
because a file vanished. Uninstall keeps `remove-state` blocked without a
verified export or an explicit retention decision.

## 12. Uninstall dry run

`buildUninstallPlan` stops the jobs, verifies no processes/sockets, requires a
verified export before state deletion, and removes app, stage and ACL, workspace,
run, logs, temp, export staging, plists, residual ACLs and finally the account —
only when `accountRemovalSafe` proves it owns nothing. The final invariant is
listed as data and checked by tests, not executed on this machine.

## 13. Tests and results

User-space suite `test/sr2-stage2g-p1a.test.js` (34 cases) covers identity,
matrix, state machine, trust schema/verifier, fresh-vs-historical, hold/consume,
replay, expiry, wrong peer, parentage, ticket framing, spawner request/report
validation, environment, privilege order, slots, install order, plists,
collision, uninstall blocking, export tamper and manifest verification.

Results are recorded in `proofs/phase-sr2g-p1a/p1a-test-results.txt` after the
full run. The existing 34 Stage 2G tests and the rest of the suite must remain
green; the release manifest is regenerated for the added files.

## 14. Mocked vs real operating-system verification

Mocked/in-process: every peer identity, spawner report, admission decision, trust
document, install/uninstall plan and export check above.

`[NOT RUN]`: real cross-UID socket connect and peercred, real spawner fork/drop/
exec, `posix_spawn` attributes, launchd bootstrap, account creation, ACL
application, key protection against a real uid-501 read, LaunchServices/TCC
behaviour, Developer ID signing, and any production migration.

## 15. Remaining blockers

- No code-signing identity on this host; app closure is hash-pinned only.
- No root spawner binary exists; the C implementation and its audit remain.
- Real peercred/admission and launchd behaviour are unverified.
- Historical migration and backup/restore are unimplemented by design.
- A2/A3/F1 release items remain unresolved; release is still NO-GO.
- The managed session's own code is not made more trustworthy by this phase.

## 16. Recommendation

Do another read-only preflight on a disposable machine, then a separately
authorized implementation experiment limited to fresh state: create the account,
install the app and plists, provision trust from the service uid, start the
spawner then the Core, prove one uid-501 admission and one denied non-501 peer,
then uninstall and verify no residue. Do not migrate historical state in that
experiment.

## 17. Final rule

No privileged installation, no identity creation, no LaunchDaemon bootstrap and
no production-state migration were performed. P1A prepares architecture for
review; it does not execute the experiment.

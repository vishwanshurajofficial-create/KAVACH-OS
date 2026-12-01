# Stage 2G-P1A5.1 — Runtime Defect Remediation

Baseline `26cb6bc`, branch `security/sr-2-remediation`. Remediation of the
twelve P1A.5 findings (see docs/P1A4-REPORT.md and the P1A.5 audit). All work
is unprivileged; nothing here is OS-level proof of any cross-UID boundary.

## Fixes

| Finding | Fix | Where |
|---|---|---|
| P1A5-1 (P2) | The launch timer now bounds the *operation* (spawn → identity resolution) and is cleared in a `finally`; a completed launch leaves no timer. A dead child is removed from the listener's bookkeeping on `close`; listener closure never touches children. | `spawner-listener.js` (`spawnManagedChild`, `handle`) |
| P1A5-2 (P2) | The spawner plist runs `[absolute nodePath, absolute spawner script]`, sets `KAVACH_SERVICE_GID` and a fixed `PATH`, `GroupName wheel`, `WorkingDirectory`, `Umask 63`, `SoftResourceLimits` (both daemons). `validateLaunchdTemplates` checks XML structure, exact arguments, identity, umask, limits and every referenced path programmatically. | `install-plan.js` |
| P1A5-3 (P2) | The managed-v1 Seatbelt profile is now actually applied: `--drop-exec` execs `sandbox-exec -p <fixed profile> /bin/sh -c '<canary>' -- <node> <entrypoint> …` from the fixed, installed bundle (`profiles/managed-v1.json`, O_NOFOLLOW-read, shape-validated). The canary runs inside the profile before the agent and aborts (exit 97) if a protected root is still reachable; a missing/unreadable/unparseable profile refuses the launch. There is no unsandboxed fallback: the exec target is sandbox-exec or refusal. Properties proven with real sandbox-exec against disposable fixtures: protected reads denied, stage writes denied, stage reads and project access available. | `spawner-listener.js` (`buildManagedLaunch`), `install-plan.js` (`buildManagedProfileBundle`) |
| P1A5-4 (P3) | Explicit descriptor allowlist: stdio survives; the listener names every descriptor it hands over (`inheritedFds: [3]` in the spec) and `closeStrayDescriptors` closes and *verifies* them before exec — cleanup failure prevents execution. Everything else is a libuv handle marked close-on-exec and is dropped by the execve. Proven in a subprocess: the spec pipe and an extra pipe are gone at exec time. | `spawner-listener.js` |
| P1A5-5 (P3) | `umask 0o077` is set and read back in the drop path (wrong umask prevents execution); `SoftResourceLimits` in both plists bound files/processes; the daemon shuts down on SIGTERM/SIGINT without touching children. RLIMIT_CPU/FSIZE remain launchd's job (Node cannot set them). | `spawner-listener.js`, `install-plan.js` |
| P1A5-6 (P3) | `readStableChildIdentity` reads the child identity twice and requires agreement plus liveness; a mismatch refuses the launch and kills the child. Residual (unchanged, documented): a replacement landing before the first read wins — admission additionally binds `uid:pid:start` from the child's own connection. | `spawner-listener.js` |
| P1A5-7 (P3) | The service config is opened `O_NOFOLLOW` and validated at the inode: single regular file, not group/world-writable, owned by the principal that owns the stage directory (an agent-planted file fails the owner check); the stage directory must not be group/world-writable. Symlinked config refused. | `kavach-mcp-serve.js` |
| P1A5-8 (P3) | Failed admission leaves nothing behind: the Core releases the reservation (`ServiceAdmission.release`), records `launch_admission_failed`, issues no capability, and binds no session. The exact child is terminated by its own admission watchdog — the Core is another uid and cannot kill it, and self-termination cannot hit a reused pid. The watchdog (`armAdmissionWatchdog`) is cancelled the moment the session is admitted; service mode connects eagerly at startup so a late first tool call never loses an admitted bridge. Each failure transition (report mismatch, reserve failure, consume denial, ticket changed in flight) is tested independently. | `kavach-core.js`, `service-admission.js`, `spawner.js`, `kavach-mcp-serve.js` |
| P1A5-9 (P3) | The default `parentProbe` is a real kernel check: the reported parent must be a live root process (via the pinned helper). Residual (documented): any live root pid passes, not only the listener. | `spawner-client.js` |
| P1A5-10 (P3) | The native build adds `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -mmacosx-version-min=12.0` and writes a reproducible `<helper>.build.json` (cc, flags, arch, source and binary SHA-256, no timestamp). Codesign: unavailable (no Developer ID), stated in the metadata. | `scripts/build-native.sh` |
| P1A5-11 (P3) | A root listener executes `kavach-peercred` only after its digest matches the install manifest's pin; a root listener with no manifest refuses to start. A non-root development run skips the check (no manifest exists there) — the check is mandatory exactly where it matters. | `spawner-listener.js` (`verifyNativeHelper`) |
| P1A5-12 (P3) | Both entrypoints scrub the loader/interpreter variable list (`NODE_OPTIONS`, `NODE_PATH`, `DYLD_*`, …) at startup. Honest limit: node applies `NODE_OPTIONS` to its own interpreter before any user code runs, so the boundary for the daemon's own process is the launchd template's fixed environment — the scrub protects everything the process passes on. | `spawner.js` (`scrubUnsafeEnv`), `spawner`, `kavach-mcp-serve.js` |

## New kernel finding (folded into P1A5-9/P1A5-11 work)

On macOS 27, `proc_pidinfo(PROC_PIDTBSDINFO)` **fails for other-uid processes**
(measured: uid 501 → any root pid exits 2 in `kavach-peercred --pid`). The
helper now falls back to `sysctl(KERN_PROC_PID)` — the same kernel identity `ps`
reads — which answers across uids. Without this the production parent probe and
the spawner's child identity read could not work cross-uid at all. The uid
reported on that path is the real uid; role identities have real == effective
by the drop contract. Real cross-UID behavior remains NOT RUN.

## Also fixed along the way

- `kavach-mcp-serve.js` `core()` published the client before its handshake
  completed, so a concurrent tool call got an unauthenticated channel. In-flight
  attempts are now shared and the client is published only after the handshake.
  (This was breaking five P1A.4 service tests under the new eager connect.)

## Verification

Raw output in `/tmp/kavach-p1a51-evidence/`:

- pre-fix defect reproductions: `repro-pre.log`, `repro-pre-plist.log`,
  `sbx-connect.log`, `param-probe.log` (fd 3/4 open at exec; plist defects;
  seatbelt connect-under-deny behavior; profile parameters)
- targeted runs: `iso-p1a51-{1,2,3}.log` (26/26 after the fixes),
  `iso-p1a4-2.log` (24/24)
- full suite × 3 fresh processes: `full-run-{1,2,3}.log` — **482/482 each**
  (456 prior + 26 new)
- clean clone: `clean-clone.log`

Historical F-4 remains unattributed; nothing here claims otherwise. A2/A3/F1
closure is NOT RUN: mocked syscall adapters and same-uid Seatbelt tests are not
OS-level proof. The privileged experiment on a disposable machine is still the
gate for release.

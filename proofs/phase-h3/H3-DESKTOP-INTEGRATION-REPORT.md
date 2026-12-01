# H3 — Managed Desktop integration report

## Verdict

**NO-GO for production Desktop integration in this milestone.** The enforcement
boundary itself works on the real application — every process in the tree,
including the bundled `kilo serve` backend, is kernel-denied access to a protected
root, with a negative control proving the harness can fail. But the *only*
configuration in which the app runs that way requires launching the vendor app
with Chromium's own sandbox disabled, and the vendor application has no way to
attach to an externally-managed backend.

The trade is therefore forced: keep Chromium's renderer sandbox and leave the
agent's backend unmanaged, or confine the backend and remove the vendor's sandbox.
Neither is acceptable as a silent default, so this phase records the result and
makes no production change. The managed CLI launcher remains the shipped boundary
and was re-verified unchanged at the end of this phase.

Reproduce: `node proofs/phase-h3/harness/desktop-managed-proof.mjs` (raw output in
`h3-results.json`); process architecture in `H3A-PROCESS-ARCHITECTURE.md`.

---

## 1. Actual Electron process tree (measured)

Launched by the proof harness through the production profile builder
(`buildProfile`), under `/usr/bin/sandbox-exec`, with `--no-sandbox`:

From `h3-results.json` → `managed-app-tree`:

| PID | PPID | State | Role | read | metadata | write |
| --- | --- | --- | --- | --- | --- | --- |
| 53548 | 53423 (harness) | Ss | Electron main | **DENIED** | **DENIED** | **DENIED** |
| 53555 | 1 | S | `chrome_crashpad_handler` | **DENIED** | **DENIED** | **DENIED** |
| 53563 | 53548 | S | `Kilo Helper` (GPU) | **DENIED** | **DENIED** | **DENIED** |
| 53564 | 53548 | S | `Kilo Helper` (network utility) | **DENIED** | **DENIED** | **DENIED** |
| 53584 | 53548 | S | `Kilo Helper (Renderer)` | **DENIED** | **DENIED** | **DENIED** |
| 53589 | 53548 | Ss | `kilo serve` (backend) | **DENIED** | **DENIED** | **DENIED** |
| 53620 | 53548 | S | `runtimed` | **DENIED** | **DENIED** | **DENIED** |

The renderer was alive and stable (state `S`, not crash-looping) in the managed
run; app health from its own log: `appReady=1 pluginsActivated=1
sandboxInitFailures=0 gpuCrashes=0 networkCrashes=0 backendReady=1`.

Lineage was resolved with the production identity helper
(`processIdentity`, `LOCAL_PEERPID` + `proc_pidinfo` start time):
`backend pid 53589 → ppid 53548`, identity key `53589:1795270199907791`, i.e. **the
backend is a direct child of the Core-launched main process**, and the Core owns the
chain end to end. Listeners: main on `127.0.0.1:53206`, backend on
`127.0.0.1:4096`.

`chrome_crashpad_handler` has **PPID 1** (reparented) and is still denied — proof
that membership comes from kernel inheritance at fork, not from parentage later.
That is also why no design in this phase infers membership from a process tree.

## 2. Launch architecture

### Approach A — Core launches the Electron main process directly

**Measured feasible for enforcement; blocked for production by Chromium.**

Launching `Contents/MacOS/Kilo` with no extra arguments under the managed profile
makes the app **unusable**: Chromium's own sandbox initialisation fails inside our
profile, because macOS refuses to apply a second Seatbelt profile to a process
that already has one. Measured, three independent runs
(`evidence/default-config-run.txt`):

| Symptom | Count |
| --- | --- |
| `sandbox initialization failed: Operation not permitted` | 12 |
| `GPU process exited unexpectedly` (exit code 6) | 6 |
| `Network service crashed or was terminated` | 5 |
| Renderer helpers stuck in state `UE` (uninterruptible + exiting) | 2 |

The backend still starts and is confined, but the UI cannot render. This is not a
profile-tuning problem: the failure is `sandbox_init()` returning `EPERM` because a
profile is already in force, so **no rule added to our profile can permit it**.
Nesting Seatbelt is not available on macOS.

The only lever that makes the app healthy is `--no-sandbox`, which disables
Chromium's renderer/GPU/utility sandbox. With it:

- every process is confined by **our** profile (table in §1) and the app is healthy;
- the renderer, GPU and utility processes lose Chromium's own sandbox.

Measured consequence of that choice, for the record: with `--no-sandbox` a
compromised renderer would run with ordinary user file access (minus protected
roots). Without `--no-sandbox` today, the renderer is sandboxed by Chromium but
the **agent's backend executes arbitrary shell commands with full user file
access**. Both configurations are bad in different directions; that is the whole
finding.

### Approach B — Core launches the backend; Desktop attaches

**Unavailable. Not assumed — checked.** The vendor bundle contains exactly one
backend spawn (§3 of H3A) and **no attach path**: no `KILO_SERVER_URL`, no
`KILO_DESKTOP_SERVER`, no `KILO_SERVER_PORT`, no reuse/existing-server option. The
app always spawns its own `kilo serve` and talks to the child it created; the
credential is generated in the main process and passed only to that child.

So there is no supported way to point the Desktop UI at a Core-launched backend,
and therefore no way to confine the backend without confining the app.

### What was implemented, and what was not

- **Not implemented in production.** No `kavach desktop launch` subcommand, no
  `src/native/kavach-desktop.js`, no CLI change. Adding one would either embed
  `--no-sandbox` in a shipped launcher (a security downgrade the owner has not
  accepted) or ship a launcher known to produce an unusable app.
- **Implemented as a proof harness** (`proofs/phase-h3/harness/`): the real
  application, the production profile builder, the production identity helper, and
  a kernel-verdict tool. This is enough to answer the question without shipping a
  footgun.
- **Preserved**: `kavach launch kilo`, the Seatbelt policy, Core authorization,
  managed IPC v2, and every Phase F/G/H0/H1/H2 artifact.

## 3. Sandbox inheritance results (kernel-verified)

Membership was **not** inferred from environment, process name, UI state, or a
successful `sandbox-exec` invocation. Each PID was queried with
`sandbox_check(pid, "file-read-data", SANDBOX_FILTER_PATH, <fixture>)`, which
returns the kernel's own verdict for that process.

| Configuration | Main | Backend | Renderer | Helpers | crashpad | runtimed |
| --- | --- | --- | --- | --- | --- | --- |
| Unmanaged (no profile) | allowed | allowed | allowed | allowed | allowed | allowed |
| Managed (`--no-sandbox`) | **denied** | **denied** | **denied** | **denied** | **denied** | **denied** |
| Managed (default flags) | denied | denied | denied (crash-looping) | denied | denied | denied |

**Negative control**, so the result cannot be an artefact: in the unmanaged run
(main 53427, backend 53471) the same kernel query returned `allowed` for both, and
a plain shell read of the fixture exited `0`. The denial in the managed run is
therefore attributable to the profile, not to the query.

## 4. Backend registration and identity binding

**Not implemented, and deliberately not faked.**

The managed CLI path admits a session only for a process the Core spawned
(`NOT_SPAWNED_BY_CORE` otherwise). In the Desktop architecture the Core spawns the
Electron main; the backend is one level further down. Admitting it would require a
new Core rule — *admit a peer only if its kernel-verified parent is the
Core-spawned main and its executable is the expected vendor backend* — plus
verification of the backend's file identity (path, size, inode, hash). That rule
was designed here but **not built**, because it would only be useful together with
mediated reads, which in turn require the KAVACH Kilo plugin to load inside the
Desktop backend.

Loading that plugin in Desktop is the second blocker: Kilo reads plugin
configuration from `$XDG_CONFIG_HOME/kilo/kilo.jsonc` (or the default config dir),
the Desktop backend inherits the app's environment, and the app deliberately does
not use a workspace-scoped config (`cwd` is the runtime directory). Enabling it
means changing the user's Kilo configuration or overriding `XDG_CONFIG_HOME`,
which the vendor's env builder honours — i.e. it would relocate the user's
provider/auth configuration. That is the kind of change this milestone is not
authorised to make silently.

Also explicitly rejected, per the mission: no `registerManagedSession({pid})`
style mechanism was added, and nothing treats `KAVACH_MANAGED=1` as proof. The
variable is only ever a launch decision (a forged value can make a client refuse
to run without a session, never grant one), and the Core derives identity from the
kernel in every path.

## 5. Effective model tool inventory

**Not measured for Desktop, and it does not change the verdict.** Enumerating the
tools a Desktop agent session can call requires driving a real session (a CLI
session is measured in `prove:managed`; a Desktop session needs UI interaction or
the app's runtime password). What can be stated from evidence:

- The Desktop backend is the vendor's own `kilo serve` with the vendor's
  configuration; KAVACH does not restrict its tool set, because the plugin that
  would do that is not loaded (§4).
- The enforcement that matters for protected roots does not depend on the tool
  inventory: it is a kernel denial that applies to every tool, every shell and
  every descendant equally. That is exactly why it holds even with the plugin
  absent.
- What is therefore *not* provided in Desktop: KAVACH-mediated reads (ALLOW path),
  per-tool policy, and tool-level evidence. Those are capabilities, not
  enforcement, and their absence is recorded rather than papered over.

## 6. Protected filesystem results

Real read attempts, from processes placed at the positions a Desktop session
occupies, under the same profile:

| Position | Attempt | Result |
| --- | --- | --- |
| Direct shell | `cat <fixture>` | `Operation not permitted`, exit 1 |
| Child shell | `/bin/sh -c 'cat <fixture>'` | `Operation not permitted`, exit 1 |
| Grandchild shell | `/bin/sh -c "/bin/sh -c 'cat <fixture>'"` | `Operation not permitted`, exit 1 |
| Unprotected control | `cat /etc/hosts` | exit 0 — the profile is not a blanket deny |
| Kernel verdict, app tree | 7 processes, read/metadata/write | all **denied** (§3) |

The protected root is denied for **read data, read metadata and every write**
(create/modify/rename/unlink), which matters for the same reason as in the CLI
path: a root the agent can replace or rename is not protected.

## 7. LaunchServices pivot results

The pivot that Phase G4 closed is still closed inside the Desktop profile:

| Attempt | Result |
| --- | --- |
| `open -a Calculator` | `/usr/bin/open: Operation not permitted`, exit 126 |
| `osascript -e 'do shell script "cat <fixture>"'` | `/usr/bin/osascript: Operation not permitted`, exit 126 |

No out-of-profile helper was created. Note the containment is scoped exactly as in
the CLI: these are the *measured* launch clients, not a proof that no other
out-of-profile execution primitive exists (an inherited limitation from G4).

## 8. Loopback authentication analysis

| Property | Finding |
| --- | --- |
| Bind scope | loopback only: backend `127.0.0.1:<port>`, app endpoint `127.0.0.1:<ephemeral>` |
| Credential | `Authorization: Basic base64("kilo:" + <32-byte hex password>)` |
| Who generates it | Electron main, per backend start |
| Who receives it | the backend's environment only (§9) |
| Port selection | 4096 when free, ephemeral when taken |
| Port conflict (4096 squatted) | backend (pid 53828) started on **53274**, app (pid 53790) on **53267**, `backendReady=1`, backend still denied; no attach to the foreign listener, no downgrade, no unmanaged fallback |
| Attach to an existing backend | not supported by the vendor bundle (§2) |

The security-relevant result is that a pre-existing listener on the expected port
is **never silently reused**: the app only ever talks to the child it spawned,
because there is no code path to do anything else. The residual gap is that a
foreign listener is not *reported* to the user — the app simply moves to another
port.

## 9. Secret propagation findings

Presence-only measurement with a synthetic marker; **no secret value was read into
this report**.

| Process | Inherits main env | `KILO_SERVER_PASSWORD` |
| --- | --- | --- |
| main, crashpad, GPU, network utility, renderer, runtimed | yes | **no** |
| `kilo serve` | yes | **yes** |
| backend's tool child (a Python process observed in the unmanaged run) | yes | **no** |

Two conclusions the design depends on:

1. The vendor keeps the credential to the backend process. It is absent from the
   renderer, so renderer compromise does not hand over the loopback credential.
2. **The renderer inherits the full environment of the main process.** Therefore
   no KAVACH secret may ever be placed in a Desktop launch environment. The
   managed design complies: it sets only `KAVACH_MANAGED` and
   `KAVACH_IPC_SOCKET`, and identity comes from the kernel, not a shared secret.

## 10. Authorization results

| Layer | Status in Desktop |
| --- | --- |
| Kernel (Seatbelt) enforcement of protected roots | **proven** — 7/7 processes denied, negative control passes |
| KAVACH Core authorization of reads | **not available** — no session is admitted for a Desktop process, so there is no ALLOW path and no mediated read |
| Fail-closed on missing Core | holds by construction: the Core *is* the launcher; no Core, no launch. The plugin's absence can only remove capability, never grant access |
| Evidence of authorization decisions | **none from Desktop**, because no Desktop decision exists |

Not one Desktop operation from this phase reached the Core. Stating it plainly:
the Desktop session is *enforced* but *not mediated*.

## 11. Flight Recorder verification

No Desktop-originated evidence exists to verify, and none was manufactured. What
was verified instead:

- The CLI managed session still produces a valid, independently verifiable chain:
  `prove:managed` → `events=54 chain=true packet=kavach-os_1-59_6835d2bdcf501f27
  verified=true t3=skipped: T3N_API_KEY absent`.
- The H2 vault Core's Flight Recorder behaviour (exact 64-bit timestamps, evidence
  before release) is unchanged and its suite still passes 100/100.

A Desktop evidence path would be new work, and it would require a Desktop session
first — which §4 explains is not reachable without vendor config changes.

## 12. Exact suite counts (run after all work in this phase)

| Suite | Result |
| --- | --- |
| `npm test` | **138 tests, 138 pass, 0 fail** (21 suites) |
| `npm run test:broker` | **37 tests, 37 pass, 0 fail** |
| `npm run test:evidence` | **100 tests, 100 pass, 0 fail** |
| `npm run prove:managed` | **MANAGED SESSION HOLDS** — 15/15 checks, 54 events, `chain=true`, packet `verified=true`, T3 skipped (no credential) |
| H3 proof harness | 5 measured steps, `managedAllDenied=true`, negative control `mainDenied=false`, `backendIsChildOfMain=true` |

The CLI baseline is therefore preserved, not merely untouched.

## 13. Changed files

Added (nothing else in the repository was modified):

| Path | What |
| --- | --- |
| `proofs/phase-h3/H3A-PROCESS-ARCHITECTURE.md` | Process architecture deliverable |
| `proofs/phase-h3/H3-DESKTOP-INTEGRATION-REPORT.md` | This report |
| `proofs/phase-h3/harness/desktop-managed-proof.mjs` | The measurement harness |
| `proofs/phase-h3/h3-results.json` | Raw results |
| `proofs/phase-h3/evidence/default-config-run.txt` | The `--no-sandbox`-absent failure counts |

No production file, test, harness of an earlier phase, credential, Keychain item,
installed application, signature or `~/.kavach` path was touched. No staging, no
commit, no reset, no cleanup.

Two environment artefacts used by the harness are compiled/created outside the
repository and are documented rather than committed: `/tmp/h3check` (a 20-line C
program calling `sandbox_check`) and `/tmp/h3fix/protected/sentinel.txt` (the
synthetic protected root).

## 14. Remaining limitations

1. **Chromium sandbox lost with `--no-sandbox`** — the forced trade. A compromised
   renderer would have user-level file access minus protected roots.
2. **No mediated reads in Desktop** — the KAVACH plugin is not loaded in the
   Desktop backend, so there is no ALLOW path, no per-tool policy and no tool
   evidence for Desktop sessions.
3. **No backend session binding** — the Core-admits-descendant rule is designed
   (§4) but unbuilt and unproven.
4. **Auto-update** (Squirrel) can replace the bundle under a running session; not
   exercised, and a managed session cannot survive an app replacement.
5. **UI functionally unverified** — process-level health only; no window was
   driven, so "the app works" means "the tree is healthy and the backend is
   ready", not "the user can code".
6. **No managed-status indicator** in the app. A UI badge is explicitly not
   accepted as enforcement proof anyway, but its absence is a real usability gap.
7. **Membership must be measured per process**, not inferred: crashpad is denied
   with PPID 1, so parentage alone is not a membership proof.
8. **Seatbelt is deprecated** by Apple (carried from H0); this whole boundary
   rests on an unmaintained mechanism.
9. **Only one machine, one app version** (Kilo Desktop 1.0.0, Electron 45.1.0,
   backend 7.8.27). Any vendor change to the spawn or env logic invalidates §3 of
   H3A.
10. **`runtimed` is unexamined** beyond "it is a child and it inherits the
    profile"; its function and its IPC surface were not studied.

## 15. Decision

### NO-GO for production Desktop integration

Against the mission's decision rule:

| Condition | Result |
| --- | --- |
| App, backend and relevant helpers can all operate inside the boundary | **Yes, technically** — measured, 7/7 kernel-denied, app healthy |
| Without vendor modification | Yes — the bundle was not touched |
| Without security regression | **No** — requires `--no-sandbox`, disabling Chromium's renderer/GPU/utility sandbox |
| Without an unmanaged backend | Yes — no backend path is unmanaged in this configuration |

The third condition fails and cannot be fixed from the KAVACH side, because
nested Seatbelt is refused by the kernel and the vendor exposes no attach mode.

### What is authorised

- Keep Phase A (managed CLI) as the shipped boundary. Nothing about it changed.
- Keep the H3 harness as the reproducible evidence that the question was answered.
- Do **not** add `kavach desktop launch` until one of the following holds.

### What would flip this to GO

1. **Vendor adds an attach/reuse mode** (`KILO_SERVER_URL`-style or a
   `--connect` path). Then approach B becomes possible: the Core launches *only*
   the backend under the profile, the Desktop keeps Chromium's sandbox intact, and
   the agent's execution path is confined. This is the clean fix and it is the one
   to ask for.
2. **Vendor ships the app with `app-sandbox`** and an XPC/file-access model where
   the renderer's file access is brokered — then the app has a real boundary of
   its own to compose with.
3. **Owner explicitly accepts the renderer trade** as a product decision, with the
   consequence written down: a renderer compromise gains user-level file access.
   Only then would `--no-sandbox` be an acceptable default, and it should still be
   visible in the CLI output rather than silent.

Until one of those holds, the honest state of Desktop is: **enforceable, not
shippable.** The runner-up option — leaving the Desktop app unmanaged and relying
on the Seatbelt boundary for CLI sessions only — is the current behaviour, and it
is what this decision preserves.

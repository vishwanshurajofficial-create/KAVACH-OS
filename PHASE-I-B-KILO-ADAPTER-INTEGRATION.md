# PHASE I-B — KILO REFERENCE RUNTIME ADAPTER INTEGRATION

**Verdict: Kilo now runs through the same execution and capability contracts as
an unrelated runtime, with no second launcher, no second authority and no change
to what is enforced.**

`kavach launch kilo` drives `ManagedExecutionSupervisor` → Core-owned spawn →
kernel identity → managed IPC v2 → READY. Kilo's mediated read is expressed as a
Runtime Contract v1 capability request. The same 11 conformance scenarios run
through the Kilo adapter and the ReferenceAdapter, and the boundaries that keep
the two from merging are tests, not conventions.

Date 2026-11-21 · branch `p1-time-travel` · HEAD `9e40620` (unchanged) ·
0 staged · no commits · production `~/.kavach` untouched.

---

## 1. Baseline (recorded before any Phase I-B edit)

| Item | Value |
|---|---|
| HEAD / branch | `9e40620` on `p1-time-travel` |
| Git status | 57 entries, 0 staged, 10 tracked modifications |
| Phase I-A | generic runtime proof **14/14**; `npm test` 159/159 |
| Phase I-A.1 | all suites with a stand-in HOME: `.kavach` **0 entries** |
| Kilo managed-session proof | **MANAGED SESSION HOLDS**, chain valid, packet verified |
| Generic runtime proof | **14/14** |

Every command in this phase ran with the I-A.1 isolation preload or with a
throwaway HOME standing in for production; measured result in §8.

## 2. Adapter responsibility boundary

The mission's list, and where each line is actually enforced (not documented):

| Adapter MAY | Implementation |
|---|---|
| discover the installed executable | `resolveExecutable()` → the shipped `resolveKiloPath` |
| identify and validate versions | `validateRuntime()` → `KILO_VERSION_UNSUPPORTED` / `KILO_VERSION_UNREADABLE`, run before anything is prepared |
| declare launch arguments | `launchArgs()` → the shipped `assertLaunchableArgs` (attach flags still refused) |
| translate tool requests | `translateToolRequest()` — an allowlist map, nothing else |
| report integration features | `integrationFeatures()` — four proven, two explicitly not |
| diagnostics | `diagnostics()` |

| Adapter MUST NOT | How that is enforced |
|---|---|
| make authorization decisions | no policy/decision code in the adapter; `ADAPTER_FORBIDDEN_MEMBERS` refuses the members that would look like it; boundary test 3 reads the source for `evaluatePolicy`/`DECISION_*` |
| create session/actor identity | nothing in the adapter can; `launchAgent` derives actor from the kernel pid, `_bindIdentity` rejects substitution |
| expose Core secrets | the adapter never reads a PSK; `KILO_SERVER_PASSWORD` appears nowhere; boundary test 3 asserts the absence |
| bypass the supervisor | the adapter has no spawn path at all — argv is data the supervisor passes to the Core |
| bypass the isolation backend | the profile comes from `createSeatbeltBackend()` + `buildLaunchCommand`; a missing backend closes the run |
| grant protected access | `translateToolRequest` returns `{operation, resource}` only; the Core decides |
| fall back to legacy auth | managed channel only for the session; `capability` is `CLASS_PROTECTED_READ` and a PSK connection cannot reach it |
| declare managed status by env | `KAVACH_MANAGED` is a label; membership is proven by kernel identity |

## 3. The launcher, routed through the supervisor

`src/cli.js` no longer assembles the launch itself. It builds the adapter, hands
it to a supervisor, and the supervisor walks the lifecycle:

```
DISCOVERED → VALIDATED → POLICY_BOUND → ISOLATION_PREPARED → LAUNCHED → PEER_VERIFIED → READY
```

Three changes made that possible without weakening anything:

1. **`start()` is async.** An out-of-process Core launch is a round trip; the
   supervisor now awaits it, so a Core that refuses never becomes LAUNCHED.
2. **`validateRuntime()` is an optional adapter hook**, run right after VALIDATED
   and before POLICY_BOUND. A failure closes the run — nothing is spawned. The
   reference adapter has no such hook and is unaffected (boundary test 4).
3. **`expectParentPid` may be a function of the launch answer.** An agent spawned
   by an out-of-process Core has the Core as its parent, not the client. The Core
   now returns `corePid` with the launch result, and the supervisor verifies
   `identity.ppid` against *that* — still a kernel fact, still checked with uid
   and start time. In-process callers get `process.pid` by default.

Measured, with a throwaway Core and a stand-in Kilo binary:

```
[KAVACH] managed session pid=45017
[KAVACH] session=kavach-95e134fe704d5ffe actor=agent:45017
[KAVACH] agent=/private/tmp/…/fakekilo
[KAVACH] protected roots=/private/tmp/…/prot, /private/tmp/…/home/.kavach
[KAVACH] the agent and every process it forks inherit the sandbox
RAN hello world
CLI exit=0
```

and the version gate refusing before launch:

```
[KAVACH] launch refused: KILO_VERSION_UNSUPPORTED: Kilo 5.0.0 is older than the supported major 7
```

CLI output, exit codes (`97` not enforced, `98` agent unreadable, pass-through of
the agent's own code) and the `--protect`/`--kilo`/`--core`/`--no-protect-kavach`
flags are unchanged. There is still exactly one Kilo launcher.

## 4. Capability mediation, expressed in the contract

`ReadBroker` gained a contract mode: instead of `evaluatePolicy` followed by
`readProtected` (two rounds that could disagree), it sends one
`capability` request — `{contractVersion, requestId, operation: 'fs.read',
resource}` — and the Core owns containment, policy, the openat read and the
evidence in a single call.

What is preserved, and how:

| Preserved property | Where it lives now |
|---|---|
| exact ALLOW requirement | `result.status === 'ALLOW'` **and** `typeof content === 'string'`; anything else is a denial |
| Core-side policy evaluation | `_protectedRead` inside the Core, unchanged |
| protected path containment | broker's local realpath/`isInside` check still runs first (defence in depth), Core re-checks |
| native openat protections | `readContained`/`verifyUnchanged` unchanged |
| evidence before release | Core appends `runtime.capability` before returning content; a failed append returns `FAILED` with no bytes |
| denial without leakage | contract result attaches `content` only on ALLOW; broker never surfaces a partial reply |
| fail-closed on Core absence | `CORE_UNAVAILABLE` before any read; the managed agent still exits 3 with no fallback |

The plugin uses contract mode only when the session is **managed**
(`contract: useManaged`). The legacy PSK path keeps its old behaviour byte for
byte, which is why the 17 pre-existing broker tests needed no edit; two new tests
cover contract mode in a managed child.

The managed session still proves the same things, measured:

```
mediated session: 55 events  { session.event:46, plugin.loaded:2, tool.start:2,
                               runtime.capability:1, fs.read.decision:2,
                               fs.read.result:1, tool.end:1 }
checks: mediatedAllowed  mediatedDenied  allowsOnlyMediatedTool
        nativeDirectReadDenied  launchClientDenied … all PASS
        (open -a only; the native LaunchServices path is measured in Stage 2E)
```

One `runtime.capability` event is the Core's own decision record; the broker's
`fs.read.decision`/`fs.read.result` remain as agent-side telemetry.

## 5. Runtime independence (tests, not conventions)

`test/runtime-boundaries.test.js` — 9 tests, all from reading imports and source:

1. No module under `src/runtime/` imports anything Kilo-specific, and none
   imports third-party code (only the Kilo adapter may reach the Kilo launcher
   helpers).
1b. The Kilo adapter imports only `node:` and relative modules, and does reuse
   `native/kavach-launch.js` rather than inventing resolution.
2. The Core contains no Kilo tool names (`kavach_fs_read`,
   `background_process`, …) and its IPC table carries `case 'capability':`.
3. The adapter contains no `evaluatePolicy`, `policyEngine`, `DECISION_*`,
   `readProtected`, `registerManagedSession`, `KILO_SERVER_PASSWORD` or `readPSK`;
   it exposes no forbidden member; `describeAdapter` reports
   `declarationOnly: true`, `makesSecurityDecisions: false`; its translation
   returns exactly `{ok, operation, resource}`.
4. The ReferenceAdapter is unchanged: no runtime check, no translation, argv as
   declared, and a supervisor run without a Core session still closes.
5. Runtime metadata is evidence, never identity: `normaliseRuntime` keeps only
   `id`/`version`, drops injected `sessionId`/`actorId`, trims to 64/32 chars and
   returns `null` when either is missing.
6. Version incompatibility fails explicitly: too old → `KILO_VERSION_UNSUPPORTED`,
   unparseable → `KILO_VERSION_UNREADABLE`, binary that cannot run → same code;
   and the supervisor refuses to spawn anything when the adapter rejects the
   runtime (asserted: zero launches).
7. Unsupported capabilities are reported: six unmapped tools return
   `UNSUPPORTED_CAPABILITY`, a missing path returns `MALFORMED_RESOURCE`,
   `supportedCapabilities()` is `['fs.read']`, and the feature report separates
   four proven features from two that say why they are not.

## 6. Shared conformance suite

`test/fixtures/conformance.mjs` owns the Core, the isolation backend, the
supervisor and the temporary roots; `test/adapter-conformance.test.js` runs it
for both adapters. Eleven scenarios, identical code path, adapter-specific setup
only:

| # | Scenario | Measured detail |
|---|---|---|
| 1 | discovery | adapter id + executable is a real file |
| 2 | version validation | version reported, or the explicit failure code |
| 3 | launch declaration | argv is a list of strings (attach refused) |
| 4 | managed lifecycle | `DISCOVERED>VALIDATED>POLICY_BOUND>ISOLATION_PREPARED>LAUNCHED>PEER_VERIFIED>READY` |
| 5 | capability request | adapter's declaration accepted; direct kernel read `EPERM` |
| 6 | ALLOW | `status=ALLOW` with the real bytes |
| 7 | DENY | policy `DENY` and `OUTSIDE_ROOT`, no content either time |
| 8 | core unavailable | exit 3, `core unavailable`, direct read still denied |
| 9 | invalid contract version | `CONTRACT_VERSION_UNSUPPORTED` |
| 10 | evidence correlation | `adapterId`, Core session, `actorId`, `requestId`, `event_seq` |
| 11 | shutdown | `STOPPING→CLOSED`, agent gone |

Both rows pass all eleven. A fourth test asserts the two adapters reach the same
level from the same evidence, and a fifth discovers and version-checks the
**real installed Kilo** when present (it is, and it passes: `7.8.27`, argv
declaration, attach refusal).

## 7. Compatibility reporting

`proofs/phase-i/compatibility.json` is regenerated by the generic proof, now with
an evidence source per row so a level cannot be claimed without one:

| Row | Level | Evidence source |
|---|---|---|
| Reference custom agent | **L1** | `generic-runtime-proof.mjs` (14/14) |
| Kilo CLI | **L1** | `adapter-conformance.test.js` (11 shared scenarios) + `prove:managed` |
| Kilo Desktop | **L0-none** | Phase H3 NO-GO, reason carried verbatim |

No L2 is claimed for either: `managedBackend` would require a Core-managed
backend process, which Kilo Desktop cannot provide (H3). The Kilo feature report
lists `desktop-embedding` and `attach-to-existing-server` as **not proven**, each
with the reason.

## 8. Regression acceptance

Suites, run with a throwaway HOME standing in for production (I-A.1 method):

| Suite | Before (I-A.1) | After | `<HOME>/.kavach` |
|---|---|---|---|
| `npm test` | 159/159 | **172/172** (+9 boundaries, +4 conformance) | 0 |
| `npm run test:broker` | 37/37 | **39/39** (+2 contract mode) | 0 |
| `npm run test:evidence` | 100/100 | **100/100** | 0 |
| `npm run test:managed` | 1/1 | **1/1** | 0 |
| `npm run prove:managed` | HOLDS, events 54 | **MANAGED SESSION HOLDS**, chain true, packet verified | 0 |
| boundary proof | 10/10 HOLDS | **BOUNDARY HOLDS** | 0 |
| `npm run audit:ipc` | 14 checks | **14 checks** (12 HOLDS, 1 ok, 1 pre-existing FINDING) | 0 |
| generic runtime proof | 14/14 | **14/14** | 0 |

The managed Kilo session remains independently verified: `chainValid`,
`evidenceAnchored`, `sessionBoundToKernelIdentity`, `agentIsTheSandboxedPid`,
`ipcSecretUnreadableInsideSandbox` all pass in the same run.

**Correction to Phase I-A/I-A.1:** those documents said "15 checks (13 HOLDS)" for
`audit:ipc`. The audit has 14 checks — 12 HOLDS, 1 ok, 1 FINDING — and always
did; my count was wrong. Both documents are corrected.

## 9. Changed files

New:
- `test/adapter-conformance.test.js` — shared suite, two rows + real-Kilo discovery
- `test/runtime-boundaries.test.js` — the seven boundary properties
- `test/fixtures/conformance.mjs` — shared runner
- `test/fixtures/conformance-agent.mjs` — the runtime side, one script two modes
- `PHASE-I-B-KILO-ADAPTER-INTEGRATION.md`

Modified:
- `src/runtime/adapters/kilo.js` — version validation, translation, feature report, diagnostics
- `src/runtime/adapters/base.js` — optional adapter declarations carried through `defineAdapter`/`validateAdapter`
- `src/runtime/supervisor.js` — async launch/verify, `validateRuntime` hook, `expectParentPid`
- `src/core/kavach-core.js` — `launchAgent` returns `corePid`; `normaliseRuntime` exported
- `src/core/read-broker.js` — contract mode (one capability call, ALLOW requires bytes)
- `src/plugins/kilo/kilo-plugin.js` — contract mode in managed sessions
- `src/cli.js` — `launch kilo` driven through the supervisor
- `scripts/kilo-managed-session-proof.js` — packet window normalises mixed timestamp units
- `test/read-broker.test.js` — two contract-mode tests
- `test/fixtures/managed-broker-child.mjs` — `contract` flag, `kavachCode` in results
- `package.json` — the two new test files in `npm test`
- `proofs/phase-i/generic-runtime-proof.mjs` — descriptor rows carry evidence sources and features
- `proofs/phase-i/compatibility.json`, `proofs/phase-i/generic-runtime-results.json` — regenerated

Nothing staged, nothing committed, no reset or cleanup. Status entries 57 → 59.

## 10. Residuals

1. **The CLI's supervisor trusts the Core's own pid.** Out of process, a client
   cannot see the Core's children directly; it verifies uid, start time and the
   parent the authenticated Core reported. Enforcement did not move — the Core
   still spawns, binds and confines — but the client-side parentage check is now
   relative to the Core's report. In-process callers are unchanged.
2. **`kilo --version` runs outside the sandbox** as a read-only query during
   discovery. It executes the vendor binary, so a hostile Kilo installation could
   run code there; the sandbox applies from the launch onward, as before.
3. **The Kilo conformance row drives the adapter surface, not the Kilo binary.**
   The binary's end-to-end mediation is `prove:managed` (real Kilo, mock
   provider, 15/15 checks) plus the discovery/version test; the row does not
   pretend to be Kilo, and the document says so.
4. **Mixed timestamp units in evidence**: the contract path writes nanoseconds,
   the legacy ingest path writes whatever it is given (milliseconds from the
   broker). Pre-existing; the managed proof now normalises by magnitude. A
   future pass should give the recorder one unit.
5. **The feature report is hand-maintained.** Each entry cites the evidence that
   backs it, but nothing regenerates the list; a stale entry is possible and is a
   documentation bug, not an enforcement one.
6. **Version gate is `major >= 7`.** A future Kilo major that renames tools will
   have its unknown tools refused (`UNSUPPORTED_CAPABILITY`) rather than
   mediated — safe, but the tool map will need a measured update.
7. **Kilo Desktop remains L0-none.** No attempt was made to change H3; the
   `attach-to-existing-server` feature is reported as not proven because it does
   not exist.
8. **`ReadBroker` contract mode requires a managed session**, by design: the
   legacy PSK channel is refused protected reads (Phase G1). A broker on the PSK
   path still uses the legacy two-round flow.

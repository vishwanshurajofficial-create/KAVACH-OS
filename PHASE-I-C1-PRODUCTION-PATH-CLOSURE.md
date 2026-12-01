# Phase I-C.1 — Production-Path Incident Closure

**Objective: explain the Phase I-C production `events.db` access, and make it
impossible for a development test to resolve a production KAVACH path without
being refused first.**

**Result: the mechanism is identified and reproduced deterministically on a
synthetic home. It was not a test leak at all — it was the CLI. `kavach help`
constructed a `KavachCore` with no explicit database path, and `start()` opened the
default database and bound the default socket in order to print a usage text. The
CLI now refuses before building a Core. The guard that should have caught it did
not, for a specific reason that is now closed, and eight adversarial tests hold the
line.**

Nothing in this phase read, opened, listed, stat'd or modified anything inside the
production `~/.kavach`. Every "production" path named below is a throwaway
directory declared to the guard through `KAVACH_REAL_HOME` for the duration of one
assertion.

---

## 1. Historical incident analysis

### 1.1 What was recorded at the time (Phase I-C, before this phase)

| fact | value |
| --- | --- |
| artifact created | `~/.kavach/events.db-shm` (32768 B) and `~/.kavach/events.db-wal` (**0 B**) |
| sidecar mtime | `1795280152` = 2026-11-21 22:25:52 local |
| `events.db` itself | 28672 B, mtime 2026-11-13 19:00:55 — **unchanged, size unchanged** |
| `~/.kavach` directory mtime | 2026-11-21 22:25 (an entry was created in it) |
| socket | mtime 2026-11-15 21:27 — **unchanged** |
| PSK | mtime 2026-11-17 14:28 — **unchanged** |
| helper pin | mtime 2026-11-21 14:54 — unchanged |

The artifact signature is diagnostic: a WAL shm + an empty WAL means a process
opened the database **read-write** and executed `PRAGMA journal_mode = WAL` with
no committed frames. `FlightRecorder.open()` is exactly that sequence. Zero bytes
written means the schema DDL was `IF NOT EXISTS` on an existing database and no
event was appended.

### 1.2 The window

| time | event |
| --- | --- |
| 22:23:09 | `src/native/kavach-claude-hook.js` written |
| 22:24:12 | `src/runtime/adapters/claude-code.js` written |
| **22:25:52** | **production `events.db` opened read-write** |
| 22:28 | first Phase I-C proof run root created |

No KAVACH temporary root existed at 22:25:52 (`/var/folders/*/T/kavach-*` has
nothing between 12:31 and 22:28), so whatever opened it was not one of the isolated
runs.

### 1.3 The code path

`src/cli.js` built the Core at module scope of `main()`, before dispatch:

```js
const core = new KavachCore({ workspaceRoot: process.cwd() });  // dbPath: undefined
core.start();                                                   // recorder.open()
try { switch (command) { case 'health': ... default: <usage text> } }
```

* `options.dbPath === undefined` → `FlightRecorder` fell back to its module default
  `process.env.KAVACH_DB_PATH || path.join(os.homedir(), '.kavach', 'events.db')`.
* `KavachCore.start()` → `FlightRecorder.open()` → `new Database(...)`,
  `PRAGMA journal_mode = WAL`, `CREATE TABLE IF NOT EXISTS ...` → the two sidecars.
* `start()` also binds `SOCKET_PATH` = `~/.kavach/kavach-core.sock`; the observed
  socket mtime is unchanged, so the bind did not replace the live socket.
* In the same window I ran `node src/cli.js help` while editing the CLI to add
  `launch claude`. That command matched no case, so it reached `default:` — after
  the Core had already been constructed and started.

### 1.4 Reproduction (synthetic only)

Against a throwaway `HOME`, before the fix:

```
HOME=/tmp/kavach-c1-repro.x  node src/cli.js provision-psk    # gives the home a key
HOME=/tmp/kavach-c1-repro.x  node src/cli.js help             # prints usage, exit 1
→ $HOME/.kavach/{events.db, events.db-wal(0), events.db-shm, kavach-core.sock}
```

That is the exact artifact set and the exact size signature observed in production.
After the fix the same two commands leave `$HOME/.kavach` containing only
`ipc-psk`, and an unknown command (`kavach frobnicate`) behaves the same way.

### 1.5 Attribution — stated as measured, not as hoped

| question | finding |
| --- | --- |
| Which process? | **Unproven at pid level.** No OS audit record, no `lsof` snapshot and no process log captured the open. What is proven is the code path and the window. |
| Which code path could resolve the production database? | **Proven and reproduced**: `src/cli.js` line 51 (pre-fix), `new KavachCore({workspaceRoot})` with no `dbPath`. It is the only code path in the repository that opens the default database without being given an explicit path. |
| Was HOME replaced or inherited incorrectly? | Not in the isolated runs: every suite ran with an isolated `HOME`, and no temp root existed at 22:25:52. The incident command ran with the operator's real `HOME` — that is the product path, not a broken isolation. |
| Did a child process lose test isolation? | No evidence of it. The five Phase I-C proof children all ran with the isolated `HOME` and their own temp roots. |
| Was a default path resolved before isolation initialisation? | **Yes** — in the CLI, not in a test. `FlightRecorder`'s default is a module constant resolved from `os.homedir()` at import; the CLI never overrode it. |
| Was SQLite opened through a native helper or a secondary connection? | No. The sidecars came from the in-process `new Database()` in `FlightRecorder.open()`. The native `kavach-peercred` helper is spawned by `processIdentity` only, takes no database path, and writes nothing. |

**Retrospective pid-level attribution is classed as UNPROVEN.** The mechanism and
the timing are established; the process identity is not, and no further attempt was
made to extract it because it would require touching production state.

## 2. Every production-path resolution route, and its state

| route | resolver | before | after |
| --- | --- | --- | --- |
| flight recorder database | `KAVACH_DB_PATH` → `$HOME/.kavach/events.db` (module constant) | guard ran **only when the directory was missing**, so an existing home went straight to `new Database()` | guarded **unconditionally, before any filesystem call** |
| IPC socket | `KAVACH_IPC_SOCKET` → `$HOME/.kavach/kavach-core.sock` | guarded in `listen()` | unchanged (guard before bind) |
| IPC shared key | `PSK_PATH` → `$HOME/.kavach/ipc-psk` | guarded in `readPSK`/`provisionPSK` | unchanged; the constant is now exported so a test can assert on it |
| helper pin | `KAVACH_HELPER_PIN` → `$HOME/.kavach/helper-pin.json` | guarded on write | unchanged |
| helper run directory | `KAVACH_RUN_DIR` → `$HOME/.kavach/run` | guarded, before `mkdir` | unchanged |
| evidence root | `KAVACH_EVIDENCE_ROOT` → `$HOME/.kavach/evidence` | guarded in `ensureDir` | unchanged |
| checkpoint root | `KAVACH_CHECKPOINT_ROOT` → `$HOME/.kavach/git/...` | guarded in `init` | unchanged |
| evidence aggregator cursor | `$HOME/.kavach/evidence/aggregator` | **unguarded** (a known I-A.1 residual) | `KAVACH_AGGREGATOR_CURSOR_DIR` override, guarded at construction |
| T3 bridge socket | `$HOME/.kavach/t3-bridge.sock` | **unguarded** (a known I-A.1 residual) | `KAVACH_T3_BRIDGE_SOCKET` override, guarded at construction |
| managed child environment | Core → `spawn` | any `HOME` accepted | a test may give a child another **temporary** home; the operator home or an arbitrary one is refused |
| CLI command dispatch | `src/cli.js` | every unknown command built and started a Core | unknown / `help` → usage, no Core, no state |

### The guard defect that let the incident through

`guardKavachPath` refused a path only when it was reached. At the database the call
sat inside `if (!fs.existsSync(dir))`, so **an existing production directory
bypassed the guard entirely** — which is precisely the situation on a machine whose
KAVACH state already exists. That is why the incident produced sidecars rather than
an error, and it is the first thing fixed.

## 3. Instrumentation added

1. **Refusal before access, at every open** — `FlightRecorder.open()` guards first,
   unconditionally. The aggregator and T3 bridge guard in their constructors, before
   `ensureDir`/`connect`.
2. **Fail closed when the record of the real home is gone** — in a test process
   (`KAVACH_TEST_ISOLATION=1`, or `NODE_TEST_CONTEXT`, both inherited by children),
   `productionKavachHome()` now **throws** `KAVACH_TEST_ISOLATION_UNSET` instead of
   falling back to the current `HOME`. A child that lost the marker cannot silently
   redefine "production" as whatever it was given.
3. **Child-environment guard** — `KavachCore.launchAgent` calls
   `guardChildEnvironment(childEnv)` before `spawn`. Refused: moving the child into
   the recorded operator home, dropping or rewriting `KAVACH_REAL_HOME`, and any
   `HOME` that is neither the test home nor under a temporary directory. Allowed:
   another temporary home, which the Kilo proof legitimately uses to keep Kilo's own
   config out of the operator's home.
4. **New test roots in the preload** — `KAVACH_T3_BRIDGE_SOCKET`,
   `KAVACH_AGGREGATOR_CURSOR_DIR`, `KAVACH_OBSERVER_LOG` are now created under the
   per-run test root, closing the last two unexercised defaults from Phase I-A.1.
5. **Product fix** — `src/cli.js` builds a Core only for the eight commands that
   need one (`health`, `start-session`, `verify-chain`, `count-events`, `get-events`,
   `evaluate-policy`, `checkpoint`, `replay`). `help` and unknown commands print the
   usage text and exit 1 with no Core, no database, no socket.

**Scope of this instrumentation: Node.js API level only.** It covers every place
this application opens a database, binds a socket, writes KAVACH state, or spawns a
managed child. It is **not** syscall-level monitoring: a native binary that opened
the database directly, or a process that bypassed this code, would not be caught by
it. That limit is stated rather than papered over.

## 4. Adversarial tests

`test/production-path-isolation.test.js` — 8 tests, all passing. Every "production"
path is a throwaway directory declared through `KAVACH_REAL_HOME`.

| # | what is demonstrated | result |
| --- | --- | --- |
| 1 | a fixture database still opens, records, and its hash chain verifies | PASS |
| 2 | the production database path is refused before it is resolved; nothing is created | PASS |
| 3 | SQLite is never reached — **including when the production directory already exists** (the incident's exact blind spot); a sibling path is unaffected | PASS |
| 4 | a child moved to `/root`, moved into the operator home, or stripped of `KAVACH_REAL_HOME` is refused **before the process exists** (no session, no pid); another temporary home is allowed | PASS |
| 5 | the helper pin stays inside the test root, and a production run directory is refused before `mkdir` | PASS |
| 6 | `SOCKET_PATH`/`PSK_PATH` resolve inside the test home, not production; a test process without `KAVACH_REAL_HOME` refuses to decide which home is production | PASS |
| 7 | the evidence aggregator imports cleanly and refuses a production cursor directory at construction, before creating it | PASS |
| 8 | the product path works with no test marker (PSK provisioned `0600`, `health` creates its database in that home) **and** `kavach help` creates no state — the incident regression | PASS |

Test 7 also carries the guard's negative control: a module whose defaults are
guarded must still **import** without throwing, because an unimportable module is a
worse failure than the one being prevented. The first version of this change got
that wrong and broke `test/os-boundary.test.js` at import; the fix moved the refusal
to construction.

## 5. Historical evidence disposition

**Known**

* The artifact set, sizes and timestamps (§1.1), recorded during Phase I-C.
* The code path that opens the default database with no explicit path (§1.3).
* That the path is reachable from `kavach help` and from any unrecognised command.
* That the same commands produce the identical artifact set on a synthetic home.
* That the incident command ran at 22:25, inside the window where the CLI was being
  edited for `launch claude` and before any isolated run existed.

**Unknown**

* The pid of the process that performed the open. No audit trail captured it, and
  retrospective attribution is **UNPROVEN**.
* Whether that specific invocation was `kavach help` or another unrecognised
  command. Both take the same path; the artifacts cannot distinguish them.
* Whether the empty WAL was checkpointed before close or simply never written.

**Persistent side effect**

* `events.db-shm` (32768 B) and `events.db-wal` (0 B) exist in production and were
  created then. `events.db` itself is unchanged (28672 B, mtime 2026-11-13
  19:00:55), the socket and the shared key are unchanged, and the empty WAL means no
  row was committed. **They were not deleted**: removing them would be a production
  write, and this phase is explicitly not allowed to make one. They are harmless —
  SQLite recreates them on the next open — but they are the standing witness that an
  open happened.

**Why the incident does not reproduce now**

Because the code path is gone. `kavach help` no longer builds a Core, and the
database guard fires before `new Database()` regardless of whether the directory
exists. Re-running every suite and both proofs afterwards (with an isolated `HOME`)
left the three production files byte- and mtime-identical.

**This is not proof that no access occurred.** The absence of observed modification
after the fact is consistent with "nothing ran", and equally consistent with "a
process opened it and wrote nothing". The disproving evidence is the *code change*,
not the silence.

## 6. Acceptance

Every suite and proof below was run with `HOME` pointed at a fresh temporary
directory, then the stand-in home was inspected for KAVACH entries.

| run | result | entries created under the stand-in `.kavach` |
| --- | --- | --- |
| `npm test` | **192/192** (was 184; +8 production-path tests) | 0 |
| `npm run test:broker` | 39/39 | 0 |
| `npm run test:evidence` | 100/100 | 0 |
| `npm run test:managed` | 1/1 | 0 |
| `node scripts/kavach-boundary-proof.js` | BOUNDARY HOLDS | 0 |
| `npm run prove:managed` | MANAGED SESSION HOLDS (events=55, chain true, packet verified) | 0 |
| `npm run audit:ipc` | 14 checks (12 HOLDS, 1 ok, 1 FINDING) | 0 |
| `node proofs/phase-i/generic-runtime-proof.mjs` | 14/14 | 0 |
| `node proofs/phase-i-c/claude-managed-proof.mjs` | 15/15 | 0 |
| `./proofs/phase-h2/harness/run-proof.sh` | 16/16 | n/a (own roots) |

Incident regression, directly: with a synthetic home that already has a PSK,
`kavach help` and `kavach frobnicate` create **no** `events.db`, no `-wal`, no
`-shm` and no socket (before the fix they created all four).

## 7. Files changed

| file | change |
| --- | --- |
| `src/cli.js` | usage text extracted; `CORE_COMMANDS` gate — no Core for `help`/unknown commands |
| `src/core/kavach-home.js` | `requiresRecordedHome()`, `ISOLATION_UNSET_CODE`, `guardChildEnvironment`, temp-home rule; `canonicalParent`/`isInside` kept in one place |
| `src/core/flight-recorder.js` | guard moved before any filesystem call, unconditional |
| `src/core/kavach-core.js` | `guardChildEnvironment` before `spawn` |
| `src/ipc/ipc-server.js` | `PSK_PATH` exported so tests can assert on it |
| `src/adapters/t3/t3-bridge-map-store.js` | socket default resolved per construction, guarded; `KAVACH_T3_BRIDGE_SOCKET` |
| `src/adapters/local/development-event-aggregator.js` | cursor/log defaults resolved per construction, guarded; `KAVACH_AGGREGATOR_CURSOR_DIR`, `KAVACH_OBSERVER_LOG` |
| `test/fixtures/isolate-home.mjs` | three new per-run roots for the T3 bridge and aggregator |
| `test/production-path-isolation.test.js` | new: 8 adversarial tests + the importability control |
| `package.json` | new test file registered |
| `proofs/phase-i/generic-runtime-proof.mjs`, `proofs/phase-i-c/claude-managed-proof.mjs` | record `KAVACH_REAL_HOME` before substituting `HOME` |
| `PHASE-I-C1-PRODUCTION-PATH-CLOSURE.md` | this document |

Nothing was staged or committed. HEAD is still `9e40620` on `p1-time-travel`,
0 staged.

## 8. Residual limitations

1. **Node-level, not syscall-level.** A native process, a shell command, or a
   library that opens the database itself is not covered. The guard protects this
   codebase's own resolution points.
2. **The guard is a net against mistakes, not a boundary against an attacker.**
   Same uid, same filesystem: anything that ignores the guard can still write.
3. **Production sidecars remain.** `events.db-shm`/`events.db-wal` were left in
   place deliberately (§5). Removing them is a production write and out of scope.
4. **Two live production Cores were running** (`node src/server.js`, started 12:17
   and 12:46). They are not this phase's business and were not touched, but they
   mean "no entries were created" is a statement about *tests*, not about the whole
   machine: a live Core writes production state on its own schedule.
5. **`kavach health` and the other seven Core commands still create production
   state by design** when run without an isolated `HOME`. That is the product, not a
   leak. What changed is that printing a usage text no longer does.
6. **The argv heuristic still arms the guard for hand-run proof scripts**, but such a
   script is not required to carry `KAVACH_REAL_HOME`; both proof scripts now set it
   themselves, so the guard is meaningful there too.
7. **`HOME` remains the only input the guard trusts for the test home**; a test that
   sets `KAVACH_REAL_HOME` to a lie defeats it. That is unchanged from Phase I-A.1
   and is still a properties-of-the-harness problem, not a security boundary.
8. **`test:watch` remains unisolated** (unchanged from Phase I-A.1): it runs without
   the preload.

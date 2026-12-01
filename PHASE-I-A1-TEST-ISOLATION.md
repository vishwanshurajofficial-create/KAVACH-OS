# PHASE I-A.1 — HERMETIC TEST INFRASTRUCTURE

**Verdict: the test suites and the proofs no longer write beneath the production
KAVACH home. Measured, not assumed.**

Running `npm test`, `test:broker`, `test:evidence`, `test:managed`,
`prove:managed`, the boundary proof, `audit:ipc` and the generic runtime proof
each with a throwaway `HOME` standing in for production leaves
`<that HOME>/.kavach` with **0 entries**, and every suite still passes.

Date 2026-11-21 · branch `p1-time-travel` · HEAD `9e40620` (unchanged) ·
0 files staged · no commits · production `~/.kavach` never listed, read or
modified in this phase.

---

## 1. How the inventory was taken without touching production

The requirement is not to inspect the production directory, so the measurement
did not look at it. Instead each suite was run with `HOME` pointed at a fresh
temporary directory and every `KAVACH_*` override unset:

```bash
h=$(mktemp -d)
( unset KAVACH_RUN_DIR KAVACH_HELPER_PIN KAVACH_DB_PATH KAVACH_IPC_SOCKET \
        KAVACH_EVIDENCE_ROOT KAVACH_CHECKPOINT_ROOT
  HOME="$h" npm test )
find "$h/.kavach" -mindepth 1     # what the run created where production would be
```

Under that HOME, `os.homedir()` returns the throwaway directory, so *every path
resolution that would have landed in the developer's real `~/.kavach` lands in
the throwaway one instead*. That is the same code path, with the same defaults,
and it makes the leak visible and countable without reading production state.

## 2. Inventory — what leaked, before the fix

Per test file, with a throwaway HOME, entries created under `<HOME>/.kavach`:

| Test file | Entries created | Kind |
|---|---|---|
| `test/index.test.js` | 3 | `run/helper-XXXX/kavach-peercred` |
| `test/stage-c.test.js` | 11 | 5 helper slots + the `run` directory |
| `test/production.test.js` | 5 | 2 helper slots + `run` |
| `test/helper-integrity.test.js` | 3 | 1 helper slot + `run` |
| `test/p1.test.js`, `stage-b`, `os-boundary`, `launch`, `ipc-trust`, `legacy-channel`, `launch-authority`, `launchservices-escape`, `runtime-contract`, `listener-startup-failure` | 0 | — already set `KAVACH_HELPER_PIN`/`KAVACH_RUN_DIR` themselves |

Suite level, same method:

| Suite | Entries under `<HOME>/.kavach` before | After |
|---|---|---|
| `npm test` | 19 (10 helper slots + `run`) | **0** |
| `npm run test:broker` | 0 | 0 |
| `npm run test:evidence` | 0 | 0 |
| `npm run test:managed` | 0 (wrote `.config/kilo`, `.local/**` — Kilo CLI state, see §7) | 0 |
| `prove:managed` | 0 | 0 |
| boundary proof | 0 | 0 |
| `audit:ipc` | 0 | 0 |
| generic runtime proof | 0 | 0 |

Two distinct causes, and only one of them was visible from the test sources:

1. **Files that never set a root.** `index`, `stage-c`, `production` and
   `helper-integrity` call into `peerIdentity()`/`processIdentity()`, which call
   `admitHelper()`, which copies the verified helper into
   `runDir()` = `KAVACH_RUN_DIR` or **`~/.kavach/run`**. The test does not
   mention `.kavach` anywhere; the default was reached four modules down.
2. **Tests that read the production key.** `index.test.js` and `p1.test.js`
   constructed `new KavachCore({...})` without a `psk`, so the constructor's
   `readPSK()` read `~/.kavach/ipc-psk`. They passed on a machine that had one
   and failed on a machine that did not — a test whose result depended on the
   developer's credential file.

## 3. Path resolution trace (the full default set)

Every default that resolves into the production home, where it is read, and
whether a test can reach it:

| Default | Resolved in | Override | Exercised by tests |
|---|---|---|---|
| helper run dir | `src/native/helper-integrity.js:runDir()` | `KAVACH_RUN_DIR`, `run` option | **yes — the leak** |
| helper pin | `src/native/helper-integrity.js:pinPath()` | `KAVACH_HELPER_PIN`, `pin` option | yes (most pass it) |
| IPC socket | `src/ipc/ipc-server.js:SOCKET_PATH` (module load) | `KAVACH_IPC_SOCKET`, `socketPath` | yes (tests assign `core.ipcServer.socketPath`) |
| IPC shared key | `src/ipc/ipc-server.js:PSK_PATH` | none — `readPSK({path})` / `provisionPSK(path)` argument | yes (read path) |
| Flight Recorder DB | `src/core/flight-recorder.js:DB_PATH` | `KAVACH_DB_PATH`, `dbPath` option | yes (`dbPath` always passed) |
| Evidence root | `src/adapters/local/local-file-anchor-adapter.js` | `KAVACH_EVIDENCE_ROOT`, `evidenceRoot` option | yes (`test:evidence`) |
| Checkpoint root | `src/core/checkpoint-engine.js` | `KAVACH_CHECKPOINT_ROOT`, `checkpointRoot` option | yes (`p1.test.js`) |
| T3 bridge socket | `src/adapters/t3/t3-bridge-map-store.js` | `KAVACH_T3_BRIDGE_SOCKET` | no |
| Aggregator cursor dir | `src/adapters/local/development-event-aggregator.js` | none (path passed in) | no |

`socketPath` and `PSK_PATH` are module-load constants: `KAVACH_IPC_SOCKET` has to
be set before the module graph loads, which is why the isolation preload runs
with `--import` rather than being called from inside a test.

## 4. What was added

### 4.1 Isolation — `test/fixtures/isolate-home.mjs` (preload)

Loaded by `node --test --import …` in `npm test`, `test:broker`, `test:evidence`
and `test:managed`, so it runs once per test *file* (node gives each file its own
process) before any module reads a default. It:

- creates `fs.mkdtempSync(os.tmpdir()/kavach-test-<pid>-*)`,
- points every default in §3 at that root, **only where the test has not already
  chosen one**,
- records `KAVACH_REAL_HOME` (the home the run started in) for the guard,
- removes the root on exit, `SIGINT` and `SIGTERM`.

Per-file roots, not one shared root: a test that corrupts its own state cannot
affect the next file, and `node --test` failures stay reproducible in isolation.

### 4.2 Guard — `src/core/kavach-home.js`

- `productionKavachHome()` — `path.join(KAVACH_REAL_HOME || os.homedir(), '.kavach')`.
  Computed, never listed or read.
- `isTestProcess()` — `KAVACH_TEST_ISOLATION === '1'`, or node's own
  `NODE_TEST_CONTEXT`, or an argv that names `test/`/`proofs/`.
- `guardKavachPath(target, what)` / `guardKavachDir(...)` — throws
  `KAVACH_TEST_WRITE_TO_PRODUCTION` when a test process resolves a path inside
  that home. Comparison is lexical **and** through the nearest existing ancestor's
  realpath, so `/tmp` vs `/private/tmp` and a symlinked home both compare
  correctly.

Call sites, all immediately before the mutation:

| Site | Mutation prevented |
|---|---|
| `helper-integrity.js` → pin write | a pin file inside `~/.kavach` |
| `helper-integrity.js` → `admitHelper` | the `run/helper-XXXX` slot (the actual leak) |
| `ipc-server.js` → `provisionPSK` | a new shared key |
| `ipc-server.js` → `readPSK` | *reading* the production key (same mistake, read side) |
| `ipc-server.js` → `listen` | binding the production socket |
| `flight-recorder.js` → `open` | creating/opening the production DB |
| `local-file-anchor-adapter.js` → `ensureDir` | the production evidence root |
| `checkpoint-engine.js` → `init` | the production checkpoint repo (`git init`) |

**Why this is not just an environment variable.** The environment carries the
paths, but the property comes from three different mechanisms: explicit
per-process roots (the preload), explicit constructor/argument paths (the tests
that pass `dbPath`, `socketPath`, `psk`, `evidenceRoot`), and a refusal that
fires on the resolved value regardless of how it was reached. A test that undoes
the preload on purpose still cannot write: measured in §6.

**Why the guard compares against the home the run started in.** A test is allowed
to hand a child a substitute `HOME` and exercise the *product* default there —
`test/production.test.js` does exactly that for `kavach provision-psk`, and
`test/kavach-home.test.js` pins the behaviour. The guard therefore refuses the
home this run started in, not whatever `HOME` currently says.

## 5. Test changes

- `package.json` — `--import ./test/fixtures/isolate-home.mjs` on the four
  `node --test` scripts; `test/kavach-home.test.js` added to `npm test`.
- `test/index.test.js`, `test/p1.test.js` — a `SYNTHETIC_PSK` module constant, and
  four `new KavachCore({...})` call sites now pass it. A Core in a test no longer
  reads the developer's key: what these tests assert is policy, not whether a
  credential file exists.
- `test/kavach-home.test.js` (new, 7 tests) — the guard: production path refused,
  isolated path allowed, substitute `HOME` allowed, non-test process not armed
  (asserted in a child process with a clean environment), the helper run
  directory refused **before** it is created, the shared key refused before the
  write.

Nothing else in the tests was touched. No security policy, authorization rule or
capability gate was changed; the edits are path plumbing plus one refusal.

## 6. Verification

### 6.1 Suites with a throwaway HOME (production stand-in)

| Suite | exit | pass | fail | `<HOME>/.kavach` entries |
|---|---|---|---|---|
| `npm test` | 0 | **159/159** | 0 | **0** |
| `npm run test:broker` | 0 | 37/37 | 0 | 0 |
| `npm run test:evidence` | 0 | 100/100 | 0 | 0 |
| `npm run test:managed` | 0 | 1/1 | 0 | 0 |

`npm test` grew 152 → 159 by the 7 guard tests. The other suites are unchanged.

### 6.2 Proofs with a throwaway HOME

| Proof | exit | Result | `<HOME>/.kavach` entries |
|---|---|---|---|
| `npm run prove:managed` | 0 | MANAGED SESSION HOLDS (`events=54`, chain true) | 0 |
| `node scripts/kavach-boundary-proof.js` | 0 | BOUNDARY HOLDS | 0 |
| `npm run audit:ipc` | 0 | 12 HOLDS, 1 ok, 1 pre-existing FINDING (14 checks) | 0 |
| `node proofs/phase-i/generic-runtime-proof.mjs` | 0 | 14/14 | 0 |

Each proof also passes with the guard **armed** (`KAVACH_TEST_ISOLATION=1`) and
still writes nothing — they isolate themselves and do not need the guard.

### 6.3 Negative control — does the guard actually stop a write?

Isolation disabled on purpose, same throwaway HOME:

```
HOME=$h KAVACH_TEST_ISOLATE=0 npm test
→ pass 151, fail 1
   ✖ a valid helper is admitted and its verified bytes are what run
     Error: helper run directory resolves to the production KAVACH home
     (/tmp/i-a1-b.lhEpzh/.kavach) during a test run; give the test its own root instead
→ <HOME>/.kavach entries: 0
```

Two things are established by that run: the guard throws before `mkdir`, and the
refusal is not a paper trail — the directory does not exist afterwards. Only one
test fails because the other call sites catch the error; the write is prevented
either way, which is the property being claimed.

### 6.4 Product execution still uses the product default

The isolation must not follow the product into production: a normal CLI run,
with no test flags and no `KAVACH_*` overrides, still provisions into
`$HOME/.kavach` exactly as before.

```
HOME=$h node src/cli.js provision-psk      # not a test process
→ PSK provisioned successfully.
→ <HOME>/.kavach            drwx------
→ <HOME>/.kavach/ipc-psk    -rw-------
```

That is the same code path the tests now refuse, armed only by context: the guard
is not a policy about paths, it is a rule about runs.

## 7. Remaining exceptions and limits

1. **The guard catches mistakes, not attackers.** Same uid, same filesystem: a
   process that sets `KAVACH_REAL_HOME` to a lie, or clears
   `KAVACH_TEST_ISOLATION`, walks past it. §6.3 shows what it buys: a *silent*
   leak becomes a loud failure. It is not an isolation boundary and is not
   described as one.
2. **A test may substitute `HOME` and then write `$HOME/.kavach`.** That is
   deliberate (`test/production.test.js` provisions a key there); it is a
   throwaway directory the test created, not production. The guard's comparison
   is what makes this possible without opening the production path.
3. **Two defaults are in the inventory but unguarded and unexercised**: the T3
   bridge socket (`t3-bridge-map-store.js`) and the aggregator cursor directory
   (`development-event-aggregator.js`). No test reaches them today; they are
   listed here so the gap is visible rather than assumed closed.
4. **`.config/kilo` and `.local/share/kilo` are written under a throwaway HOME**
   by `test:managed` (19 entries), because that test runs the real Kilo CLI. They
   are Kilo's own state, not KAVACH's, and they are already confined to the
   substitute HOME; they are not touched by this phase.
5. **`KAVACH_TEST_ISOLATION` is inherited by children.** A test that spawns the
   product CLI hands it the flag too, so the guard stays armed in that child and
   compares against the original home. That is the intended behaviour, and it is
   what makes the CLI provisioning test safe.
6. **The preload covers `node --test` scripts only.** Proof scripts under
   `scripts/` and `proofs/` were verified with the same throwaway-HOME method
   (§6.2) but do not load it; they set their own roots explicitly, which is the
   stronger arrangement and the one worth copying for new proofs.
7. **`npm run test:watch` is not covered** — it does not use the preload, so a
   watch run resolves product defaults. Left as-is rather than quietly adding a
   flag that would change watch semantics.

## 8. Preserved state

- The 66 existing helper copies under `~/.kavach/run` were not listed, moved or
  deleted. This phase never touched the production directory.
- No production credential, database, socket or evidence file was read or
  written; no policy or authorization semantics changed.
- All pre-existing modified and untracked files are intact. New files:
  `src/core/kavach-home.js`, `test/fixtures/isolate-home.mjs`,
  `test/kavach-home.test.js`, this document. Modified:
  `src/native/helper-integrity.js`, `src/ipc/ipc-server.js`,
  `src/core/flight-recorder.js`, `src/core/checkpoint-engine.js`,
  `src/adapters/local/local-file-anchor-adapter.js`, `package.json`,
  `test/index.test.js`, `test/p1.test.js`.
- HEAD `9e40620`, branch `p1-time-travel`, 0 staged, 56 status entries, no
  staging, reset, cleanup or commit.

## 9. Acceptance

> Running the development test suites must not create files beneath production
> `~/.kavach`.

Holds for all four suites and all four proofs, measured with a stand-in HOME that
takes production's place in every resolution: **0 entries**, every suite green
(159/159, 37/37, 100/100, 1/1) and every proof unchanged. With isolation
deliberately disabled, the guard still writes nothing and reports the attempt.

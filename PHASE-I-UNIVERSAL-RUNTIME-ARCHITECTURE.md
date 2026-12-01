# PHASE I-A — UNIVERSAL RUNTIME CONTRACT v1

**Status: complete. Verdict: the contract holds, and it is not Kilo-shaped.**

A synthetic agent that shares no code with Kilo is launched by the Core, confined
by the kernel, admitted on managed IPC v2, denied direct disk access, served one
authorised read, refused a policy-denied read and a traversal with no content,
refused an injected identity, has its replay rejected, and its decisions verify
in a separate process — 14 of 14 checks, all measured this session.

Kilo keeps L1 and its Desktop stays NO-GO (Phase H3). Nothing about Kilo's
integration was redesigned.

Date 2026-11-21 · branch `p1-time-travel` · HEAD `9e40620` (unchanged) ·
0 files staged · no commits.

---

## 1. What this phase was for

Exact phrasing from the mission: KAVACH must manage different AI agents "without
vendor dependence … Kilo becomes the first reference runtime, not the
architecture's foundation."

Before this phase, the shipped contract existed but was Kilo-adjacent in shape:
`readProtected` was a Core method, the managed launcher took a `kiloPath`, the
evidence pipeline had Kilo adapters, and the proof of enforcement was a proof
about Kilo. An agent other than Kilo had no declared way in, and no way to be
proven at anything.

The measure of success is therefore: **a runtime that never heard of Kilo can be
managed and proven, using the same Core, the same isolation backend and the same
evidence chain.** That is what the reference agent demonstrates.

## 2. Audit (stage 1) — measured, not assumed

- `HEAD 9e40620b8516322dd9589e30a131fbee6a0db50a`, branch `p1-time-travel`.
- 8 tracked files already modified before this phase (`package.json`, `src/cli.js`,
  `src/core/flight-recorder.js`, `src/core/kavach-core.js`,
  `src/ipc/ipc-server.js`, `src/plugins/kilo/kilo-plugin.js`,
  `test/index.test.js`, `test/stage-b.test.js`); 0 staged; 49 status entries.
- Baseline suites before any Phase I edit: `npm test` **138/138**,
  `test:broker` **37/37**, `test:evidence` **100/100**, `test:managed` **1/1**,
  `prove:managed` **15/15 HOLDS**, boundary proof **10/10 HOLDS**,
  `audit:ipc` **14 checks**.
- Reviewed and reused rather than re-researched: `KavachCore` (IPC method table,
  `_bindIdentity`, `registerManagedSession`, `launchAgent`), `PolicyEngine`
  (ALLOW/DENY/REQUIRE_APPROVAL/NEEDS_REVIEW, glob matching), managed IPC v2
  (`hello`→`challenge`, HMAC frames, per-connection key, monotonic sequence),
  the Core-owned launcher (`buildLaunchCommand`, exit 97/98),
  `ReadBroker`, `FlightRecorder`, `EvidencePipeline`, `channel-policy.js`.
- Phase F/G/H evidence was read, not repeated: kernel identity from peer
  credentials, helper pinning, Core-owned process creation, LaunchServices
  denial, Seatbelt-only verdict (H0), imported-vault verdict (H2), Desktop NO-GO
  reason (H3).

Kilo references outside `src/plugins/kilo` were found in `evidence-pipeline.js`,
`development-event-aggregator.js`, `cli.js`, `kavach-core.js`,
`kavach-launch.js`, `kavach-sandbox.js`. None of them were moved or rewritten:
the contract sits beside them, and the Kilo adapter is a declaration that calls
the existing resolver, not a second launcher.

## 3. What was built

| File | Lines | Role |
|---|---|---|
| `src/runtime/CONTRACT-v1.md` | 137 | normative v1 text |
| `src/runtime/contract.js` | 169 | wire shape, validator, states, levels, codes |
| `src/runtime/capability.js` | 48 | request builder, result builder (content only on ALLOW) |
| `src/runtime/supervisor.js` | 206 | `ManagedExecutionSupervisor`, Core-owned lifecycle |
| `src/runtime/isolation.js` | 72 | `macos-seatbelt` backend |
| `src/runtime/evidence.js` | 52 | attribution metadata + required-field check |
| `src/runtime/compat.js` | 83 | evidence-gated levels, desktop table |
| `src/runtime/adapters/base.js` | 102 | `defineAdapter` / `validateAdapter` / forbidden members |
| `src/runtime/adapters/reference.js` | 34 | reference adapter (declares L1) |
| `src/runtime/adapters/kilo.js` | 47 | Kilo adapter, reuses existing resolver |
| `proofs/phase-i/agent/reference-agent.mjs` | 115 | the non-Kilo runtime |
| `proofs/phase-i/generic-runtime-proof.mjs` | 288 | 14 checks, writes results + descriptor |
| `test/runtime-contract.test.js` | 229 | 14 regression tests |

Core changes, smallest that carry the contract:

- `KavachCore.capability(params, context)` — parse → `_protectedRead` →
  attributed evidence → release or withhold. `readProtected` delegates to the
  same gate, so there are not two readers.
- `KavachCore.launchAgent` accepts an optional `runtime` descriptor
  (`{id, version}`), sliced to 64 chars, recorded as evidence attribution. It
  cannot influence the spawn.
- `channel-policy.js`: `capability` classified `CLASS_PROTECTED_READ` — the
  legacy PSK channel cannot reach it, exactly like `readProtected`.
- `package.json`: `test/runtime-contract.test.js` added to `npm test`.

## 4. Trust boundaries — enforcement site, not documentation

The mission's §4 list, and where each boundary is actually enforced:

| Adapter must not… | Enforced by | Failure mode |
|---|---|---|
| grant access or override policy | `ADAPTER_FORBIDDEN_MEMBERS` in `defineAdapter` (throws at definition) + the Core never reads an adapter during a decision | adapter cannot be defined |
| supply identity | `parseCapabilityRequest` refuses identity fields; `_bindIdentity` rejects a mismatched bound session | `IDENTITY_NOT_ACCEPTED`, `KAVACH_IDENTITY_MISMATCH` |
| read secrets | the managed profile denies `$HOME/.kavach`; no frame carries the PSK (F) | kernel `EPERM`, and no secret on the wire |
| create an unverified session | only `launchAgent`/`registerManagedSession` create sessions, and only from `processIdentity(pid)` with `ppid(target) === Core pid` (G3) | `could not resolve the identity`, `not this Core` |
| skip isolation | supervisor closes the run when the backend is absent or cannot claim the guarantee | `CLOSED`, nothing spawned |
| declare itself protected by env var | `KAVACH_MANAGED=1` appears in no check; membership is proven with the kernel (`sandbox_check`, `ps` lineage) | a claim is not evidence |

The supervisor's own limit is explicit: it can verify a launch but cannot perform
one, and it has no "trusted adapter" shortcut. `verify` is the caller's kernel
call, so a supervisor constructed with a lying `verify` proves nothing — which is
why check 2 and check 2b compare the *kernel's* `ppid`/`uid`/`start` with the
Core's own spawn record rather than trusting the supervisor's state.

## 5. The reference runtime, measured

The agent (`proofs/phase-i/agent/reference-agent.mjs`) imports the contract and
managed IPC client only. It has no Kilo import, no Kilo protocol, no Kilo path.
It is launched like any runtime: `sandbox-exec` profile from
`buildProfile`, wrapper canary before `exec`, Core-owned spawn, managed
handshake.

Result of `node proofs/phase-i/generic-runtime-proof.mjs` — **14/14**:

| # | Check | Measured |
|---|---|---|
| 1 | launches through the Core | state `READY` |
| 2 | the process is the Core child the Core verified | `ppid` = Core, `uid` 501, `start` recorded |
| 2b | lifecycle ran every security transition in order | `DISCOVERED>VALIDATED>POLICY_BOUND>ISOLATION_PREPARED>LAUNCHED>PEER_VERIFIED>READY` |
| 3 | direct protected access denied by the kernel | `EPERM` on the agent's own read |
| 4 | authorised mediated access returns the real bytes | `ALLOW`, 20 bytes |
| 5 | unauthorised mediated access denied, no leakage | policy `DENY`, traversal `OUTSIDE_ROOT`, `content` absent |
| 5b | a runtime cannot supply its own identity | `IDENTITY_NOT_ACCEPTED` |
| 6 | every decision carries Core-assigned attribution | `session=kavach-…`, `adapter=kavach.reference`, `seq=1` |
| 7 | replayed frames rejected on the generic channel | driver replay refused |
| 8 | the chain verifies independently, outside the Core | `valid=true`, 3 capability events, head recomputed in a separate process |
| 9 | EvidencePipeline anchors and verifies the packet | record `kavach-os_1-3_…`, `verified=true`, digest on disk |
| 10 | Core unavailability fails closed | exit 3, `core unavailable`, direct read still `EPERM` |
| 11 | compatibility is evidence-gated | declared L1, evidence-only L0 → reported L0 with a note |
| 12 | Kilo keeps L1, Desktop stays unsupported | `kiloAgent=L1`, `kiloDesktop=L0-none` |

Artifacts: `proofs/phase-i/generic-runtime-results.json`,
`proofs/phase-i/compatibility.json`.

Point 10 is the one that costs something: with no Core the agent exits 3 and
does not fall back to reading the file itself — the same file the kernel refuses
it. Fail-closed is a behaviour of the agent under test, not a property of the
harness.

## 6. Kilo preserved

No change to `src/plugins/kilo/`, `src/native/kavach-launch.js`,
`scripts/kilo-managed-session-proof.js` or the CLI. The Kilo adapter
(`adapters/kilo.js`) calls the existing `resolveKiloPath` and
`assertLaunchableArgs`; it adds a declaration, not a path.

Re-run after all Phase I edits:

- `npm run prove:managed` → **MANAGED SESSION HOLDS**, `events=54`, `chain=true`,
  packet `kavach-os_1-59_…` `verified=true`, `t3=skipped: T3N_API_KEY absent`,
  `pivot: controlEscaped=true escapedInsideProfile=false`.
- `node scripts/kavach-boundary-proof.js` → **BOUNDARY HOLDS**, allow chain
  `valid=true independent=true events=2`, `protectedBytesInEvidence=false`.

## 7. Compatibility levels

`L0-none` → `L0` (managed process) → `L1` (+ mediated allow, mediated deny, valid
chain) → `L2` (+ a managed backend, proven by parentage). Levels are computed
from evidence; `classify` reports the highest level whose every requirement is
literally `true`, and records `downgraded` plus a note when a declaration is
above that. Check 11 asserts both directions (no inflation from L1→L2, no
averaging when one L1 requirement is missing).

Desktop is separate and inherits nothing. Kilo Desktop is `L0-none` with the H3
reason carried verbatim in the descriptor, so a future integration cannot quietly
promote it by declaring L2.

## 8. Defects found during the phase (all fixed, all with a test or check)

1. **The contract boundary could throw.** A policy-object shape the engine did
   not expect made `capability` throw a transport error, which meant *no result
   and no evidence* for the attempt. Now the call is total: internal failure is a
   `DENY`/`INTERNAL` that is recorded. (This is the fail-closed-with-evidence
   rule, and it was violated by the first implementation.)
2. **The supervisor ignored `adapter.launchArgs()`.** `start()` defaulted
   `args = []`, so a runtime was spawned as bare `node` with no script; it read
   EOF on stdin and exited 0, silently. That is the worst failure shape there is:
   a launch that looks healthy, records nothing and proves nothing. `argv` now
   comes from the adapter declaration unless the caller pins it, and an
   argument list that is not a list of strings closes the run.
3. **The contract version was not enforced.** `kavach.runtime/v2` was read with
   v1 assumptions. Now it is refused with `CONTRACT_VERSION_UNSUPPORTED`.
4. **A runtime can reach the socket before the Core has registered its session.**
   Not a vulnerability — an unregistered peer is refused, and that stays — but a
   fast runtime must retry instead of treating the refusal as a verdict. The
   reference agent retries against a socket that exists and fails immediately
   when there is none; the Core was not weakened.

Harness defects found and fixed before the numbers above were produced, disclosed
because they touched real paths:

5. The proof first let `IPCServer` resolve its default socket, i.e. the
   production `~/.kavach/kavach-core.sock`. It failed with `EADDRINUSE` and wrote
   nothing (socket mtime still Nov 15 21:27). The socket path is now set before
   the module graph is evaluated, and the ordering is commented in the proof.
6. `helper-integrity` defaults its pin and run directory to `~/.kavach`. Early
   proof runs therefore deposited helper copies under `~/.kavach/run/helper-*`
   (15 directories, all removed). The proof now sets `KAVACH_HELPER_PIN` and
   `KAVACH_RUN_DIR` into its throwaway root. Note: the *pre-existing* suites
   (`npm test`, `prove:managed`, `audit:ipc`) still write those copies — that is
   the shipped helper-admission slot, not something this phase introduced; 66
   directories from earlier phases were left untouched and the count grows with
   every managed launch.
7. The reference agent reported its result with `process.stdout.write` followed
   by `process.exit`, which truncated the report on a POSIX pipe and made a real
   run look empty. It now uses `fs.writeSync` and never returns past `finish()`.

## 9. Residuals and limits

- **Seatbelt only.** One isolation backend exists. It is deprecated by Apple and
  the profile is a path-based denial set; apps that need nested sandboxing
  (Chromium) cannot run inside it — proven in H3, unaffected here.
- **`fs.read` only.** The contract's operation set is one entry. Adding
  `fs.write`, `net.connect` or `process.spawn` needs a new backend capability
  and a new adversarial proof; declaring them now would be the inflation this
  phase exists to prevent.
- **The supervisor proves process membership and identity, not behaviour.**
  Check 3/4/5 are the behavioural evidence, and they come from a real agent.
- **Legacy `evaluatePolicy` replay surface** (Phase G1 finding) is unchanged:
  a captured legacy frame is answered again. It reaches no protected bytes, no
  evidence and no session. Recorded in `audit:ipc` as `FINDING`, not fixed here
  because fixing it means retiring the legacy channel, not patching it.
- **T3 leg unproven**: `T3N_API_KEY` is absent; every run reports
  `t3=skipped`, exit 2 where applicable. Nothing faked.
- **Helper pin is same-uid TOFU** without `codesign` (G2 residual). Unchanged.
- Kilo Desktop remains NO-GO (H3); this phase does not move it.

## 10. Acceptance (mission §9) — before → after

| Check | Before | After |
|---|---|---|
| `npm test` | 138/138 | **152/152** (+14 `runtime-contract.test.js`), 0 fail, 0 skipped |
| `npm run test:broker` | 37/37 | **37/37** |
| `npm run test:evidence` | 100/100 | **100/100** |
| `npm run test:managed` | 1/1 | **1/1** |
| `npm run prove:managed` | 15/15 HOLDS | **15/15 HOLDS** (`events=54`, chain valid) |
| `node scripts/kavach-boundary-proof.js` | 10/10 HOLDS | **10/10 HOLDS** |
| `npm run audit:ipc` | 14 checks | **14 checks** (12 HOLDS, 1 ok, 1 pre-existing FINDING) |
| generic runtime proof | did not exist | **14/14 PASS** |

Mission's 10 acceptance criteria, mapped: contract defined (§3/§5) · versioned
(`CONTRACT_VERSION`, refused when different) · adapter isolation (forbidden
members, tested) · supervisor lifecycle (edges only, `CLOSED` terminal, tested) ·
capability mediation with evidence (checks 4–6) · fail-closed (check 10) ·
evidence independence (checks 8–9) · compatibility honesty (checks 11–12) ·
Kilo preserved (§6) · existing proofs pass (table above).

## 11. Constraints honoured

- No production PSK, socket, database or evidence store was read or written.
  `~/.kavach/ipc-psk` Nov 17 14:28 and `~/.kavach/kavach-core.sock` Nov 15
  21:27 are untouched; `~/.kavach/events.db` was not opened. The one deviation,
  helper copies under `~/.kavach/run` written by the pre-existing suites, is
  disclosed in §8.6 with its cause and its cleanup for this phase's runs.
- No Kilo Desktop integration, no installer, no T3 transaction, no new
  dependency, no broad refactor, no weakening of the Seatbelt profile, no legacy
  auth fallback.
- Nothing staged, nothing committed, no `git reset`/`clean`/`checkout`.
  Status entries 49 → 51 (`src/runtime/`, `test/runtime-contract.test.js`).
  Two temporary SQLite files created in the repo root by diagnostic runs were
  deleted; 23 `/tmp/kavach-i-*` roots from crashed runs were removed.
- Kilo's installed app, signature and `app.asar` untouched.

## 12. What this phase did not do

It did not make Kilo universal, and it did not make the contract a product
feature. There is no `kavach runtime add` command, no adapter registry on disk,
no signed adapter distribution, and no second adapter beyond Kilo's declaration.
The reference adapter exists to be *refused* by the same gates a real runtime
would be refused by — that is its whole value. Wiring a third-party runtime is
still a code change in `src/runtime/adapters/`, deliberately.

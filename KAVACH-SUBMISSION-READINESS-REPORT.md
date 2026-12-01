# KAVACH OS — Submission Readiness Audit (SR-0)

**Read-only audit. Nothing was staged, committed, pushed, deleted or modified.**

**Verdict: READY WITH EXPLICIT BLOCKERS.**

The engineering is sound and the evidence is real, but the repository is **not
currently safe to publish**: there is no `.gitignore`, no `LICENSE`, no `README`,
228 MB of generated run artifacts including a **237 MB copy of the proprietary Kilo
binary**, and absolute developer paths inside checked-in evidence JSON. Each of
those is a mechanical fix, not a research problem — which is why the verdict is
"with blockers" rather than "not ready".

---

## 1. Git inventory

| item | value |
| --- | --- |
| branch | `p1-time-travel` |
| HEAD | `9e40620b8516322dd9589e30a131fbee6a0db50a` — `fix(kavach): stabilize PSK and IPC contracts` |
| commits | 3 (`56cdc5c` P0 baseline, `f9612a9` P1 checkpoints/replay, `9e40620` PSK/IPC) |
| staged | **0** |
| modified tracked | 10 |
| untracked | 54 entries |
| last verified test state | `npm test` 192/192, broker 39/39, evidence 100/100, managed 1/1, boundary HOLDS, `prove:managed` HOLDS, `audit:ipc` 14, generic 14/14, claude 15/15, H0 18/18, H1 self-test 15/15, H2 16/16 |

### Modified tracked files (all Phase F–I.1 work, owned by this line of work)

| file | size | category |
| --- | --- | --- |
| `src/cli.js` | 23 069 B | A — product (managed launch, usage gate) |
| `src/core/kavach-core.js` | 25 677 B | A — product (capability, descendant admission) |
| `src/core/flight-recorder.js` | 9 961 B | A — product (ts fix, open guard) |
| `src/core/checkpoint-engine.js` | 18 743 B | A — product |
| `src/ipc/ipc-server.js` | 19 523 B | A — product (v2 channel, resolver hook) |
| `src/plugins/kilo/kilo-plugin.js` | 12 065 B | A — product (Kilo adapter plugin) |
| `package.json` | 2 044 B | A — product metadata |
| `test/index.test.js` | 20 172 B | B — tests |
| `test/p1.test.js` | 55 811 B | B — tests |
| `test/stage-b.test.js` | 7 905 B | B — tests |

### Untracked, by category

**A. Product source (~428 KB)** `src/adapters/` (7), `src/core/evidence/` (2),
`src/core/{channel-policy,kavach-home,protected-read,read-broker}.js`,
`src/ipc/{managed-channel,peer-identity}.js`, `src/native/` (9 files incl. C
helper + `helper-integrity.js`, `kavach-launch.js`, `kavach-sandbox.js`,
`kavach-claude-hook.js`, `kavach-mcp-serve.js`), `src/runtime/` (11 files: contract,
capability, isolation, evidence, compat, supervisor, `CONTRACT-v1.md`,
`adapters/{base,reference,kilo,claude-code}.js`), `src/server.js`.

**B. Tests (~432 KB)** 18 test files at `test/*.test.js`, `test/evidence/` (10),
`test/fixtures/` (7, incl. `isolate-home.mjs`).

**C. Reproducible security proofs (~136 KB scripts + 69 proof files)** `scripts/`
(11: boundary proof, IPC audit, managed-session proof, capability/native-hook
probes, T3 smoke/anchor/sync, judge-evidence, integration), `proofs/` (phases
H0–H3, I, I-C excluding `run/`).

**D. Architecture and decision reports (~145 KB)**
`PHASE-H0-ARCHITECTURE-DECISION.md` (12 252 B), `PHASE-H1-…` (11 875 B),
`PHASE-H2-VAULT-…` (34 103 B), `PHASE-I-UNIVERSAL-RUNTIME-ARCHITECTURE.md`
(16 585 B), `PHASE-I-A1-TEST-ISOLATION.md` (14 440 B),
`PHASE-I-B-KILO-ADAPTER-INTEGRATION.md` (16 018 B),
`PHASE-I-C-CLAUDE-CODE-ADAPTER.md` (11 278 B),
`PHASE-I-C1-PRODUCTION-PATH-CLOSURE.md` (17 871 B),
`proofs/phase-h3/H3-DESKTOP-INTEGRATION-REPORT.md`, `H3A-PROCESS-ARCHITECTURE.md`,
`src/runtime/CONTRACT-v1.md`, `proofs/phase-h0/00-README.md`.

**E. Demo assets (~12 KB)** `ui/index.html` (4 219 B), `ui/receipts.js` (936 B).

**F. Temporary / generated — must not ship (≈ 289 MB)**
`proofs/phase-h0/run/` (227 MB), `proofs/phase-h1/run/` (76 KB),
`proofs/phase-h2/run/` (468 KB), `node_modules/` (59.5 MB, 2 633 files),
`package.json.bak` (642 B), `kavach-enforcement-fixture.txt` (53 B, a sentinel used
by the boundary proof), `proofs/phase-h2/run/source/project/too-big.bin` (300 KB
harness input).

**G. Machine-specific / private** none in the repository — production state
(`~/.kavach/{events.db,ipc-psk,kavach-core.sock,trust.json,run/,evidence/}`)
is outside the tree and was not accessed. **But** machine-specific absolute paths
appear *inside* checked-in evidence JSON (§2.3).

**H. Uncertain — needs an owner decision**
| path | why uncertain | recommendation |
| --- | --- | --- |
| `.kilo/plans/1794562264609-p2-safe-plugin-lifecycle-architecture.md` (24 550 B) | internal agent plan, not a public artifact | keep internal |
| `proofs/phase-h0/06-desktop/desktop-analysis.json` (1.98 MB) | machine survey of installed Desktop apps; may enumerate local software | review, publish a summary or redact |
| `package-lock.json` (20 239 B) | untracked; must be committed or ignored deliberately | commit (reproducibility) |
| `proofs/phase-h3/evidence/*` | captured Kilo payloads / process maps | review for vendor internals before publishing |
| `ui/` | demo ledger, contains public testnet tenant DID | publish with the tenant DID redacted (§2.4) |
| `test/kilo-integration.test.js` | **not wired into any npm script** | either wire it or mark it internal; a test nobody runs is a claim nobody can check |

## 2. Security and privacy audit

### 2.1 Credentials: none found
Scanned every candidate file (excluding `node_modules`, `run/`, binaries, DBs) for
`sk-…`, `ghp_…`, `AKIA…`, `xox[baprs]-`, PEM private keys, JWT-shaped strings and
`KEY=value` assignments.

* The only `T3N_API_KEY` occurrences are **usage comments** in
  `scripts/{sync-deepai-t3.mjs,t3-anchor-closure.js,t3-smoke.js}`.
* The only private-key strings are **synthetic fixtures** in `test/p1.test.js`
  (`-----BEGIN RSA PRIVATE KEY-----` written into a throwaway workspace to prove the
  secret scanner catches it).
* No PSK material in the tree: `grep` for PSK-shaped assignments outside test
  constants returns nothing. Tests use `'…-not-a-secret'` / `'synthetic-…'` values.
* No environment dumps, no captured provider responses, no API keys in docs or JSON.

### 2.2 Production resources: none in the tree
No `events.db`, no `ipc-psk`, no socket, no helper copies. The 66 helper copies in
`~/.kavach/run` remain in production and were **not inspected or touched**.
`proofs/phase-h2/run/data/events.db` (40 960 B) is a **synthetic** vault-proof
database created by the harness — it can ship with the proof or be regenerated;
it contains no operator data.

### 2.3 Blocker: absolute developer paths in checked-in evidence
| file | count of `/Users/…` or `$FIXTURE_ROOT occurrences |
| --- | --- |
| `proofs/phase-i-c/claude-managed-results.json` | 11 |
| `proofs/phase-h0/02-app-sandbox/run.json` | 9 |
| `proofs/phase-i/generic-runtime-results.json` | 4 |
| `proofs/phase-h1/03-protected-storage/run-self-test.json` | 3 |
| `proofs/phase-h2/02-adversarial/results.json` | 1 |
| `proofs/phase-h0/09-acceptance/checks.json` | 1 |

These reveal the developer's home directory name and temp-dir layout. They are
evidence, not secrets, but they must be redacted (`/Users/<user>`,
`$FIXTURE_ROOT before publication, and the redaction must be labelled in the
file so nobody later thinks the raw run ran in `/Users/<user>`.

### 2.4 Blocker: a proprietary binary inside the evidence tree
`proofs/phase-h0/run/H0Proof.app/Contents/Helpers/kilo-copy` — **237 191 264 B**, a
byte copy of the Kilo CLI (`Developer ID: Anaconda, Inc (Z5788K4JT7)`). Publishing
it would redistribute a third-party binary under KAVACH's name. It is a *build
artifact* of `proofs/phase-h0/native/build.sh`, not source: exclude `run/`
entirely; the harness rebuilds it.

### 2.5 Public testnet identifiers
`ui/receipts.js` and `scripts/judge-evidence.js` carry a T3 tenant DID
(`did:t3n:d2ae…cb0`), anchor keys, packet digests and an event count. These are
**public testnet receipts**, not credentials, and they are the strongest claim in
the repository — but the tenant DID should be redacted or explicitly declared
public before release.

### 2.6 Not inspected, by instruction
Production `~/.kavach` contents, Keychain, the 66 production helper copies, T3
network, and any live provider. No live calls were made during this audit.

## 3. Evidence-to-claim mapping

Levels: **P** = proven with a reproducible artifact, **S** = proven but scoped
(state the scope in public copy), **U** = unverified/unproven, **NO-GO** = measured
negative result (still a finding).

| # | proposed public claim | status | evidence | command |
| --- | --- | --- | --- | --- |
| 1 | Managed CLI execution: the Core, not the client, creates and binds the agent | P | `test/launch-authority.test.js` (6), `test/ipc-trust.test.js` (11), `src/core/kavach-core.js#launchAgent` | `npm test` |
| 2 | Kilo CLI reaches L1 | S | `proofs/phase-i/compatibility.json` row `kiloAgent` (L1, `evidenceSource`), conformance row, `prove:managed` HOLDS (session `kavach-…`, events 55, chain true, packet verified) | `npm run prove:managed` |
| 3 | Claude Code CLI reaches L1 | S | `proofs/phase-i-c/claude-managed-results.json` **15/15**, row `claudeAgent` L1 | `node proofs/phase-i-c/claude-managed-proof.mjs` |
| 4 | Reference runtime reaches L1 | P | `proofs/phase-i/generic-runtime-results.json` 14/14, row `reference` L1 | `node proofs/phase-i/generic-runtime-proof.mjs` |
| 5 | Protected reads are kernel-enforced (Seatbelt), not tool-level | P | `scripts/kavach-boundary-proof.js` → BOUNDARY HOLDS, 10/10; I-C checks 8–11 (native `Read`, `cat`, grandchild, `open -a` all denied inside the profile) | `node scripts/kavach-boundary-proof.js` |
| 6 | IPC v2: kernel-derived identity, per-connection HMAC, strictly increasing seq | S | `npm run audit:ipc` **14 checks: 12 HOLDS, 1 ok, 1 FINDING** | `npm run audit:ipc` |
| 6b | *(the scope)* the **legacy PSK channel has no replay protection** — documented FINDING, agent role only | S | same audit, `legacyReplayProtectionAbsent = true`, `legacyCannotBindSessionsOrReadProtected = true` | — |
| 7 | Flight Recorder integrity (hash chain, head, per-value 64-bit timestamps) | P | `test/evidence/flight-recorder-timestamps.test.js` (10), chain re-verified in a separate process by the I-A and I-C proofs | `npm run test:evidence` |
| 8 | EvidencePipeline verification (anchor + verify + on-disk digest) | P | `scripts/kavach-boundary-proof.js` line `localAnchor=true pipelineVerified=true onDiskDigest=true`; `test/evidence/evidence-pipeline.test.js` | boundary proof |
| 9 | T3 integration with real anchored receipts | P (2 receipts) | `ui/receipts.js`: `KAVACH OS_1-223628_76ff6c8d4dd2` (223 628 events, `readBackVerified: true`) and `kavach-os_1-25_2026-11-13T13-08-57-000Z_4e237acaa43e` (25 events, `readBackVerified: true`) | receipts are historical; a fresh run needs `T3N_API_KEY` (absent) |
| 9b | *(the scope)* **managed-session evidence was NOT anchored to T3** | U | every managed proof prints `t3=skipped: T3N_API_KEY absent`; no receipt exists for Kilo/Claude managed sessions | blocked |
| 10 | Kilo Desktop integration | **NO-GO** | `H3-DESKTOP-INTEGRATION-REPORT.md`: nested `sandbox_init()` → `EPERM`; only `--no-sandbox` yields a healthy app; no vendor attach mode; row `kiloDesktop` = `L0-none` | `proofs/phase-h3/harness/desktop-managed-proof.mjs` |
| 11 | Imported vault ("protected storage for agent secrets") | **NO-GO** | `PHASE-H2-VAULT-ARCHITECTURE-DECISION.md`; `proofs/phase-h2/02-adversarial/results.json` **16/16**; `03-kilo-compatibility.json` → `vaultCanHostWorkflow: false`; SEP `-34018`, 0 signing identities | `./proofs/phase-h2/harness/run-proof.sh` |
| 12 | App Sandbox + XPC migration | **NO-GO** (keep Seatbelt) | `PHASE-H0-ARCHITECTURE-DECISION.md`; `proofs/phase-h0/09-acceptance/checks.json` 18/18 with the H0.5 gate **failed** (sandboxed process launched `/usr/bin/open`) | `./proofs/phase-h0/run.sh` |
| 13 | Separate-identity protected storage | **NO-GO** (mechanism only) | `PHASE-H1-…`; `run-self-test.json` 15/15 with `isolationDemonstrated: false`; `run-privileged.json` empty — no non-interactive root | `./proofs/phase-h1/harness/run-proof.sh --self-test` |
| 14 | Tests cannot touch production state | P | `PHASE-I-C1-PRODUCTION-PATH-CLOSURE.md`; `test/production-path-isolation.test.js` 8/8; 0 entries under a stand-in home after every suite | `npm test` |
| 15 | Claude Desktop | **unclassified** | `compatibility.json` row `claudeDesktop` → `NOT_CLASSIFIED`, no measurement | — |

**Reading rule for public copy.** Claims 9 and 9b must never be merged: "T3-anchored
evidence exists" is true for the observer-stream receipts; "every managed session is
T3-anchored" is **false**. Claims 6 and 6b likewise travel together. Claims 2, 3 are
L1 *with demonstrated mediation on this macOS version*, not "sandboxed on every
platform".

## 4. Test evidence

Latest verified results (measured on macOS 27.0.1 / 26A434, Node v24.21.0, Kilo
7.8.27, Claude Code 2.1.330). **Not re-run for this audit** — the audit read the
stored artifacts and the last recorded runs.

| command | result | prerequisites |
| --- | --- | --- |
| `npm test` | **192/192** | Node ≥ 22; no network; no external installs |
| `npm run test:broker` | 39/39 | none |
| `npm run test:evidence` | 100/100 | none (T3 tests use a mock bridge) |
| `npm run test:managed` | 1/1 | installed Kilo CLI |
| `npm run audit:ipc` | 14 checks | none |
| `node scripts/kavach-boundary-proof.js` | HOLDS (10/10) | macOS with `sandbox-exec` |
| `npm run prove:managed` | HOLDS | installed Kilo at `/Applications/Kilo.app/…` |
| `node proofs/phase-i/generic-runtime-proof.mjs` | 14/14 | Node only |
| `node proofs/phase-i-c/claude-managed-proof.mjs` | 15/15 | `claude` on `PATH`; starts a **local mock provider** |
| `./proofs/phase-h0/run.sh` | 18/18 | macOS, clang, rebuilds `run/` |
| `./proofs/phase-h1/harness/run-proof.sh --self-test` | 15/15, `isolationDemonstrated: false` | macOS |
| `./proofs/phase-h2/harness/run-proof.sh` | 16/16 | macOS |
| `proofs/phase-h3/harness/desktop-managed-proof.mjs` | NO-GO | installed Kilo Desktop |
| `kavach sync-workspace …` / T3 proofs | **blocked** | `T3N_API_KEY` (absent) |

**Mandatory reproducibility recipe for every public instruction:**

```bash
export HOME="$(mktemp -d)"      # every default resolves here; nothing touches ~/.kavach
npm test                        # preload gives each test file its own KAVACH root
```

No instruction may tell a reader to run a suite with their real `HOME`, to set
`T3N_API_KEY` for a test, or to use a real model API key — the Claude proof uses
`ANTHROPIC_API_KEY='synthetic-proof-key-not-a-credential'` and a local mock on
`127.0.0.1`.

## 5. Public submission structure

Recommended top-level documents (none exist today; **README is a blocker**):

| document | contents | source material |
| --- | --- | --- |
| `README.md` | what KAVACH is (one paragraph), the three guarantees, quick start, compatibility table, links | new |
| `docs/ARCHITECTURE.md` | Core / agent / capability / evidence pipeline, the trust model diagram | `PHASE-I-UNIVERSAL-RUNTIME-ARCHITECTURE.md` §1–4, `src/runtime/CONTRACT-v1.md` |
| `docs/THREAT-MODEL.md` | assets, adversaries, what is and is not in scope | `PHASE-I-…` threat section, `PHASE-H1/02-launchd`, residual list from `PHASE-I-C.1` §8 |
| `docs/SECURITY-GUARANTEES.md` | the claim table of §3 verbatim, with its scopes | §3 of this report |
| `docs/QUICKSTART.md` | provision PSK → start Core → `kavach launch kilo`/`claude` with isolated HOME | `src/cli.js` usage text, `PHASE-I-B/C` |
| `docs/COMPATIBILITY.md` | L0/L1/L2 definitions, measured rows, Desktop NO-GO, vault NO-GO | `proofs/phase-i/compatibility.json` |
| `docs/DEMOS.md` | boundary proof, managed session, generic runtime, Claude adapter | `scripts/`, `proofs/phase-i*` |
| `docs/LIMITATIONS.md` | every residual from `PHASE-I-C.1` §8, `PHASE-I-B` §10, H0/H1/H2/H3 decisions | the phase docs |
| `docs/EXTENDING.md` | the adapter contract: what an adapter may declare and may never decide | `src/runtime/adapters/base.js`, `CONTRACT-v1.md` |

**Publish (linked from README):** `PHASE-I-UNIVERSAL-RUNTIME-ARCHITECTURE.md`,
`PHASE-I-C-CLAUDE-CODE-ADAPTER.md`, `PHASE-I-C1-PRODUCTION-PATH-CLOSURE.md`,
`PHASE-I-A1-TEST-ISOLATION.md`, `proofs/phase-h3/H3-DESKTOP-INTEGRATION-REPORT.md`,
`proofs/phase-i/compatibility.json`, the 15/14/18/16-check result files (redacted).

**Keep internal (or publish as a one-page decision summary):**
`PHASE-H1-…` and `PHASE-H2-VAULT-…` in full (they describe an unshipped vault and a
privileged harness that cannot run without root), `PHASE-H0-…` §07–08 (signing /
Endpoint Security detail), `.kilo/plans/`, `proofs/phase-h0/06-desktop/desktop-analysis.json`,
`proofs/phase-h3/evidence/` raw captures.

**Do not publish at all:** `proofs/*/run/` (regenerable), `node_modules/`,
`kilo-copy`, `package.json.bak`, `kavach-enforcement-fixture.txt`, any production
artifact.

## 6. Release-candidate plan

### 6.1 Add before creating the RC (blockers)

1. **`.gitignore`** — at minimum:
   ```
   node_modules/
   .kilo/node_modules/
   proofs/*/run/
   proofs/*/*/run/
   *.bak
   .DS_Store
   ```
   Without it, the next `git add -A` would commit 289 MB, a 237 MB third-party
   binary and a copy of the agent harness's own dependencies.
2. **`LICENSE`** — the repository declares `"license": "ISC"` in `package.json` but
   ships no license file; `author` is empty. A public release needs both, and the
   licence must be compatible with the T3 SDK and Kilo plugin usage (both are
   dependencies, not vendored source).
3. **`README.md`** (§5).
4. **Redact absolute paths** in the six evidence JSON files (§2.3) and state the
   redaction in each file.
5. **Decide the `ui/receipts.js` tenant DID** — publish as-is with a note, or
   redact.

### 6.2 Exact include set

* `src/` — all 45 files. **Exception:** `src/plugins/kilo/kilo-plugin.js` imports
  `../../../.kilo/node_modules/@kilocode/plugin/dist/tool.js`, which is gitignored;
  publish it **with an explicit note and a package dependency**, or keep the plugin
  out of the RC until it imports from `node_modules`. It is not exercised by any
  npm script (`test/kilo-integration.test.js` is unwired), so nothing in the
  published test suite depends on it.
* `test/` — all 39 files (preload + fixtures are required by `npm test`).
* `scripts/` — all 11 files.
* `proofs/` — the 69 non-`run/` files, minus `phase-h0/06-desktop/desktop-analysis.json`
  (redact or drop) and `phase-h3/evidence/` raw captures (review first).
* Root docs: the 8 phase documents (H1, H2 optionally as summaries).
* `package.json`, `package-lock.json`, new `README.md`, new `LICENSE`,
  new `.gitignore`, new `docs/`.

Estimated published size: **≈ 2.5 MB** (vs 289 MB if `run/` and `node_modules/`
slip in).

### 6.3 Branch / worktree

`release/v1.0.0-rc1`, created **from `p1-time-travel` at `9e40620` plus the current
working tree**, in a separate worktree so the audit-era tree stays untouched:

```bash
git worktree add ../kavach-rc release/v1.0.0-rc1      # then curate in that worktree
```

Do not squash the three existing commits; the phase history is the evidence trail.

### 6.4 Acceptance gates for the RC (all must pass in the RC worktree)

| gate | command | pass condition |
| --- | --- | --- |
| G1 hermetic unit/integration | `HOME=$(mktemp -d) npm test` | 192/192, 0 entries under `$HOME/.kavach` |
| G2 broker/evidence | `HOME=$(mktemp -d) npm run test:broker` and `test:evidence` | 39/39, 100/100 |
| G3 boundary | `node scripts/kavach-boundary-proof.js` | BOUNDARY HOLDS |
| G4 managed Kilo | `npm run prove:managed` | HOLDS, chain true |
| G5 runtime contract | `node proofs/phase-i/generic-runtime-proof.mjs`, `node proofs/phase-i-c/claude-managed-proof.mjs` | 14/14, 15/15 |
| G6 IPC audit | `npm run audit:ipc` | 14 checks, exactly one FINDING (legacy replay) — no new ones |
| G7 clean-clone run | fresh `git clone` of the RC into a temp dir, then G1 | identical result, proving no ignored file was load-bearing |
| G8 size/secret gate | `git ls-files \| xargs du -ch \| tail -1`; secret scan | < 5 MB, zero credential-shaped hits, zero `/Users/` hits in published files |
| G9 claims audit | re-read §3 | every public claim has a file+command; nothing upgraded |

G7 is the gate that would have caught the `kilo-plugin.js` dependency and the
missing preload.

### 6.5 Rollback

The audit-era tree is untouched and the RC lives on its own branch and worktree, so
rollback is `git worktree remove ../kavach-rc` and deleting the local branch — no
effect on `p1-time-travel`, no effect on the working tree, nothing to restore.
Because nothing is staged, there is no index state to unwind. Tag `v1.0.0-rc1` only
after G1–G9 pass in the RC worktree.

## 7. What this audit did not do

* Did not run any suite (results quoted are the last recorded runs, per instruction).
* Did not stage, commit, push, publish, delete, move or rename anything.
* Did not create `.gitignore`, `README.md`, `LICENSE`, a branch or a worktree.
* Did not open, list or stat production `~/.kavach`, and made no Keychain or T3 call.
* Did not "fix" the machine paths, the `kilo-copy` binary or the dangling
  `kilo-integration.test.js` — those are recommendations, not edits.

## 8. Verdict

**READY WITH EXPLICIT BLOCKERS.**

Engineering: sound. Evidence: real, reproducible, and honestly scoped — including
three measured NO-GOs (H0, H1, H2, H3) that are assets rather than embarrassments.

Blockers, in order: `.gitignore` → `LICENSE` → `README` → path redaction →
`kilo-copy`/`run/` exclusion → plugin import decision. All six are mechanical; none
requires another experiment. Until they are done, a `git add -A` in this repository
publishes 289 MB of generated state including a third-party binary, and a reader
would find a security platform with no stated licence, no entry point, and evidence
files naming the author's home directory.

# KAVACH OS — Release Candidate 1 (v1.0.0-rc1)

Assembly of a publishable snapshot from the audit-era working tree. Nothing was
committed, staged, pushed, published or deleted in the original tree; every
change lives in a separate Git worktree on its own branch.

**Verdict: READY WITH EXPLICIT BLOCKERS.** The snapshot installs from a clean
copy, builds its own native helpers, and every reproducible suite and proof
passes there. Two decisions are not mine to make (licence, tenant disclosure),
and one piece of evidence is still not anchored for a reason outside the code
(no operator API key). Those are listed at the end, not buried.

---

## 1. What was built

| | |
| --- | --- |
| Baseline | `9e40620b8516322dd9589e30a131fbee6a0db50a` on `p1-time-travel` |
| Candidate branch | `release/v1.0.0-rc1`, created **in a separate worktree** (`git worktree add ../kavach-rc1 -b release/v1.0.0-rc1`) |
| Worktree | `../kavach-rc1` — a sibling of the audit tree, not inside it |
| Contents | 180 files, 1.35 MB source / 1.40 MB as a committed tree |
| Excluded | `node_modules/`, `.kilo/node_modules/`, `proofs/**/run/`, compiled helpers, generated entitlement plists, local Kilo plans |
| Original tree | untouched: `p1-time-travel` at `9e40620`, 0 staged, 65 status entries, identical to before this work began |

Transfer was **by manifest**, not by copying the directory: the ten tracked files
with uncommitted diffs were applied as a patch, then an allowlist of untracked
files was copied. That is why the candidate has 180 files and the audit tree has
a 289 MB `git add -A` footprint.

## 2. Deltas introduced during assembly

Everything else in the candidate is byte-identical to the audit tree. These are
the only files this mission changed, and each one exists because a clean copy
failed without it.

| File | Change | Why |
| --- | --- | --- |
| `src/plugins/kilo/kilo-plugin.js` | import `@kilocode/plugin/tool` instead of `../../../.kilo/node_modules/.../dist/tool.js`; pass `psk` in legacy mode | the import pointed into a vendored `node_modules` that a clone does not have; and the legacy broker could not even be constructed without a PSK (`ReadBroker requires a PSK`), which is a crash where the Core means to send a denial |
| `test/kilo-integration.test.js` | the "ALLOW returns the sentinel" case now asserts that a legacy channel **cannot** read protected content | Phase G1 closed protected reads on the PSK channel on purpose; the old expectation described behaviour that no longer exists. The managed ALLOW path is proven by `test:managed` and `prove:managed` |
| `package.json` | `@kilocode/plugin@7.8.17` as devDependency + optional peer `>=7.8.17`; `test:kilo`; `build:native`; `pretest` builds the helpers; `kilo-integration.test.js` appended to `test` | the Kilo test was wired into **no** npm script, which is how it stayed broken |
| `scripts/build-native.sh` (new) | builds `kavach-peercred` and `kavach-openat` from `src/native/*.c` | two Mach-O binaries were sitting in the source tree with no build step; a snapshot must not ship compiled output |
| `.gitignore` (new) | dependencies, nested `node_modules`, `.kilo/node_modules`, `proofs/**/run/`, compiled helpers, generated entitlements, sqlite, logs, `.DS_Store` | there was no `.gitignore` at all; `git add -A` would have taken 289 MB, including a 237 MB vendor binary |
| `scripts/sanitize-evidence.mjs` (new) | path sanitiser for JSON and prose, with an identity-leaf invariant | publication hygiene for evidence (§6) |
| `scripts/release-manifest.mjs` (new) | per-file manifest with category, size, SHA-256, reason; `--check` mode | §10 G9 |
| `proofs/phase-h1/harness/run-proof.sh` | create `run/` before using it | it did `cd "$HERE/../run"`, which fails in a clone because `run/` is generated; the harness then wrote `/H1Escape.app` at the filesystem root |
| `test/evidence/t3-e2e-integration.test.js` | `KAVACH_T3_LAB_DIR` instead of a hardcoded checkout; suite skips with a stated reason when absent | an absolute path to one machine's `~/Projects` is not a test |
| `scripts/kilo-{capability,native-hook}-probe.js` | project root from `import.meta.dirname` | same hardcoded-path problem in two probes |
| `ui/index.html`, `ui/receipts.js` | tenant DID shortened; observer-stream vs managed-session distinction stated | §8 |
| `README.md` (new) | claims table, NO-GO list, reproduce commands, evidence split, licence status | there was no entry point, and a reviewer cannot be asked to infer scope from 9 phase reports |
| `KAVACH-RC1-REPORT.md`, `release-manifest.json`, `release-clean-clone-report.json` (new) | this report and the machine-readable gates | §10 |

## 3. The Kilo dependency contract (§D)

The investigation, because the fix depends on it being right:

- `kilo-plugin.js` imported `{ tool }` from `.kilo/node_modules/@kilocode/plugin/dist/tool.js` — a **vendored copy inside Kilo's own project directory**, which is exactly what a clone does not have.
- That package is **published on npm**: `@kilocode/plugin`, MIT, `7.8.17` present, `latest` 7.8.32. The vendored copy is `7.8.17` and its `exports` map already declares `./tool`.
- The contract is trivial and stable: `export function tool(input) { return input }` plus `tool.schema = zod`. The plugin uses `tool.schema.string().describe(…)` and passes `{ description, args, execute }` through. Nothing about the plugin's behaviour depends on Kilo internals beyond that identity function.
- Verified in the clean copy: `import { tool } from '@kilocode/plugin/tool'` resolves, `tool` is a function, `tool.schema.string` works, the pass-through contract holds, and `kilo-plugin.js` itself imports cleanly.
- 7.8.32 also exports `./tool` but adds `effect`, `@kilocode/sdk` and `@ai-sdk/provider` as dependencies. Pinning **7.8.17** keeps the installed dependency surface identical to what was measured against Kilo 7.8.27.

Decision: **declare it, do not vendor it.** `devDependencies: { "@kilocode/plugin": "7.8.17" }`, plus `peerDependencies: { "@kilocode/plugin": ">=7.8.17" }` marked optional — at runtime Kilo is the plugin host and provides the module; in this repository it is a dev dependency so the test can run.

Install cost is real and worth stating: `npm install` pulls 46 packages (~62 MB of `node_modules` for the Kilo dependency tree alone). That is why it is a devDependency and gitignored, and why the published snapshot is 1.33 MB while a working checkout is larger.

`test/kilo-integration.test.js` is now part of `npm test`: 7/7 in the clean copy, with `@kilocode/plugin` resolved from the public registry and `.kilo/node_modules` absent. The Kilo integration was not weakened or removed; the one rewritten expectation asserts the *stronger* post-Phase-G1 contract (a PSK channel gets no content) and the ALLOW path is covered end to end by `npm run test:managed` and `npm run prove:managed`.

## 4. Generated binaries and run artifacts (§B, §C)

- `proofs/phase-h0/run/H0Proof.app/Contents/Helpers/kilo-copy` (237 MB, Developer ID `Anaconda, Inc (Z5788K4JT7)`) — never copied. It is a build artifact of `proofs/phase-h0/native/build.sh`, which copies the installed Kilo binary at run time. Kilo is rediscovered from the installed runtime; no vendor binary is substituted for it anywhere.
- All `proofs/**/run/` content excluded. Harnesses, native source, measurement JSON, architecture reports and fixtures are included, so H0/H1/H2/H3 can regenerate their own output.
- `src/native/kavach-peercred`, `src/native/kavach-openat` — removed from the snapshot, rebuilt by `npm run build:native` in the clean copy, and gitignored so they cannot creep back in.
- `proofs/phase-h0/native/*.entitlements` were generated by `build.sh` with absolute run paths; gitignored and removed.

`.gitignore` is scoped by directory, never by filename: `proofs/**/run/` is excluded while `proofs/**/*.md`, `*.json`, `*.mjs` and `*.sh` stay. `git add -A` in the clean copy staged exactly the manifest (plus the manifest itself), nothing more.

## 5. Reproducibility findings (§B, §D, §H)

Three of them were genuine defects that only a clean copy exposes:

1. **H1 harness could not create its own workspace.** `RUN="$(cd "$HERE/../run" && pwd)"` requires `run/` to exist. In a clone it does not, so `cd` failed and the harness tried to build `/H1Escape.app` at the filesystem root. Fixed; now 15/15 in a clean copy.
2. **T3 end-to-end suite hardcoded `~/Projects/terminal3-adk-lab`.** Now `KAVACH_T3_LAB_DIR`, and when the checkout is absent the suite is **skipped with a stated reason** (12 tests) instead of failing or, worse, passing off a missing prerequisite.
3. **Kilo integration test was dead.** It was not in any npm script, and when wired up it failed 3/7 because the plugin never supplied the PSK the legacy broker requires. Both fixed; see §3.

## 6. Evidence sanitisation (§E)

Two modes, one script, one report (`proofs/SANITIZATION-REPORT.json`):

- **JSON (6 files, 39 substitutions)**: `$REPO_ROOT`, `$HOME`, `$FIXTURE_ROOT`. Files: `proofs/phase-i-c/claude-managed-results.json` (12), `proofs/phase-h0/02-app-sandbox/run.json` (10), `proofs/phase-h2/02-adversarial/results.json` (8), `proofs/phase-i/generic-runtime-results.json` (4), `proofs/phase-h1/03-protected-storage/run-self-test.json` (4), `proofs/phase-h0/09-acceptance/checks.json` (1).
- **Text (5 files, 24 substitutions)**: `PHASE-H1-ARCHITECTURE-DECISION.md`, `proofs/phase-h0/01-baseline/evidence.md`, `proofs/phase-h0/07-signing/codesign.txt` (19 — it is captured `codesign` output), `proofs/phase-h1/02-launchd/feasibility.md`, `KAVACH-SUBMISSION-READINESS-REPORT.md`.

The invariant that makes this evidence rather than editing: every leaf whose **name** says it identifies something (`hash|sha|digest|anchorKey|receipt|eventCount|timestamp|tenantDid|verified`) must come out byte-identical. The sanitiser records the count of such leaves per file and fails if one changes; it also re-parses the output and fails if any `/Users/`, `/var/folders/` or `/private/tmp/` path survives. Preserved on purpose: `/Users/_kavachcore`, a *proposed* service account name, not a developer path.

Originals in the audit tree were not modified. Semantic comparison: for every JSON file the sanitiser applies the same substitution to the source and compares leaf by leaf; zero differences.

Note for anyone re-running a proof: `prove:claude` and the H2 harness rewrite their own results file with run-specific paths. Re-running them regenerates absolute paths; re-run `node scripts/sanitize-evidence.mjs <file>` and `node scripts/release-manifest.mjs` afterwards.

## 7. Licensing and identity (§F)

- `package.json` declares `"license": "ISC"`; there is **no `LICENSE` file**, and `author` is empty. Nothing was invented: no copyright holder, no author name, no year.
- The `README` states exactly this: the declaration is the only statement of intent and is not a grant until the file exists.
- The ISC text is short and known, but publishing it asserts a copyright holder and a year that only the owner can choose. **Blocker B1** below.

## 8. T3 tenant disclosure (§G)

- `ui/receipts.js` previously carried the full tenant DID `did:t3n:d2ae1b12…d5cb0`. It is now shortened with an inline note; `anchorKey`, `packetDigest`, `eventCount`, `timestamp` and `readBackVerified` are byte-identical to the read-back that produced them. The full DID is withheld by default, and the private verification copy remains the audit tree's original file.
- Both receipts render: `KAVACH OS_1-223628_76ff6c8d4dd2` (223,628 events, verified) and `kavach-os_1-25_2026-11-13T13-08-57-000Z_4e237acaa43e` (25 events, verified).
- The page now says what it is **not**: these anchor **observer streams**, not per-session policy decisions. Managed-session evidence is verified locally and chain-checked but not T3-anchored in this release. `README` §Evidence states the same split, so the claim table cannot be read as "every managed session is anchored".
- **Blocker B2**: whether to publish the full tenant DID is an owner decision. Current default is the safe one.

## 9. Clean-copy acceptance (§H)

Built from the manifest into `/tmp/kavach-rc-verify`: `git init`, `git add -A` (180 files, 1.40 MB — no ignored file was needed), `npm install`, `npm run build:native`, then the matrix. Fresh temporary `HOME` per run; production `~/.kavach` never opened.

| Suite / proof | Result |
| --- | --- |
| `npm test` | **199/199**, 22 suites, 0 failed, 0 skipped |
| `npm run test:broker` | **39/39** |
| `npm run test:evidence` | **88/88** with the T3 lab absent (its 12-test suite explicitly skipped); **100/100** with `KAVACH_T3_LAB_DIR` set |
| `npm run test:managed` | **1/1** — one cold-start failure on the first invocation in the fresh copy, then three consecutive passes (recorded, not hidden) |
| `npm run audit:ipc` | **14 checks**: 12 HOLDS, 1 ok, 1 FINDING (legacy channel replay; reaches no bytes, no evidence, no session) |
| `node scripts/kavach-boundary-proof.js` | **BOUNDARY HOLDS** (10/10) |
| `node proofs/phase-i/generic-runtime-proof.mjs` | **14/14** |
| `npm run prove:managed` | **MANAGED SESSION HOLDS** (55 events, chain valid, packet verified, pivot contained) |
| `npm run prove:claude` | **15/15** (Claude Code 2.1.330) |
| `./proofs/phase-h2/harness/run-proof.sh` | **16/16** |
| `./proofs/phase-h1/harness/run-proof.sh --self-test` | **15/15**, `isolationDemonstrated: false` |
| `node scripts/release-manifest.mjs --check` | **matches**: 180 files, 1.35 MB, 0 unclassified |
| install → test, no manual step (second pristine copy) | `npm install` then `npm test` → **199/199**, helpers built by `pretest` |

Not run in the clean copy, with reasons in `release-clean-clone-report.json`: H0 (builds and ad-hoc signs a bundle, copies a 237 MB vendor binary, decision already NO-GO), H3 (needs the installed Kilo Desktop app; verdict NO-GO), H1 privileged run (needs root), live T3 anchor (needs `T3N_API_KEY`). Missing prerequisite is reported as skipped or not-run everywhere; nothing is marked passed without running.

## 10. Release gates (§I)

| Gate | Status | Evidence |
| --- | --- | --- |
| G1 no `node_modules` | PASS | manifest has 0 such paths; `git add -A` staged 180 files |
| G2 no generated run dirs / vendor binaries | PASS | 0 `proofs/**/run/` paths, 0 `kilo-copy`, 0 compiled helpers |
| G3 size target | PASS | 1.35 MB manifest, 1.40 MB committed tree (target ~2.5 MB) |
| G4 every JSON parses | PASS | 0 invalid of all `.json` in the manifest |
| G5 no credentials / private paths / tenant IDs | PASS with stated exceptions | 0 `/Users/<name>`, 0 full tenant DID, 0 real key material; remaining `-----BEGIN … PRIVATE KEY-----` strings are 4 synthetic fixtures in `test/p1.test.js` and one report line describing them; `/Users/_kavachcore` is a proposed account name |
| G6 reproducible in a clean environment | PASS | §9 matrix |
| G7 Kilo integration without the original `.kilo/node_modules` | PASS | 7/7 from the public package; `.kilo/` absent from the copy |
| G8 docs distinguish proven from NO-GO | PASS | `README` claims table + explicit NO-GO list + evidence split; phase reports unchanged |
| G9 manifest matches contents | PASS | `--check` in the RC tree |

## 11. State, and what was deliberately not done

- Original tree: `p1-time-travel` at `9e40620`, **0 staged**, 65 status entries, no branch created there, nothing reset, cleaned, deleted or checked out. Its files are byte-identical to before this mission; the only new thing on disk is Git's own worktree metadata plus the `release/v1.0.0-rc1` ref.
- Candidate worktree: branch `release/v1.0.0-rc1` at `9e40620`, **69 status entries (10 modified, 59 untracked), 0 staged, nothing committed**.
- Not done, on purpose: no commit, no stage, no push, no GitHub/DoraHacks publication, no branch in the original tree, no deletion of the incident sidecars or the helper copies, no live T3 call.

## 12. Blockers and next steps

**B1 — Licence (owner decision).** Confirm ISC is intended for the code *and* the name, and who the copyright holder is; then add `LICENSE` with that holder and year and set `author`. Until then the snapshot declares a licence it does not ship.

**B2 — Tenant DID (owner decision).** Publish the shortened DID (current default) or the full one. Both receipts keep verifying either way.

**B3 — Managed-session T3 anchoring (external).** Every managed proof prints `t3=skipped` because `T3N_API_KEY` is absent. Supply the key and run `node src/cli.js sync-workspace --source deepai_observer_v1` to close the only claim in the table that is scoped rather than proven. Until then the README says so.

**B4 — `test:managed` cold-start flake (known, low).** One failure in the first invocation after a fresh install, three passes afterwards; the test spawns real Kilo and waits on its readiness. Worth a bounded retry inside the test, but that is a change to product behaviour and was left out of an assembly mission.

**Optional, not blocking:** the D6 correction in `proofs/phase-h2/01-key-custody/key-custody.md` still needs authorisation; H0/H1/H2/H3 remain NO-GO by decision, not by omission.

Once B1 and B2 are answered, this candidate can be committed, tagged and published as-is.

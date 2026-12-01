# Phase SR-2 Stage 2E — runtime containment and LaunchServices escape closure

Date: 2026-11-27  
Branch: `security/sr-2-remediation`  
Baseline: `70b7723` (Stage 2D/2C.1 green)

## Question

Does the managed Claude execution boundary prevent a process that the agent
causes the OS to launch from reading the protected roots? Four outcomes matter:

1. the invocation is blocked;
2. process launch is blocked;
3. the process launches but protected access is denied;
4. the process launches and protected access is allowed.

Only outcome 3, or an independently audited OS restriction with the same effect,
proves access containment. A deny-list that names binaries does not.

## Result

**The shipped boundary does not meet that bar.** The managed process (A1) is
contained; an independently launched process (A2) is not. The same-UID process
(A3) is not isolated from KAVACH state at all.

### F1 — LaunchServices / NSWorkspace pivot

Harness: `proofs/phase-sr2e/f1-pivot-proof.mjs`  
Artifact: `proofs/phase-sr2e/f1-pivot-results.json`

| Profile | Case | Result |
|---|---|---|
| none | baseline native pivot | READ; app `ppid=1`, `uid=501` |
| shipped | `/usr/bin/open`, case variant, copied launcher | denied (`execvp` refused for the first two; copied launcher did not read) |
| shipped | native `NSWorkspace openURL` | **READ**; app `ppid=1`, `uid=501`, executable under `Pivot.app` |
| + four named LaunchServices denies | native caller | **READ** — `2/3` cases held |
| + blanket `(deny mach-lookup)` | native caller | launch blocked (`openURL` false, exit 3); `open -a` also refused; no app process |

`ppid=1` is the point: launchd, not the managed Claude process, owns the reader.
It runs outside the profile. The sentinel was copied before the proof removed
the disposable tree.

Named service denies are not closure. `com.apple.launchservices`,
`com.apple.launchservices.secure`, `com.apple.coreservices.launchservices.chat`
and `com.apple.xpc.launchd.domain.system` leave the native path open. A blanket
mach deny stops this pivot by preventing the launch, not by containing a reader.
It is not shipped: it removes every mach service and has no allowlist validated
against a real Claude or Kilo workload. It would trade a documented limitation
for an unmeasured breakage.

### A2/A3 — same-UID state

Harness: `proofs/phase-sr2e/a2-a3-same-uid-proof.mjs`  
Artifact: `proofs/phase-sr2e/a2-a3-same-uid-results.json` (9/9 checks)

| Resource | A1 inside profile | A2/A3 outside profile, same uid |
|---|---|---|
| protected root read | denied | reads the bytes |
| stage session write | denied | `chmod u+w` then rewrites staged settings |
| v2 evidence row | append only through Core | rewrites payload, record hash, head and registry; `verifyChain` returns valid |
| policy file | Core install path | replaces the file |
| helper trust pin | Core-owned | replaces the pin |
| active-stage marker | Core-owned | removes it |

The evidence rewrite is the important one: the v2 hash chain detects accidental
or partial corruption, not an attacker who can write the database and the
head/registry rows. It is an unkeyed hash. There is no external anchor in this
release. `0700`/`0600`/`0500` are ownership modes for one uid, not a principal
boundary.

### Mechanisms that would actually close it

| Mechanism | Meets independent-process containment? | Requirement |
|---|---|---|
| separate execution identity per agent | yes | admin account; unavailable |
| allowlisted blanket mach deny | yes, if the allowlist is complete | real Claude/Kilo workload enumeration and compatibility run; not done |
| App Sandbox per agent | partially; confines the app, not a helper it starts | vendor attach/reuse; blocked |
| more path denies / named mach denies | no | measured bypass |
| same-UID `0700`/`0600` | no | owner can chmod/read/write |

No user, login item, TCC entry, system setting, privileged operation or sandbox
weakening was used. `--no-sandbox` remains absent.

## Stage 2E-D — v2-aware Claude proof

Harness: `proofs/phase-sr2e/claude-v2-proof.mjs`  
Artifact: `proofs/phase-sr2e/claude-v2-results.json`  
Result: **39/39 PASS**

This is a new harness and new artifact path. Historical
`proofs/phase-i-c/*results*` were not rewritten or rerun.

Measured: managed `kavach launch claude`; the real installed Claude CLI; staged
hook and MCP; signed IPC; Core-derived peer identity; nine-file closure hash and
mode checks; v2 evidence with canonical nested payload, Core ids/sequence/time,
policy provenance, ALLOW/DENY, Seatbelt write denial, normal and abnormal
cleanup; no-Core fail-closed launch. Every managed session chain verified;
`recordHash(record_json) == event_hash` for all seven rows; `client_event_id`
is null and the caller tool ids never become event ids.

## Boundary classification

`src/runtime/CONTRACT-v1.md` now states A1/A2/A3/F1 and the v2 evidence shape.
`src/runtime/isolation.js` reports `externalProcessContained: false` and
`sameUidIsolation: false`; the Claude and Kilo adapters report
`independent-process-isolation: false`. Kilo native tools remain
`UNMANAGED/UNVERIFIED`.

## Verdict

**NO-GO for a universal independent-process containment claim.** The managed
boundary is valid only for the process tree the Core launches. The F1 pivot is
reproduced and unresolved in the shipped profile; A3 can rewrite the unanchored
evidence and KAVACH state. Release remains NO-GO until a separate identity or a
validated allowlisted mach profile is implemented and measured with real agent
workloads.

## Reproduce

```sh
node proofs/phase-sr2e/f1-pivot-proof.mjs --json proofs/phase-sr2e/f1-pivot-results.json
node proofs/phase-sr2e/a2-a3-same-uid-proof.mjs --json proofs/phase-sr2e/a2-a3-same-uid-results.json
node proofs/phase-sr2e/claude-v2-proof.mjs
```

`docs` and result files are disposable-state proofs; the only production path
touched is the CLI under test. No operator `~/.kavach` state is used.
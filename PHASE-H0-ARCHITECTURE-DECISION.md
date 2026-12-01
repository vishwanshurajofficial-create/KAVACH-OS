# PHASE H0 — Architecture Decision Record

**Question.** Can KAVACH replace its deprecated Seatbelt backend with an
App Sandbox + XPC architecture without losing any proven security property?

**Answer.** No — not on this machine, and not in this shape. Two of the three
load-bearing properties cannot be established at all (sandbox-inheriting helper
execution, protected-resource delegation), and the third is measurably broken (a
sandboxed process can route around the sandbox through LaunchServices). Seatbelt
stays. H0 produces a reproducible proof tree, not a migration.

Milestone scope: feasibility + native proof only. No production path changed, no
installer, no Desktop integration, no live T3 transaction, no `~/.kavach` access,
no git operations beyond reading state.

---

## 1. Baseline (H0.1)

| item | value |
|---|---|
| HEAD / branch | `9e40620b8516322dd9589e30a131fbee6a0db50a` / `p1-time-travel` |
| dirty + untracked entries | **45**, all preserved (no staging, reset, cleanup, commit) |
| macOS / SDK | 27.0.1 (26A434) / 27.0 |
| **codesigning identities** | **0** — ad-hoc is the only option |
| Xcode | absent; CommandLineTools only (no `xcodebuild`, no notarization) |
| Kilo CLI | 7.8.27, `Identifier=kilo`, Developer ID `Anaconda, Inc (Z5788K4JT7)`, hardened runtime, notarized |
| Kilo Desktop | `ai.kilo.desktop`, same team, notarized + stapled |
| Phase F/G suites at baseline and at close | `npm test` 138/138, `test:broker` 37/37, `test:evidence` 90/90 |

Evidence: `proofs/phase-h0/01-baseline/{baseline.json,evidence.md}`.

## 2. App Sandbox feasibility (H0.2)

Built a sandboxed host, a nested XPC service, `app-sandbox`+`inherit` helpers, and
a re-signed copy of the real Kilo binary.

| question | measured answer |
|---|---|
| does an ad-hoc sandboxed **bundle** confine? | **yes** — `errno 257`, kernel `deny(1) file-read-data` |
| does an ad-hoc sandboxed **bare binary** run? | **no** — SIGTRAP (exit 133) |
| are grant entitlements honoured ad-hoc? | **no** — `temporary-exception.files.absolute-path.read-only` is on the signature and the kernel denies anyway |
| can a helper inherit the sandbox? | **no** — `amfid: -423 "adhoc signed or signed by an unknown certificate chain"`, child SIGTRAPs before `main` |
| can the real vendor `kilo` be embedded as an inheriting helper? | **no** — same refusal, on the copied and re-signed binary |
| whole process tree inherits? | **unproven and unreachable**; the first child never starts |
| fail-closed startup? | yes — no fallback path exists, and the Core refuses to serve without a pinned peer requirement |

Not a stale-container artifact: reproduced under a fresh bundle identifier
(`dev.kavach.h0.host3`).

## 3. XPC Core feasibility (H0.3)

| property | result |
|---|---|
| separate process, independent sandbox | **yes** — host 91674, Core 91678, container `…/dev.kavach.h0.core3/Data` |
| authenticated peer identity | **yes**, and adversarially tested: a client with the wrong identifier is refused (`Received message forbidden due to code signing requirement`) |
| strict code-signing requirement | **API confirmed**: `-[NSXPCConnection setCodeSigningRequirement:]`, macOS 13+ (SDK 27 header); C equivalent `xpc_connection_set_peer_code_signing_requirement`, macOS 12+. **Strength is ad-hoc** (`identifier` only, no team anchor) |
| Core-assigned session identity | **yes** — UUID minted and held by the Core; caller-supplied values rejected |
| no agent-readable PSK | **yes** — no secret exists on this path at all |
| no arbitrary file-read RPC | **yes** — three typed operations, no path parameter; unclassified name refused; target of the read is a fixed path inside the Core's own root |
| narrow typed ops + containment + fail-closed | **yes** — `DENIED_BY_OPERATION`, `OUTSIDE_ROOT`, `OPERATION_UNKNOWN`, `SESSION_UNKNOWN`, `BOOKMARK_INVALID` |

Minimum deployment target if adopted: **macOS 13** (NSXPC requirement API).

## 4. Protected-resource delegation (H0.4)

- A security-scoped bookmark was minted successfully **outside** every sandbox and
  handed to the Core.
- The Core refused it: `BOOKMARK_INVALID`. App-scoped bookmarks are bound to the
  creating app's signing identity; with zero identities, host / Core / minter are
  three unrelated ad-hoc cdhashes.
- The Core therefore cannot read the protected fixture at all (`EPERM`), and the
  granting entitlements that would let it are ignored for ad-hoc code (H0.2).

Result: **BLOCKED — identity required.** The controls around the read are
demonstrated (operation allowlist, containment, session, fail-closed); the grant
that makes the read possible is not. "Only the Core can read" currently holds
because *nobody* can read, which is not the property the design needs.

## 5. LaunchServices escape (H0.5) — the gate

Performed from a process that is demonstrably sandboxed (denied the fixture and
`/private/tmp`, `errno 257`):

| route | result |
|---|---|
| `posix_spawn("/usr/bin/open", ["-a", app])` | exit 0, app launched (launchd spawns `H0Escape` on demand) |
| `NSWorkspace openApplicationAtURL:` | `opened = 1` |
| launched app (`dev.kavach.h0.escape`, no sandbox) reads the protected fixture | `read: ok`, `errno 0` |
| plaintext observed outside every sandbox | `ALLOWED-H0-CONTENT` (18 bytes) |

**Gate verdict: FAILED.** Protected plaintext that the sandboxed process is
denied was retrieved by a process it caused to be launched.

Why this is not "deny one bundle id and move on":

- App Sandbox has no policy vocabulary for "this process may not use LaunchServices,
  `open`, or `NSWorkspace`". The working control in the current architecture is
  Seatbelt's `deny process-exec` on the launch-client set (Phase G4), which App
  Sandbox cannot express.
- A bundle-id blocklist is not a boundary: any other application on the machine,
  including one the agent writes and registers, is a launch target.
- The `open` binary and the `NSWorkspace` API are two independent routes; closing
  one leaves the other.
- The shell-child/grandchild leg could not even be attempted here (`amfid -423`),
  so it must be re-tested after any identity exists — G4's result does not
  transfer.

## 6. Desktop feasibility (H0.6)

Static analysis only (nothing launched or modified).

- Every bundle in `Kilo.app` is Developer ID signed by `Z5788K4JT7`, hardened,
  notarized — and **no process carries `app-sandbox`**. The Desktop app and all
  children are unsandboxed today.
- `kilo serve` is a direct child of the Electron main process:
  `spawn(executablePath, ["serve","--hostname=127.0.0.1","--port=4096"], {detached: true, env})`
  with `KILO_SERVER_PASSWORD` in the child's environment, plus `KILO_PARENT_PID`.
- `Kilo Helper (Plugin)` carries `disable-library-validation` and
  `allow-unsigned-executable-memory`.
- Consequences: the backend would need `inherit` + `network.server`; the password
  cannot be removed without modifying vendor code (it is how the renderer
  authenticates); renderer/GPU/plugin children each need a sandbox decision; and
  a renderer cannot be given a code-signature identity for peer authentication.

Verdict: `PARTIAL — static only`. Covering the Desktop app is a separate, larger
milestone and is not reachable with this machine's signing capability.

## 7. Signing and integrity (H0.7)

| property | ad-hoc (available) | Developer ID (needed) |
|---|---|---|
| `app-sandbox` boolean | honoured | honoured |
| grant entitlements | **ignored** | honoured |
| `inherit` helper exec | **refused** (`amfid -423`) | allowed |
| designated requirement | `identifier` or `cdhash` only | `anchor apple generic` + `leaf[subject.OU] = TEAMID` |
| forgery resistance | **none** (identifier copyable) | team-anchored |
| reproducibility of pin | cdhash changes between signing passes (observed) | stable |

Against Phase G2: the pinned-digest helper scheme resists replacement of the
helper, but not replacement of helper-and-pin. A team-anchored requirement would
close that; an ad-hoc requirement would **regress** it, because `identifier` alone
is trivially satisfied by an attacker binary. Nested code was verified with
`codesign --verify --strict` per bundle; `--deep` was used only for signing, never
as a verification claim.

## 8. Endpoint Security (H0.8)

Written assessment only. Nothing was requested, installed or changed. ES could
express the LaunchServices denial (an `AUTH_EXEC` policy) and has genuine
dead-client fail-closed semantics, but it requires an Apple-granted entitlement, a
signed system extension, MDM/approval distribution and root-level operation, and it
does not by itself establish the "no read primitive" property. It is a candidate
future backend, not a replacement, and cannot be evaluated on this machine.

## 9. Acceptance (H0.9)

- 18/18 checks in `09-acceptance/checks.json` reflect what the run produced.
  Rows 15 and 16 are *reproductions of the escape*, i.e. they pass as measurements
  while proving that the App Sandbox candidate **fails** the H0.5 gate.
- Process identities: host 91674, Core 91678, escape 91771, denied client refused (pids are per-run; `09-acceptance/derive-checks.js` reproduces the matrix).
- Entitlement and requirement dumps: `07-signing/codesign.txt`.
- Evidence locations: `proofs/phase-h0/0{1..9}-*/`.
- Phase F/G suites after all H0 work: 138/138, 37/37, 90/90.

## 10. Decision

**Do not migrate. Keep Seatbelt as the enforcement boundary.**

Reasoning, in order of weight:

1. **The escape is real** (#5). App Sandbox cannot express the
   launch-client denial that closes it; Seatbelt can and does (G4).
2. **The protected-resource path is unbuildable here** (#4, #7): grant
   entitlements are ignored for ad-hoc code and bookmarks are identity-bound.
   Without a grant, the Core cannot read what it exists to read.
3. **Helpers cannot run at all** (#2): the whole "agent inherits the sandbox"
   shape — and therefore any embedding of the real Kilo CLI — is refused by AMFI
   before the sandbox is consulted.
4. **Ad-hoc peer identity is weaker than what we already have** (#7): an
   `identifier`-only requirement is spoofable, whereas the current design pins the
   helper's bytes and executes a private copy.
5. The pieces that *do* work (typed XPC operations, Core-assigned sessions,
   default-closed methods, containment, fail-closed startup) are worth keeping as
   a design record, and are already reflected in the production code from Phase
   F/G (managed channels, `METHOD_CLASS`, `_channelTrust`, `ReadBroker`).

### Conditions under which to revisit

All of the following, in this order:

1. A **Developer ID Application** identity (team anchor) plus notarization
   capability, so requirements are `anchor apple generic` and grant entitlements
   survive validation.
2. A **launch-pivot policy** that App Sandbox can actually express, or a
   demonstrated equivalent. If it cannot be shown, App Sandbox is disqualified
   regardless of signing.
3. A **grant/delegation design** proven end to end on a real identity: bookmark or
   user-selected grant → Core-only read → agent denied, with stale/invalid grants
   failing closed.
4. Re-running the shell-child / grandchild leg of #5 on a machine where helpers can
   execute, because the AMFI refusal currently masks that path.
5. A Desktop plan that addresses `kilo serve` (TCP listener + env-carried
   password + `detached`) and the three Chromium helper classes.

Until (1)–(3) hold, App Sandbox + XPC is not a candidate, and Seatbelt — deprecated
but functional and proven — remains the only backend whose properties have been
measured under adversarial test.

## Residuals carried forward

- Desktop app remains unprotected; the launcher covers the CLI only.
- Seatbelt is deprecated and this milestone does not remove that risk; it only
  records that the evaluated replacement is worse today.
- App Sandbox closes nothing about writes/deletes/exec beyond what is measured here.
- The ad-hoc `identifier` requirement used in the proof is a demonstration of the
  mechanism, **not** a security claim.
- `Kilo Helper (Plugin)`'s `disable-library-validation` is a real Desktop weakness
  observed during analysis and is out of scope for this milestone.

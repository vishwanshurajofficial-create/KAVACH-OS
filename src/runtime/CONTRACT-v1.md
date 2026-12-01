# KAVACH runtime contract v1

`contractVersion: "kavach.runtime/v1"` — frozen 2026-11-21 (Phase I-A).

This is the normative interface between KAVACH Core and any AI agent runtime.
It is the reason Kilo is a runtime, not the architecture. Nothing in this file
is Kilo-specific; `src/plugins/kilo`, `src/native/kavach-launch.js` and the
Desktop verdict in Phase H3 are evidence about a runtime, not part of the shape.

Implementations: `contract.js`, `capability.js`, `isolation.js`,
`evidence.js`, `compat.js`, `supervisor.js`, `adapters/{base,reference,kilo}.js`.

## 1. Interfaces

| Interface | Module | Instances |
|---|---|---|
| `RuntimeAdapter` | `adapters/base.js` | `kavach.reference`, `kilo` |
| `ManagedExecutionSupervisor` | `supervisor.js` | one per launch |
| `CapabilityProtocol` | `contract.js`, `capability.js` | wire shape + validator |
| `IsolationBackend` | `isolation.js` | `macos-seatbelt` (only backend this phase) |
| `EvidenceInterface` | `evidence.js` + Flight Recorder | per capability decision |

## 2. RuntimeAdapter — a declaration, and only a declaration

An adapter MUST provide: `id`, `version`, `kind`, `capabilities` (subset of the
contract operations), `declared` (compat level it believes it reaches),
`resolveExecutable()`, `launchArgs()`, `requires[]`, `diagnostics()`.

An adapter MUST NOT carry any of `ADAPTER_FORBIDDEN_MEMBERS`: `sessionId`,
`actorId`, `identity`, `grant`, `authorize`, `authorization`, `policy`,
`policies`, `decision`, `decide`, `evaluate`, `psk`, `approve`, `override`,
`enforce`. `defineAdapter` refuses such a member at definition time — an adapter
that could decide would be a policy bypass with a tidy name.

`declared` is an upper bound for diagnostics. It is never reported as achieved:
`classify()` reports `provenLevel(evidence)`, and everything else is a
`downgrade` with a note.

## 3. Lifecycle (ManagedExecutionSupervisor)

```
DISCOVERED -> VALIDATED -> POLICY_BOUND -> ISOLATION_PREPARED
           -> LAUNCHED -> PEER_VERIFIED -> READY
           -> STOPPING -> CLOSED
```

- Only the listed edges exist; `canTransition` is the only mover, and `CLOSED`
  is terminal.
- Any transition that cannot be completed goes to `CLOSED` with a reason. There
  is no degraded mode, no retry with less isolation, and no session in `CLOSED`.
- The supervisor never spawns. It calls an injected `launch()` (Core-owned,
  Phase G3) and then verifies the *kernel's* answer through `verify(pid)`.
- `PEER_VERIFIED` requires: numeric `uid` and `start`, `uid === Core uid`, and
  `ppid === Core pid`. A peer that is not this Core's child is closed out.
- `argv` comes from `adapter.launchArgs()` unless the caller pins it. The
  adapter names what to run; it cannot add a flag, an env var or a grant.
  Anything in `assertLaunchableArgs`'s attach set (`attach`, `--attach`, `--url`,
  `--server`, `--server-url`) is refused: a runtime that connects to an external
  service is not a managed runtime.

## 4. CapabilityProtocol

Request (all fields required unless marked):

```json
{ "contractVersion": "kavach.runtime/v1",   // optional; if present must be v1
  "requestId": "A-Za-z0-9._:- 1..128",
  "operation": "fs.read",
  "resource": { "type": "path", "value": "relative/or/absolute" },
  "params": {} }
```

- `sessionId`, `actorId` and any other identity field are REFUSED with
  `IDENTITY_NOT_ACCEPTED`. Identity is derived by the Core from the peer
  process; a client that could name its session could name someone else's.
- A request named with a contract version this Core does not implement is
  refused with `CONTRACT_VERSION_UNSUPPORTED`. It is not read with v1
  assumptions.
- `operation` outside `CAPABILITY_OPERATIONS` → `UNKNOWN_OPERATION`.
  resource type other than `path`, empty value, or a NUL byte →
  `MALFORMED_RESOURCE`.
- Result: `{contractVersion, requestId, status: ALLOW|DENY|FAILED, code,
  reason, operation, resource, bytes, content?, evidence}`. `content` is present
  only on `ALLOW`; its absence on every other status is the no-leak guarantee.
- A capability call is TOTAL: a policy or containment error inside the Core is
  a `DENY` with code `INTERNAL`, not a transport error, and it is recorded.
- Evidence before release: if the event cannot be written the result is
  `FAILED`/`EVIDENCE_UNAVAILABLE` and the content is withheld. An unrecorded
  release does not happen.

## 5. IsolationBackend

`id`, `available()`, `prepare({executable, args, protectedRoots})`,
`guarantees()`, `exitCodeMeaning()`, `profileFor(roots)`.

- `guarantees()` must state what is actually enforced. The macOS backend claims
  `protectedReadDenied: true`, and explicitly reports `externalProcessContained:
  false`, `sameUidIsolation: false` and `deprecated: true`. A backend that cannot
  claim the guarantee the session depends on means no session (`CLOSED`), not a
  weaker session.
- Only `macos-seatbelt` exists in v1. App Sandbox and XPC were evaluated and
  rejected in Phase H0; the imported-vault model in Phase H2 is design-only.

## 6. Evidence

Every decision appends one `runtime.capability` event. Current records are
`kavach.evidence/v2`: a canonical record whose `payload` is nested and whose
`recordHash` covers the canonical JSON, schema, session, sequence, time, actor,
event type, policy provenance and payload. Core mints `eventId`, `timestampNs`
and both sequences; caller request ids stay in the payload and are never the
record id. Legacy v1 rows remain readable and verifiable, but new writes are v2.

Attribution is mandatory: a record without the Core-assigned session/actor and
the kernel-reported peer cannot be treated as attributable. `REQUIRED_ATTRIBUTION`
is the list, so a new field cannot be added on one side only.

## 7. Compatibility levels

| Level | Meaning | Requirements |
|---|---|---|
| `L0-none` | unsupported | — |
| `L0` | managed process | `managedProcess` |
| `L1` | managed agent with demonstrated capability mediation | `+ mediatedAllow, mediatedDeny, evidenceChainValid` |
| `L2` | managed agent with a managed backend | `+ managedBackend` |

- Levels are gated on evidence, never on declaration. A missing L1 requirement
  reports L0 with the gap listed; it does not average.
- Desktop is classified separately and cannot inherit the agent level. Kilo
  Desktop is `L0-none` because of Phase H3 (nested `sandbox_init` is refused by
  the kernel; no attach mode exists), and this table is where that stays true.

## 8. Trust boundary

An adapter, a runtime and a capability request can never: grant access, override
policy, supply identity, read a secret, create a session without the Core,
launch without the isolation backend, or declare itself protected by environment
variable. `KAVACH_MANAGED=1` is a label; it is never proof. The proof of a
managed process is kernel/`ps` agreement with the Core's own spawn record, and
the proof of a release is a hash-chained event.

## 9. Measured containment boundary (Stage 2E)

The contract above describes the *managed* process (A1). It is not a claim about
independent processes on the same machine:

| Actor | Relationship to KAVACH | Measured |
|---|---|---|
| A1 | managed agent and descendants inside the Seatbelt profile | protected read/write and stage write denied |
| A2 | independent process the agent causes the OS to launch | **not contained**; a native LaunchServices call from inside the profile starts a reader with `ppid=1` and the protected bytes are read |
| A3 | unrelated same-UID process or debugger | **not isolated**; it can read/rewrite stage, evidence DB, policy, trust and the active marker |
| F1 | concrete LaunchServices/NSWorkspace A2 pivot | reproduced; `/usr/bin/open` is denied, `NSWorkspace openURL` is not |

Specific `(deny mach-lookup)` service names do not close F1. A blanket
`(deny mach-lookup)` prevents this pivot from starting the app, but removes every
mach service and has no workload-validated allowlist; it is not shipped. Same-UID
mode/ownership (`0700`, `0600`, `0500`) is not a security boundary against A3.
The only paths that would meet the independent-process claim are a separate
execution identity (admin), an allowlisted default-deny mach profile validated
against real Claude/Kilo work, or App Sandbox per agent (vendor-blocked). None is
in this release. See `PHASE-SR2E-RUNTIME-CONTAINMENT.md`.

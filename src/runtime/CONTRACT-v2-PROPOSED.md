# KAVACH runtime contract v2 — PROPOSED, NOT IMPLEMENTED

`contractVersion: "kavach.runtime/v2-proposed"` — proposed by Stage 2F (2026-11-27).

This is a **separate, non-normative proposal**. It does not modify the frozen
`kavach.runtime/v1` contract, no Core accepts this version, and a v1 Core must
refuse it with `CONTRACT_VERSION_UNSUPPORTED` (the existing v1 validator already
does). It exists because v1's `guarantees()` booleans describe a *process
profile*, while the measured failures A2, A3 and F1 are about *authority and
principal placement*. A yes/no field cannot express "the process is confined but
the state is owned by the process's own uid", which is exactly the gap Stage 2E
measured. v2 represents those axes independently and refuses to average them.

Read this with `PHASE-SR2F-SECURITY-ARCHITECTURE-PIVOT.md`; every capability below
names the artifact that would have to exist before it can be `demonstrated`.

## 1. Status vocabulary

A capability is never a boolean and never inherits another capability's state.

| State | Meaning | May a session rely on it? |
|---|---|---|
| `demonstrated` | A named test on the declared deployment produced a recorded pass, and its negative control failed in the expected direction. | yes |
| `supported` | Mechanism and code exist, but the adversarial test has not run on the declared deployment. | no |
| `inferred` | Follows from a demonstrated different property; not itself attacked. | no |
| `untested` | Not exercised. | no |
| `infeasible` | Measured/known blocker in this deployment (missing privilege, entitlement, identity, vendor support). | no |

`supported` is not a softer `demonstrated`. A product claim, a release note and a
compatibility level may only cite `demonstrated`.

## 2. Required declaration shape

A v2 session declares the deployment and the independent capability axes. A
missing axis is a refusal, not a default.

```json
{
  "contractVersion": "kavach.runtime/v2-proposed",
  "deployment": {
    "id": "P1-separate-principal-core",
    "corePrincipal": { "kind": "dedicated-user", "uid": 350 },
    "agentPrincipal": { "kind": "interactive-user", "uid": 501 },
    "stateRoot": "/Library/Application Support/KAVACH/state",
    "stateOwner": "core",
    "coreLaunch": "launchdaemon-root-spawner"
  },
  "capabilities": {
    "managed_process":            { "state": "demonstrated", "evidence": ["proofs/phase-sr2f/a2-a3-results.json#a1"] },
    "protected_state_principal":  { "state": "untested",     "evidence": [] },
    "independent_process":        { "state": "untested",     "evidence": [] },
    "same_uid_isolation":         { "state": "infeasible",   "evidence": ["proofs/phase-sr2f/trust-authority-results.json#a3"] },
    "evidence_integrity":         { "state": "untested",     "evidence": [] },
    "session_admission":          { "state": "untested",     "evidence": [] },
    "capability_mediation":       { "state": "untested",     "evidence": [] },
    "runtime_workload":           { "state": "untested",     "evidence": [] },
    "uninstall_safety":           { "state": "untested",     "evidence": [] }
  },
  "notClaimed": [
    "user workspace confidentiality",
    "containment of processes the OS launches outside the profile",
    "desktop application coverage"
  ]
}
```

### 2.1 The nine axes

| Axis | Question it answers | Minimum evidence for `demonstrated` |
|---|---|---|
| `managed_process` | Is the Core-spawned process tree denied the protected roots? | Kernel-denied read, metadata and write from main, child and grandchild, with an unmanaged control that succeeds. |
| `protected_state_principal` | Is every authority file owned by a principal the agent is not? | `stat` owner uid ≠ agent uid for signing key, policy, trust, evidence DB, session registry and stage; agent-side read/write both `EACCES`. |
| `independent_process` | Does an OS-launched process (LaunchServices, `open`, NSWorkspace) still fail to reach protected state? | The F1 pivot launched from *inside* the profile, with the launched process reporting a different uid from the state owner; vault read denied. |
| `same_uid_isolation` | Can an unrelated same-UID process read or rewrite protected state? | Negative: it must fail. The Stage 2F result (`infeasible` for single-uid) is the required control. |
| `evidence_integrity` | Can a rewritten record still verify? | Authenticated chain (HMAC/Ed25519) with the key in the protected principal; a same-UID rewrite must fail verification and the verifier must say why. |
| `session_admission` | Can a client obtain a session without the Core's spawn or a pinned signature? | Unspawned and replayed clients refused; a session is bound to kernel `uid` + `pid:start` + spawn record. |
| `capability_mediation` | Is every protected read performed by the Core, not by the agent? | The ReadBroker `contract` path with ALLOW, DENY and EVIDENCE_UNAVAILABLE all recorded; direct path read denied. |
| `runtime_workload` | Does the real vendor workload still run under the declared deployment? | Claude CLI and Kilo CLI managed sessions with real work (not a fixture), plus the exact Desktop verdict for that runtime. |
| `uninstall_safety` | Can uninstall destroy the only copy of protected state? | Uninstall refuses to delete a non-empty state root without an exported copy; tested. |

The first four axes are deliberately independent: `managed_process: demonstrated`
plus `same_uid_isolation: infeasible` is the current shipped truth, and it must be
legal to say both in one declaration. v1 cannot.

### 2.2 The refusal rule

For the declared deployment, a session is `CLOSED` if any axis the deployment
marks `required` is not `demonstrated`. A declaration that lists an axis as
`demonstrated` without an artifact path is malformed. Unknown capability names and
unknown states are refused, never ignored. `notClaimed` is mandatory: the product
must name what it is not protecting, because "contained" without an object is how
A2/A3 were misread.

## 3. Deployment profiles and what each may claim

| Profile | Principal layout | Required axes | May claim |
|---|---|---|---|
| **P0 — developer, single uid** (shipped today) | Core and agent both uid 501; state under `~/.kavach` | `managed_process`, `capability_mediation` (v1 level) | A1 only: the managed process is denied the protected roots. Must list `same_uid_isolation: infeasible`, `protected_state_principal: infeasible`, `independent_process: infeasible`. No "contained" claim against A2/A3/F1. |
| **P1 — separate-principal Core** (target) | Root spooler/LaunchDaemon + dedicated service uid; agent uid 501; state owner ≠ 501 | all nine | A1, A2/A3 resistance for *KAVACH protected state* and Core authority; not user workspace. |
| **P2 — VM-isolated agent** | P1 plus Core-owned VM bundle and image | all nine, with `runtime_workload` measured in-guest | Host-side KAVACH state protection; host files reachable only through the broker. Not a substitute for P1 when the VM image is user-owned. |

P1 requires an admin install and a root or service-uid Core; P2 additionally
requires a virtualization entitlement and an image, neither of which exists on the
recorded machine. P2 is not a way to avoid P1: if uid 501 owns the VM disk, A3 can
read or rewrite the guest's world offline, so `protected_state_principal` stays
`infeasible`.

## 4. Broker/capability protocol, v2

v1 already has the right shape: identity derived by the Core, no client-supplied
session, evidence before release, signed responses. v2 makes the authority
placement explicit and removes the remaining path-shaped operation from the
protected surface.

### 4.1 Operations

| Operation | Resource | Semantics |
|---|---|---|
| `state.read` | opaque `resourceId` | Read a staged artifact the Core already admitted. No arbitrary absolute path. |
| `state.append` | opaque `resourceId` | Append to a Core-owned evidence object. Agent cannot name the head or hash. |
| `state.verify` | `{sessionId}` | Core verifies its own authenticated chain and returns a verdict; the agent never reads the DB. |
| `policy.query` | none | Returns the agent-visible subset of policy; never the signing key or helper trust. |
| `tool.exec` | `tool` name | Unchanged from v1: a permission decision, not a command. |

Anything else → `UNKNOWN_OPERATION`, with no content field. `fs.read` is retained
only for the documented workspace-visible root; it is not the protected-state
path.

### 4.2 Handshake

```
client → HELLO { contractVersion, clientNonce, runtimeId }
core   → CHALLENGE { connectionId, nonce, keyId, signature(canonical(CHALLENGE)) }
client → REQUEST { requestId, seq, operation, resourceId/tool, params }
core   → RESPONSE { status, code, ... , auth: { …signed statement… } }
```

- The client trusts exactly one Core public key, provisioned outside the agent's
  write scope (root-owned file or Core-launched environment). A key that the agent
  can rewrite is not a trust anchor; Stage 2F measured exactly that failure.
- `sessionId` and `actorId` are never accepted from the client. The Core derives
  them from the accepted connection and its own spawn record.
- `REQUEST` is bound to the connection nonce, sequence, request hash and response
  payload hash; a response for a different request is refused.
- Every response is signed with the Core principal's Ed25519 key. The private key
  lives only in the protected state root.
- The broker performs the read (or append) itself; it never returns a file
  descriptor, never accepts a path, and never exposes a general shell.

### 4.3 Admission

A protected-state session is admitted only when one of these holds:

1. the peer is a descendant of the Core's own spawn record, with kernel
   `uid` + `pid:start` matching (`ppid` chain may be lost to reparenting, so the
   spawn record is authoritative); or
2. the peer's code signature matches a pinned designated requirement in
   root-owned trust (P1/B2, requires a signing identity).

`KAVACH_MANAGED=1`, an environment variable, a socket path or a password is never
admission. A same-UID process that can read the state can read any token, so
possession is not identity.

### 4.4 Failure semantics

- Policy/containment/internal error → `DENY` with code `INTERNAL`, recorded.
- Evidence unavailable → `FAILED` / `EVIDENCE_UNAVAILABLE`, content withheld.
- Untrusted response signature, wrong connection, wrong sequence, expired
  statement → refusal; no fallback to an unsigned reply.
- A v1 frame sent to a v2 Core (and vice versa) → `CONTRACT_VERSION_UNSUPPORTED`.

## 5. v1 → v2 mapping (why v1 cannot express the result)

| v1 field | v2 replacement | Stage 2F finding |
|---|---|---|
| `externalProcessContained: false` | `independent_process` axis | A2/F1: a launched process is outside the profile, and no v1 field can say whether it can reach *state* rather than *workspace*. |
| `sameUidIsolation: false` | `same_uid_isolation` axis | A3: same-UID rewrite of evidence/policy/trust is measured; the axis must be `infeasible` under P0, not a footnote. |
| `protectedReadDenied: true` | `managed_process` axis | A1 is real and remains; it just is not the whole claim. |
| `deprecated: true` | deployment/deployment risk, not a guarantee | Seatbelt deprecation is a platform fact, not a runtime capability. |
| `compat` level L0/L1/L2 | per-axis declaration + one compatibility label | v1 levels hid the A2/A3 gap behind L1; v2 must show the gap in the declaration. |

## 6. Acceptance rule for the next real GO

A future release may claim P1 containment only when all of the following are
recorded on the deployment, not on a synthetic single-uid harness:

1. `protected_state_principal: demonstrated` — state owner ≠ agent, both read and
   write denied from the agent and from a LaunchServices-launched process.
2. `same_uid_isolation: demonstrated` — a negative-control run exists where the
   same attack fails because the uid differs.
3. `evidence_integrity: demonstrated` — rewriting the DB does not verify.
4. `session_admission` and `capability_mediation: demonstrated`.
5. `runtime_workload: demonstrated` for each vendor runtime claimed.
6. `uninstall_safety: demonstrated`.
7. Every axis not demonstrated is listed in `notClaimed` and in the release notes.

Until then, the only honest declaration is P0 with `managed_process` demonstrated
and the A2/A3/F1 axes explicitly not claimed. That is the Stage 2F release
position.

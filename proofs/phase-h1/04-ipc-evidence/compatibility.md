# H1.4 — IPC and evidence compatibility

## Preserved without change

| property | status across a uid boundary |
|---|---|
| managed protocol v2 (hello → challenge → signed frames) | **preserved**; the proof client and Core use the production `managed-channel` module and the real wire format |
| HMAC per connection, strictly increasing seq | preserved; measured: a replayed frame returns `replayed request` |
| kernel-derived peer identity | preserved **and already includes uid**: `LOCAL_PEERCRED` → `cr_uid`, `LOCAL_PEERPID`, start time; `peerIdentity()` returns `{uid, pid, start, ppid, key}` |
| Core-owned session identity | preserved; the proof Core mints `kavach-<16 hex>` and the agent never chooses it |
| exact ALLOW semantics | preserved for the operations exercised; no policy engine is involved in the proof |
| evidence write before content release | preserved; measured ordering `protected.read.requested` before `protected.read.released`, and the release event's failure path returns an error with no content |
| independent Flight Recorder verification | preserved; `recorder.verifyChain()` run in a separate process, outside the Core |

## What breaks: session issuance (the G3 conflict)

Phase G3 made the Core the only creator of sessions: `Core.launchAgent()` spawns the
process, resolves its kernel identity, and binds the session to it, and
`registerManagedSession` is gone from every channel.

A separate-uid Core **cannot spawn as the interactive user**. A LaunchDaemon running
as `_kavachcore` produces `_kavachcore` children; producing a 501 child needs root
(`setuid` in the child) or an external launcher. So one of the G3 properties has to
give:

| option | preserves G3 `ppid == Core` | cost |
|---|---|---|
| **B1** Core runs as root, spawns the agent with `setuid(501)` | yes | the Core becomes a root process; a compromise of the Core is machine-wide. Mitigated only by splitting a tiny privileged spawner from the serving loop |
| **B2** user-side launcher spawns Kilo and asks the Core for a session | **no** — binding becomes "uid matches the configured agent uid, pid/start kernel-verified" | any 501 process can claim to be a launcher unless the launcher is authenticated by **code signature**, which needs a signing identity this machine does not have (`H0`) |

The proof Core implements B2's binding (uid + pid:start) because it is the only one
runnable without root, and it is explicitly weaker: within the user's session, the
Core cannot distinguish Kilo from any other 501 process. That is a real regression
against G3 and must be resolved before any GO.

## What breaks: reading the evidence independently

Making the DB service-owned buys tamper resistance (the agent cannot rewrite or
delete its own audit trail) and costs the user's ability to read it:

- the agent cannot `open` the DB at all (`EPERM`), so a compromised agent cannot
  erase evidence;
- the *user* also cannot read it, so "independent verification" now needs either
  root or a Core operation that exports and verifies a session. The proof Core
  verifies as the service uid; a production design should expose
  `verifyChain(sessionId)` over the managed channel (already a `CLASS_EVIDENCE_READ`
  method) so the user does not need root.

## Finding: `getEvents()` was broken for real timestamps — fixed in H1.1

`FlightRecorder.getEvents()` selected `timestamp_ns` and `node:sqlite` refused to
materialise a nanosecond epoch (~1.79e18) as a JavaScript number:

```
RangeError: Value is too large to be represented as a JavaScript number: 1795249557145999872
```

`verifyChain()` was unaffected because it selects only hashes and payloads.

**Fixed in H1.1** (`src/core/flight-recorder.js`): integer columns are read with
`setReadBigInts(true)` and converted per value — `number` when exactly
representable, exact decimal `string` when not. `event_seq` and `timestamp_ns` are
the only INTEGER columns in `events`, and both are converted, so no BigInt reaches
a caller or a JSON serialiser. Timestamps are not part of the hash, so the chain
head is byte-identical before and after the change; covered by
`test/evidence/flight-recorder-timestamps.test.js` (10 tests).

The harness's own projection in `verify-chain.mjs` stays as it is, now for a
different reason: it reads only `event_seq, event_type, actor_id` over raw SQL, so
the chain is inspected by a third party that does not depend on the recorder's
conversion rule.

## Finding: identity attribution across the boundary

Attribution is already correct in principle and testable in the harness: the Core
writes `peerUid`, `peerPid`, `peerStart` into both the request and every rejection.
With a different uid the values are no longer trivially equal to the Core's own, so
the record actually distinguishes "who asked" from "who served". In the self-test
they are equal by construction, which is why the self-test cannot make an
attribution claim.

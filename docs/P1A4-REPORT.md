# Stage 2G-P1A.4 — Service runtime wiring, executable spawner, trusted client

Status: **implemented and tested in unprivileged user space**. No sudo, no
account, no LaunchDaemon, no elevated execution, no production key, no state
migration. Real OS-principal separation (A2/A3/F1) remains **NOT RUN**.

## What was built

### A. Core-to-spawner control channel (one direction, now real code)

- `src/runtime/spawner-listener.js` — the root-side listener: bounded
  line-framed JSON over a unix stream socket, one request per connection, one
  reply, then close. Peer identity comes from the kernel
  (`kavach-peercred`: `LOCAL_PEERCRED` + `LOCAL_PEERPID` + `libproc` start
  time) through an injected adapter — never from the frame. Closed request
  schema, unknown fields refused, 64 KiB frame ceiling rejected
  deterministically before parsing, per-connection timeout, bounded concurrency
  (`SPAWNER_BUSY`), single-use tickets (`TICKET_REPLAYED`), stale-socket policy.
- `src/runtime/spawner-client.js` — the Core-side client: root-ownership +
  ancestor-chain validation of the socket namespace before connecting, one
  request/report round trip, full request/report/ticket/kernel-identity
  linkage, live-root-parent sanity probe, fail-closed timeout, disconnect and
  malformed/oversized replies. Documented honestly: the socket namespace
  proves "a root process at a fixed path", not a particular process.
- Transport deviation is deliberate and documented (`P1A-05` §2): Node exposes
  no `SOCK_SEQPACKET`, so the stream + bounded line framing of the existing
  Core IPC is used; `connect(2)` inode-write semantics remain untested
  cross-UID.

### B. Spawner executable and privilege drop

- `spawner` (installed at `…/app/spawner`, root:wheel 0555) has exactly two
  modes: the persistent narrow listener, and `--drop-exec` — the per-request
  transition child that reads its launch spec on fd 3 (never argv or env),
  drops privileges and execs the fixed runtime.
- Process lifecycle decision: **persistent, narrowly scoped root listener**
  (documented, not claimed one-shot). It supervises nothing and holds no key
  material. Admission never depends on parentage: `uid:pid:start` is the
  binding; `ppid` is checked at report time only.
- Privilege drop is one reviewed function (`runPrivilegeDropSequence`):
  parameter validation → verify root → `setgroups([])` → `setgid` → `setuid` →
  identity verification → no-regain check → groups-empty check → exec. The
  listener clears its own supplementary groups at startup; the managed
  entrypoint re-checks identity and no-regain at startup.
- **Testing boundary:** all drop tests use an injected syscall adapter
  (simulated ordering validation). The only executed real path is the
  unprivileged smoke (the entrypoint refuses to drop when not root). The
  elevated transition is NOT RUN.

### C. Service-mode MCP client trust verifier

`src/native/kavach-mcp-serve.js` now has mutually exclusive modes:

- **Service mode** (spawner-set `KAVACH_MANAGED=1`): trust context comes from
  `kavach-service.json` at a fixed path inside the stage session directory —
  Core-issued (`writeServiceClientConfig`), agent-readable, agent-unwritable.
  It binds mode, endpoint, domain (`kavach-response-trust-epoch-v1`), epoch,
  key id and the public anchor; the key id must match the anchor or the client
  fails closed. Every response is verified by `createResponseVerifier` (the
  same envelope-allowlist verifier the service Core uses, now exported from
  `src/ipc/service-trust.js`). There is **no legacy verifier and no fallback**
  in service mode; missing/invalid configuration, unknown fields, wrong epoch,
  legacy-domain responses, unsigned or tampered responses all fail closed.
  Agent-controlled environment (`KAVACH_IPC_SOCKET`, `KAVACH_CORE_PUBLIC_KEY`)
  is ignored in service mode.
- **Legacy A1 mode** (no marker): unchanged, and a present service config file
  is ignored. No agent-controlled variable can switch service mode off: the
  marker is set by the spawner's constructed environment (allowlist-built,
  `KAVACH_MANAGED=1` forced), which the agent does not control.

### D. Admission and launch integration

`KavachCore.launchManagedSession` runs the whole machine with real processes:
Core builds the fixed request and a one-time ticket → spawner validates peer
and request → launches the managed entrypoint → reports kernel identity →
Core checks request/report/ticket linkage (`KAVACH_REPORT_MISMATCH`
otherwise) → `reserve` → `consume` (ticket burned on exactly `uid:pid:start`)
→ session bound → `admitSession`. No capability exists before `consumed`;
cross-paired children are never admitted (demonstrated); client-supplied
identifiers are never substituted.

### E. Legacy PSK channel restriction

In service mode the legacy channel is **disabled** (`legacyChannel: false`,
every legacy frame refused with `KAVACH_LEGACY_DISABLED`). A1 keeps the
historical channel unchanged. Residual (documented): the legacy channel in A1
remains an unsigned bearer-credential administrative path whose safety rests on
PSK confidentiality.

## F-3 root cause and fix

The Stage 2C-A flake was **test-harness output truncation, not a protocol
defect**: `raw-managed-client.mjs` printed its final (large) JSON line and
exited on a fixed 25 ms timer. Under load the pipe buffer (64 KiB on Darwin)
held only the first write slice; `process.exit` dropped the rest, and the
receiver parsed a line cut at exactly 65536 bytes. Fix: exit only after stdout
has drained (`process.stdout.write('', cb)` + watchdog). The same exit pattern
existed in the production bridge's stdin-end handler and is fixed the same way.
Deterministic regression: the fixture's `bigline` scenario (a final line ≫
64 KiB must arrive complete), asserted in `test/sr2-stage2g-p1a4.test.js`. The
spawner protocol's own 64 KiB ceiling rejects oversized frames
deterministically (`FRAME_TOO_LARGE`) rather than truncating.

## F-4 status

Historically **unresolved** (original output lost to filtering; no
recurrence in the 12 runs since). Not claimed fixed. Procedure: every suite run
preserved raw outside the repository (below).

## Test evidence

`test/sr2-stage2g-p1a4.test.js` (24 tests): privilege-drop ordering and
abort paths (simulated), real `--drop-exec` unprivileged smoke, child-env
allowlist, spawner protocol (peer refusal, unknown fields, malformed/oversized
frames, ticket replay, concurrency bound), client fail-closed paths (timeout,
disconnect, cross-paired reports, endpoint/ancestry validation), service MCP
client real round trip (signed ALLOW/DENY through the production bridge),
forged-binding rejections through the real client (request/response hash,
actor, session, connection, sequence, wrong key, legacy downgrade), wrong
epoch, expired response, fail-closed configuration, env-override immunity,
legacy mutual exclusion, launch integration (full admission machine with real
processes), cross-pair refusal, legacy-channel isolation, F-3 regression.

Full suite: **456/456** (raw logs preserved outside the repository under
`/tmp/`). Release manifest regenerated (`255 files`) and `--check` clean.

## Assurance classification

| Claim | Status |
|---|---|
| Trust-epoch verification of service responses (client + server) | real code, user-space tested |
| Spawner request/report protocol and ticket machine | real code, user-space tested |
| Launch + admission binding `uid:pid:start` | real processes, same-UID, mocked peer identities |
| Privilege drop ordering | simulated adapter validation only |
| Kernel peer credentials across uids | NOT RUN (helper fd handoff untested cross-UID) |
| `connect(2)` socket permissions, socket node ownership | source-level assumption, NOT RUN |
| LaunchDaemons, account creation, key provisioning | NOT RUN (dry-run data only) |
| A2 / A3 / F1 closure | NOT RUN |

## Remaining gaps

1. The root listener runs Node (builtins only, sealed tree). A native spawner
   would shrink the trusted runtime — main open question for P1A.5.
2. The real drop, real cross-UID peer credentials and the fd handoff to
   `kavach-peercred` are unexercised — exactly the privileged experiment.
3. Legacy A1 channel remains an unsigned bearer path (documented residual).
4. F-4 remains historically unresolved.

## Recommendation

Request the **disposable-machine privileged experiment** authorization, and
route this stage through an independent **P1A.5** read-only review first. The
experiment scope must cover: account/group creation, LaunchDaemons, the
installed spawner under root, real cross-UID socket denial and peer-credential
resolution, the real privilege drop, and service-key protection. A2/A3/F1
closure stays NOT RUN until that experiment executes.

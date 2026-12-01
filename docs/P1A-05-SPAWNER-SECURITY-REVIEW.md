# P1A-05 — Spawner security review

Status: **implementation exists as unprivileged, reviewable source and is
exercised in user space (Stage 2G-P1A.4)**. The privileged transition itself
has never been executed: no root, no account, no LaunchDaemon, no real
`setuid`. Privilege-drop results are simulated adapter validation, not OS-level
proof. Nothing in this document claims that a real cross-UID launch has been
demonstrated.

## 1. What the spawner is allowed to do

Exactly one thing: create one process. The permitted request is a closed schema
(`LAUNCH_REQUEST_FIELDS`), and the executable is chosen by the spawner from a
fixed list, not by the caller. The argv shape is fixed: the staged
`src/native/kavach-mcp-serve.js` plus `--session <32 hex>`. The working
directory must be one stage session directory. The child uid/gid are the single
fixed agent uid, and only `uid 0` may call the spawner.

The spawner does not read agent state, does not accept a command, does not
accept a shell, and has no operation that lists, kills or signals processes.
The implementation is `src/runtime/spawner-listener.js` (listener, launch,
privilege drop) plus the fixed entrypoint `spawner`; the request path is
`validateLaunchRequest`, the reply is `buildLaunchReport`, and the reply
envelope itself has a closed field set (`SPAWNER_REPLY_FIELDS`). One deliberate
frame ceiling (`SPAWNER_FRAME_MAX_BYTES`, 64 KiB) is enforced before parsing:
oversized frames are refused deterministically (`FRAME_TOO_LARGE`).

## 2. Trust boundary and authentication

The control channel has exactly one direction (NEW-3, Stage 2G-P1A.2): the
Core (uid `_kavach`) connects to the spawner's listening socket
`/Library/Application Support/KAVACH/priv/spawner.sock`, and the launch request
and the spawn report travel over that same connection. The directory is
`root:_kavach 0710` and the node is `root:_kavach 0660`; on macOS/BSD
`connect(2)` requires write permission on the socket inode, so the agent uid is
denied by both the directory and the node. The spawner authenticates the
connector with kernel peer credentials resolved through the pinned
`kavach-peercred` helper: Darwin exposes identity only through
`getsockopt(LOCAL_PEERCRED)` (effective uid) and `getsockopt(LOCAL_PEERPID)`
(pid, from which `libproc` gives start time and parent) on the accepted
descriptor — there is no `SCM_CREDENTIALS` on macOS, and Node has no binding
for either option, so the accepted fd is handed to the helper and its parsed
output (`uid= pid= start= ppid=`) is the identity. The peer uid must be the
installed service uid. The Core authenticates the spawner by the
negative property: the node lives in a root-owned directory no non-root
principal can write, so only root could have created it. This authenticates
"a root process", not "our root process". That distinction is stated rather
than hidden: a root process can already replace the spawner, so the meaningful
property is the negative one —
no non-root principal can cause a session to exist.

The report is not a claim made by the child. It is the kernel identity
(`uid`, `pid`, `start`, `ppid`) observed by the parent at the instant after
`exec` (the same `kavach-peercred --pid` path). The Core binds that identity
and never trusts a self-reported pid. The one-time admission ticket is minted
by the Core into the request frame and echoed in the report on the same
connection; it never appears in agent-visible environment or argv, and the
launch spec handed to the transition child travels on fd 3, not argv or env.

### Wire transport (P1A.4 deviation, deliberate)

The earlier contract named `SOCK_SEQPACKET`. Node exposes only `SOCK_STREAM`
and `SOCK_DGRAM` for unix sockets, and the whole protocol layer is Node for
reviewability, so the implemented transport is `SOCK_STREAM` with bounded
newline-framed JSON — the same framing the Core's IPC socket already uses, with
the same 64 KiB ceiling and deterministic rejection. The security properties
(packet boundary preservation, one request per connection) are reproduced by
the framing and by closing the connection after exactly one reply. Peer
identity does not depend on the socket type.

### What the socket namespace proves

The node lives in a root-owned directory no non-root principal can write, so
only root could have created it, and `connect(2)` needs write permission on the
0660 node. That authenticates “a root process at a fixed path”, not “a
particular live process”: a root process can replace the endpoint and an
unprivileged client cannot tell. The client therefore also checks internal
report consistency and a live root parent (`spawner-client.js`), and the
identity that matters is never the socket — it is the kernel identity of the
child arriving later over the IPC socket. The `connect(2)` inode-write
behaviour is documented BSD semantics and remains **untested cross-UID**.

## 3. Process lifecycle decision (P1A.4): persistent narrow root listener

The two options were a persistent narrowly scoped root listener and a
launchd-managed one-shot helper. The **persistent listener** is chosen and
documented: launchd keeps one daemon (`dev.kavach.spawner`) alive, it accepts
connections on one socket, and for each request it performs exactly one launch
transition. It is not a one-shot helper and nothing here pretends it is. It is
also not a supervisor: children are not reaped, restarted, watched or
signalled; the listener holds no key material; and the only effect it can have
is the one launch transition below. The alternative was rejected because
launchd socket activation passes a listening descriptor to one process — a
per-request one-shot still needs a persistent acceptor, so “one-shot” would be
a claim, not a design.

Parentage (Option B, unchanged in substance): `ppid == spawner pid` is checked
**only at report time**. While the persistent listener lives, its launched
children are its children; when it exits they are reparented to launchd
(`ppid == 1`). Admission binds `uid:pid:start` and never parentage —
`reserve()` deliberately stores no ppid (`src/ipc/service-admission.js`), so
nothing in process admission depends on a parent pid that reparenting can
change.

## 3a. The privilege transition (P1A.4)

One reviewed function, `runPrivilegeDropSequence`, executed in a per-request
child of the listener (`spawner --drop-exec`, spec on fd 3), ordered:

1. caller must be root,
2. `setgroups([])` — supplementary groups cleared before any gid change,
3. `setgid(agentGid)` — the dedicated group, never wheel,
4. `setuid(agentUid)` — last, irreversible,
5. identity verification (uid/euid/gid/egid all exact),
6. no-regain check (`setuid(0)` must fail; success aborts),
7. groups still empty,
8. `execv` of the fixed runtime with the constructed environment.

Two supporting facts: the listener clears its own supplementary groups at
startup so every child starts with none even before the ordered drop, and the
managed entrypoint performs the self-check half again at startup (`uid ≠ 0`,
real/effective identities equal, `setuid(0)` fails). Parameter validation
(fixed agent uid, gid equals uid, never wheel) runs before any syscall.

**Testing boundary:** every test of this code drives the same function through
an injected syscall adapter — that is simulated ordering validation, not an
OS-level proof. The only executed real path is the unprivileged smoke: the
entrypoint refuses to drop when not root. The actual elevated transition
remains **NOT RUN**.

## 4. Environment and loader

Environment is constructed, never inherited. The allowlist is closed; `DYLD_*`,
`NODE_OPTIONS`, `NODE_PATH`, `LD_*` and shell variables are absent because they
are not copied, not because a denylist remembered them. The child PATH is fixed
and absolute. `cwd` cannot traverse and cannot be a symlink-selected path in the
supported installer (the stage is owned by the service principal and read-only
to the agent).

## 5. Concurrency, timeout and failure behaviour

At most four launches may be in flight; the fifth is refused, not queued.
A launch older than 15 seconds is failed closed. A malformed request, an unknown
field, a wrong ticket, a wrong pid/start, a non-`_kavach` caller, or a report
whose parent is not the spawner is a refusal with a stable code. The spawner has
no "force" or "retry" operation that bypasses validation.

Admission ordering (NEW-3): the child may exec and connect before the Core has
consumed the reservation, but every early connection is HELD — no session, no
capabilities — until `consume()` binds the exact `uid:pid:start`. Usable
authorization exists only after that transition; `reduceLaunchState` in
`src/ipc/service-admission.js` is the explicit state machine. A connection lost
during admission fails closed (`DISCONNECTED`). A stale socket node at startup
is unlinked only if it is a root-owned socket (`staleSocketAction`); anything
else is a refusal.

## 6. Residual risks (not closed by P1A.4)

- **The root listener runs Node** (node builtins only, sealed root-owned app
  tree, closed request schema). A native spawner would shrink the trusted
  runtime; it is deliberately deferred and is the main open question for the
  privileged review.
- No code has been installed or run with privilege; LaunchDaemon ownership and
  `KeepAlive` behaviour are untested on a real machine.
- A compromised root process can replace the spawner. This is inherent to the
  privileged-launch model, not a defect this design can remove.
- Real `setgroups`/`setgid`/`setuid` ordering, the `kavach-peercred` fd handoff
  across uids, and `connect(2)` permission semantics remain unexercised
  cross-UID. Simulated validation proves the order the code performs, not what
  the kernel does.
- The receiving Core must still enforce admission; the spawner report alone is
  not an authorization.
- The managed session's own code remains inside the same Seatbelt profile and is
  not made more trustworthy by this spawner.

## 7. Files reviewed

- `src/runtime/spawner.js` — contract, validators, environment builder,
  privilege plan, report validator, concurrency limiter.
- `src/runtime/spawner-listener.js` — the listener, launch, ordered privilege
  drop, `--drop-exec` child, peer-identity adapters (P1A.4).
- `src/runtime/spawner-client.js` — the Core-side connection client: endpoint
  and ancestry validation, request/report/ticket linkage, fail-closed timeout
  and disconnect (P1A.4).
- `spawner` — the installed entrypoint (listener and `--drop-exec` modes).
- `src/native/kavach-mcp-serve.js` — service-mode client trust verifier and
  drop self-check (P1A.4).
- `src/runtime/install-plan.js` — install order, plist, posture checks.
- `src/ipc/service-admission.js` — reservation/consume/bind/authorize.
- `src/runtime/service-principal.js` — ownership matrix.
- `src/runtime/service-state.js` — trust schema and state allowlist.
- `docs/P1A-02-SERVICE-IDENTITY.md` — identity decision.

## Verdict

The interface is narrow and now implemented as reviewable, user-space-tested
source. It is **not** approved for privileged installation by this review; it
is the subject of a further independent review (P1A.5) and a separately
authorized privileged experiment, which remains NOT RUN.

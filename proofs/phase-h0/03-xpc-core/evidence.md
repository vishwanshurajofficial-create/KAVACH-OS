# H0.3 — XPC Core feasibility (measured)

## Contract

`native/h0.h`. Three operations, none of which accepts a path:

```
openSessionWithReply:                 -> {sessionId, corePid, container, ...}
readSpecimen:(kind) session:(s)       -> kind is a closed enum
readBookmark:(NSData) session:(s)     -> security-scoped bookmark
```

The Core assigns the session (`[[NSUUID UUID] UUIDString]`, stored in its own set).
The client cannot name, reuse or forge one.

## Process identity

| | value |
|---|---|
| host pid | 91674 |
| Core pid | 91678 |
| Core container | `~/Library/Containers/dev.kavach.h0.core3/Data` |
| session | `A56A3F1D-4211-4BB1-9A52-5E13F13FAF29` |
| LAN peer socket | none — `NSXPCConnection initWithServiceName:` inside the bundle |

The Core is a distinct process with a distinct container. It is not the host.

## Strict code-signing requirement

API used: `-[NSXPCConnection setCodeSigningRequirement:]` (`API_AVAILABLE(macos(13.0))`,
present in the SDK 27.0 header) — the NSXPC-level equivalent of
`xpc_connection_set_peer_code_signing_requirement` (C, macOS 12+). Minimum
deployment target for this design is therefore **macOS 13**.

Pinned requirement (ad-hoc can only anchor on the identifier):

```
identifier "dev.kavach.h0.host3"
```

Positive: the host connects, `xpc.session OK`.
Negative: `run/H0Denied.app` (`dev.kavach.h0.denied`) carries the *same* Core and
its client is refused. Kernel-level evidence:

```
H0Core: Code-signing requirement (identifier "dev.kavach.h0.host3") set on connection
H0Core: Received message forbidden due to code signing requirement
```

Client side: `{"session":{"code":"TIMEOUT","detail":"Couldn’t communicate with a helper application."}}`
(`03-xpc-core/denied-client.log`).

The listener also refuses to serve at all when no requirement is pinned
(`refusing connection: no peer requirement is pinned`), so a build that loses the
requirement fails closed instead of silently accepting everyone.

**Strength limitation, recorded rather than hidden:** `identifier` alone is
satisfiable by any binary with that identifier, because ad-hoc signatures have no
team anchor. The production requirement must be
`identifier "…" and anchor apple generic and certificate leaf[subject.OU] = <TEAMID>`,
which is exactly the shape the vendor Kilo bundles already carry
(`06-desktop/evidence.md`). That form is unbuildable on a machine with zero
identities.

## Narrow typed operations

| probe | result |
|---|---|
| `allowed` | `OK` → `CORE-ALLOWED-H0` (read from the Core's own container) |
| `secret` (in the container, outside the operation's allowlist) | `DENIED_BY_OPERATION` |
| `outside` (`../.com.apple.containermanagerd.metadata.plist`) | `OUTSIDE_ROOT` |
| `missing` | `ENOENT` |
| `readAnyFileYouLike` | `OPERATION_UNKNOWN` |
| session `not-a-session` | `SESSION_UNKNOWN` |
| garbage bookmark | `BOOKMARK_INVALID` |

Note the separation of controls: `DENIED_BY_OPERATION` is the *operation*
allowlist refusing a readable file; `OUTSIDE_ROOT` is the Core's own realpath
containment check firing on a path the kernel would have allowed (the parent of
its container is readable). Neither relies on the sandbox verdict.

## No agent-readable PSK

There is no shared secret in this design at all: the service is reached through
the bundle's own XPC namespace, the peer is authenticated by code signature, and
the session is issued by the Core. No file, environment variable or keychain item
holds a reusable credential. The Phase F PSK cannot be reached from this path
because this path never reads it.

## No arbitrary file-read RPC

There is no operation that takes a path, a directory, a glob or an offset. The
closed enum maps to fixed relative paths inside a root the Core owns. A future
method is closed until it is added to `specimenTable()`, mirroring the
`METHOD_CLASS` default-closed policy from Phase G1.

## Verdict

`PASS` for transport, peer authentication, session issuance, operation
narrowness, containment and fail-closed behaviour — with the caveat that the
requirement's *strength* is ad-hoc (`identifier` only) and the resource it can
reach is its own container, because no grant entitlement is honoured
(`02-app-sandbox/evidence.md`).

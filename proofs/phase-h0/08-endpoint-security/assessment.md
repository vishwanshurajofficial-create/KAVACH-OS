# H0.8 — Endpoint Security: written assessment only

No entitlement was requested, no SIP setting was touched, no system extension was
built or installed, and no security posture on this machine was changed.

## What ES is

`EndpointSecurity.framework` provides an ES client (a system extension) with
`AUTH_*` and `NOTIFY_*` event streams for process, file and socket activity.
`AUTH_EXEC` and `AUTH_OPEN` (with `ES_AUTH_OPEN_*` flags) can **deny**, which is
what makes ES interesting as an alternative to a per-process sandbox profile.

## Requirements to even start

1. `com.apple.developer.endpoint-security.client` entitlement, granted by Apple
   per-team after review — not self-signable, and not obtainable on a machine with
   zero identities.
2. A signed system extension (`com.apple.developer.system-extension.install` plus
   a Network/Endpoint Security extension), distributed and approved through MDM or
   the user's explicit consent.
3. SIP enabled and the extension installed at the system level; the ES client runs
   as root with a wide view of the machine.
4. `es_new_client` fails closed if the entitlement is absent or the extension is
   not approved — there is no unprivileged fallback.

## Fit against KAVACH's requirements

| requirement | ES assessment |
|---|---|
| confine a specific process tree | possible via `AUTH_EXEC`/`AUTH_OPEN`, but the *policy* has to be written against a path/identity you already trust — i.e. it moves the policy out of the kernel profile into an event consumer |
| "the agent holds no read primitive" | ES can deny `AUTH_OPEN`, but it does not cover every path to bytes (`mmap` of an already-open fd, `sendfile`, some `openat` variants depend on flags), so it cannot by itself prove "no read primitive" |
| no reusable secret | orthogonal; ES changes nothing about IPC identity |
| fail-closed | yes, if the client dies the events it subscribed to are denied (dead-client semantics), which is a genuine strength |
| deployment | system-wide, root, MDM/approval gated; a much larger trust surface than a sandbox profile, and it makes KAVACH a machine-level component rather than an app-level one |
| auditability | ES events are a rich log source; it could strengthen the Flight Recorder, but it is not a substitute for the enforcement boundary |

## Assessment

ES is technically the most capable enforcement point available on macOS and would
close the LaunchServices pivot (an `AUTH_EXEC` of `/usr/bin/open` can be denied
with the same policy shape as the current Seatbelt rule). It is **not** a
drop-in replacement for the current design:

- it needs an Apple-granted entitlement and a system extension, so it cannot be
  evaluated on this machine at all;
- it re-implements the policy in user space on top of an event stream, which is a
  larger and more subtle surface than a declarative Seatbelt profile;
- it does not by itself establish the "no read primitive" property.

Recommendation: keep it as a candidate *future* enforcement backend, and only
pursue it as its own milestone with the entitlement in hand. Nothing in this
milestone depends on it.

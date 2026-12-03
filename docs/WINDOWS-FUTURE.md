# Windows future architecture (documented, not implemented)

KAVACH targets macOS only today. This note records the researched requirements
for a future Windows enforcement backend so the shared design can stay
OS-agnostic without pretending the platform already exists.

## Shared, OS-independent concepts (portable today)

- **Policy and capability model** — allowlists, default-deny, policy digests
  (`kavach.policy/v1`).
- **Evidence chain** — canonical records, hash links, verification
  (`kavach.evidence/v2`). Byte-level and already platform-neutral.
- **Trust/signing** — ed25519 anchors, signed responses, replay protection
  (trust-epoch envelopes).
- **Decision semantics** — ALLOW/DENY codes, fail-closed behaviour.

These live behind small interfaces; none of them read a POSIX path.

## Windows enforcement mapping (to be built and tested, per item)

| macOS mechanism | Windows candidate | Notes / risks |
| --- | --- | --- |
| Seatbelt profile (`sandbox-exec`) | **AppContainer** (UWP-style sandbox) + **restricted tokens** | AppContainer gives named-capability filesystem/network restrictions; restricted tokens drop privileges/groups. Combination is the realistic analogue of a Seatbelt profile. |
| Managed process tree | **Job Objects** | Kill-on-close job containment for the agent tree; limits and accounting. |
| Kernel peer identity (`LOCAL_PEERCRED`/helper) | Named-pipe peer identity (`GetNamedPipeClientProcessId` + token query) | Must bind identity to the pipe handle, not to client-supplied data. Replay/TOCTOU rules carry over. |
| Root launch spawner + privilege drop | **Windows Service** (LocalService) + per-session restricted child | Service SCM is the analogue of launchd; privilege drop maps to token reduction, not `setuid`. |
| File protection (owner/mode, O_NOFOLLOW) | NTFS **ACLs** + `FILE_FLAG_OPEN_REPARSE_POINT` | Reparse points are the symlink analogue; ACL inheritance needs explicit review. |
| LaunchServices pivot (F1) | ShellExecute/COM activation pivots | A different surface; must be re-measured, not assumed equivalent. |

## Native helper design

Same shape: a tiny audited C binary that answers "who owns this handle" from the
kernel, pinned by digest at install. On Windows it would wrap named-pipe and
process-token queries; the pinning and no-prebuilt policy carry over unchanged.

## Rule for the port

Every macOS guarantee must be **re-proven on Windows** with the same evidence
discipline (measured results, fail-closed tests, no simulated OS proof). Until
then: no Windows claim, no Windows artifact, and the installer refuses
non-macOS platforms outright.

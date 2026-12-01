# P1A-02 — Canonical service identity and ownership contract

Status: **decided in source; not applied to this machine**. No account or group
was created, and no privileged operation was run.

## Decision

The Core runs as a dedicated role account, **`_kavach`**, in its own group of the
same name. It is not root, not the agent uid (`501`), and not an administrator.

| Property | Value |
| --- | --- |
| Account name | `_kavach` |
| Group name | `_kavach` |
| uid / gid | dynamically allocated in `300–499`, never hard-coded (`gid == uid`) |
| Shell | `/usr/bin/false` |
| Home | `/var/empty` |
| Login | not permitted |

The allocator (`allocateServiceUid`) refuses taken uids, the agent uid, root, and
anything outside the role range. A collision between an existing account and the
expected uid is a refusal (`detectIdentityCollision`), not a rename.

## Why separate principals

Stage 2G showed that an authorizing Core in the agent's uid cannot hold a secret
the agent cannot read: same uid means the agent can read the key, the database
and the PSK. The service Core therefore runs in a different uid and keeps the
only copy of its signing key. The agent reaches it through a socket that is
world-connectable but only admits a specific launched process (peercred +
one-time admission).

## Ownership matrix (summary)

Full matrix: `OWNERSHIP_MATRIX` in `src/runtime/service-principal.js`.

| Resource | Owner | Mode | Boundary |
| --- | --- | --- | --- |
| `/Library/Application Support/KAVACH` | root:wheel | 0755 | trusted parent |
| `app` | root:wheel | 0755 | code the agent runs but cannot replace |
| `app/src/service-server.js` | root:wheel | 0444 | read-only Core entrypoint |
| `app/spawner` | root:wheel | 0555 | launch authority |
| `state` | `_kavach` | 0700 | secrets and evidence |
| `state/core-response-signing-key.pem` | `_kavach` | 0600 | never readable by agent |
| `state/trust.json` | `_kavach` | 0600 | trust epoch |
| `state/events.db` | `_kavach` | 0600 | evidence |
| `state/ipc-psk` | `_kavach` | 0600 | legacy clients only |
| `sock` | `_kavach` | 0711 | traversal without listing |
| `sock/core.sock` | `_kavach` | **0666** | peercred + admission is the control |
| `priv` | root:wheel | 0700 | spawner control socket only |
| `stage` | `_kavach` | 0700 + ACL `501:r-x` | read-only launch material |
| `run`, `workspace`, `logs`, `tmp`, `export` | `_kavach` | 0700 | service-private |

The socket node is deliberately `0666` inside a `0711` directory. File mode on a
Unix socket is not an authorization decision — the kernel peer credential is.
World-connectable is required for the uid-501 agent, and the Core refuses any
peer whose kernel uid is not the fixed agent uid. Hiding the node behind `0600`
would only move the check to a capability the agent does not have.

## Trust dependency

The service state is trusted only when its parent chain is root-owned and not
agent-writable (`validateAncestorChain`). The state directory, trust record and
signing key are verified before the socket exists. A missing or damaged trust
record is `recovery_required`, not a reason to regenerate a key.

## Not done here

- `dscl`/`sysadminctl` account creation is **not run**.
- The uid is not chosen until install time; the plan prints the allocated value.
- No ACL has been applied. `chmod +a` and `ls -le` verification remain a
  privileged install step.
- Code signing availability on this host is `0` valid identities, so the app
  closure cannot be Developer-ID signed; the install manifest records hashes
  instead and states that limitation.

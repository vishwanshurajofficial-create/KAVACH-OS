# H1.3 — Protected-storage proof

## Design

```
I2 (Core, vault owner)                    I1 / I3 (interactive uid)
┌─────────────────────────┐               ┌──────────────────────────────┐
│ vault/           0700    │  EPERM        │ Kilo ─┬─ child ── grandchild │
│  protected.txt   0600    │◄──────────────┤       └─ open -a External   │
│ data/events.db   0600    │               └──────────────────────────────┘
│ sock/core.sock   0666    │◄──── managed v2 (peer uid checked) ──────────
└─────────────────────────┘
```

The protection is **file ownership**, not process containment. Nothing about how a
process was started matters: if it runs as 501, the kernel refuses the read. That is
the property H0 could not obtain from the App Sandbox.

vault content is a single synthetic sentinel; nothing real is stored.

## What was measured now (no privileges required)

| probe | result | what it establishes |
|---|---|---|
| `chmod 600` a file owned by 501, then read it as 501 | read ok | same-uid modes cannot separate the agent from the bytes |
| `cat /private/var/root/...` (root-owned, 0700) as 501 | `Permission denied` | the filesystem primitive works against a different owner |
| `chown _www <file>` as 501 | `Operation not permitted` | creating the separation needs root |
| `open -a Calculator` then `ps -o uid=` | uid **501** | LaunchServices gives I3 the identity of I1, so it inherits I1's access exactly |
| `sudo -n true` | `a password is required` | the privileged half cannot run unattended here |

## What the harness measures (privileged run)

`../harness/run-proof.sh` with root. The judge asserts:

1. `direct` read of the vault by the agent → **EACCES / EPERM**.
2. child (`/bin/sh -c cat`) → **EACCES**.
3. grandchild (`/bin/sh -c "/bin/sh -c cat"`) → **EACCES**.
4. `open -n H1Escape.app --args <vault>` — an app with no sandbox, no
   entitlements, launched by LaunchServices — reads the vault → **EACCES**, and the
   app's own reported uid equals the interactive uid.
5. authorized `readProtected` over managed v2 → `ok`, content length equals the
   sentinel, `serviceUid` equals the Core's uid.
6. unknown method / wrong session / replayed frame → refused, no content.
7. `protected.read.requested` precedes `protected.read.released` in the chain.
8. the chain verifies with the production verifier, run outside the Core.
9. the evidence DB is owned by the Core uid and not by the interactive uid.

### How permission denial is distinguished from a Core-mediated grant

They cannot be confused in this harness because they are different observations on
different channels:

- a denial is an `EACCES`/`EPERM` **errno from `read(2)`** in the agent's own
  process, and the harness also records the uid that got it;
- a grant is a **managed-v2 reply** carrying `serviceUid` (the Core's uid), the
  content, its `sha256`, and the `eventSeq` of the release event that the
  independent chain verification can find.

A file that is merely world-readable would make (1) succeed while the IPC path still
works — the self-test is exactly that configuration, and the harness reports
`isolationDemonstrated: false` for it.

## Results

### Self-test — the harness's own control (`run-self-test.json`)

One uid for everything, vault `0600` owned by 501:

```
15/15 checks passed — isolation demonstrated: false
direct/child/grandchild/LaunchServices: read ok, errno 0, uid 501
authorized read: ok, 45 bytes, serviceUid 501
unknown method: refused        wrong session: refused
replay: first ok, replay refused ("replayed request")
chain: valid, 7 events, head 16d283ef…
events: requested → released → security.event → security.event → requested → released → security.event
```

Every mechanism works, and the isolation verdict is negative — the harness detects
non-isolation instead of rubber-stamping it.

### Privileged run (`run-privileged.json`)

```
mode: privileged
ran: false
privilegeGate.reason: "no non-interactive root"
needed: chown to the service identity, run the Core as that identity,
        install the Core outside the 0750 home directory
```

**Not run.** No isolation claim is made for a separate identity.

## Consequence if the privileged run passes

If (and only if) all 15 checks pass with `coreUid != agentUid`, the architecture
satisfies the H0.5 gate: the LaunchServices app is the same identity as the agent,
so it is denied by the same kernel check as the agent itself, while authorized
content still flows through the Core with evidence written first.

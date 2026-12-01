# Phase H1 — separate-identity protected storage, feasibility

Question: does putting the protected store behind a **different user identity**
survive the LaunchServices escape that killed the App Sandbox candidate in H0?

Status: **the mechanism is validated, the privileged gate is not passed.** This
machine has no root and no second identity, so the decisive run is blocked. The
harness that produces the evidence is built, self-tested end to end, and fails
closed at the privilege gate.

- Decision record: [`../../PHASE-H1-ARCHITECTURE-DECISION.md`](../../PHASE-H1-ARCHITECTURE-DECISION.md)
- Reproduce the gate: `./harness/run-proof.sh`
- Reproduce the mechanism: `./harness/run-proof.sh --self-test`

## Layout

| Path | Contents |
|---|---|
| `01-threat-model/` | three identities, resource ownership, what counts as protected storage |
| `02-launchd/` | `UserName`/`GroupName` facts, lifecycle, file ownership, exact install privileges |
| `03-protected-storage/` | storage design, `03-protected-storage/run-self-test.json` (mechanism), `03-protected-storage/run-privileged.json` (gate) |
| `04-ipc-evidence/` | managed v2 / peer identity / evidence compatibility across a UID boundary |
| `05-compatibility/` | workspace, git, config, imports/exports, TCC, crash recovery |
| `06-alternatives/` | A Seatbelt, B separate-UID Core, C Endpoint Security, D hybrid |
| `07-acceptance/` | checklist, privileges, upgrade/rollback, go/no-go |
| `harness/` | the proof: `harness/run-proof.sh`, `harness/proof-core.mjs`, `harness/agent-probe.mjs`, `harness/escape.m`, `harness/verify-chain.mjs` |

## What the harness does

`harness/proof-core.mjs` runs as the service identity, owns a `0600` vault, and serves
managed protocol v2 to a peer whose **kernel-reported uid** matches the configured
agent uid. `harness/agent-probe.mjs` runs as the interactive user and tries four routes to
the vault (direct, child, grandchild, LaunchServices app) plus four IPC routes
(authorized read, unknown method, wrong session, replayed frame). The judge reads
the Flight Recorder chain independently and asserts the request event precedes the
release event.

`--self-test` runs the identical flow with one uid for everything. Every mechanism
check must pass and every isolation check must **fail** — that is how the harness
proves it can tell an isolated vault from a non-isolated one instead of always
agreeing with itself.

`run/` is scratch: `H1Escape.app` (built by the harness), the logs, and
`secret-0600.txt` — the 17-byte fixture from the measured negative control (readable
by uid 501 at mode 0600). The empty `vault/`, `sock/`, `data/` directories are
recreated per run and torn down by the privileged branch.

No production path is touched, no user or LaunchDaemon is created, and the
privileged branch tears down everything it stages.

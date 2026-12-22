# KAVACH — Security Command Centre

A local desktop interface for the KAVACH OS CLI in this working tree (root
`package.json` version 1.0.0). It is a presentation and inspection layer: every
security decision and diagnostic in this interface comes from that CLI or from
the Core's IPC channel, and sessions and evidence rows are read from the Core's
evidence store through a read-only projection. The bridge's default CLI path is
this repository's `src/cli.js`; the only way to point it elsewhere is the
`KAVACH_UI_CLI` environment variable (used by tests and the disposable demo;
no UI control writes it). It does not select a versioned binary and does not
assume any published executable. The version the interface reports comes from
the `package.json` whose `bin` entry owns the active CLI, and the interface
marks whether that is this checkout or an override; if no manifest matches, the
version is shown as unknown rather than borrowed from this checkout.

It is **not** a second security engine, it does not install a privileged service,
and it does not call any cloud API.

## Provenance

This repository is on the `feat/kavach-desktop-ui` branch. It has no git tags
and no remotes, and no published release or artifact is verified from it. A
separate local v0.2.0 candidate snapshot exists outside this repository; it is
not a published artifact. Working-tree tests exercise read-only v2 sessions and
rows produced by that candidate, but that is not a compatibility or release
claim about it. The code measured here is the working tree. See
`SECURITY-CLAIMS.md` and `TEST-REPORT.md` for what was measured and what was not.

## What it is

- A Vite + React + TypeScript renderer running on `127.0.0.1:5273`.
- A local Node bridge on `127.0.0.1:8791` that the renderer talks to over
  `/api`. It is the only runtime code that spawns the CLI or contacts the Core;
  the development and demo scripts under `scripts/` start local processes for
  those workflows.
- Seven screens: Overview, Agent Sessions, Security Activity, Policies,
  Evidence, Diagnostics, Settings.

## State, permissions and shutdown

The Core keeps its state under `~/.kavach` by default (database, socket and
shared PSK) and validates the paths before using them. A missing default state
or database directory is created 0700; an existing permissive `~/.kavach` owned
by you is tightened to 0700, while another owner is refused. An **existing**
custom state or database directory must already be owner-only 0700 — create it
that way, or the Core refuses to start rather than changing its mode; a missing
directory is created 0700. The database, `-wal`/`-shm` sidecars and PSK file
must be 0600; symlinked state, database and PSK paths and entries owned by
another user are rejected, and reading or provisioning the PSK validates and
tightens it. The socket directory may be owner-only 0700 or a shared sticky
directory such as `/tmp`; a final symlink is resolved and its target validated,
and a missing socket directory is created 0700. These are cooperative checks,
not an atomic boundary, and they do not harden arbitrary custom directories: a
same-UID process can still replace a path between the check and its use. See
`LIMITATIONS.md` and `SECURITY-CLAIMS.md`.

On shutdown the Core unpublishes the socket and waits for accepted connections
to finish (bounded by `drainTimeout`, default 1000 ms) before closing the
recorder; the daemon and the CLI await that drain. A handler that does not
settle is force-closed at the timeout, so the drain is bounded, not a guarantee
that every in-flight request completes.

## Run it

Requires Node.js 24.21.0 on macOS (Apple Silicon); the Core uses the built-in
`node:sqlite` module and the tested runtime is Node 24.21.0. Neither package
declares `engines`, so this is a tested requirement, not an enforced one.

```bash
cd desktop
npm install
npm run dev
```

`npm run dev` starts the bridge and the renderer together and opens nothing by
itself; browse to `http://127.0.0.1:5273`.

To exercise the interface against a seeded demo store (and keep it away from
your real `~/.kavach`), from the `desktop` directory:

```bash
export HOME="$(mktemp -d /tmp/kavach-demo-home.XXXXXX)"
node ../src/cli.js provision-psk
node scripts/seed-demo.mjs        # copies ~/.kavach/events.db (or legacy kavach.db)
                                  # if present, writes fixture sessions through the
                                  # Core, and starts a demo Core under
                                  # /tmp/kavach-ui-audit/demo-home
```

Then start the bridge and renderer against the demo paths and open
`http://127.0.0.1:5273`:

```bash
KAVACH_UI_INSTANCE="demo" \
KAVACH_DB_PATH=/tmp/kavach-ui-audit/demo-home/events.db \
KAVACH_IPC_SOCKET=/tmp/kavach-ui-audit/demo-home/core.sock \
npm run dev
```

After `npm run build`, `node bridge/server.mjs` with the same variables serves
the built renderer on `http://127.0.0.1:8791`. Skip the disposable `HOME` steps
if you want the demo to use your own PSK and copy your recorded database.

The instance label is rendered in the interface header so a demo store can never
be mistaken for the real one.

## Checks

```bash
npm run typecheck   # tsc --noEmit -p tsconfig.json
npm test            # node --test — CLI boundary and CLI source, bridge HTTP,
                    # verification states, projection, insights and the Core wire
                    # path
npm run build       # typecheck + vite build
```

The Kilo integration suite is kept as a separate root-level check and is **not**
part of the root `npm test`; `npm run test:kilo` is the maintained command:

```bash
# from the repository root
npm run test:kilo
# equivalent explicit form
node --test --import ./test/fixtures/isolate-home.mjs test/kilo-integration.test.js
```

It uses the `@kilocode/plugin` dependency declared in `package.json` (installed
by `npm install`), so it is clean-clone-safe after dependencies are installed; a
`.kilo/node_modules` checkout is not required. It exercises the managed Kilo CLI
session path (L1) and the legacy channel's refusal of protected reads; it does
not make Kilo Desktop integration supported. The separate `npm run test:managed`
proof is host-conditional: it needs a real Kilo CLI and `sandbox-exec` and skips
where either is absent (it passes here, 1 test). Root suites and measured counts
are in `TEST-REPORT.md`.

## What this interface cannot do

- It cannot start or manage the long-running Core. Start the Core first; the
  interface reports `CORE CLOSED` until it is answering. When no socket exists,
  chain verification or policy evaluation may fall back to a CLI call that builds
  a short-lived Core of its own; the bridge never displaces an existing socket.
- It cannot modify policy. There is no supported write path, so Policies is
  read-only and the evaluator calls the real engine.
- It cannot launch Kilo, and it does not implement a Service mode. A managed Kilo
  CLI session path exists in the working tree (L1, exercised by the Kilo suite
  and `npm run prove:managed`), but this interface does not expose it; Kilo
  Desktop integration is NO-GO.
- It does not update or uninstall KAVACH. Those are CLI operations with their
  own confirmation contracts.
- It does not claim macOS Apple Silicon protection on other platforms; the header
  and the posture panel say what the CLI says.

See `SECURITY-CLAIMS.md` before describing what this interface guarantees.

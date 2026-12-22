# Architecture

```
┌─────────────────────────────── Chromium (renderer) ───────────────────────────┐
│ React 19 + TypeScript, Vite                                                   │
│   /api/*  ── proxied by Vite to 127.0.0.1:8791                                │
└───────────────────────────────────┬───────────────────────────────────────────┘
                                    │ HTTP, JSON only
┌───────────────────────────────────▼───────────────────────────────────────────┐
│ bridge/server.mjs — 127.0.0.1:8791 only                                        │
│  · origin allowlist, x-kavach-ui header on every POST, 64 KiB body cap         │
│  · no shell, no route that writes to the evidence store                         │
│                                                                               │
│  bridge/core.mjs        bridge/projection.mjs       bridge/cli.mjs              │
│  PSK-authenticated IPC   read-only SQLite views    allowlisted argv, spawn only │
│  to a running Core       of the events store       the KAVACH CLI               │
└─────────┬──────────────────────────┬──────────────────────────┬─────────────────┘
          │ IPC (psK channel)        │ PRAGMA query_only         │ child process
┌─────────▼──────────┐    ┌──────────▼───────────┐   ┌───────────▼──────────────┐
│ KAVACH Core         │    │ ~/.kavach/events.db  │   │ node src/cli.js <command> │
│ (working tree)       │    │ (v1; v2 read-only)   │   │ (working tree)            │
└──────────────────────┘    └───────────────────────┘   └───────────────────────────┘
```

## Why a local bridge and not a native shell

The brief preferred Tauri 2. This machine has no Rust toolchain and no full
Xcode, so `cargo tauri` cannot build here. The native boundary is therefore a
local Node process. That keeps the same split — renderer holds no privileged
logic, the boundary owns every process and file access — without adding tooling
the machine cannot run.

## Data flow

1. The renderer calls `GET /api/state`, `/api/overview` and friends. It never
   receives a path, a command line or a secret it could pass back.
2. The bridge resolves every path itself (`bridge/config.mjs`), once, from the
   repository it lives in plus an allowlist of environment variables used by
   tests and the disposable demo instance. The active CLI is `KAVACH_UI_CLI` if
   set, otherwise this repository's `src/cli.js`. No versioned binary is selected
   and no published v0.2.0 executable is assumed.
3. Live reads prefer the Core: the bridge opens a legacy psK-authenticated IPC
   connection (`createIPCClient`) and calls only an allowlisted read method
   (`health`, `getEvents`, `countEvents`, `verifyChain`, `getHead`,
   `evaluatePolicy`). The PSK comes from `~/.kavach/ipc-psk`. The bridge never
   calls `readProtected`, `capability`, `launchAgent`, `registerManagedSession`
   or any evidence-write method.
4. The psK channel authenticates possession of a key file, not a process; the
   managed channel (kernel peer identity) is what agents use. The bridge does not
   claim the psK channel is replay-resistant: a captured `evaluatePolicy` frame
   can be answered again. Legacy `launchAgent` and `startSession` side effects
   are protected against byte-identical replay by durable request-bound
   idempotency in the Core; the bridge does not call them. Details are in
   `SECURITY-CLAIMS.md`.
5. When no Core is running, **some** reads fall back to the CLI. The CLI builds
   a Core per invocation and fails with `EADDRINUSE` when a Core is running, so
   the fallback is only used when there is no socket to displace. The
   working-tree fix for `CORE-SOCKET` makes stop() unlink only a socket whose
   device and inode this instance published. That is cooperative-process
   protection, not an atomic ownership boundary. The bridge still refuses the
   fallback whenever a socket path exists, because a second Core cannot bind
   over a live or stale path, and stale-socket recovery is not implemented. The
   Core also validates its state paths before use: the default `~/.kavach` and
   default database directory are created or tightened to 0700, a missing custom
   directory is created 0700 while an existing custom state or database directory
   must already be 0700, the database/`-wal`/`-shm` and PSK files must be 0600,
   symlinked state/database/PSK paths are rejected, and the socket directory must
   be owner-only 0700 or a shared sticky directory (a final socket-directory
   symlink is resolved first; a missing socket directory is created 0700). These
   are cooperative checks, not an atomic boundary; same-UID replacement between
   check and use remains possible. On shutdown,
   `Core.stop()` unpublishes the socket and awaits accepted connections up to
   `drainTimeout`; the daemon and the CLI await `Core.stop()`. See
   `SECURITY-CLAIMS.md` and `LIMITATIONS.md`.
6. Enumeration (sessions, events) is not a CLI command. The bridge reads the
   evidence store through a read-only SQLite projection (`PRAGMA query_only`),
   bounded row counts, `LIKE`-escaped search and a payload character cap.
   Sessions are the union of event rows, `hash_head`, `session_registry` and
   `evidence_sessions`, so a registered session with no events yet is still
   listed (verification can then report `empty`). When v2 metadata exists it is
   authoritative over v1, matching the Core
   (`evidence_sessions || session_registry`); a v2-only session is listed even
   though this tree has no v2 writer.
7. Verification always comes from `verifyChain`. Reading an event is never
   presented as verifying it; the two are separate controls in the interface.
   The bridge normalises the result through `src/lib/verification.mjs`: only
   `state === 'verified'` is green and only it carries `valid: true`. `empty`,
   `incomplete`, `corrupted`, `unsupported` and `unavailable` stay distinct.
   The reader verifies v1 rows with the legacy hash and v2 rows with the v2
   envelope and `evidence_sessions` registry, without rewriting either. Unknown
   schema versions are reported as unsupported, never as corruption. There is no
   v2 writer in this tree; the working-tree writer still appends v1 rows and
   refuses to append to a session carrying v2 evidence.

## API contract for sessions and verification

- `GET /api/sessions` returns rows from the four-source union above. Each row
  carries `events`, `firstSeq`, `lastSeq`, `firstSeen`, `lastSeen`,
  `firstTimestamp`, `lastTimestamp`, `kinds`, `head`, `headSource`
  (`hash_head`, `session_registry`, `evidence_sessions` or `null`), `registered`,
  `registryEventCount` and `actor` (`{ type, id }` or `null`). Listing a session
  is a read, not a verification.
- `POST /api/chain/verify` takes `{ sessionId }` and returns the normalised
  contract: `state` (one of the six), `valid`, `known`, `events`, `lastValidSeq`,
  `corruptedSeq`, `reason`, `headSeq`, `headHash`, `schemaVersions`, plus the
  bridge's `via` (`core`, `cli` or `none`), `durationMs` and nullable `warning`.
  `valid` is true only when `state === 'verified'`; an undeclared or legacy
  payload (including `{ valid: true }` alone) is not trusted and normalises to
  `unavailable`.
- `GET /api/state` reports the version declared by the package manifest that
  owns the active CLI (`app.cliVersion`, with its manifest path in
  `app.cliVersionSource`), whether that CLI is this checkout or an override
  (`app.cliSource`), the checkout's own version separately
  (`app.checkoutVersion`, 1.0.0), the desktop version, and `paths.cli`. With the
  default CLI, `cliVersion` is 1.0.0 from this repository's `package.json`; for
  an override it is the override's own manifest version, or `null` when no
  manifest owns it — never this checkout's version. It does not claim a
  published release version for either.

## Files

| File | Responsibility |
| --- | --- |
| `bridge/config.mjs` | fixed paths, allowlisted env overrides, instance label |
| `bridge/cli.mjs` | the only `spawn`; allowlist, argv arrays, 512 KiB cap, 15 s timeout, SIGKILL, redaction, JSON extraction |
| `bridge/core.mjs` | IPC probe and allowlisted Core calls |
| `bridge/projection.mjs` | read-only evidence projection, severity classification |
| `bridge/preflight.mjs` | real installation checks, one per line |
| `bridge/insights.mjs` | deterministic suggestions from real state |
| `bridge/server.mjs` | HTTP routes, guards, static hosting of `dist/` |
| `src/lib/api.ts` | typed client for the routes above |
| `src/lib/verification.mjs` | the six verification states and their labels, tones and normalisation; pure and shared by the bridge and the screens |
| `src/lib/claims.ts` | the claim ledger and its sources |
| `src/screens/*` | the seven screens |

## Rendering

`vite build` emits `desktop/dist`; the bridge serves it so the built interface is
one bridge process plus the CLI in this working tree. There is no Electron or
Tauri packaging step in this tree. During development Vite serves the renderer
and proxies `/api` to the bridge.

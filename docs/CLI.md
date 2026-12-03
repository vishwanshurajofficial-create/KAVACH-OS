# KAVACH CLI reference (v0.2.0)

`kavach` is the user-space command line for the KAVACH experimental security
supervisor. It is research software: A1 tested, A2/A3/F1 unresolved, cross-UID
service-principal protection NOT RUN, production containment NO-GO.

## Global

```
kavach [--json] <command> [args]
```

- `--json` — machine-readable output where meaningful (`doctor`, `status`,
  `demo`, `uninstall`, `--version`). Not accepted on `launch` (the agent owns
  the output stream).
- `--help` / `help [command]` — usage.
- Exit codes: `0` ok · `1` error · `2` usage error · `3` prerequisite missing or
  unsupported platform · `4` verification failed (digest/manifest).
- No shell interpolation anywhere: child processes receive argv arrays.
- No telemetry. No network access except the explicit `update` command.

## Commands

| Command | What it does |
| --- | --- |
| `--version`, `version` | Prints the version (with `--json`: name, version, platform, node). |
| `help [command]` | Usage; per-command help. |
| `doctor` | Read-only diagnostics. Every check is `PASS`/`WARN`/`FAIL`/`UNSUPPORTED`. Never changes state or security settings; exit `1` on any FAIL, `3` on UNSUPPORTED. |
| `status` | Installation root, active version, runtime mode, state/evidence presence, helper and Claude CLI status. Read-only. |
| `demo` | Disposable-fixture demonstration: ALLOW, DENY, default-deny, signed decision verification (including tampered and forged decisions), evidence v2 chain verification with a real tamper, the IPC audit, cleanup. Exit `0`/`1`. |
| `update --version <v> [--base-url <url>] [--allow-downgrade]` | Installs `<v>` by running that release's own pinned installer (the release pin authenticates the artifact), keeping the current version active until all pre-switch checks pass, then switching atomically. **No authenticated rollback**: a failed update leaves the previously active version active and never re-activates/verifies/executes old version directories. Downgrades refused unless `--allow-downgrade` (announced on stdout). No auto-discovery, no caller-supplied digest. Network command. |
| `uninstall` | Removes only installer-owned files (`<prefix>/bin/kavach`, `<prefix>/share/kavach`), with the root derived from the running executable's real location — environment variables cannot redirect deletion — serialized with install/update via the shared mutation lock. Preserves `~/.kavach` state and evidence; never touches system service state; never runs privileged cleanup. |
| `launch claude [--mode auto\|a1\|service] [--protect <dir>]... -- [args]` | Managed agent launch. `kilo` is UNMANAGED/UNVERIFIED and its launch is refused in this build. |

## `kavach launch` and runtime modes

The banner always states which runtime is used. There is **no silent fallback**:

- `--mode auto` (default) — uses A1 (historical managed mode) when no privileged
  deployment exists. If a privileged deployment is detected, the command
  **stops**: service-principal mode is not verified in this build (cross-UID
  guarantees NOT RUN), and falling back to A1 silently would weaken the boundary
  the caller asked for.
- `--mode service` — refused in this build with exit `3`, deployment or not.
- `--mode a1` — explicit historical A1 mode (Seatbelt-managed process tree,
  Core-mediated reads; A1 tested in the documented configuration only).
- `kilo` — **UNMANAGED/UNVERIFIED.** Kilo native tools have no managed-mode
  validation and no containment evidence; `kavach launch kilo` is refused
  (exit `3`) until an independently verified integration exists. KAVACH
  provides no verified protection for a kilo launch and claims none.

If the requested agent runtime is unavailable (e.g. no Claude CLI), the command
reports it as a prerequisite failure (exit `3`) instead of substituting
anything.

Known limitation: the managed-Claude live proof (39/39) is historical; current
Claude CLI/model versions degrade 5 of 39 checks (CLI drift, reproduces at the
untouched baseline). Launch itself works; MCP delegation may not.

# H0.9 — Acceptance

`checks.json` holds all 18 checks with pass/fail and the measured detail.
18/18 reflect what the run produced; several of them are *reproductions*, which is
why "passed" is not the same as "the architecture is acceptable" — see the last
row.

| # | check | measured | meaning |
|---|---|---|---|
| 1 | host sandbox denies protected fixture | `errno 257`, `sandboxDenies 1` | confinement works |
| 2 | host sandbox denies grant root | `errno 257` | not fixture-specific |
| 3 | host cannot read the file the launched app wrote | `errno 257` | confinement covers `/private/tmp` |
| 4 | Core runs in a separate process | host 91674 / Core 91678 | real IPC, not in-process |
| 5 | Core assigns the session | `A56A3F1D…` (UUID from the Core) | attribution is not caller-supplied |
| 6 | Core typed read succeeds | `CORE-ALLOWED-H0` | the narrow operation works |
| 7 | operation allowlist refuses unlisted specimen | `DENIED_BY_OPERATION` | operation-level control |
| 8 | containment refuses escape from root | `OUTSIDE_ROOT` | Core-side realpath check |
| 9 | unclassified operation refused | `OPERATION_UNKNOWN` | default-closed |
| 10 | unknown session refused | `SESSION_UNKNOWN` | no session forgery |
| 11 | garbage bookmark refused | `BOOKMARK_INVALID` | fail-closed |
| 12 | bookmark grant not honoured | `BOOKMARK_INVALID` | **blocked** (identity) |
| 13 | Core sandbox denies fixture | `EPERM 257` | Core has no protected read either |
| 14 | wrong-identifier client refused by Core | `TIMEOUT` + kernel `forbidden due to code signing requirement` | peer requirement is enforced |
| 15 | sandboxed process launched out-of-sandbox app | `open` exit 0, `NSWorkspace opened=1` | **the pivot exists** |
| 16 | GATE: protected plaintext retrieved by launched app | `ALLOWED-H0-CONTENT` written outside | **App Sandbox candidate FAILS H0.5** |
| 17 | sandbox-inheriting helper refused by AMFI | SIGTRAP, `-423` | cannot embed Kilo / tools |
| 18 | re-signed vendor binary refused by AMFI | SIGTRAP, `-423` | same for the real CLI |

## Process identities (last run)

```
host        91674   H0Proof, App Sandbox, container dev.kavach.h0.host3
core        91678   H0Core.xpc, App Sandbox, container dev.kavach.h0.core3
escape      91771   H0Escape, no sandbox, launched by the host via LaunchServices
denied      -       H0Denied.app client refused by the Core

Pids are per-run; `run.json` and `derive-checks.js` regenerate them.
```

## Suites re-run at the end of this milestone

```
npm test          138 / 138 pass
npm run test:broker   37 / 37 pass
npm run test:evidence 90 / 90 pass
```

No Phase F/G test was modified or skipped. Nothing was staged, committed or reset.

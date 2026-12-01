# H0.1 — Baseline preservation

Raw: `baseline.json`. Captured before any H0 build.

| item | value |
|---|---|
| repo | `$HOME/Desktop/KAVACH OS` |
| HEAD | `9e40620b8516322dd9589e30a131fbee6a0db50a` |
| branch | `p1-time-travel` |
| dirty / untracked entries | **45** (recorded in `baseline.json`, all preserved; none staged, reset, cleaned or committed) |
| macOS | 27.0.1 (build 26A434), `uname` reports `Darwin 27.0.0` |
| SDK | 27.0 at `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` |
| compiler | Apple clang 17 (`clang --version`) |
| codesigning identities | **0** (`security find-identity -v -p codesigning`) |
| Kilo CLI | `/Applications/Kilo.app/Contents/Resources/kilo/darwin-arm64/bin/kilo`, version **7.8.27**, `Identifier=kilo`, Developer ID `Anaconda, Inc (Z5788K4JT7)`, hardened runtime, notarized |
| Kilo Desktop | `/Applications/Kilo.app`, `ai.kilo.desktop`, same team, notarized + stapled |
| existing native helpers | `src/native/kavach-openat`, `src/native/kavach-peercred` (`.c` + compiled), `helper-integrity.js`, `kavach-launch.js`, `kavach-sandbox.js` |

## Prior-phase state that H0 must not disturb

- Phase F/G suites: `npm test` **138/138**, `test:broker` **37/37**,
  `test:evidence` **90/90** — re-run at the end of this milestone, unchanged.
- Managed launcher `src/native/kavach-launch.js` and the Seatbelt backend
  `src/native/kavach-sandbox.js` are untouched by H0 (`proofs/` is additive and
  the only new top-level path).
- `~/.kavach` was never read or written. `git status` shows the same 45 entries
  as the baseline plus the new `proofs/` directory.

## Existing XPC proof

`~/KAVACH-PROOFS/APP-SANDBOX-XPC/{V2,V2-RUNLOOP-FIX,V3,V3.1}` exists from an
earlier phase. Its technique was inspected (nested `NSXPCService`, ad-hoc signing,
sentinel fixtures) and **none of its artifacts or its reported results are used as
evidence here**; the H0 service, host, fixtures and results are built fresh in
`proofs/phase-h0/`.

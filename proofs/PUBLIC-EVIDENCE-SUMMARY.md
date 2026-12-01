# PUBLIC-EVIDENCE-SUMMARY.md — derived, sanitized (v0.1.0)

**This file is a derived, sanitized summary.** The raw historical evidence files it
describes are withheld from the public snapshot because they embed the operator's
personal home paths and machine hostname. The byte-identical originals remain in
the private development repository (`security/sr-2-remediation@a594d62`) and are
not modified. Nothing here is presented as a raw original.

## Withheld raw artifacts (private originals preserved)

| Raw artifact (private) | Result preserved here | Withheld because |
| --- | --- | --- |
| `proofs/phase-h0/01-baseline/baseline.json` | macOS 27.0.0, Darwin 27.0.0, XNU 13432.1.9~1, RELEASE_ARM64_T8142, arm64 baseline recorded at stage-2 start | machine hostname in the kernel `release` string |
| `proofs/phase-h1/03-protected-storage/run-self-test.json` | protected-storage self-test passed (3 assertions reference local paths) | personal home paths |
| `proofs/phase-h2/02-adversarial/results.json` | adversarial read attempts denied as designed (1 local path) | personal home path |
| `proofs/phase-i-c/claude-managed-results.json` | managed-Claude proof: 39/39 checks passed at the time of recording (2026, then-current Claude CLI) | personal home + temp paths |
| `proofs/phase-i-c/claude-managed-stage2b-results.json` | managed-Claude stage 2B proof: all checks passed at the time of recording | personal home + temp paths |
| `proofs/phase-i-c/claude-cli-stage2b1-results.json` | CLI-managed proof: all checks passed at the time of recording | personal home + temp paths |
| `proofs/phase-sr2e/claude-v2-results.json` | managed Claude + v2 evidence proof: 39/39 on the then-current Claude CLI (historical; see compatibility note) | personal home + temp paths |

Commit identifiers for all of the above: recorded under
`security/sr-2-remediation`, snapshot commit `a594d624c851ccbf2fc533c46ccaf47075c6e1b1`
(upstream stage commits `fa67970` … `a594d62`).

## Sanitized derivatives (clearly labeled in-file)

- `proofs/phase-i-c/claude-cli-stage2b1-proof.mjs`
- `proofs/phase-sr2e/claude-v2-proof.mjs`

Both carry a `SANITIZED PUBLIC DERIVATIVE` header: the only change versus the
private originals is that a hardcoded local Claude CLI path resolves from
`$KAVACH_CLAUDE_BIN` or `PATH`. Assertions and behaviour are unmodified.

## Claude CLI compatibility note (historical results)

The 39/39 managed-Claude results above are **historical**. With the Claude CLI
version tested in 2026-09 the same proof degrades 5 of 39 checks (the scripted
MCP tool calls are not made by the current CLI/model); this reproduces
identically at the untouched baseline commit, i.e. it is CLI/model drift, not a
regression in KAVACH. Do not expect 39/39 to reproduce today.

## Where the live, reproducible evidence is

Everything currently reproducible is in the public tree itself: `npm test`
(482 tests), `node scripts/public-demo.mjs`, `npm run test:broker`,
`npm run test:evidence`, `npm run audit:ipc`, `node scripts/kavach-boundary-proof.js`.

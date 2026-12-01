# SR-2 Stage 2G — Prototype Test Evidence

This directory contains a test runner for the **unprivileged** Stage 2G
prototype. It is not containment evidence and it is not an OS-principal result.

## What is measured

`run-tests.sh` runs:

1. the 34-test Stage 2G suite (`test/sr2-stage2g.test.js`) with mocked peer
   identities;
2. the complete existing suite through `npm test` (the native helpers are built by
   the repository's `pretest`, as in a normal checkout);
3. `node scripts/release-manifest.mjs --check`.

The runner writes nothing outside a disposable test workspace. It does not
create a user, group, LaunchDaemon, root file, TCC change or production state.

## What is NOT measured

- A real uid boundary. All `peer.uid` values in the broker tests are objects in
  one Node process. `[MOCKED]`, not `[MEASURED]` as an OS fact.
- That a `_kavach`-owned key cannot be read by uid 501.
- That a LaunchServices-launched app is denied protected state.
- That the root spawner, LaunchDaemon, socket permissions, stage ACL and
  uninstall procedure behave as designed.

Those are the gates in `PRIVILEGED-EXPERIMENT-PROPOSAL.md`, and they are
`[NOT RUN]` until the owner gives the exact approval recorded there.

## Reproduce

```sh
./proofs/phase-sr2g/run-tests.sh
```

Expected result is a green Stage 2G suite and a green release manifest. The full
suite count is recorded in `PHASE-SR2G-SEPARATE-PRINCIPAL-CORE.md` §9; it is not
hard-coded here because this README must not become a stale pass claim.

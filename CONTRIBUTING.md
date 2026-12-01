# Contributing

KAVACH OS is an evidence-first research prototype. Contributions are welcome on
that basis.

## Ground rules

1. **Every behavioural claim needs evidence** — a test or a proof harness that
   prints its result. If you cannot demonstrate it, describe it as unproven.
2. **Never weaken fail-closed paths.** Launch, admission, verification and config
   loading must fail closed. A change that falls back to a less-safe path is a
   rejection.
3. **No privileged operations in tests.** No sudo/root, no account creation, no
   LaunchDaemons, no real setuid. Tests run over disposable fixtures under
   `test/fixtures/isolate-home.mjs`.
4. **Honest status labels.** Use the project's threat taxonomy (A1/A2/A3/F1) as
   defined in the README; do not redefine it. Simulated results never receive
   "proven" status for OS-level guarantees.

## Before opening a PR

```sh
npm ci
npm run build:native
npm test
node scripts/public-demo.mjs
```

All tests must pass and the demo must run unprivileged. If you change sources,
regenerate the release manifest (`node scripts/release-manifest.mjs`) and commit
it.

## Scope of help wanted

Especially valuable: reproducing the privileged disposable-machine experiment
(see `proofs/`) on hardware you can wipe; hardening the native helper chain;
extending evidence-v2 verification; documenting measured (not assumed) limits.

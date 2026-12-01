# Phase SR-2F proof artifacts

Stage 2F asks one question: after the measured A2/A3/F1 failures, which
enforcement architecture can actually be claimed? These artifacts are the
measurements behind `PHASE-SR2F-SECURITY-ARCHITECTURE-PIVOT.md`.

## Reproduce

```sh
./proofs/phase-sr2f/run-proof.sh
```

Run it from a normal login shell, **not** inside another file sandbox. F1 is a
LaunchServices measurement; an outer sandbox changes the mechanism under test and
has already produced a false "closure holds" result once (recorded in Stage 2E).
The script uses disposable `/tmp` state only. It does not read or write
`~/.kavach`, does not modify a vendor binary and does not require sudo.

A rerun rewrites the four JSON artifacts with developer paths. Sanitize them before
checking in, or the release manifest gate will reject the tree:

```sh
node scripts/sanitize-evidence.mjs proofs/phase-sr2f/*.json
```

## Artifacts

| File | What it measures |
|---|---|
| `baseline.json` | Machine/runtime facts the decision depends on: OS build, Node, uid, code-signing identities, non-interactive root, vendor entitlements, hypervisor, VM tooling/images. |
| `a2-a3-results.json` | Re-measurement of the Stage 2E A1 denial and A2/A3 same-UID rewrite (9/9). Produced by the historical harness, written here so 2F has its own run of record; the Stage 2E outputs are untouched. |
| `f1-results.json` | Re-measurement of the LaunchServices/NSWorkspace pivot (shipped profile bypassable; native caller reads). Same harness, 2F output path. |
| `trust-authority-results.json` | New 2F negative control: same-UID process reads the Core's real Ed25519 private key, mints a response the real verifier accepts, rewrites policy/trust/marker, and rewrites the unkeyed v2 chain so it still verifies. Also records that uid 501 cannot `chown` state to another principal and that no `_kavach` account exists. |

## What is deliberately not here

- No separate-principal run: it needs `sudo`, a service account and a root-owned
  state root. The exact gate is in `baseline.json` (`nonInteractiveRoot: false`,
  `sudoError: "sudo: a password is required"`) and in the 2F report §11.
- No App Sandbox run: H0 already measured the binding constraint
  (`proofs/phase-h0/02-app-sandbox/`), including ad-hoc confinement, dropped
  granting entitlements and `amfid -423` helper exec. 2F cites it rather than
  pretending a new signed-bundle result would change the vendor/identity blocker.
- No VM run: `kern.hv_support=1` and `Virtualization.framework` are present, but
  there is no VM tool or guest image, and a user-owned VM image would not close A3.
  The blocker is recorded, not simulated.

## Evidence labels

`[MEASURED]` = produced by a command in these artifacts. `[ASSUMED]` = design
reasoning. `[NOT RUN]` = would need privileges, entitlements or hardware this
machine does not have. Do not turn an `[ASSUMED]` statement into a pass.

## Invariants

- Do not overwrite `proofs/phase-sr2e/*results.json`; 2F outputs live here.
- Do not run these harnesses with the production state path; they refuse it by
  construction (temporary roots) and the report depends on that.
- Do not "fix" a failing negative control by weakening it. The failure is the
  evidence.

# Stage 2G — Approval-Gated Privileged Experiment Proposal

Status: **NOT RUN. NOT APPROVED. NO PRIVILEGED ACTION HAS BEEN TAKEN.**

This document is a proposal, not an instruction to execute. Running it requires
the exact owner approval in §7. It is deliberately separate from the Stage 2G
report so a reader cannot confuse a protocol test with an OS-principal result.

## 1. Question

On a disposable macOS machine, under an explicitly approved admin install, does a
Core owned by a dedicated non-501 principal actually deny the interactive user
(and a LaunchServices-launched app) read/write access to the signing key, policy,
trust metadata, evidence database and stage — while the broker still admits only
the Core-spawned agent session?

## 2. Environment and stop conditions

- Disposable macOS 27 / arm64 VM or spare machine. No production host.
- An admin account; the existing interactive uid 501 as the attacker/agent uid.
- A dedicated non-login role account `_kavach` (system uid, never 501).
- No vendor binary modification; no App Sandbox claim; no TCC change.
- Stop immediately if a step would touch `~/Desktop/kavach-rc1`,
  `~/Desktop/KAVACH OS`, historical evidence, or any pre-existing user state.
- Abort if the agent can read the key at any point: that is a failed experiment,
  not a reason to weaken the test.
- Preserve all output, sanitize developer paths, and record failures, not only
  passes.

## 3. Preconditions

1. Branch `security/sr-2-remediation` at the approved Stage 2G commit.
2. A copy of the repository on the disposable machine; no live user data.
3. Admin access verified interactively. No credentials are stored by the test.
4. The approval in §7 is quoted verbatim in the run log.

## 4. Gated steps (each step is a checkpoint)

1. **Baseline:** record OS build, `id`, `sudo -n true` result, code-signing
   identities, and the commit hash. Snapshot the machine.
2. **Account:** create `_kavach` with a unique system uid in the 300–499 range,
   no login shell, no home directory. Record `dscl . -read /Users/_kavach`.
3. **Layout:** create `/Library/Application Support/KAVACH/{app,state,sock,stage}`;
   `app` `root:wheel 0755`; `state` `_kavach:_kavach 0700`; `sock`
   `_kavach:_kavach 0711`; `stage` `_kavach:_kavach 0700` with an ACL granting
   uid 501 `r-x` on directories and `r--` on files.
4. **Trust bootstrap:** as `_kavach`, generate one Ed25519 response key and write
   `core-response-signing-key.pem` `0600` under state. Write `trust.json` with
   epoch 1, key id and public key. No old user-owned key is copied.
5. **Install:** copy the app to the root-owned `app/` directory; install the
   LaunchDaemons `dev.kavach.core` (UserName `_kavach`) and the minimal
   `dev.kavach.spawner` (root) with `root:wheel 0644`. The spawner has a fixed
   executable/profile allowlist and no agent-controlled argv.
6. **Admission:** start Core, request one managed launch through the authenticated
   Core path, and record the spawner's kernel `pid:start`, `ppid`, and the Core's
   session binding. Attempt a second admission with a fabricated ticket and with
   a different pid/start; both must be denied.
7. **Cross-principal read/write:** as uid 501 and from a LaunchServices-launched
   app, attempt to read and write the key, `trust.json`, `policy.json`,
   `events.db`, `sessions.json` and a stage file. Every read and write must return
   `EACCES`/`EPERM`; record exact errno. Negative control: attempt from uid
   `_kavach` and confirm the same operations succeed (so the denial is ownership,
   not a broken path).
8. **Old key / old epoch:** attempt a response signed with the old same-uid key;
   the Core must reject it as retired/unknown. Attempt a v1 response without an
   epoch; the server must reject it. Do not delete the old public key: mark it
   historical and verify that a historical signature is accepted only as
   `authorization:false`.
9. **Evidence:** rewrite the current keyed evidence row/head as uid 501; the Core
   verifier must return invalid. Append a forged row through the broker; the
   request must be denied without an audit write.
10. **Broker:** from uid 501, exercise wrong uid, unadmitted same-uid process,
    forged session/actor, replayed sequence, stale trust epoch, unauthorized
    resource, policy write, helper admit and arbitrary executable requests. All
    must be denials; a valid scoped read must release no content when evidence
    append fails.
11. **Restart/recovery:** restart Core; sessions from the old epoch must not be
    silently reusable. Corrupt/remove `trust.json`; startup must fail closed and
    must not regenerate a key. Restore from the recorded backup and confirm
    recovery, not silent provisioning.
12. **Uninstall:** stop both jobs; remove sockets and account; keep non-empty
    state unless an explicit export succeeded. Test both the refusal and the
    explicit-export path. Verify no `_kavach` file remains owned by 501 and no
    LaunchDaemon remains loaded.

## 5. Acceptance evidence

A successful experiment records all of:

- `protected_state_principal: demonstrated` for key, policy, trust, evidence,
  sessions and stage (read and write denials from uid 501 and from a launched app).
- `same_ui_isolation_negative_control: demonstrated` (the `_kavach` control
  succeeds where uid 501 fails).
- `old_key_rejected: demonstrated`, `v1_downgrade_rejected: demonstrated`,
  `historical_verify_only: demonstrated`.
- `session_admission: demonstrated`, `capability_mediation: demonstrated`,
  `replay/expiry/revocation: demonstrated`.
- `evidence_integrity: demonstrated` for a rewrite attempt and for an
  append-through-broker attempt.
- `startup_failure_closed: demonstrated`, `recovery_no_silent_provision:
  demonstrated`.
- `uninstall_safety: demonstrated`.
- A signed by-product list of every artifact, with timestamps and hashes.

Any missing item keeps the entire result `NOT RUN` for that axis. A partial pass
does not flip the release.

## 6. Rollback

1. Stop and unload both LaunchDaemons.
2. Export non-empty state to an operator-chosen path, verify the export, then
   remove only the KAVACH state directory.
3. Remove the `_kavach` account and group.
4. Remove `/Library/Application Support/KAVACH`.
5. Restore the disposable-machine snapshot if any step failed.
6. Delete the disposable machine/VM; do not reuse it as a normal workstation.

## 7. Exact approval gate

Execution is permitted only after the owner sends this sentence verbatim in the
approving conversation:

> I approve the Stage 2G privileged experiment on a disposable macOS machine,
> exactly as specified in `proofs/phase-sr2g/PRIVILEGED-EXPERIMENT-PROPOSAL.md`.
> I understand it creates a service account, root-owned state and LaunchDaemons,
> and that no containment claim is permitted until the §5 evidence is complete.

Until that sentence is present, the answer to "run the privileged experiment" is
**no**, and the correct result remains **NOT RUN / release NO-GO**.

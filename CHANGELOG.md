# Changelog

All notable changes to this project are documented here.

## v0.1.0 — 2026-09-02

First public research snapshot (curated snapshot of the private development tree
`security/sr-2-remediation@a594d624c851ccbf2fc533c46ccaf47075c6e1b1`).

### Proven (in the documented configuration)

- **A1 managed-process restrictions**: Seatbelt-profile managed launch with a
  pre-exec enforcement canary, Core-mediated reads, signed ALLOW/DENY
  capabilities, fail-closed launch/admission/verification, kernel-identified
  IPC with replay protection, and tamper-evident evidence chains
  (`kavach.evidence/v2`).
- Full suite: 482 tests. Demo: `node scripts/public-demo.mjs` (unprivileged).

### Implemented but unproven

- Separate-principal service architecture (Core / service identity / root launch
  spawner): unit-tested including lifecycle, privilege-drop ordering, fd hygiene
  and fail-closed behaviour. **OS-level cross-UID guarantees NOT RUN.**

### Unresolved / known issues

- **A2** (independently launched process escape) and **F1**
  (LaunchServices pivot) remain unresolved. **A3**: same-UID compromise of the
  trust authority and evidence is demonstrated.
- Kilo native tools: UNMANAGED/UNVERIFIED.
- Production containment release: **NO-GO**.
- Managed-Claude proof (39/39) is historical; current Claude CLI/model versions
  degrade 5 of 39 checks (CLI drift, reproduces at the untouched baseline).
- Parent-identity probe accepts any live root pid; `--pid` identity path has a
  narrowed but open TOCTOU window; Node-based root chain requires a native
  rewrite before any production use; one historical test failure remains
  unattributed (F-4).

### Publication hygiene

Raw historical result artifacts containing personal paths or the machine
hostname are withheld; `proofs/PUBLIC-EVIDENCE-SUMMARY.md` is a labeled
sanitized summary. Two proof harnesses ship as labeled sanitized derivatives.
No credentials, keys or binaries are included; the public history is this single
curated commit.

Licensed under the Apache License, Version 2.0. Copyright 2026
vishwanshurajofficial.

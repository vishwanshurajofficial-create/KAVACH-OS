# Changelog

All notable changes to this project are documented here.

## v0.2.0 — 2026-12-03

Experimental CLI release (public snapshot of the private development tree
`fix/kavach-v020-publication-defects@e3db2b7f62c4cbf0142a2b3362b7f73ae1c14fa1`).

### Added

- `kavach` user-space CLI (`doctor`, `status`, `demo`, `launch`, `update`,
  `uninstall`) over the research core
- version-pinned macOS Apple Silicon installer (`install-kavach-<v>.sh`):
  release-specific embedded artifact digest, validated fixed-toolchain
  bootstrap, archive metadata/ACL/xattr policy, atomic activation, mutation
  locking, clean-environment invocation documented
- release packaging pipeline (`scripts/package-release.mjs`) that fails closed
  if any trust-override or tool-lookup seam survives packaging, and generates
  the documented installer sidecar (`install-kavach-<v>.sh.sha256`)
- installed-layout regression suite (generated installer + installed shim)

### Security (release pipeline)

- v0.2.0 independent release audit findings F-01…F-15 remediated
- R2-1…R2-7 remediated (toolchain substitution, ACL/xattr smuggling,
  self-blessed rollback, runtime pinning, downgrade policy, locking, JSON
  privacy)
- independent R3 re-audit: no P0/P1/P2 at `adc030f`; R4 closed its four
  conditional-GO conditions at `4eacb31`
- publication-defect closure (R5): the documented install command matches the
  installer's explicit `--version` pin contract and its verification sidecar is
  pipeline-generated; one canonical install-root layout for
  doctor/status/update/uninstall/shim; home-path redaction covers resolved
  paths (`/var` -> `/private/var`)

### Explicit limitations (unchanged)

- macOS Apple Silicon only; Windows/Linux unsupported; Intel refused
- user-space CLI only — no privileged service architecture is installed
- artifact integrity = release-embedded digest; bootstrap trust = same-origin
  HTTPS/TLS; **no detached publisher signature / independent publisher
  authentication**
- A1 limited evidence; A2 unresolved; A3 same-UID compromise demonstrated;
  F1 unresolved; cross-UID proof NOT RUN; Kilo UNMANAGED/UNVERIFIED
- **Production readiness: NO-GO**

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

# KAVACH OS — experimental, agent-independent security supervisor for AI coding agents

KAVACH OS is an experimental, agent-independent security supervisor for AI coding
agents, exploring capability-based authorization, managed execution isolation,
authenticated IPC and verifiable security evidence.

It does not ask an agent to behave: a managed agent runs inside a kernel-enforced
macOS Seatbelt profile, its filesystem reads are mediated by a local Core that
answers ALLOW/DENY with signed, verifiable decisions, and every decision is
recorded in a tamper-evident evidence chain.

> **This is experimental security research software.** It is published to make
> its design *and its limits* inspectable. It is **not** a production security
> product, not a production-ready operating system, and **not** a fully contained
> AI execution environment. Its strongest remaining architecture is unverified at
> the OS level — see *Security claims* below.

## Key architecture

- **Managed execution (Seatbelt).** A supervisor launches the agent under a fixed
  macOS Seatbelt profile with a sealed stage directory. The profile is verified by
  a behavioral canary before the agent runs; a missing or broken profile means no
  agent execution and no unsandboxed fallback.
- **Capability-based authorization.** The agent holds no read primitive. It
  *asks*; the Core opens files and returns bytes, or a signed refusal. Decisions
  (ALLOW/DENY) are capabilities with policy provenance bound into their hash.
- **Authenticated IPC.** No bearer tokens. The managed channel authenticates by
  kernel peer identity (pinned native helper) and signed envelopes with replay
  protection; a legacy PSK channel exists only for the historical A1 mode and is
  explicitly weaker (confidential, not equivalent).
- **Verifiable security evidence.** Every decision and read is hashed into a
  per-session chain (`kavach.evidence/v2`) whose head can be anchored. Tampering
  is detected by verification failure, not by display.

```
 operator account                    root                    service uid (research)
┌───────────────────────┐        ┌────────────────────┐      ┌──────────────────────┐
│  Core (KavachCore)    │◄──────►│  spawner listener  │      │  service state /     │
│  policy · evidence v2 │  fd    │  (fixed binary,    │      │  admission · trust   │
│  broker · trust epoch │ socket │   privilege drop)  │      └──────────────────────┘
└──────────┬────────────┘        └─────────┬──────────┘
           │ authenticated channel          │ exec in Seatbelt profile
           │ (kernel peer identity)         ▼
┌──────────┴────────────────────────────────────────────┐
│  managed agent (claude / kilo) · hook + MCP adapter    │   proven boundary (A1)
│  no read primitive · no reusable credential            │
└────────────────────────────────────────────────────────┘
                     every decision → evidence chain (kavach.evidence/v2)
```

## Feature overview

- Seatbelt-profile managed launch with pre-exec enforcement canary
- Core-mediated filesystem reads with signed ALLOW/DENY capabilities
- Tamper-evident evidence chains (`kavach.evidence/v2`) with anchoring hooks
- Kernel-identified IPC channels (native `kavach-peercred` helper, pinned build)
- Fail-closed behaviour across launch, admission, verification and config loading
- Service-principal architecture (Core / service identity / root launch spawner) —
  research implementation, unverified (see below)
- Unprivileged demo and full test suite over disposable fixtures

## Security claims

The whole claim set. Anything not marked proven is scoped or unresolved; a
successful protocol test is **not** an OS security boundary.

| Threat / claim | Status |
| --- | --- |
| **A1** — the managed agent under the documented configuration is restricted | **A1: tested managed-process restrictions in the documented configuration** |
| **A2** — an independently launched process cannot read protected state | **A2: independently launched process escape remains unresolved** |
| **A3** — an unrelated same-UID process is blocked from the trust authority/evidence | **A3: same-UID trust-authority and evidence compromise demonstrated** |
| **F1** — LaunchServices/NSWorkspace pivots are contained | **F1: LaunchServices pivot remains unresolved** |
| Cross-UID service-principal separation (Core / `_kavach` / root spawner) | **NOT RUN** — implemented and unit-tested only; OS-level guarantees unproven |
| Kilo native tools | **UNMANAGED/UNVERIFIED** |
| Production containment release | **NO-GO** |

The separate-principal architecture is **not proven**. It is the researched path
to A2/A3/F1 and awaits a privileged disposable-machine experiment that has not
been run. Historical A1 proofs are scoped claims from earlier stages; the raw
result files are withheld from this snapshot (see
`proofs/PUBLIC-EVIDENCE-SUMMARY.md`, labeled sanitized).

## Threat model

Attacker = the managed agent's own code execution (tool calls, spawned
processes), acting against the operator's protected roots and the evidence
chain. Non-goals: root/kernel attacker, the operator themselves, physical
access, side channels. The four-threat taxonomy (A1/A2/A3/F1) is defined in the
table above and is not redefined.

## Installation (v0.2.0)

Experimental user-space CLI, macOS Apple Silicon only. Download the release
installer, verify its published digest, read it, then run it under the
documented clean-environment bootstrap (full trust model in
[`docs/INSTALLATION.md`](docs/INSTALLATION.md)):

```sh
curl -fsSL -o /tmp/kavach-installer.sh https://github.com/vishwanshurajofficial-create/KAVACH-OS/releases/download/v0.2.0/install-kavach-0.2.0.sh && \
curl -fsSL -o /tmp/kavach-installer.sh.sha256 https://github.com/vishwanshurajofficial-create/KAVACH-OS/releases/download/v0.2.0/install-kavach-0.2.0.sh.sha256 && \
shasum -a 256 -c /tmp/kavach-installer.sh.sha256 && \
less /tmp/kavach-installer.sh && \
env -i HOME="$HOME" KAVACH_PREFIX="$HOME/.local" /bin/bash /tmp/kavach-installer.sh --version 0.2.0
```

The installer carries a release-specific embedded digest of its artifact. The
bootstrap trust root is same-origin HTTPS/TLS — **no detached publisher
signature and no independent publisher authentication**. Do not pipe `curl`
into a shell. `kavach update` is deliberately version-pinned (explicit
`--version`), and the CLI never silently falls back between service and A1 mode.

## Reproducible demonstration (no root, no installation)

```sh
npm ci
npm run build:native
node scripts/public-demo.mjs
```

Five unprivileged stages over disposable fixtures (never touches `~/.kavach`):
the A1 boundary proof (managed launch, Seatbelt behaviour, ALLOW/DENY output),
signed-decision and fail-closed suites, evidence-v2 verification, and the IPC
trust audit. A sixth managed-Claude stage exists but is opt-in
(`KAVACH_DEMO_CLAUDE=1`) because current Claude CLI/model versions no longer
reproduce the historical 39/39 result (see `proofs/PUBLIC-EVIDENCE-SUMMARY.md`).

## Tests

```sh
npm test          # 553 tests, complete suite
npm run test:broker
npm run test:evidence
npm run audit:ipc
```

Tests run under disposable HOME fixtures. Nothing installs services or alters
system settings.

## Installation limitations

- macOS only (Seatbelt/`sandbox-exec`, XNU peer credentials). Apple Silicon
  tested; Intel untested.
- Node.js ≥ 20. The root-side chain is Node-based: **a native rewrite is a
  prerequisite for any production use**.
- Native helpers build from source (`scripts/build-native.sh`); no signed
  binaries are shipped and no codesigning is claimed.
- No root is needed for anything in this repository. The privileged experiment
  (separate service accounts, LaunchDaemons) is proposed under `proofs/` and has
  **not** been run.

## Known limitations

A2/A3/F1 unresolved (see table); cross-UID guarantees NOT RUN; the parent-identity
probe accepts any live root pid; the `--pid` identity path has a narrowed but open
TOCTOU window; the legacy A1 channel is PSK-confidential, not cryptographically
equivalent; helper-manifest authenticity is an installer-time property;
`NODE_OPTIONS` applies before user code (the launchd fixed environment is that
boundary); one historical test-failure report remains unattributed (F-4, recorded
in the private stage reports); managed-Claude demonstration degraded on current
Claude CLI versions.

## Responsible security reporting

See [SECURITY.md](SECURITY.md). Please report security issues privately to the
repository owner's GitHub account.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Short version: evidence-first — every
behavioural claim needs a test or proof harness; never weaken fail-closed paths;
no privileged operations in tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
Copyright 2026 vishwanshurajofficial.

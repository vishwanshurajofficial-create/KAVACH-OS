# KAVACH OS

**Experimental AI-Agent Security Supervisor**

## Project

KAVACH OS is an experimental local security supervisor designed to mediate AI-agent capabilities, enforce policy decisions, and maintain verifiable local evidence of supported security events.

## Core capabilities

- Local Core and authenticated IPC architecture.
- Policy-based capability decisions.
- Fail-closed protected-content release when required evidence insertion fails.
- SQLite-backed, versioned evidence verification.
- Cross-process evidence-writer serialization.
- Experimental Kilo integration.
- React/Vite desktop monitoring interface.
- Security and integration regression suites.

## Threat model and security status

| Threat | Current status |
|---|---|
| A1 — Managed agent and descendants | Limited research-prototype evidence |
| A2 — Independently launched processes | Unresolved; protected-content access demonstrated |
| A3 — Unrelated same-UID processes | Not isolated; same-UID access limitations demonstrated |
| F1 — Independent application launch pivot | Reproduced and unresolved |

## Verification snapshot

Reported at Mission 3 closeout:

- Root: 301/301 tests, 38 suites.
- Evidence: 173/173.
- Broker: 39/39.
- Managed: 1/1.
- Kilo: 8/8.
- Replay: 23/23.
- Multiprocess: 13/13.
- Desktop: 80/80.
- Desktop typecheck and build: passed.

IPC audit: 18 HOLDS, 1 OK, 2 FINDINGS. This is not a clean security audit.

The complete verification scope and limitations are documented in `KAVACH-SUBMISSION-READINESS-REPORT.md`.

## Known limitations

- A2 and F1 remain unresolved.
- A3 same-UID isolation is not established.
- Legacy replay can still cause additional launches with fresh request IDs.
- Managed-session authorization is in-memory across Core restarts.
- A failed idempotency completion write may remain pending.
- Same-UID filesystem TOCTOU limitations remain.
- v2 evidence verification is supported; a v2 writer is not implemented.
- Resource provenance and execution containment are not proven by the evidence hash chain.
- Kilo Desktop is NO-GO.
- Windows and Linux runtime behavior has not been established.
- No external security certification has been obtained.

## Installation

```bash
npm ci
npm test
```

For desktop development:

```bash
cd desktop
npm install
npm run typecheck
npm test
npm run build
```

Refer to `KAVACH-SUBMISSION-READINESS-REPORT.md` for the verified launch and demonstration instructions.

## Release status

**READY FOR CONTROLLED EXPERIMENTAL SUBMISSION.**

**NOT PRODUCTION READY.**

Do not deploy as a production security boundary.

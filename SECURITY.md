# Security policy

## Reporting

Report security issues **privately** to the repository owner's GitHub account
(`vishwanshurajofficial-create`) via GitHub Security Advisories on this
repository (preferred) or a private message to the account.

- Expect an acknowledgement within 7 days.
- No bug bounty is offered.
- Coordinated disclosure after a fix, or after 90 days, whichever is first.

## Scope

This repository — the research prototype as published. Out of scope: the
Claude/Kilo CLIs and plugins themselves, macOS, Node.js, and any deployment you
build on top of this research.

## Safety notice

- This software is **experimental**. Do not rely on it for real containment.
  Read the claim table in the README first: A2/A3/F1 are unresolved and the
  cross-UID service architecture is unverified.
- Do **not** run the privileged experiment (documented under `proofs/`) on a
  shared or production machine. It creates service accounts and LaunchDaemons
  and must only ever run on a disposable machine.
- Nothing in this repository requires root to run its tests or demo. Treat any
  instruction to run it as root outside the documented disposable-machine
  experiment as suspicious.

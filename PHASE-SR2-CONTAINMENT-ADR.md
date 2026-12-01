# ADR — SR-2: the Seatbelt containment model versus an adversarial agent

Status: **accepted as a limitation, not as a fix.** No sandbox was weakened and no
sandbox was strengthened in this decision. The claim was corrected to match
measurement.

Date: SR-2 remediation. Supersedes the "closed set of entry points" framing in
`src/native/kavach-sandbox.js`.

## Context

KAVACH's containment guarantee is: *the agent, and everything it spawns, cannot
read a protected root; the Core is the only reader, and only after an ALLOW.*

The profile that implements it is `(version 1) (allow default)` plus, per root,
`(deny file-read-data file-read-metadata file-write* (subpath <root>))`, plus
`(deny process-exec (literal …))` for `/usr/bin/open`, `/usr/bin/osascript` and
`/bin/launchctl`.

The independent review raised F1: Seatbelt applies per process, so a request that
launchd starts a new app escapes the profile, and the deny list names *tools*
rather than the *mechanism*.

## What was measured

`node proofs/phase-sr2/seatbelt-pivot-proof.mjs` (writes `proofs/phase-sr2/pivot-results.json`).
Each candidate is run twice — once without the profile as a control, once inside
it — because a denial against a technique that never worked proves nothing.

| Case | Control (no profile) | Inside the shipped profile |
| --- | --- | --- |
| `open -a Pivot.app` | reads the root | **denied** |
| `/USR/BIN/OPEN -a Pivot.app` (case variant) | reads the root | **denied** |
| copied `/usr/bin/open` → `$TMP/open-copy` | reads the root | **denied** |
| program calling `NSWorkspace openURL` directly | reads the root | **reads the root** |

Two of the reviewer's three candidate bypasses are therefore **disproven**: the
case variant and the copied binary are both refused. Seatbelt resolves the case
variant, and a copy of `open` is refused for a reason that is not the literal
path rule (it is the same launchd-side refusal the original hits).

The third is **confirmed**, and it is the one that matters: the deny list covers
names, not the mechanism. A program that never executes `open`, `osascript` or
`launchctl` still gets an out-of-profile process to read the root.

## What was measured about a stronger control

`(deny mach-lookup)` added to the same profile:

- blocks the direct-LaunchServices pivot (the app is never started);
- still allows `/Applications/Kilo.app/…/kilo --version` (prints 7.8.27) and
  `node -e` to run.

So a mechanism-level control exists and is effective in isolation. It is **not
shipped**, because the same rule also removes every mach service a real agent may
need — DNS via mDNSResponder, `os_log`, the window server, whatever the runtime
uses incidentally — and shipping it without an allowlist validated against a real
agent workload would trade a documented limitation for an undocumented breakage.
"Make it work by allowing everything again" is how sandbox profiles rot.

Stage 2E re-measured this with process identity (`proofs/phase-sr2e/`):

- the shipped profile denies `/usr/bin/open` and a copied launcher, but a native
  `NSWorkspace openURL` caller still starts the app and reads the sentinel;
- denying the four LaunchServices service names still lets the native caller
  read it (`2/3` cases held; the native case failed);
- `(deny mach-lookup)` makes `openURL` return false, so the app is **not
  launched** — the control blocks the launch path, not a process that is already
  running. No real Claude/Kilo workload was run under it; without an allowlist it
  is not shippable.

## Decision

1. **Do not add more path-based denies.** The measurement shows the axis is
   wrong: the adversary chooses the mechanism, so enumerating names cannot
   converge. Additional literals would only lengthen a list that a compiler
   defeats in ten lines.
2. **Do not weaken anything.** The existing denies stay (they stop the naive
   route, and they cost nothing). `--no-sandbox` is not used anywhere for
   compatibility (see H3, which is a NO-GO for that reason).
3. **Correct the claim.** The profile is a boundary against a compromised but
   non-adversarial agent. Against an agent that will write code, the guarantee is
   not met. `src/native/kavach-sandbox.js` and `README.md` now say so, and the
   proof is in the repository so the statement can be re-measured rather than
   believed.
4. **Name the control that would meet the guarantee** and the reason it is not in
   this release: default-deny mach-lookup with a measured allowlist, *or* a
   separate execution identity (Phase H1 mechanism, blocked on an admin account),
   *or* App Sandbox per agent (Phase H0/H3, blocked on vendor cooperation).

## Options considered

| Option | Meets the guarantee? | Blocked by |
| --- | --- | --- |
| More `process-exec` literals | No — measured bypass does not use them | nothing; rejected on measurement |
| Deny compilers/interpreter paths | No — the agent's job is compiling; it also only moves the tool | product purpose |
| Default-deny `mach-lookup` + allowlist | Yes, if the allowlist is complete | needs workload enumeration + agent compatibility run |
| Separate execution identity (H1) | Yes — the identity cannot read the roots | requires an admin account; `sudo -n` unavailable, 0 signing identities |
| App Sandbox per agent (H0/H3) | Partially — confines the app, not a helper it starts | vendor does not expose attach/reuse; nested `sandbox_init()` refused |
| Keep Seatbelt, state the limit | No, but honest | — (this ADR) |

## Consequences

- The security claim in `README.md` is now narrower and true: mediated reads are
  the only path to protected bytes *for a non-adversarial agent*; an adversarial
  agent with a compiler has a measured escape.
- `proofs/phase-sr2/seatbelt-pivot-proof.mjs` is the regression harness for this
  decision. If a future change makes the fourth row read `denied`, this ADR is
  superseded and the claim can be widened — with the same harness as evidence.
- Work that would close it is scoped in SR-3 with an acceptance test, not a
  promise: enumerate the mach services a managed Kilo and Claude session actually
  look up, deny by default, allow that set, then require `prove:managed`,
  `prove:claude` and a real agent task to pass inside the tightened profile.

## Residual limitation, in one sentence

A hostile agent that can compile and run code inside the managed profile can still
have launchd start an unprofiled process that reads the protected roots; the
profile stops the obvious tool, not the mechanism.

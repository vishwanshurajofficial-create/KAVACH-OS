# H1.6 — Alternatives

No option is universally superior; each wins on a different axis. "Measured" means
evidence exists in `proofs/phase-h0/` or `proofs/phase-h1/`.

| | A. Seatbelt CLI (current) | B. Separate-UID Core + service-owned vault | C. Endpoint Security | D. Hybrid: Seatbelt containment + service-owned vault |
|---|---|---|---|---|
| defeats the measured LaunchServices escape | **yes**, via `deny process-exec` on `open`/`osascript`/`launchctl` (G4, measured) | **yes by construction** — I3 is uid 501 and the vault is 0600 service-owned (mechanism measured, privileged run pending) | yes, via an `AUTH_EXEC` policy | **yes** — the escape is denied twice over (process-exec denied, and the launched app could not read the vault anyway) |
| protects bytes if the process escapes the profile | no — same uid can read anything the user can | **yes** — ownership denies regardless of how the process was launched | only for events it hooks | **yes** |
| preserved Phase F/G properties | all (shipped) | breaks G3 session issuance (see `04-ipc-evidence/`); uid attribution is available | n/a | breaks G3 unless the Core is privileged |
| installation cost | none today (CLI already shipped) | **root install**: daemon + hidden service account + `/Library` state | root + Apple-granted entitlement + system extension + MDM | root install, same as B |
| runtime privilege | none | daemon runs as a service uid; **root if it must spawn the agent as 501** | root system extension | daemon as service uid, root for spawn |
| works on this machine today | **yes** | no (no root) | no (no entitlement) | no (no root) |
| blast radius if the Core is compromised | the user's files | the vault + evidence (service uid); machine-wide if root | machine-wide | the vault + evidence; machine-wide if root |
| deprecation risk | Seatbelt is deprecated but functional | none (App Sandbox-free) | none | mixed, inherits A's deprecation for containment |
| Desktop app coverage | not covered | not covered | possible | not covered |

## Reading the table

- **A is the only option with measured enforcement of the escape today.** It is also
  the only one that preserves every Phase F/G property exactly, because it did not
  have to move the trust boundary.
- **B is the only option that makes the protection independent of process
  containment.** That matters because A's control is a policy over launch clients:
  it closes the measured pivot, but it is a list (G4's explicit residual), and the
  agent still runs with the user's full filesystem rights for every path the profile
  does not deny.
- **B and D cannot be shipped to a machine without root**, and neither can be proven
  here.
- **C is strictly larger** than A or B in deployment terms and cannot be evaluated
  at all without an Apple-granted entitlement; it is not a substitute for either.
- **D is the target if a privileged install is acceptable**: A's containment keeps
  the agent's whole tree inside a profile (so `mmap`, `sendfile`, hard links and
  every path the Core never sees stay unreadable), and B's ownership keeps the vault
  out of reach even if a process leaves the profile. The two controls fail
  independently.

## Recommendation

- **Keep A shipped.** It is measured, it is deployed, and it closes the escape.
- **Adopt D as the design target**, conditional on the privileged H1 proof passing
  and on resolving the G3/session-issuance question (root spawner vs. signed
  launcher).
- **Keep C as a future externally gated option**, not a substitute.

# H1.1 — Threat model

## Identities

| | identity | uid | notes |
|---|---|---|---|
| **I1** | interactive user (`vishwanshuraj`) | 501 | runs Kilo, the shell, the editor, git |
| **I2** | Core service identity | proposed dedicated non-login account; `_www` (70) for the proof | no shell, no home of its own, owns the vault |
| **I3** | independently launched applications | **501 — measured** | anything LaunchServices starts in the user's session |

I3 is not a separate identity. Measured in this session:

```
open -a /System/Applications/Calculator.app
  -> 501 vishwanshuraj /System/Applications/Calculator.app/Contents/MacOS/Calculator
```

and the H1 escape app reports `"uid": 501` for its own pid. Everything the user
can start — `open`, `NSWorkspace`, a second copy of a signed app — runs with the
user's full filesystem rights. That is the whole reason H0's escape worked and the
whole reason identity separation is interesting.

## Resource map

| resource | owner | mode | I1 / I3 | I2 | reachable by |
|---|---|---|---|---|---|
| user workspace (`~/…`) | 501 | 0755/0644 | read+write | **no** (0750 home, TCC) | I1, I3 |
| Kilo config (`~/.kilo`) | 501 | 0700 | read+write | no | I1, I3, Kilo |
| **protected vault** (`vault/protected.txt`) | I2 | 0600 (dir 0700) | **denied (EPERM)** | read+write | I2 only |
| **evidence database** | I2 | 0600 (dir 0700) | denied | read+write | I2 only |
| Core code | root | 0755 | read+exec | read+exec | all |
| IPC socket | I2 | 0666 in a 0711 dir | connect | listen | any local uid, then peer-authenticated |

Two of these are *KAVACH-managed protected storage*: the vault and the evidence
database. Everything else is the user's own data, and the model does not claim it
is protected.

## Why "protect an existing folder" is not the same problem

`~/projects/foo` is owned by 501 and must stay owned by 501: the user edits it,
git writes to it, the editor watches it. Any scheme that keeps 501 able to read it
also keeps I3 able to read it, because I3 *is* 501. The alternatives are worse:

- **chown the folder to I2** → the user can no longer edit or commit; git fails.
- **ACL read for 501, no write** → the agent can still read the bytes; the ACL adds
  nothing against the measured escape.
- **kernel-level mediation of the user's opens** → that is Seatbelt/ES (options A
  and C), not identity separation.

So protected storage has to be storage the Core owns, and the only honest model is
an **imported vault**: bytes move into I2-owned storage deliberately, and come back
out through an authorized Core operation. H1.5 covers what that costs.

## Adversary

In scope:

1. An agent (Kilo, its shell tool, any child or grandchild) trying to read the vault.
2. That agent asking the system to launch some *other* application, which then tries
   to read the vault — the H0 escape, with the agent never touching the bytes.
3. An agent forging, replaying or re-scoping a Core request.

Out of scope, stated so it is not implied:

- an attacker who already has the interactive user's uid and can therefore *use*
  the authorized Core operation (the Core cannot tell a legitimately launched Kilo
  from another process of the same uid without a code-signature requirement — see
  `04-ipc-evidence/`);
- a root attacker;
- TCC-protected user folders being read by the service (which is why the vault is
  service-owned rather than in `~/Documents`);
- physical access, kernel compromise.

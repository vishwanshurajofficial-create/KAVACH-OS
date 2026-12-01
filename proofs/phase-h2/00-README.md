# Phase H2 — imported vault: what was measured

H2 asks one question: can KAVACH hold project data that stays confidential against
a same-UID local process, without a second user identity?

The answer the proof supports: **the bytes on disk stay confidential, a process
that is not a Core-spawned agent cannot get them, and a live Kilo workflow cannot
run on the vault — it needs an export, which is plaintext on disk.** So a vault
is a storage boundary, not a replacement for the Seatbelt boundary.

Nothing here is production code. The vault, its key, its database, its socket and
its fixtures are all synthetic and live under `/tmp` and `proofs/phase-h2/run/`.
No production keychain item, vault key, `~/.kavach` path, Seatbelt profile or
Desktop integration was read, created or modified.

## Run it

```sh
./proofs/phase-h2/harness/run-proof.sh            # 16/16 adversarial checks
./proofs/phase-h2/harness/compat-probe.sh         # H2.7 workflow measurement
./proofs/phase-h2/harness/key-custody-probe.sh    # H2.2 custody measurement
```

`run-proof.sh` builds a vault from a synthetic project, serves it from a Core,
spawns a managed agent, attacks the vault from a LaunchServices helper and from
an unspawned local client, kills the Core mid-flight, and reopens the vault.

## The design in one paragraph

Objects are encrypted with AES-256-GCM under a per-object key derived by HKDF
from a master key. The master key is random and stored wrapped by a
passphrase-derived scrypt key, in `meta.json`. The path index is a single
encrypted blob, so vault paths (`secrets/sentinel.txt`) are not on disk in
cleartext either. Objects are addressed by content hash, never by path, so no
path input can reach a filesystem location. The Core is the only process that
holds the master key while running, and the only way to get a session is to be a
process the Core itself spawned — the same rule Phase G3 already applies to the
production launcher.

## What each artifact is

| Path | What it is |
| --- | --- |
| `01-key-custody/measurements.json` | Keychain ACL, ad-hoc identity and Secure Enclave results on this machine |
| `02-adversarial/results.json` | The 16 adversarial checks, with the raw agent and helper records |
| `03-kilo-compatibility.json` | What a workflow can and cannot do on a vault |
| `harness/vault-core.mjs` | The Core: crypto, index, policy, evidence, session issuance |
| `harness/agent-probe.mjs` | The managed agent: disk scan, key hunt, IPC reads, replay/tamper, export measurement |
| `harness/escape-attack.mjs` | The independent helper: decrypt attempts and a session attempt |
| `harness/run-proof.sh` | The adversarial harness and judge |
| `harness/compat-probe.sh` | H2.7 workflow measurement |
| `harness/key-custody-probe.sh` | H2.2 custody measurement |
| `native/sep-probe.m` | Secure Enclave key-creation probe source |
| `../PHASE-H2-VAULT-ARCHITECTURE-DECISION.md` | The decision |

## Limits this phase states plainly

- **An authorized agent reads everything it is granted.** Measured: 3 files, 84
  bytes, by asking politely. A vault controls *at rest* confidentiality and
  *who may ask*; it does not limit what an authorized session can copy.
- **A working copy is plaintext.** Export is a deliberate, recorded disclosure:
  1 file with the sentinel, mode `0600`, readable by any same-UID process.
- **Ciphertext metadata leaks.** Object count and each object's length are
  visible; GCM ciphertext has the same length as the plaintext.
- **No version history.** A `version` counter exists; previous content is not
  retained.
- **One Core per vault, and nothing enforces it.** Two Cores on the same vault
  would each reconcile and could collect the other's freshly written objects.
- **Custody is passphrase-bound, not identity-bound.** Secure Enclave key
  creation returns `errSecMissingEntitlement` on this machine in every signing
  state (measurements.json), so the production custody target could not be built
  or tested here.

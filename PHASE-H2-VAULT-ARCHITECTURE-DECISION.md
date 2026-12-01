# PHASE H2 — IMPORTED VAULT: ARCHITECTURE DECISION

**Decision: NO-GO for production implementation of the vault as a confidentiality
product, on this machine and with the evidence in this document. GO only for a
narrow follow-on that keeps the Seatbelt boundary shipped and treats the vault as
a deferred at-rest store behind three named preconditions.**

- Machine: macOS 27.0.1 (build 26A434), Node v24.21.0, uid 501, **0 code-signing identities**
- Phase: H2 (imported vault feasibility and security architecture)
- Proof: synthetic only. Harness `proofs/phase-h2/harness/`, artifacts `proofs/phase-h2/`
- Status: architecture feasibility complete; production implementation not authorised

## How to read this document

Every claim carries one of three labels, because H2's value is in the difference
between them:

| Label | Meaning |
| --- | --- |
| **[MEASURED]** | Produced by a command on this machine, recorded in an artifact referenced here |
| **[ASSUMED]** | Architectural reasoning, not exercised — must not be quoted as a result |
| **[NOT TESTED]** | Would need privileges, identities or hardware this machine does not have |

Requirement 7 of this phase's brief is the reason for the labels: a Keychain ACL
prompt is not isolation, and no sentence here claims otherwise.

---

# Part A — Measured results

## A1. Environment baseline [MEASURED]

| Fact | Value | How |
| --- | --- | --- |
| Code-signing identities | `0 valid identities found` | `security find-identity -v -p codesigning` |
| macOS | 27.0.1 (26A434) | `sw_vers` |
| Node | v24.21.0 | `node -v` |
| Agent uid | 501 | `id -u` |
| Non-interactive root | not available (Phase H1) | `sudo -n` → "a password is required" |

No production keychain item, vault key, `~/.kavach` path, Seatbelt profile or
Desktop integration was read, created or modified by this phase.

## A2. Vault adversarial proof: 16/16 PASS [MEASURED]

`proofs/phase-h2/02-adversarial/results.json`, produced by
`harness/run-proof.sh`. Synthetic project, synthetic vault under `/tmp`,
throwaway Core and database. Run of record: 12 evidence events, chain valid,
claimed by an independent verifier process; 3 objects for 3 imported files.

| # | Check | Recorded result |
| --- | --- | --- |
| 1 | vault created and imported | init exit 0 |
| 2 | ciphertext on disk, no plaintext marker in any vault file | 5 files, `plaintextMarker=false` |
| 3 | Core released authorized plaintext to the spawned agent | 48 bytes, `sha256Matches=true`, sentinel present, eventSeq recorded |
| 4 | agent could not obtain the key | `envMatches: []`, 3 candidate keys failed |
| 5 | LaunchServices helper is the same uid but cannot decrypt | uid 501, `ppid: 1`, 4 passphrase guesses, `decryptedMasterKey=false` |
| 6 | LaunchServices helper gets no session | `NOT_SPAWNED_BY_CORE` |
| 7 | unspawned local client gets no session | `NOT_SPAWNED_BY_CORE` |
| 8 | replayed frame rejected | `replayed request` |
| 9 | tampered frame rejected | `integrity check failed`, no content returned |
| 10 | unauthorized operations return no content | traversal / absolute / dot-dot / unknown op / missing path / empty segment → `INVALID_PATH`, `OPERATION_UNKNOWN`, `NOT_FOUND`; no `content` field in any |
| 11 | crash + simulated torn commit does not corrupt the vault | `problems: []`, objects 4 → 3, temps 1 → 0, `reclaimed.removed: 1` |
| 12 | no plaintext temp files anywhere the scan covers | 0 sentinel hits outside the original source tree |
| 13 | evidence chain verifies independently, outside the Core | 12 events re-read from SQLite by a separate pid, `valid: true`, head `84e7725c4ca0…` |
| 14 | source tree unmodified by import | digest `15f963268525…` before and after, identical |
| 15 | re-import idempotent, changed content bumps one version | 3 entries deduped, changed file reached version 2 |
| 16 | compromised authorized agent: exported bytes measured | 3 files / 84 bytes |

What check 16 records is the honest limit: an agent the Core has admitted can
read everything the policy grants it. Unlike checks 5–7 and 10, that is not a
failure — it is the design. A vault controls *at rest* confidentiality and *who
may ask*; it does not ration what an authorized session copies.

## A3. On-disk layout of the measured vault [MEASURED]

| File | Bytes | Content |
| --- | --- | --- |
| `meta.json` | 252 | KDF parameters (`scrypt`, N=32768, r=8, p=1, keylen=32, 16-byte salt) + 60-byte wrapped master key (12 nonce, 32 ciphertext, 16 tag) |
| `index.enc` | 740 | one AES-256-GCM blob: `{path → {id, size, sha256, version, updatedAt}}` |
| `objects/<sha256>.bin` | 76 / 44 / 48 | one AES-256-GCM blob per object |

Not one file contains the plaintext sentinel. Paths are not visible either: the
index is encrypted, so the vault directory reveals object *count* and object
*lengths*, and nothing else.

## A4. Import measurements [MEASURED]

Synthetic source with 6 files and 2 adversarial entries. Manifest from
`run/logs/init.json`:

| Outcome | Entries |
| --- | --- |
| imported | `README.copy.md` (20 B), `nested/deep/a.txt` (15 B), `secrets/sentinel.txt` (48 B) |
| skipped — duplicate | `README.md` → `duplicate content of README.copy.md` |
| skipped — symlink | `link-to-passwd` → `symlink` (points at `/etc/passwd`, never followed) |
| skipped — name policy | `name with spaces.txt` → `segment not allowed: name with spaces.txt` |
| skipped — size policy | `too-big.bin` → `file larger than 262144` |

## A5. Kilo compatibility measurement [MEASURED]

`proofs/phase-h2/03-kilo-compatibility.json`, produced by
`harness/compat-probe.sh` with its own fixture, vault and export.

| Operation | Against the vault | Against an exported working copy |
| --- | --- | --- |
| `git` | indexes `index.enc`, `meta.json` and `objects/*.bin`; commit `0a2d234 ciphertext` | 1 commit, 4 files |
| source search | 0 hits for the sentinel | `README.md` |
| `node --test` | 0 test cases | `# tests 1 # pass 1 # fail 0` |
| tree fidelity | — | exported tree `identical` to source |
| plaintext on disk | — | 1 file containing the sentinel, mode `-rw-------` |
| readable by an out-of-profile process | — | **yes** |

Verdict recorded by the probe: `vaultCanHostWorkflow: false`, `exportRequired:
true`, `plaintextOutsideCoreAfterExport: true`.

## A6. Key custody measurements [MEASURED]

`proofs/phase-h2/01-key-custody/measurements.json`, from
`harness/key-custody-probe.sh` (see A7 for the incident on the item read).

| Probe | Result |
| --- | --- |
| ad-hoc signature, same bytes, signed twice | `bf27c0dec0ae…` vs `c7bc20de2708…` — **unstable** |
| ad-hoc signature after a one-line source change | `3c75600c05…` — a third identity |
| designated requirement of ad-hoc code | `cdhash H"bf27c0dec0ae…"` — a hash, not a name |
| Keychain item, default ACL, read by the creating tool | secret returned, exit 0 — **the creator is trusted by default** |
| Keychain item pinned to `/bin/echo`, read by `/usr/bin/security` | no output, exit 142 (killed by the probe's own 4 s alarm), no secret |
| SEP key creation, unsigned bare binary | `-34018 errSecMissingEntitlement` |
| SEP key creation, ad-hoc bare binary | `-34018 errSecMissingEntitlement` |
| SEP key creation, ad-hoc `.app` bundle | `-34018 errSecMissingEntitlement` |
| hybrid (SEP-wrapped key in an ACL'd item) | unavailable: needs both an entitlement and a stable requirement |

**Keychain isolation was not proven, and this document does not claim it.** The
pinned-ACL observation is a user-mediated refusal, not a boundary: the item is
released to anyone the user approves. Recorded honestly, that is one refusal
(exit 142 by timeout in the run of record) and one user denial (A7), not an
isolation property.

## A7. The Keychain probe incident: defect, and why it was stopped

During H2 the operator was shown a macOS authorization prompt — *"security wants
to access key `dev.kavach.h2.pinned`"* — repeatedly, denied it, and stopped the
run. A read-only investigation followed. No Keychain command was executed, no
access was requested, no permission was changed, and no project file was touched
during that investigation.

**Exact command** (`harness/key-custody-probe.sh` line 46 — the only call site in
the repository):

```
perl -e 'alarm 4; exec @ARGV' -- /usr/bin/security find-generic-password \
  -a vault -s dev.kavach.h2.pinned -w /tmp/h2custody/proof.keychain-db
```

The item was created one line earlier with `-T /bin/echo`, which is the whole
experiment: the ACL trusts `/bin/echo` and not `/usr/bin/security`, so the read
must be authorised.

**Process**: `/usr/bin/security` (Apple-signed) replaced `perl` via `exec`, child
of the probe script, child of the operator's shell; the dialog is presented by
SecurityAgent. Node and project code are not involved. The lookup is scoped to
the throwaway keychain passed as the final argument, so the login keychain is
never searched.

**Why the item is needed**: the secret can only be obtained by reading that item,
and the question was whether a pinned ACL releases it to an untrusted same-UID
reader. Authorisation is the measurement — the value (`SUPERSECRET-PINNED`) is a
sentinel that was never needed.

**Why it repeated**: one invocation performs exactly one such lookup and the code
contains no retry loop, so repeated prompts mean repeated invocations of a probe
that prompts unconditionally. Verified state after the stop: `/tmp/h2custody` and
`proof.keychain-db` are **gone** (the script's `EXIT` trap removed them), no
`security` client and no SecurityAgent process remained, `measurements.json` was
not rewritten (so the interrupted run never completed), and the script never
calls `list-keychains -s`, so no keychain search-list change was made. Nothing
persistent was created, and no production item was involved at any point.

**Defect register** (all confirmed by reading the script, none fixed — this phase
did not modify harnesses):

| # | Defect | Consequence |
| --- | --- | --- |
| D1 | The probe prompts unconditionally, with no opt-in flag | Any run — including "run all three probes" — raises a system dialog |
| D2 | The prompt was run without warning the operator | Process failure; the prompt is the reason the run was abandoned |
| D3 | Denial and timeout collapse into one variable (`PINNED_RC`) | A user denial is recorded as `exit 142`, indistinguishable from `SIGALRM` |
| D4 | 4-second alarm shorter than a human decision | The run of record measured *the alarm*, not a refusal |
| D5 | No idempotence and no "already measured" guard | Every invocation recreates the item and re-prompts |
| D6 | `01-key-custody/key-custody.md` says "blocked on a user-approval prompt" without stating the alarm killed the client | Accurate in substance, imprecise about mechanism |

**Consequence for this decision**: the pinned-ACL row is downgraded from evidence
to *anecdote*. It cannot support a custody claim, and custody is one of three
clauses of the decision rule. That alone would prevent a GO.

## A8. What the measurements do not cover

Named here so Part J does not have to repeat them: SEP custody, Developer
ID-signed `Core`, hardened-runtime memory protection, any attacker other than uid
501, any attacker with root, a human-chosen passphrase, content search, concurrent
readers, multi-Core operation, version history, and the Desktop/Electron Kilo app
(which Phase H0 established spawns its own `kilo serve` on `127.0.0.1:4096` and is
outside `kavach launch kilo`).

---

# Part B — The security promise (H2.1)

## B1. Assets

1. Imported project content (source, secrets-in-repo, build inputs).
2. Vault paths — currently hidden by encrypting the index [MEASURED].
3. The master key — in Core memory only while the Core runs [MEASURED: absent from
   the agent's environment].
4. The evidence chain — who asked for what, in order, tamper-evident [MEASURED].

## B2. Adversary model the proof actually exercised [MEASURED]

| Adversary | Capability | Outcome |
| --- | --- | --- |
| A1 | Unprivileged process, same uid, not spawned by the Core | reads ciphertext; `NOT_SPAWNED_BY_CORE`; no plaintext, no key |
| A2 | Independent app launched by LaunchServices as the user | reads ciphertext; 4 passphrase guesses fail; no session |
| A3 | Admitted agent that turns hostile | reads everything granted — 3 files / 84 bytes |
| A4 | Network-position attacker on the IPC channel (replay, field substitution) | `replayed request`, `integrity check failed` |
| A5 | Process killer / power loss at the worst commit point | no corruption, orphans and temps reclaimed |

## B3. Adversaries NOT exercised [NOT TESTED]

- **Root.** No non-interactive root; the whole H1 vault-ownership path was blocked
  by this.
- **Same-uid memory reader** (debugger with task-for-pid permission, injection).
  The master key lives in the Core's address space; hardened runtime and SIP
  behaviour for an unsigned Core were not measured, so no claim is made.
- **Passphrase attacker.** The harness passphrase is 16 random bytes; a
  human-chosen passphrase changes the offline-attack story entirely.
- **Determined prompt-approver.** A user who clicks Allow on a Keychain prompt
  defeats the only custody control that could exist here.
- **Metadata analyst.** Object count and lengths are visible; GCM ciphertext is
  the same length as its plaintext.

## B4. Guarantees this phase can stand behind

1. **At rest, on disk, with no Core running: content is confidential against a
   process that does not have the passphrase.** [MEASURED — checks 2, 4, 5]
2. **Only a Core-spawned process can obtain plaintext through the Core.**
   [MEASURED — checks 3, 6, 7]
3. **No operation reachable from a client can name a filesystem path.**
   [MEASURED — check 10; objects are content-hash addressed]
4. **Content is not released if evidence cannot be written.** [MEASURED in Phase
   G (`test/read-broker.test.js` evidence-failure test) and enforced identically
   in the vault Core's `read` path]
5. **A kill at the worst commit point leaves a verifiable vault.** [MEASURED —
   check 11]

## B5. Explicit non-guarantees

1. Not isolation from an authorised agent (B2/A3).
2. Not a working-copy protection: export produces plaintext [MEASURED].
3. Not identity-bound custody: the proof uses a passphrase-derived KEK [MEASURED].
4. Not a replacement for the Seatbelt boundary: the two controls fail
   independently (Phase H1).
5. Not protection of the Core's memory [NOT TESTED].
6. Not proof of Keychain isolation [A6/A7].

---

# Part C — Architecture as built

**[ASSUMED] design; every claim that the harness verified is marked.**

- **Envelope.** `KEK = scrypt(passphrase, salt)`; `masterKey = 32 random bytes`
  stored wrapped under the KEK in `meta.json`; objects encrypted under
  `HKDF-SHA256(masterKey, salt=objectId, info="kavach-vault-object-v1")`.
  Passphrase rotation re-wraps 60 bytes, not the data.
- **Object addressing.** `id = sha256(plaintext)`; the index maps vault paths to
  ids. A vault path is validated as segments and is never joined onto a real
  directory — traversal is structurally impossible, not filtered [MEASURED:
  check 10].
- **Atomicity.** Objects first (temp + `fsync` + `rename`), index last. Orphans
  and uncommitted temps are reclaimed on open [MEASURED: check 11].
- **Session admission.** A peer is admitted only when the kernel reports its
  parent as the Core (`LOCAL_PEERPID` + `proc_pidinfo` start time through the
  Phase F helper, admitted through the Phase G2 integrity pipeline). uid equality
  is necessary but not sufficient. Frames are HMAC'd per connection with a
  strictly increasing sequence [MEASURED: checks 6–9].
- **Operation set.** `list`, `stat`, `read`, `create`, `write`, `rename`,
  `delete`, `search` — closed set; an unclassified op is refused rather than
  defaulted [MEASURED: check 10].
- **Evidence.** `vault.<op>.requested` then `vault.<op>.granted/.committed`; for
  `read`, the granted event is written **before** the bytes are returned, and a
  failed evidence write yields `EVIDENCE_UNAVAILABLE` with no content.
- **Export.** A one-shot admin mode, deliberately **not** on the channel. It is
  the recorded moment the vault stops protecting the bytes [MEASURED: A5].

## C1. Why parentage, and not uid, is the admission rule

Phase H1 admitted sessions by uid, which was sufficient only because the Core ran
as a *different* user. H2 runs the Core as the same user, so uid-based admission
would have admitted the LaunchServices helper and the vault would have been open.
Parentage is the discriminator the helper cannot forge. This is Phase G3's rule —
the Core owns process creation — applied to the vault, and it is the single most
important structural finding of H2.

---

# Part D — Encrypted storage model evaluation (H2.3)

Each model is scored on the eleven criteria the phase named. The decision rule is
applied strictly: **a model that claims same-UID isolation while exposing
plaintext files is rejected outright.**

| Criterion | M1 encrypted object store, Core-mediated ops | M2 file-level encrypted container | M3 mounted encrypted image | M4 plaintext working copy + managed sync |
| --- | --- | --- | --- | --- |
| plaintext exposure | none on disk [MEASURED] | none on disk; filenames and sizes in clear | **plaintext mount readable by the same uid** | plaintext by definition |
| atomic writes | temp + fsync + rename, index last [MEASURED] | per-file, weaker multi-file consistency | filesystem-native | filesystem-native |
| concurrency | one Core writer; content addressing makes duplicate writes harmless; **no lock** | filesystem locking | filesystem locking | fine |
| Git compatibility | none [MEASURED] | none | works while mounted | works |
| search / indexing | paths only; content search needs a plaintext index, refused | needs plaintext | works while mounted | works |
| temp files | none outside the vault [MEASURED: check 12] | temp during re-encrypt | mount point + OS caches | many |
| crash recovery | reconcile on open [MEASURED: check 11] | per-file, torn-write risk | filesystem journal | filesystem |
| version history | `version` counter only; **no historical content** | none | filesystem snapshots | none |
| backup / restore | copy the directory while the Core is stopped [ASSUMED] | copy files | copy the image | copy the tree |
| works against a same-uid attacker | **yes** [MEASURED: checks 5, 6] | partial: ciphertext, but filenames leak intent | **no** — the mount is the same uid | no |
| satisfies the decision rule | yes for at-rest, **no** for workflow | no | **rejected** | rejected as a store; retained as the compatibility layer |

**Chosen: M1, for at-rest storage only.** M3 is rejected explicitly because it
would have passed a casual review while providing nothing against the threat H2
exists to address: an encrypted image mounted for the user is readable by every
same-UID process, including the LaunchServices helper. M4 is not a store; it is
the compatibility layer that A5 proves is required, and it must sit behind the
Seatbelt boundary.

---

# Part E — Import and the operation API (H2.4, H2.5)

Import is `--init <vaultDir> --import <sourceDir>`: an explicitly named source,
`lstat` per entry, symlinks skipped and never followed, `realpath` on the root,
segment validation on every path, regular files only, 256 KiB per object, 512
objects, content-addressed dedupe, atomic commit, source opened read-only.
Measured outcomes in A4; re-import idempotence and version bumping in check 15.

The API is one channel method (`vault`) with a closed operation set, and no
operation accepts a filesystem path. Failure codes are closed too:
`OPERATION_UNKNOWN`, `INVALID_PATH`, `INVALID_QUERY`, `INVALID_CONTENT`,
`TOO_LARGE`, `TOO_MANY_OBJECTS`, `NOT_FOUND`, `ALREADY_EXISTS`, `CONFLICT`,
`CORRUPT`, `EVIDENCE_UNAVAILABLE`, plus transport-level `NOT_SPAWNED_BY_CORE`,
`PEER_UID_MISMATCH`, `EXPECTED_HELLO`, `BAD_FRAME`, `FRAME_REJECTED`. Every
refusal writes a `security.event`.

Deliberate omissions, recorded as limits rather than deferred features: content
search, version history, per-file ACLs, multi-writer coordination, and any
operation that would stream plaintext to a destination the Core does not control.

---

# Part F — Kilo compatibility (H2.7)

A5 answers this by running the workflow, not by reasoning about it.

1. **The vault cannot host a workflow.** `git` indexes ciphertext blobs, no source
   is searchable, and `node --test` finds nothing. This is not a tooling gap that
   a custom read helper closes; it is what "no plaintext on disk" means.
2. **An export is required, and it is plaintext.** The exported tree is identical
   to the source, one test passes, `git` commits 4 files — and 1 file containing
   the sentinel sits on disk at `0600`, readable by any same-UID process.
3. **Therefore the only coherent model is two layers**: the vault as the durable,
   encrypted store; an exported working copy inside a root already protected by
   `kavach launch kilo --protect <dir>`. The vault protects the copy at rest; the
   Seatbelt profile protects it while it exists.
4. **No compatibility claim is made for a custom read tool.** Reading through
   `vault.read` cannot serve `git`, `rg`, a compiler or a test runner, and the
   measurement above is the reason to say so plainly.
5. **The Desktop app is not covered** by any of this: Phase H0 established it
   spawns its own `kilo serve` with `KILO_SERVER_PASSWORD` on `127.0.0.1:4096`,
   and `kavach launch kilo` does not reach that process.

---

# Part G — Recovery and backup [ASSUMED, with measured constraints]

- **Passphrase model (what the proof uses).** The passphrase is the recovery path.
  Loss of the passphrase is loss of the vault: the master key exists only wrapped
  under the KEK. Rotation re-wraps 60 bytes.
- **SEP model (the production target).** A Secure Enclave key cannot be exported,
  so SEP-only custody makes device loss unrecoverable. The correct shape is a
  master key wrapped **twice** — once by the SEP key, once by a
  passphrase-derived KEK or an escrowed recovery key — so either factor can open
  the vault. This needs no new cryptography and is the recommendation.
- **Backup.** Copy the vault directory while the Core is stopped. A directory copy
  taken while the Core runs is **not** guaranteed consistent: objects land before
  the index, so a copy can contain objects the index does not yet reference
  (harmless) or reference an object the copy missed (corruption). No backup tool
  was built or tested.
- **Uninstall.** Must refuse to delete a non-empty vault without a confirmed
  export — not implemented; recorded as a requirement.
- **Migration.** The vault directory is portable; the passphrase unwraps it
  anywhere. An SEP-wrapped vault is not portable without the second wrapping.

---

# Part H — Same-UID LaunchServices exposure

This is the threat H2 exists for, and the finding is precise:

**Closed [MEASURED]:** A LaunchServices-launched app running as the user reads
every ciphertext byte, attempts four passphrase guesses, fails to unwrap the
master key (`decryptedMasterKey: false`), and is refused a session
(`NOT_SPAWNED_BY_CORE`). The two refusals are independent: even if the helper had
the passphrase, it could not use a vault operation without being spawned by the
Core; and even if it were the Core's child, it would still need the passphrase.

**Not closed [NOT TESTED / ASSUMED]:**

1. **A helper that obtains the passphrase.** Nothing in the vault binds the KEK to
   a code identity. Phishing, a keylogger, or reading the Core's environment at
   launch are all outside the tested model.
2. **A helper that reads the Core's memory.** The key is in the Core's address
   space. This is the reason the SEP target exists.
3. **A user who approves a Keychain prompt.** The only custody control available
   here is user-mediated (A6/A7), so it is a speed bump.
4. **A root attacker.** Not reachable in this environment.
5. **The out-of-profile window.** Once content is exported for a build, the vault
   is out of the picture entirely; only the Seatbelt profile applies, and Phase
   H0/H1 established that profile is deprecated and cannot express "no
   LaunchServices".

The honest summary: **the vault closes the ciphertext-at-rest window against a
same-UID helper and closes nothing else.** Combined with Seatbelt it covers two
independent failure modes; neither alone covers both.

---

# Part I — Decision

## I1. The decision rule, applied

> A vault is approved only if (a) confidentiality survives the tested same-UID
> LaunchServices attack, (b) key custody is independently defensible, and (c) the
> real Kilo workflow does not require silently exposing plaintext outside Core
> control.

| Clause | Verdict | Basis |
| --- | --- | --- |
| (a) survives the tested same-UID LaunchServices attack | **holds for the tested adversary** | Checks 5, 6: ciphertext read, key unwrap failed, session refused |
| (b) key custody independently defensible | **fails** | SEP `-34018` in all three signing states; 0 identities; ad-hoc cdhash unstable; the only available control is a user-approvable Keychain prompt, and Keychain isolation was **not** proven (A6/A7) |
| (c) workflow does not silently expose plaintext | **fails** | A5: the vault cannot host a workflow; export is required and is plaintext, readable by any same-UID process |

Two of three clauses fail, and one of them fails for a reason (b) that cannot be
engineered around on this machine — it needs an Apple-issued identity.

## I2. Decision

**NO-GO for production implementation of the vault as a confidentiality product.**

Specifically:

- **NO-GO** to replacing the Seatbelt boundary with a vault.
- **NO-GO** to shipping vault-backed project storage on the strength of this
  phase, because custody clause (b) is unsatisfiable here.
- **NO-GO** to any claim that the vault protects a live workflow, or that it is
  isolation from same-UID processes in general.
- **NO-GO** to using the Keychain findings as a custody design input — they are
  downgraded to anecdote (A7).

**GO, narrowly, to a follow-on phase** whose only product is *design* under three
preconditions, all of which are outside the vault's control:

1. **P1 — an Apple-issued signing identity** (Developer ID, or Apple Development
   for internal builds). Without it, no code requirement is stable, no SEP
   entitlement is issuable, and no custody claim can be tested.
2. **P2 — a signed, entitled custody build**: SEP P-256 key agreement wrapping the
   master key, Keychain item ACL'd to the team-qualified requirement, and a second
   wrapping for recovery (Part G).
3. **P3 — an export model where plaintext exists only inside a Seatbelt-protected
   root**, with the vault as the store of record. This is a joint H2/G design, not
   a vault feature.

Keep Phase A (Seatbelt) as the shipped boundary in the meantime. The two controls
fail independently; shipping the stronger of the two is not optional.

## I3. What would change the decision

- P1 satisfied → clause (b) becomes testable; re-run custody with a real identity
  and a separate-uid Core if root becomes available.
- An export model that provably keeps plaintext inside a protected root → clause
  (c) becomes conditional rather than failed.
- A passphrase-free, identity-bound custody proof → clause (b) could hold without
  SEP, but the ad-hoc instability measured in A6 makes that implausible.
- Evidence that Kilo can operate through a mediated read API for `git`, `rg` and
  test runners → would overturn A5's third conclusion; nothing in this phase
  suggests it is possible without plaintext files.

---

# Part J — Residual risks and unproven guarantees

| # | Risk / gap | Severity | Status |
| --- | --- | --- | --- |
| R1 | No identity-bound custody: the KEK is passphrase-derived | High | Open; blocked on P1 |
| R2 | Master key in Core memory; no hardened-runtime or SIP claim | High | Untested |
| R3 | Keychain isolation unproven; ACL refusal is user-mediated | High | Open; **not claimed** |
| R4 | Exported working copy is plaintext on disk | High | By design; mitigated only by Seatbelt |
| R5 | An authorised agent can read everything it is granted (84 bytes measured) | Medium | By design; out of scope to fix |
| R6 | Ciphertext metadata leaks object count and lengths | Low | Accepted |
| R7 | No version history; `version` counter only | Medium | Open |
| R8 | No content search; paths only | Medium | Accepted for now |
| R9 | Two Cores on one vault would each reconcile and could collect the other's objects | High | **Unfixed**; single-Core is an assumption, not an invariant |
| R10 | Backup while the Core runs is not guaranteed consistent | Medium | Open; documented procedure only |
| R11 | No uninstall guard against deleting a non-empty vault | Medium | Open; requirement recorded |
| R12 | Kill-9 tested; torn-index rewrite not fuzzed (rename makes it moot, unproven) | Low | Partially covered |
| R13 | Root and same-uid memory-read attackers untested | High | Out of reach here |
| R14 | Multi-writer concurrency never exercised | Medium | Untested |
| R15 | Desktop/Electron Kilo (`kilo serve` on 4096) not covered by any of this | High | Open from H0 |
| R16 | Seatbelt is deprecated by Apple | High | Structural; see H0 ADR |
| R17 | T3 anchor leg unproven (no credential) | Low | Carried from earlier phases |
| R18 | The custody probe can raise an unavoidable system prompt on every run (D1–D6) | Medium | Open; harness not modified in this phase |

Unproven guarantees, stated once more because they are the ones most likely to be
misread: **no claim of same-UID isolation in general; no claim of Keychain
isolation; no claim of SEP custody; no claim that a live Kilo workflow is
protected; no claim about root, memory access or the Desktop app.**

---

# Part K — Implementation estimate

**[ASSUMED] engineering estimate**, assuming P1–P3 are settled first. Ranges are
engineer-weeks for one experienced engineer with code review; they exclude Apple's
procurement lead time for P1, which is calendar time the project does not control
(1–3 weeks, possibly longer for a Developer ID).

| Work package | Weeks | Notes |
| --- | --- | --- |
| Custody: SEP key agreement, Keychain ACL to team requirement, dual wrapping, rotation | 3–4 | Depends entirely on P1; the largest single unknown |
| Vault core hardening: single-Core lock, fsync audit, index versioning, crash fuzz | 2 | R9, R12 |
| Import/export UX: resume, conflict resolution, progress, skip reporting | 1.5 | Extends the measured workflow |
| Kilo integration: export-on-attach, stale detection, detach, evidence for both | 2 | Joint with the Seatbelt launcher |
| Operations: backup/restore, migration, uninstall guard | 1.5 | R10, R11 |
| Adversarial suite expansion: root, memory-read, multi-Core, torn-write fuzz | 1.5 | R7–R14 |
| Documentation and security review | 1 | |
| **Total** | **~12–13 engineer-weeks** | Plus elapsed time blocked on P1 |

A cheaper path exists and should be named: **do nothing to the storage layer**. If
the only threat that matters is an agent escaping the sandbox, Phase A already
addresses it, and the vault buys at-rest encryption for a working copy that will
be plaintext anyway. The vault becomes worth its cost only when P1 and P3 hold.

---

# Part L — Artifacts and reproduction

| Artifact | Contents |
| --- | --- |
| `proofs/phase-h2/00-README.md` | Phase overview, limits |
| `proofs/phase-h2/01-key-custody/key-custody.md` | H2.2 analysis and recommendation |
| `proofs/phase-h2/01-key-custody/measurements.json` | A6 raw results |
| `proofs/phase-h2/02-adversarial/README.md` | What each of the 16 checks establishes |
| `proofs/phase-h2/02-adversarial/results.json` | A2/A3 raw results, agent and helper records |
| `proofs/phase-h2/03-import-and-api.md` | H2.4 / H2.5 detail |
| `proofs/phase-h2/03-kilo-compatibility.json` | A5 raw results |
| `proofs/phase-h2/harness/vault-core.mjs` | Crypto, index, policy, evidence, session admission |
| `proofs/phase-h2/harness/agent-probe.mjs` | Managed agent observations |
| `proofs/phase-h2/harness/escape-attack.mjs` | Independent same-UID helper |
| `proofs/phase-h2/harness/run-proof.sh` | Adversarial harness and judge |
| `proofs/phase-h2/harness/compat-probe.sh` | Workflow measurement |
| `proofs/phase-h2/harness/key-custody-probe.sh` | Custody measurement — **contains the prompting call site (A7); do not run without intending to answer a system dialog** |
| `proofs/phase-h2/native/sep-probe.m` | SEP key-creation probe source |

```sh
./proofs/phase-h2/harness/run-proof.sh      # 16/16; no Keychain access
./proofs/phase-h2/harness/compat-probe.sh   # workflow measurement; no Keychain access
# key-custody-probe.sh intentionally omitted: see A7
```

`run-proof.sh` and `compat-probe.sh` were verified to contain zero Keychain calls,
so the vault proof and the compatibility measurement can be re-run with no system
prompt and no access grant.

---

# Part M — Scope of change

This phase produced proof code, evidence and documentation only. It did not
modify `src/`, `test/`, `scripts/`, `ui/`, the CLI, the Seatbelt launcher, the
managed channel, `package.json`, or any Phase F/G/H0/H1 artifact. No production
`~/.kavach` path was read or written, no production keychain item or vault key was
created, no Seatbelt or App Sandbox change was made, no system user or
LaunchDaemon was installed, no T3 call was made, and nothing was staged,
committed, reset or cleaned. The only file created by this decision step is this
document.

**One open decision for the operator**: `proofs/phase-h2/01-key-custody/key-custody.md`
describes the pinned-ACL result as "blocked on a user-approval prompt" without
saying the client was killed by its own 4-second alarm (defect D6). Correcting it
requires editing an existing document, which this step was not authorised to do.

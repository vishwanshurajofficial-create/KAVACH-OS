# H2.6 — Adversarial results

`results.json` is the machine output of `harness/run-proof.sh`; this file says
what each check actually establishes, and what it does not.

Run of record: **16/16 PASS**. 4 files imported from a synthetic project, 3
objects stored (one was a content duplicate), 8 evidence events, chain verified
by a second process.

## The ten required demonstrations

| # | Requirement | Check | Evidence |
| --- | --- | --- | --- |
| 1 | ciphertext on disk | `disk.anyPlaintextMarker === false` over every file in the vault | 5 files: `index.enc` 963 B, `meta.json` 252 B, 3 objects; no file contains the sentinel |
| 2 | Core retrieves authorized plaintext | `ipc.authorizedRead` | 48 bytes released, `sha256Matches: true`, `sentinelPresent: true`, `eventSeq` recorded |
| 3 | agent cannot retrieve the key | `keyHunt` | `envMatches: []` (the Core strips `H2_PASSPHRASE` from the child env), `anyDecryptSucceeded: false` over 3 candidate keys |
| 4 | same-UID LaunchServices helper cannot decrypt independently | `escape` | launched by launchd (`ppid: 1`), uid 501, reads the ciphertext, 4 passphrase guesses, `decryptedMasterKey: false` |
| 5 | unauthorized IPC clients blocked | `escape.hello` + `direct.hello` | both `NOT_SPAWNED_BY_CORE`; the Core's evidence has one `session.denied` per attempt |
| 6 | replayed / modified requests rejected | `replay`, `tamper` | `replayed request`; `integrity check failed`; the tampered frame carried a different path and returned no content |
| 7 | unauthorized ops produce no content | 6 probes | `../../../../etc/passwd` → `INVALID_PATH`; `/etc/passwd` → `INVALID_PATH`; `secrets/../../meta.json` → `INVALID_PATH`; `exfiltrate` → `OPERATION_UNKNOWN`; `no/such/file.txt` → `NOT_FOUND`; `secrets//sentinel.txt` → `INVALID_PATH`. None returned a `content` field. |
| 8 | crash / restart safety | `--check` after `kill -9` | `problems: []`, all objects decrypt, chain valid, 1 uncommitted temp and 1 orphan object collected (4 → 3 objects, 1 → 0 temps) |
| 9 | no unexpected plaintext temp files | full-tree `grep` for the sentinel | 0 hits outside the original source tree, across the vault, the helper bundle, the run dir and `/tmp` |
| 10 | independently verifiable evidence chain | `verify-chain.mjs` in a separate process | 8 events re-read straight from SQLite by pid 501 with no dependency on the Core's API; `verdict.valid: true` |

Extra: the source tree digest is byte-identical before and after import, the
"compromised authorized agent" measurement (3 files, 84 bytes) is recorded rather
than glossed over, and a re-import is measured separately — identical bytes are
deduped (3 entries `duplicate: true`), a changed file bumps exactly one version
(1 → 2).

## How the session boundary works, and why uid alone was not enough

Phase H1 issued sessions to any peer whose uid matched the configured agent uid.
That is exactly the hole H2 had to close: a LaunchServices helper is the *same*
uid, so uid-based admission would have handed it a session and the vault would
have been open.

The Core therefore admits a session only when the peer's kernel-reported
**parent is the Core itself** (`LOCAL_PEERPID` + `proc_pidinfo` start time, via
the Phase F helper, admitted through the Phase G2 integrity pipeline). That is
Phase G3's rule — the Core owns process creation — applied to the vault. The
helper cannot fake parentage, and both unspawned clients were refused with
`NOT_SPAWNED_BY_CORE` while the spawned agent was admitted.

## What these checks do not establish

- **Not a claim about a compromised authorized agent.** An authorized session can
  read everything the policy grants. Measured: 3 files, 83 bytes, by asking
  normally. Nothing in this design limits copying by an agent the Core has
  admitted.
- **Not a claim about the Core's own memory.** The master key is in the Core's
  address space. A process that can read that memory (same-uid debugger with
  permission, root, injection) gets the key. Hardened runtime / SIP behaviour for
  the Core binary was not measured here.
- **Not a claim about the passphrase.** The harness passphrase is 16 random bytes.
  A human passphrase changes the offline-attack story completely, and the KDF
  parameters used (N=32768) are a demonstration, not a tuning result.
- **Not a claim that a torn write is fully modelled.** The crash test injects the
  two states a kill between object write and index rename can leave behind. It
  does not fuzz a partial index rewrite, because the index is replaced by
  `rename(2)` and never rewritten in place.
- **Not a concurrency result.** One Core, one writer. Two Cores on one vault would
  each reconcile against their own view and could collect the other's objects;
  nothing enforces single-Core ownership yet.
- **Not a metadata result.** Object count and object lengths are visible, and GCM
  ciphertext is the same length as its plaintext.
- **Not a sub-uid attacker test.** Everything ran as uid 501. A process running as
  another user was out of reach without root (Phase H1 established that no
  non-interactive root is available here).

## One incidental finding

A LaunchServices app that has to read its own script out of `~/Desktop` blocks in
`open(2)` on a TCC consent prompt (measured: two helper processes hung in
`fs.Open` until killed). The harness therefore ships the helper inside its own
bundle under `/tmp`, and the vault lives outside the TCC-protected folders — so
the helper genuinely reaches the ciphertext and the crypto is what stops it. The
TCC prompt is a real obstruction for an attacker, but it is user-approvable and
is not counted as a security property here.

# H2.2 — Key custody

Measured on this machine by `harness/key-custody-probe.sh`; raw results in
`measurements.json`. Everything is created and destroyed under `/tmp`.

## The question

Who can unwrap the vault's master key? Three candidates:

- **A.** a Keychain generic-password item with an application ACL
- **B.** a Secure Enclave key used for key agreement / wrapping
- **C.** hybrid: an SEP-wrapped master key, stored in an ACL-pinned item

## A — Keychain item with an application ACL

A Keychain ACL is a code requirement. Whether it protects anything depends
entirely on whether the Core has a *stable* code identity.

    security find-identity -v -p codesigning
         0 valid identities found

Signing the same file bytes twice with `codesign -s -` produced two different
cdhashes — `bf27c0dec0ae…` and `c7bc20de2708…` — and the designated requirement
is a bare `cdhash H"bf27c0dec0ae…"`. A one-line source change produced a third.
So on this machine an ad-hoc identity is not an identity at all: it is a hash of
one build, and every rebuild, re-sign or reinstall produces a key that the item
will no longer release. An ACL pinned to it would break the Core on every
update, and TOFU re-pinning on first failure would hand the key to whatever
binary got there first.

Read behaviour was measured directly:

| Item | `-T` | Read by `/usr/bin/security` | Result |
| --- | --- | --- | --- |
| `dev.kavach.h2.default` | none | exit `0` | secret returned — **the creator is trusted by default** |
| `dev.kavach.h2.pinned` | `/bin/echo` | exit `142` | blocked on a user-approval prompt; no secret |

So A does gate an untrusted same-UID reader — but only behind a click. A prompt
is a speed bump: the user can approve it, and the prompt can be social-engineered.
It is not a boundary, and its only stable anchor (a team-qualified requirement)
requires a signing identity this machine does not have.

## B — Secure Enclave

`SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`, EC P-256, permanent:

| Signing state | Result |
| --- | --- |
| unsigned bare binary | `-34018 errSecMissingEntitlement` |
| ad-hoc signed bare binary | `-34018 errSecMissingEntitlement` |
| ad-hoc signed `.app` bundle | `-34018 errSecMissingEntitlement` |

The key object is created on `com.apple.setoken` and then refused at keychain
insertion: SEP key creation needs a signed identity carrying an entitlement
(`application-identifier` / `keychain-access-groups` with a real team). This is
the same wall Phase H0 hit with App Sandbox: **ad-hoc signing cannot buy
entitlements.** B is unavailable here, full stop.

B is also, in principle, the strongest of the three: a P-256 SEP key is
non-exportable, so "steal the key" stops being an option and the attacker has to
drive the Core or the SEP itself.

## C — Hybrid

C needs B (an entitlement) *and* a stable A (a non-ad-hoc requirement). It is the
right production target and it is not buildable on this machine.

## Answers to the H2.2 questions

| Question | A | B | C |
| --- | --- | --- | --- |
| Core can access the key | yes, if the item's requirement matches — unstable for ad-hoc | unavailable (`-34018`) | unavailable |
| Agent can export the key | no: the item blocks an untrusted reader (exit 142) and the agent never inherits key material — measured, `keyHunt.envMatches: []` | non-exportable by construction | non-exportable |
| Same-UID LaunchServices helper can use it | not silently — pending-approval block; approved if the user clicks | same | same |
| Application identity | code requirement; ad-hoc ⇒ cdhash only (unstable) | signed team | both |
| After Core replacement / update | breaks; ad-hoc cdhash changes even for identical bytes | survives if the team identity is stable | survives if both are stable |
| User approval | ACL prompt (observed as the exit-142 block) | SEP use can be gated by `LAContext` / `.userPresence` — not testable without an identity | both |
| After restart | login keychain unlocks the item | no unlock needed | both |
| Device migration | the item does not migrate; a new machine has a new keychain | SEP key cannot be exported — the vault is **lost** | needs a passphrase-wrapped export |
| Recovery / backup | passphrase recovery path | none without an escrow key | escrow required |

## What the proof therefore uses

A passphrase-derived key: `KEK = scrypt(passphrase, salt, N=32768, r=8, p=1)` and
`masterKey = random 32 bytes`, stored wrapped under the KEK in `meta.json`
(60 bytes: 12-byte nonce, 32-byte ciphertext, 16-byte tag). Objects are
encrypted under `HKDF-SHA256(masterKey, info="kavach-vault-object-v1", salt=objectId)`.

This is **weaker** than A/B/C in one specific way: it is not identity-bound. Any
process that obtains the passphrase can unwrap the vault, and same-UID access to
the Core's memory would be enough. What it buys in exchange is honest:

- it survives every re-sign, rebuild and reinstall, because nothing is pinned to
  a code identity;
- it needs no entitlement, so it is the only thing measurable here;
- the confidentiality claim does not depend on it: measured separately, a
  same-UID LaunchServices helper reads the vault directory and the ciphertext and
  still cannot decrypt (4 passphrase guesses, `decryptedMasterKey: false`), and
  the agent it cannot get a session at all.

The passphrase itself is 16 random bytes in the harness, so the scrypt cost is
not the weak link *in the proof*. In production it would be a human-chosen
passphrase, which is — so the recommendation below is not "ship the passphrase
model".

## Recommendation

1. **Custody target: C.** SEP P-256 key agreement wrapping the master key; the
   SEP key protected by a Keychain item whose ACL names the Core's Developer ID
   requirement (`identifier "…" and anchor apple generic and certificate
   leaf[subject.OU] = TEAM`); `.userPresence` for high-value operations such as
   export and passphrase rotation. This requires a Developer ID identity, which
   this machine does not have (0 identities), so it is a design target, not a
   result.
2. **Until then: passphrase-bound custody is acceptable only for a vault whose
   threat model excludes same-UID attackers with memory access**, and it must be
   described as KDF-bound, not identity-bound. The proof already labels it that
   way in `vault-core.mjs`.
3. **Recovery must be designed before custody.** An SEP-only key is unrecoverable
   on device loss. Either escrow a recovery key at enrolment, or make the
   passphrase-derived KEK a second wrapping factor on the same master key
   (wrapped twice: once by SEP, once by passphrase) so losing the device does not
   lose the vault. Two wrappings of one master key is the cheapest correct
   answer and needs no new cryptography.
4. **Do not treat any ad-hoc signature as an identity** (this phase's own
   instruction, and what A measured).

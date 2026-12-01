# SR-2.2 Stage 1.3 — ancestor closure evidence

Measured with the production profile builder on macOS 27.0.0, `/usr/bin/sandbox-exec`.
Each case ran twice in a fresh tree under `/tmp`: once without the profile (control),
then with this rule (plus the three fixed process-exec denies):

```
(deny file-read-data file-read-metadata file-write* (subpath "<protected root>"))
```

| case | control | sandboxed | result |
|---|---|---|---|
| protected-root-rename | ok | EPERM | denied |
| immediate-ancestor-rename | ok | ok (write through moved path) | **allowed** |
| higher-ancestor-rename | ok | ok (write through moved path) | **allowed** |
| stage-directory-rename | ok | EPERM | denied |
| staging-parent-rename | ok | EPERM | denied |
| replacement-through-new-path | ok | ok (rm + replace under moved parent) | **allowed** |

Reproduce: `node scripts/sr2-stage13-proof.mjs`.

## What this means

The subpath rule protects the named root, not its ancestors. If any ancestor between
the root and a root-owned directory is writable, the agent can rename that ancestor
and then use the new pathname. After the rename the literal rule no longer matches,
so the attacker can remove and replace the protected entry and write through it.
Protecting an inner stage directory does **not** protect its parent.

The dedicated staging parent is only stable if it is itself the protected root **and**
all of its ancestors are non-writable to the agent. On this host that is true for
`~/.kavach`: `$HOME` is user-owned but `/Users` is root-owned, so the agent cannot
rename `$HOME` or `~/.kavach`.

## Stage 2 design

Use `~/.kavach/stage2` as the dedicated staging parent, inside the canonical state
directory, and protect the whole state directory (as the managed launch already
does). Do not place the staging parent under a workspace or other user-writable
ancestor. `unstableAncestors()` reports the first writable ancestor for arbitrary
`--protect` roots; a Stage 2 implementation must either protect that ancestor chain
or refuse to call the root stable. Stage 1.3 does not implement that staging parent.

# Next iteration

Ordered by value, with the current state of each.

## 1. Close the residual findings, then review and publish under separate approval

`EVIDENCE-FIELDS` (nested payload fields discarded by the JSON replacer
whitelist) and `CORE-SOCKET` (a second Core unlinks the live socket on shutdown)
were real defects found by building this interface. Both are now fixed in the
working tree with regression tests (`test/evidence/evidence-fields.test.js`,
`test/socket-ownership.test.js`), along with the Mission 3 P1/P2/P3 fixes. The
fixes are **uncommitted**; this repository has no tags, remotes, release or
published artifact, so no published v0.1.0/v0.2.0 build is claimed to contain
them and no verified published build exists to compare against.

Work to do before any general release, in order:

1. Resolve or explicitly re-accept the documented residuals: legacy-channel
   side effects for fresh request ids (P2-3); legacy `evaluatePolicy` replay
   oracle; managed-session authorization lost on Core restart; permanent
   `pending` idempotency rows after a failed completion write or crash; same-UID
   state/socket TOCTOU; global rather than session-scoped v1 event-id uniqueness
   (P3-2); and no v2 evidence writer.
2. Fix the P3-4 T3 helper scripts (`scripts/sync-deepai-t3.mjs` non-verified
   state handling, `scripts/t3-anchor-closure.js` expectation, append-result and
   temp-dir handling) and add the missing tests: bridge CLI-fallback refusal and
   process-level SIGINT/CLI drain.
3. Add stale-socket recovery that proves ownership rather than checking only a
   pathname, then keep or revisit the bridge's CLI-fallback refusal.
4. Review and commit the working tree, produce a release artifact and publish
   only with explicit approval. Leave legacy rows labelled as possibly empty.

This is not a production-readiness plan: A1 has limited research-prototype
evidence, A2 and F1 are unresolved, A3 (same-UID compromise) is demonstrated,
no cross-UID containment proof has run, and Kilo Desktop integration remains
NO-GO. Evidence chains do not establish resource provenance, process
attribution or kernel containment, and the hash chain is not an independent
anchor.

## 2. Native shell

Tauri 2 was the preferred architecture and could not be built here (no Rust, no
full Xcode). Moving the bridge into a Tauri command boundary would remove the
Node dependency from the packaged app and give the interface a dock icon, login
item and menu-bar mode it cannot have now.

## 3. Session enumeration instead of projection

Sessions are read from the evidence store because the CLI has no enumeration
command. A `kavach sessions list --json` in the CLI would remove the read-only
SQLite projection, make the Sessions screen a live view of the running Core, and
let it show the process state rather than the last recorded event.

## 4. Chain verification artefacts

The evidence spine draws one tick per recorded event. For large sessions that is
thousands of marks: fit a distribution (per block of N) and keep the per-event
detail for the zoom level. Also add a "verify up to sequence N" control, because
the current verifier always recomputes the whole chain.

## 5. Contrast pass

Raise `--muted` on `--surface-2` to ≥ 4.5:1 at small sizes, or move metadata
from 9.5 px to 11 px. This is the largest known accessibility gap.

## 6. Error and loading states per screen

The empty installation and a crashed bridge are covered; per-panel errors (a
single CLI timeout while other panels load) are not. Each panel should get its
own retry, and a timeout should say which command timed out rather than
collapsing the whole screen.

## 7. Accessibility test harness

The interaction checks are ad-hoc Playwright scripts. Promoting them to `npm test`
with an axe-core pass would make the focus order, contrast and labelling
regressions catchable, and would let the 900 px icon rail be tested rather than
reviewed by hand.

## 8. Multiple evidence stores

The header shows one instance and one store. A user switching between a
production store and a demo store currently restarts the bridge with environment
variables. A first-class instance picker (never auto-selecting production) would
be the natural next step if the CLI grows a `--db` flag.

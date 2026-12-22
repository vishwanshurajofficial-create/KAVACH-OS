# `candidate-v2.db` — authentic v1/v2 evidence fixture

This SQLite database is a **read-only verification fixture** for the working tree.
It is synthetic evidence produced by the separate local v0.2.0 candidate writer; it
is not production data and it is not an artifact from a published release. The
candidate tree existed at commit `e3db2b7` when the fixture was captured, with the
v2 writer introduced by `fe9ad7a` (`SR-2 Stage 2D: canonical evidence records and
chain completeness`). This repository has no tags or remotes; the candidate is a
local snapshot, not a published build.

| property | value |
| --- | --- |
| file | `test/fixtures/evidence-v2/candidate-v2.db` |
| size | 49,152 bytes |
| SHA-256 | `cf526d1f954f248e49aa053368371e6190ee5f5902dc2955fde9f06d2c31408d` |
| tables | `events`, `evidence_sessions`, `hash_head` (no `session_registry`) |
| captured | 2026-12-20 (SQLite `created_at`/`updated_at` `2026-12-20 07:52:41`) |
| contents | synthetic sessions and records only |

The digest is asserted by
`test/evidence/evidence-verification-states.test.js` (`the fixture bytes match the
recorded candidate artifact digest`). Do not edit or "upgrade" this file: the
tests verify it in place, and the current working tree has no v2 writer.

## Rows

| session | schema | rows | shape |
| --- | --- | --- | --- |
| `legacy-candidate` | v1 | `cand-v1-1` (seq 1), `cand-v1-2` (seq 2) | `payload_json`, `hash_head` only; no registry row |
| `v2-candidate` | v2 | 4 rows at global seq 3, 4, 5, 7 / session seq 1–4 | `record_json` envelopes, `evidence_sessions` registry; seq 7 is `evidence.session.retired`, `state = retired` |
| `v2-other` | v2 | one row at global seq 6 / session seq 1 | active v2 session; head seq 6 |

v2 timestamps use nanoseconds (`1700000000123456789`) and are read as BigInt by
the verifier; v1 rows use the historical millisecond form (`1700000000000`,
`1700000000001`). The gap at global seq 6 is another session's row, not a lost
event; per-session order is `session_seq`, and the v2 chain commits to it.

The file contains no `session_registry`: the candidate v2 writer records session
identity in `evidence_sessions`. The working-tree reader handles both registry
shapes and must not rewrite the fixture to add one.

## Reproducing the verification

From the repository root:

```bash
node --test --import ./test/fixtures/isolate-home.mjs \
  test/evidence/evidence-verification-states.test.js
```

The test copies the fixture into a temporary directory and verifies it read-only;
it never repairs, normalizes or writes back to the fixture. The fixture can be
regenerated only by the candidate v0.2.0 writer; that generator is not part of
this tree, so the SHA-256 above is the provenance anchor. If the candidate writer
is re-run, record the new digest here and update the test together.

# H2.4 / H2.5 — Import and the Core-mediated operation API

Both are implemented in `harness/vault-core.mjs` and exercised by
`harness/run-proof.sh`. The numbers below are from the run of record.

## H2.4 — Import

```
vault-core --init <vaultDir> --import <sourceDir>
```

The source is a directory the user names explicitly. Nothing walks the filesystem
looking for projects, and nothing is ever written to the source.

| Requirement | How it is met | Measured |
| --- | --- | --- |
| explicit user selection | `--import <dir>` only; no scanning, no auto-discovery, no watching | — |
| manifest with hashes | every imported entry carries `path`, `sha256`, `size`, `version`, `duplicate` | 3 entries: `README.copy.md` 20 B, `nested/deep/a.txt` 15 B, `secrets/sentinel.txt` 48 B |
| symlink / traversal handling | `lstat` per entry; symlinks are skipped, never followed; `realpath` on the root; every path is segment-validated, so no entry can name `..`, an absolute path or a path outside the tree | `link-to-passwd` (→ `/etc/passwd`) skipped: `symlink` |
| file-type / size limits | regular files only; 256 KiB per object, 512 objects, 100-char segments, `[A-Za-z0-9._-]` only | `too-big.bin` (300 000 B) skipped: `file larger than 262144`; `name with spaces.txt` skipped: `segment not allowed` |
| duplicates | content-addressed: `id = sha256(plaintext)`, so identical bytes store one object | `README.md` skipped: `duplicate content of README.copy.md`; a repeat import reports 3 `duplicate: true` |
| interruption | objects first (temp + `fsync` + `rename`), index last (same), so a kill leaves either the old index or the new one | simulated torn commit: 1 uncommitted index temp and 1 orphan object collected on reopen |
| atomic commit | the index swap is the commit; it is a single `rename(2)`, never an in-place rewrite | reopen after `kill -9`: `problems: []` |
| source preservation | read-only access to the source | tree digest `c137dec41b45` before and after, identical |
| re-import / conflict | identical content is idempotent; changed content bumps `version`; `write` accepts an `expectedSha256` compare-and-swap | re-import: 3 deduped, changed file 1 → 2 |

Deliberate limits: no partial import of an oversized file, no compression, no
type sniffing (a binary file imports as bytes — the vault does not claim to know
what a file is), and a skipped entry is reported, never silently dropped.

## H2.5 — Operation API

One Core method, `vault`, with an `op` and `params`. A vault path is not a
filesystem path: objects are addressed by content hash, the index maps vault
paths to object ids, and no operation ever joins caller input onto a real
directory. There is no `path` parameter that can reach outside the vault, which
is the property that makes traversal structurally impossible rather than filtered.

| Operation | Params | Policy | Evidence |
| --- | --- | --- | --- |
| `list` | — | any admitted session | `vault.list.granted` |
| `search` | `query` (1–64 chars) | **paths only**; content search is refused by design because it would need a plaintext index | `vault.search.granted` |
| `stat` | `path` | entry must exist | — |
| `read` | `path` | entry must exist | `vault.read.requested`, then `vault.read.granted` **before** the bytes are returned |
| `create` | `path`, `content` (base64) | must not exist; ≤ 256 KiB; ≤ 512 entries | `.requested`, `.committed` |
| `write` | `path`, `content`, optional `expectedSha256` | must exist; the compare-and-swap fails with `CONFLICT` | `.requested`, `.committed` |
| `rename` | `path`, `to` | both validated; destination must not exist | `.requested`, `.committed` |
| `delete` | `path` | must exist; the object is removed only when no entry references it | `.requested`, `.committed` |

Failure semantics — every one of these is fail-closed and writes a
`security.event`:

| Code | When |
| --- | --- |
| `OPERATION_UNKNOWN` | op not in the closed set (an unclassified op is refused, not defaulted) |
| `INVALID_PATH` | not a string, empty, > 255, NUL, control characters, backslash, absolute, `~`-relative, trailing `/`, `//`, `.`/`..` segment, illegal characters, segment > 100 |
| `INVALID_QUERY`, `INVALID_CONTENT`, `TOO_LARGE`, `TOO_MANY_OBJECTS` | limit violations |
| `NOT_FOUND`, `ALREADY_EXISTS`, `CONFLICT` | state violations |
| `CORRUPT` | object failed GCM authentication |
| `EVIDENCE_UNAVAILABLE` | the evidence write failed, so the content is **not** released |

Transport-level, before any operation is considered: `NOT_SPAWNED_BY_CORE`,
`PEER_UID_MISMATCH`, `EXPECTED_HELLO`, `BAD_FRAME`, `FRAME_REJECTED`
(`replayed request`, `request sequence gap`, `integrity check failed`,
`frame from a different connection`).

The API has no operation that takes a filesystem path, no operation that returns
a key, and no operation that reports another session's data. `--export` exists in
the Core's one-shot admin mode, not on the channel — see the decision document
for why that distinction matters.

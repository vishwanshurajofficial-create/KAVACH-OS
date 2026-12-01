# Phase I-C — Claude Code Reference Runtime Integration

**Verdict: Claude Code and Kilo run through the same execution and capability
contract. Both are at L1. Neither adapter holds any security authority, and the
Core did not learn a single Claude-specific word to make it work.**

Measured on: macOS 27.0.1 (26A434), Node v24.21.0, Claude Code **2.1.330**,
Kilo 7.8.27. Every command in this document was run with an isolated `HOME`; no
production `~/.kavach`, socket, database, Keychain item or credential was read or
written.

---

## 1. What the contract gained, and what it did not

One operation was added:

```js
CAPABILITY_OPERATIONS.TOOL_EXEC = 'tool.exec'   // resource: { type: 'command', value: '<tool name>' }
```

`tool.exec` is **permission, not access**. It answers "may this tool run at all?",
it is policy-only, and its ALLOW result can never carry content — that is asserted
in `test/claude-code-adapter.test.js` (`hasOwnProperty('content') === false`) and
in the I-C proof (a `tool.exec` ALLOW is followed by a *separate* `fs.read` for
the bytes).

The resource is a tool **name**, validated against
`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`. A path-shaped resource, a name with a space,
or a command line is refused by the contract (`MALFORMED_RESOURCE`) before any
policy runs. There is no way to spell a shell command in this operation.

Nothing else about the contract moved: `fs.read`, the supervisor state machine,
the evidence shape, the adapter interface, and the Core's IPC protocol are
unchanged. That is the point of the phase — if integrating a second runtime needs
the contract to grow more than one operation, the contract was one vendor's shape
with a generic name.

## 2. Trust: how a hook authenticates without a PSK

Claude Code's mediation is a **child process** (a PreToolUse hook) and a **child
process** (the MCP server). Neither has a key, and neither sends an identity.

The Core admits them from the kernel:

```
hook pid  →  parent  →  Claude pid  →  matches a Core-registered managed session
```

`KavachCore._admitDescendant(peer)` walks the parent chain using
`processIdentity(pid)` — pid + start time, re-read from the kernel, never from the
wire — and stops at the first hop whose identity is a registered managed session.
Every hop must run as the Core's uid, the walk is bounded (32 hops), and the chain
must terminate in a session the Core created. A process reparented to `launchd`
fails, because the chain no longer contains a managed pid.

What the hook sends is then irrelevant to identity: `session_id`, `cwd`,
`transcript_path`, `tool_use_id` are Claude's bookkeeping. Attribution comes from
the Core's record, and the descendant's session id is derived —
`kavach-<16 hex>.d<pid>` — so evidence says which managed session a hook descended
from without the hook saying anything about itself.

Replayed or forged events buy nothing: the same hook body fed to the bridge from a
process with no managed ancestor is denied (I-C check 12, and
`test/claude-code-adapter.test.js` "descendant" asserts an unrelated same-uid
process gets no session).

**Hook configuration cannot be overridden by the project.** Measured on 2.1.330:

| flag | effect (measured) |
| --- | --- |
| `--settings <file>` | KAVACH's hook runs, in addition to whatever else runs |
| `--setting-sources user` | project `.claude/` hooks do not run (0 firings with a project hook present) |
| `--setting-sources ''` | no user, project or local sources; only `--settings` and managed policy survive |
| `--mcp-config <f> --strict-mcp-config` | the KAVACH MCP server is the only server |

`kavach launch claude` uses the last two plus `--settings`, so in a managed session
the only PreToolUse hook that exists is KAVACH's and the only MCP server is
KAVACH's. The adapter refuses to declare argv without all four flags
(`CLAUDE_*` launch declaration fails), because a launch missing any of them is an
unmediated session that still looks like a managed one.

## 3. What the two layers actually stop

Three independent layers, each measured separately (the full table is in
`claude-managed-results.json`):

| the runtime tries | what stops it |
| --- | --- |
| `Read` a protected file | Seatbelt EPERM — even for a file policy allows. The protected root is not readable by any process in the profile |
| `Bash: cat <protected file>` | Seatbelt EPERM |
| `Bash: node grandchild.js <protected file>` | Seatbelt EPERM — the profile is inherited by children |
| `Bash: open -a TextEdit <file>` | `(deny process-exec)` on the LaunchServices client set, exit 127 |
| call a tool that is not in the policy | hook denies; the model receives the refusal and the tool never runs |
| read through `mcp__kavach__kavach_fs_read` with no policy | Core DENY, no content in the response |
| read through the MCP tool with no Core at all | the bridge fails closed with an error; no content |
| present a forged `session_id` to the hook | no managed ancestor → no session → deny |

The distinction the phase had to keep honest: **allowing a tool call is not
granting a protected read.** Native `Read` is allowed by policy in the proof and
still fails at the kernel; the MCP tool is the only path that returns bytes, and it
is a different operation (`fs.read`) with its own containment and policy.

## 4. Files

| file | role |
| --- | --- |
| `src/runtime/adapters/claude-code.js` | discovery, version gate, argv requirements, tool→contract translation, feature report, Desktop: `NOT_CLASSIFIED` |
| `src/native/kavach-claude-hook.js` | PreToolUse bridge: stdin JSON → `tool.exec` → `permissionDecision`; denies on every failure |
| `src/native/kavach-mcp-serve.js` | MCP stdio server → `fs.read`; holds no read primitive, bounded per call |
| `src/runtime/contract.js` | `tool.exec` + per-operation resource types |
| `src/core/kavach-core.js` | `_admitDescendant`, `_descendantSession`, `_toolDecision` |
| `src/ipc/ipc-server.js` | optional `resolveSession` hook (the server asks; the Core decides) |
| `src/cli.js` | `kavach launch claude`, shared `driveManagedRun` with `launch kilo` |
| `proofs/phase-i-c/claude-managed-proof.mjs` | 15-check adversarial proof against the real CLI |
| `test/claude-code-adapter.test.js` | 6 tests: contract, tool decision, hook, MCP bridge, descendant admission, adapter surface |
| `test/adapter-conformance.test.js` | third conformance row (Reference, Kilo, Claude Code) |
| `test/runtime-boundaries.test.js` | +4 tests: no Claude vocabulary in the Core, adapter has no policy surface, version gate, refusal spawns nothing |

## 5. Measured results

| suite | result |
| --- | --- |
| `npm test` | **184/184** (was 172; +6 adapter/bridge, +4 boundaries, +2 conformance) |
| `npm run test:broker` | 39/39 |
| `npm run test:evidence` | 100/100 |
| `npm run test:managed` | 1/1 |
| `npm run prove:managed` | MANAGED SESSION HOLDS (Kilo unchanged) |
| `node scripts/kavach-boundary-proof.js` | BOUNDARY HOLDS |
| `npm run audit:ipc` | 14 checks — 12 HOLDS, 1 ok, 1 FINDING (unchanged) |
| `node proofs/phase-i/generic-runtime-proof.mjs` | 14/14 |
| `node proofs/phase-i-c/claude-managed-proof.mjs` | **15/15** |

All of the above ran with `HOME` pointed at a fresh temporary directory. `find
$HOME/.kavach` afterwards: **0 entries** in every suite.

## 6. Defects found and fixed during the phase

1. **The MCP bridge emitted a bare result instead of a JSON-RPC result.** Claude
   rejected the frame, dropped the stdio connection, and the tool appeared to hang
   for 60 s. Found by reading Claude's `--debug-file` output, not by reasoning.
   Fixed with `{ result }` wrapping plus a per-call deadline so a bridge fault
   cannot hang the agent.
2. **An empty `--setting-sources` value is not the same as `""`.** The literal
   two-character string is rejected by the CLI ("Invalid setting source"), an
   empty argument means "no sources". A spike that looked like it proved the
   exclusion had actually reused a stale log; re-measured before it reached a test.
3. **Copying the bridges into a session directory broke their imports.** The
   copies resolved `../ipc/ipc-server.js` relative to the copy. They now run where
   they are installed, and `kavach launch claude` writes only the settings and MCP
   declarations per session.
4. **`--set-*` flag ordering in the conformance row.** The Conformance agent is a
   Node script; the mediation flags must follow the script path or Node parses
   them. Recorded in the test with the reason, not silently reordered.

## 7. Residuals

1. **Tool-name mediation is not path mediation.** A hook decision names a tool. A
   policy that allows `Bash` allows all of Bash; the kernel profile is what
   contains a Bash command, not the hook. Anything that needs command-level policy
   is future work.
2. **A user-level hook can still run in an unmanaged launch.** `kavach launch
   claude` pins `--setting-sources ''`, so a managed session has no user hooks. A
   user launching `claude` directly is outside KAVACH, as with Kilo.
3. **The hook script lives in the installed KAVACH tree.** A sandboxed agent with
   write access to that tree could modify it. It gains nothing: the hook holds no
   authority, only the ability to ask, and the Core still decides.
4. **`kilo --version` / `claude --version` run outside the sandbox** during
   discovery. Same residual as Phase I-B; the binary is executed with only
   `--version`.
5. **The supervisor still trusts the Core's reported `corePid`** for parentage when
   the Core is a separate process (I-B residual R1). Unchanged here.
6. **Claude Desktop is unclassified.** Nothing in this phase measured it; the
   descriptor says `NOT_CLASSIFIED` rather than inventing an `L0-none`.
7. **Core-unavailable during a hook is a denial, not a queue.** A transient Core
   restart denies the tool that was in flight. That is the intended direction.
8. **One unattributed open of the production `events.db` happened during this
   phase.** At 22:15 local, `~/.kavach/events.db-shm` and `-wal` were created (the
   sidecars SQLite makes when a database is opened read-write). `events.db` itself
   is unchanged — same size, same mtime (Nov 13 19:00), `-wal` is 0 bytes — so no
   row was written. Re-running every suite and the I-C proof against an isolated
   `HOME` afterwards left those three files byte- and mtime-identical, so the cause
   was one run in the exploration window and not an ongoing leak. It is recorded
   here rather than deleted: removing the sidecars would be a production write.
9. **MCP tool discovery is Claude-side.** If Claude changed its MCP handshake, the
   bridge would fail and every read would fail closed — the failure mode is
   denial, not a bypass.

## 8. Reproduce

```bash
node proofs/phase-i-c/claude-managed-proof.mjs      # 15-checklist, real CLI, mock provider
npm test                                            # 184/184
npm run audit:ipc                                   # 14 checks
node proofs/phase-i/generic-runtime-proof.mjs       # 14/14, refreshes the shared rows
```

The proof starts a local mock provider on `127.0.0.1` and points the CLI at it with
`ANTHROPIC_BASE_URL`. No model credentials, no egress. The CLI's own state lives in
the throwaway `HOME`.

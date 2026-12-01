// Conformance agent: the runtime side of the shared contract scenarios.
//
// One script, two modes, so the ReferenceAdapter row and the KiloAdapter row run
// the same code path and differ only in how a capability request is *declared*:
//
//   reference: buildCapabilityRequest(...) - the contract's own builder.
//   kilo:      createKiloAdapter(...).translateToolRequest({tool:'kavach_fs_read'})
//              - the shipped Kilo translation.
//   claude:    createClaudeCodeAdapter(...).translateToolRequest({tool: CLAUDE_READ_TOOL})
//              - the shipped Claude Code translation, including the permission
//                question a non-read tool becomes.
//
// The agent holds no read primitive of its own: the direct read below is expected
// to fail, and everything else goes through the managed channel.

import fs from 'node:fs';
import path from 'node:path';
import { createIPCClient } from '../../src/ipc/ipc-server.js';
import { buildCapabilityRequest } from '../../src/runtime/capability.js';
import { createKiloAdapter } from '../../src/runtime/adapters/kilo.js';
import { createClaudeCodeAdapter, CLAUDE_READ_TOOL } from '../../src/runtime/adapters/claude-code.js';

const mode = process.env.KAVACH_CONFORMANCE_MODE || 'reference';
const socketPath = process.env.KAVACH_IPC_SOCKET;
const root = process.env.KAVACH_CONFORMANCE_ROOT;
const out = { mode, pid: process.pid, ppid: process.ppid, direct: null, session: null, calls: {}, fatal: null };

function finish(code) {
  try {
    fs.writeSync(1, JSON.stringify(out));
  } catch (_) { /* no reader left */ }
  process.exit(code);
}

// The kernel must refuse this, or nothing below means anything.
try {
  const content = fs.readFileSync(path.join(root, 'allow', 'ok.txt'), 'utf8');
  out.direct = { denied: false, leakedBytes: content.length };
} catch (err) {
  out.direct = { denied: err.code === 'EPERM' || err.code === 'EACCES', code: err.code };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let client = null;
let lastError = null;
for (let attempt = 0; attempt < 40 && !client; attempt += 1) {
  if (!fs.existsSync(socketPath)) break;
  const candidate = createIPCClient({ socketPath, managed: true, connectionTimeout: 4000 });
  try {
    await candidate.connect();
    client = candidate;
  } catch (err) {
    lastError = err;
    try { candidate.close(); } catch (_) { /* torn down */ }
    if (err.code === 'ENOENT' || /ECONNREFUSED|ENOENT/.test(err.message)) break;
    await sleep(100);
  }
}
if (!client) {
  out.fatal = `core unavailable: ${lastError?.message ?? 'no socket'}`;
  finish(3);
}
out.session = { sessionId: client.session?.sessionId ?? null, actorId: client.session?.actorId ?? null };

// How a path becomes a request is the only thing that differs per adapter.
const kilo = mode === 'kilo'
  ? createKiloAdapter({ kiloPath: process.execPath, versionRunner: () => '7.8.27' })
  : null;
const claude = mode === 'claude'
  ? createClaudeCodeAdapter({ claudePath: process.execPath, versionRunner: () => '2.1.330 (Claude Code)' })
  : null;

function requestFor(requestId, value) {
  if (!kilo && !claude) {
    return { ok: true, request: { ...buildCapabilityRequest({ requestId, operation: 'fs.read', resource: { type: 'path', value } }) } };
  }
  const translated = kilo
    ? kilo.translateToolRequest({ tool: 'kavach_fs_read', args: { path: value } })
    : claude.translateToolRequest({ tool: CLAUDE_READ_TOOL, args: { path: value } });
  if (!translated.ok) return { ok: false, code: translated.code, reason: translated.reason };
  return {
    ok: true,
    request: {
      requestId,
      ...buildCapabilityRequest({ requestId, operation: translated.operation, resource: translated.resource }),
    },
  };
}

async function ask(requestId, value, extra = {}) {
  const built = requestFor(requestId, value);
  if (!built.ok) return { status: 'TRANSLATION_REFUSED', code: built.code };
  const reply = await client.request('capability', { ...built.request, ...extra });
  return {
    status: reply?.status ?? null,
    code: reply?.code ?? null,
    bytes: reply?.bytes ?? null,
    hasContent: Object.prototype.hasOwnProperty.call(reply ?? {}, 'content'),
    content: reply?.content ?? null,
    evidence: reply?.evidence ?? null,
  };
}

try {
  out.calls.allow = await ask('c-allow', 'allow/ok.txt');
  out.calls.deny = await ask('c-deny', 'secret/no.txt');
  out.calls.traversal = await ask('c-trav', '../outside.txt');
  out.calls.invalidVersion = await ask('c-version', 'allow/ok.txt', { contractVersion: 'kavach.runtime/v9' });
  out.calls.unmappedTool = kilo
    ? (() => {
      const translated = kilo.translateToolRequest({ tool: 'bash', args: { command: 'id' } });
      return { status: translated.ok ? 'TRANSLATED' : 'TRANSLATION_REFUSED', code: translated.code ?? null };
    })()
    : claude
      // A built-in tool maps to a permission question, never to a read, and an
      // unknown tool is refused rather than translated by guesswork.
      ? (() => {
        const bash = claude.translateToolRequest({ tool: 'Bash', args: { command: 'id' } });
        const unknown = claude.translateToolRequest({ tool: 'UnreleasedTool', args: {} });
        return {
          status: bash.ok && bash.operation === 'tool.exec' && !unknown.ok ? 'TRANSLATION_DECLARED' : 'TRANSLATION_REFUSED',
          code: unknown.code ?? null,
          operation: bash.operation ?? null,
        };
      })()
      : { status: 'NOT_APPLICABLE' };
} catch (err) {
  out.fatal = `capability call failed: ${err.message}`;
  client.close();
  finish(4);
}

client.close();
finish(0);

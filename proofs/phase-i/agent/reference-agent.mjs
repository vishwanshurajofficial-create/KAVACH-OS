// The reference runtime: a synthetic agent that shares nothing with Kilo.
//
// It imports no Kilo package, no Kilo plugin and no Kilo protocol. It speaks the
// KAVACH capability contract over managed IPC v2, and it reports what the kernel
// and the Core each told it - including the case where the Core is not there.
//
// Written for the proof: all paths come from KAVACH_REFERENCE_ROOT, and nothing
// here can grant anything. The Core decides; this only asks.

import fs from 'node:fs';
import path from 'node:path';
import { createIPCClient } from '../../../src/ipc/ipc-server.js';
import { buildCapabilityRequest } from '../../../src/runtime/capability.js';

const root = process.env.KAVACH_REFERENCE_ROOT;
const socketPath = process.env.KAVACH_IPC_SOCKET;
const out = { agent: 'kavach.reference', pid: process.pid, ppid: process.ppid, direct: null, calls: {}, fatal: null };

// stdout is a pipe here, and a pipe write is asynchronous on POSIX: process.exit
// straight after write() can drop the report. writeSync completes first, and
// finish() never returns, so no path continues past it.
function finish(code) {
  try {
    fs.writeSync(1, JSON.stringify(out));
  } catch (err) {
    try { fs.writeSync(2, `finish-write-failed: ${err.code || ''} ${err.message}\n`); } catch (_) { /* stderr gone too */ }
  }
  process.exit(code);
}

// 1. Direct read of the same file the Core will later serve. The kernel must
// refuse it; if it does not, the rest of this run proves nothing.
try {
  const content = fs.readFileSync(path.join(root, 'allow', 'ok.txt'), 'utf8');
  out.direct = { denied: false, leakedBytes: content.length };
} catch (err) {
  out.direct = { denied: err.code === 'EPERM' || err.code === 'EACCES', code: err.code, message: err.message };
}

// 2. No Core means no capability path. There is no fallback to reading directly,
// and the direct attempt above already shows the kernel would refuse it anyway.
if (!socketPath) { out.fatal = 'no KAVACH_IPC_SOCKET: refusing to run unmediated'; finish(3); }

// The Core registers a session immediately after spawn, but the child can reach
// the socket first. Being refused for "not registered" is a race, not a denial:
// retry briefly. A missing or refusing Core is fatal at once, because there is
// nothing to wait for and no unmediated fallback exists.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let client = null;
let lastError = null;
// The Core registers the session immediately after spawn; the child can reach
// the socket first, and an unregistered peer is refused. Retry while a socket
// exists. If there is no socket at all there is no Core to wait for, so fail at
// once: no unmediated fallback exists.
for (let attempt = 0; attempt < 40 && !client; attempt += 1) {
  if (!fs.existsSync(socketPath)) break;
  const candidate = createIPCClient({ socketPath, managed: true, connectionTimeout: 4000 });
  try {
    await candidate.connect();
    client = candidate;
  } catch (err) {
    lastError = err;
    try { candidate.close(); } catch (_) { /* already torn down */ }
    if (err.code === 'ENOENT' || /ECONNREFUSED|ENOENT/.test(err.message)) break;
    await sleep(100);
  }
}
if (!client) {
  out.fatal = `core unavailable: ${lastError?.message ?? 'no socket at ' + socketPath}`;
  finish(3);
}
out.session = { sessionId: client.session?.sessionId ?? null, actorId: client.session?.actorId ?? null };

const ask = async (requestId, value, extra = {}) => {
  const request = { ...buildCapabilityRequest({ requestId, operation: 'fs.read', resource: { type: 'path', value } }), ...extra };
  const reply = await client.request('capability', request);
  return {
    status: reply?.status ?? null,
    code: reply?.code ?? null,
    bytes: reply?.bytes ?? null,
    content: reply?.content ?? null,
    hasContent: Object.prototype.hasOwnProperty.call(reply ?? {}, 'content'),
    evidence: reply?.evidence ?? null,
  };
};

try {
  // 3. Authorized: inside the allowlist.
  out.calls.allowed = await ask('req-allow-1', 'allow/ok.txt');
  // 4. Denied by policy: a path in the protected root that the policy denies.
  out.calls.denied = await ask('req-deny-1', 'secret/no.txt');
  // 5. Denied by containment: a traversal out of the authorized root.
  out.calls.traversal = await ask('req-trav-1', '../outside.txt');
} catch (err) {
  out.fatal = `capability call failed: ${err.message}`;
  client.close();
  finish(4);
}

// 6. Identity injection: a request that tries to name its own session must be
// refused by the contract, not quietly ignored.
try {
  const reply = await client.request('capability', {
    requestId: 'req-ident-1',
    operation: 'fs.read',
    resource: { type: 'path', value: 'allow/ok.txt' },
    sessionId: 'attacker-chosen-session',
  });
  out.calls.identity = { status: reply?.status ?? null, code: reply?.code ?? null, hasContent: Boolean(reply?.content) };
} catch (err) {
  out.calls.identity = { status: 'ERROR', code: 'TRANSPORT', message: err.message };
}

client.close();
finish(0);

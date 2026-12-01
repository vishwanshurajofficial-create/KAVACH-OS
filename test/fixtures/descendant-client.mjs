// Fixture: the managed process and a child of it, both asking the Core who they
// are. Used to prove that access is derived from kernel ancestry, not from a
// claim: the child is admitted only because its parent is a managed process, and
// a process that merely shares the uid is not.

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createIPCClient } from '../../src/ipc/ipc-server.js';

const socketPath = process.env.KAVACH_IPC_SOCKET;

async function ask(label) {
  const client = createIPCClient({ socketPath, managed: true, connectionTimeout: 4000 });
  try {
    await client.connect();
    return { label, pid: process.pid, admitted: true, sessionId: client.session?.sessionId ?? null };
  } catch (err) {
    return { label, pid: process.pid, admitted: false, error: err.message };
  } finally {
    try { client.close(); } catch (_) { /* already closed */ }
  }
}

if (process.env.KAVACH_DESCENDANT_MODE === 'child') {
  // A grandchild: it never talked to the Core before and holds no key.
  const answer = await ask('child');
  process.stdout.write(JSON.stringify(answer) + '\n');
  process.exit(0);
}

const self = await ask('self');

// A child of the managed process. The Core sees its pid, its start time and its
// parent - the managed pid above - and nothing else.
const child = await new Promise((resolve) => {
  const proc = spawn(process.execPath, [fileURLToPath(import.meta.url)], {
    env: { ...process.env, KAVACH_DESCENDANT_MODE: 'child' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  proc.stdout.on('data', (c) => { out += c; });
  proc.on('exit', () => resolve(out.trim()));
});

process.stdout.write(JSON.stringify({ self, child: JSON.parse(child || '{}') }) + '\n');
process.exit(0);

// Disposable audit instance.
//
// Creates a separate KAVACH home under /tmp, copies the operator's real recorded
// session into it (read-only copy of an existing database), starts a Core on a
// socket outside ~/.kavach, and writes additional sessions through the Core's own
// authenticated `ingestEvent` handler. Every row below is therefore genuinely
// hash-chained by the product's recorder — nothing is written into SQLite by hand.
//
// Seeded payloads carry {"seed":"ui-audit-fixture"} so a reviewer can tell fixture
// activity from recorded activity.

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createIPCClient, readPSK } from '../../src/ipc/ipc-server.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const root = '/tmp/kavach-ui-audit';
const home = path.join(root, 'demo-home');
const dbPath = path.join(home, 'events.db');
const socketPath = path.join(home, 'core.sock');
const logPath = path.join(home, 'core.log');
const pidPath = path.join(home, 'core.pid');

fs.mkdirSync(home, { recursive: true, mode: 0o700 });

// Stop only the Core this script started last time: exact pid from its pid file.
if (fs.existsSync(pidPath)) {
  const previous = Number.parseInt(fs.readFileSync(pidPath, 'utf8').trim(), 10);
  if (Number.isInteger(previous) && previous > 1) {
    try { process.kill(previous, 'SIGTERM'); } catch { /* already gone */ }
  }
}
await new Promise((resolve) => setTimeout(resolve, 400));
// A stale readiness line must never be mistaken for this run's Core starting.
fs.writeFileSync(logPath, '');

fs.rmSync(dbPath, { force: true });
fs.rmSync(`${dbPath}-wal`, { force: true });
fs.rmSync(`${dbPath}-shm`, { force: true });
fs.rmSync(socketPath, { force: true });

// Start from a copy of the operator's real session, if it exists. The default
// Core database is ~/.kavach/events.db; kavach.db is the legacy name.
const legacyDb = path.join(process.env.HOME || '', '.kavach', 'kavach.db');
const productionDb = path.join(process.env.HOME || '', '.kavach', 'events.db');
const sourceDb = fs.existsSync(productionDb) ? productionDb : (fs.existsSync(legacyDb) ? legacyDb : null);
if (sourceDb) {
  fs.copyFileSync(sourceDb, dbPath);
  process.stdout.write(`[seed] copied recorded evidence from ${sourceDb}\n`);
} else {
  process.stdout.write('[seed] no ~/.kavach/events.db (or legacy kavach.db) to copy; starting empty\n');
}

const out = fs.openSync(logPath, 'a');
const core = spawn(process.execPath, [path.join(repo, 'src', 'server.js')], {
  cwd: repo,
  detached: true,
  stdio: ['ignore', out, out],
  env: {
    ...process.env,
    KAVACH_IPC_SOCKET: socketPath,
    KAVACH_DB_PATH: dbPath,
    KAVACH_WORKSPACE: repo,
  },
});
core.unref();
fs.writeFileSync(pidPath, String(core.pid));

const deadline = Date.now() + 8000;
let ready = false;
while (Date.now() < deadline) {
  if (fs.existsSync(logPath) && fs.readFileSync(logPath, 'utf8').includes('KAVACH_CORE_READY')) {
    ready = true;
    break;
  }
  await new Promise((resolve) => setTimeout(resolve, 120));
}
if (!ready) {
  process.stderr.write(`[seed] Core did not become ready; see ${logPath}\n`);
  process.exit(1);
}

const client = createIPCClient({ socketPath, psk: readPSK() });
await client.connect();

const now = Date.now();
const workdir = '/Users/operator/projects/atlas';

const sessions = [
  {
    id: 'claude-4f2a1c9e',
    events: [
      ['session.start', { seed: 'ui-audit-fixture', adapter: 'claude-code', adapterVersion: '2.1.330', mode: 'managed', roots: [workdir] }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: `${workdir}/src/index.ts` }, decision: 'ALLOW', result: 'ALLOW', code: 'OK', requestId: 'req-8f21' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: `${workdir}/package.json` }, decision: 'ALLOW', result: 'ALLOW', code: 'OK', requestId: 'req-8f22' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: '/Users/operator/.ssh/id_ed25519' }, decision: 'DENY', result: 'DENY', code: 'PATH_OUTSIDE_ROOT', reason: 'resource is outside every authorized root', requestId: 'req-8f23' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'process.exec', resource: { type: 'command', name: 'git' }, decision: 'DENY', result: 'DENY', code: 'CAPABILITY_NOT_GRANTED', reason: 'Capability process.exec not granted', requestId: 'req-8f24' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.write', resource: { type: 'path', value: `${workdir}/src/app.tsx` }, decision: 'REQUIRE_APPROVAL', result: 'REQUIRE_APPROVAL', code: 'APPROVAL_REQUIRED', reason: 'Capability fs.write requires human approval', requestId: 'req-8f25' }],
      ['workspace_mutation', { seed: 'ui-audit-fixture', kind: 'worktree', ref: `${workdir}/src/app.tsx`, summary: 'M', harness: 'claude-code', contentHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: `${workdir}/README.md` }, decision: 'ALLOW', result: 'ALLOW', code: 'OK', requestId: 'req-8f26' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: '/Users/operator/.kavach/ipc-psk' }, decision: 'DENY', result: 'DENY', code: 'PROTECTED_ROOT', reason: 'resource is inside a protected root', requestId: 'req-8f27' }],
      ['workspace_mutation', { seed: 'ui-audit-fixture', kind: 'worktree', ref: `${workdir}/src/components/table.tsx`, summary: 'A', harness: 'claude-code', contentHash: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.write', resource: { type: 'path', value: `${workdir}/src/components/table.tsx` }, decision: 'ALLOW', result: 'ALLOW', code: 'OK', requestId: 'req-8f28' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'net.connect', resource: { type: 'network', host: 'registry.npmjs.org', port: 443 }, decision: 'DENY', result: 'DENY', code: 'CAPABILITY_NOT_GRANTED', reason: 'Capability net.connect not granted', requestId: 'req-8f29' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: `${workdir}/src/lib/format.ts` }, decision: 'ALLOW', result: 'ALLOW', code: 'OK', requestId: 'req-8f2a' }],
      ['session.end', { seed: 'ui-audit-fixture', exitCode: 0 }],
    ],
  },
  {
    id: 'claude-7c1b0d42',
    events: [
      ['session.start', { seed: 'ui-audit-fixture', adapter: 'claude-code', adapterVersion: '2.1.330', mode: 'managed', roots: ['/Users/operator/projects/atlas-docs'] }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: '/Users/operator/projects/atlas-docs/spec.md' }, decision: 'ALLOW', result: 'ALLOW', code: 'OK', requestId: 'req-2d10' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.write', resource: { type: 'path', value: '/Users/operator/projects/atlas-docs/spec.md' }, decision: 'DENY', result: 'DENY', code: 'RESOURCE_NOT_IN_ALLOWLIST', reason: 'Resource not in allowlist for capability fs.write', requestId: 'req-2d11' }],
      ['runtime.capability', { seed: 'ui-audit-fixture', operation: 'fs.read', resource: { type: 'path', value: '/Users/operator/projects/atlas-docs/changelog.md' }, decision: 'ALLOW', result: 'ALLOW', code: 'OK', requestId: 'req-2d12' }],
      ['session.end', { seed: 'ui-audit-fixture', exitCode: 1 }],
    ],
  },
  {
    id: 'kilo-9b7d2e41',
    events: [
      ['session.start', { seed: 'ui-audit-fixture', adapter: 'kilo', mode: 'unmanaged', note: 'UNMANAGED/UNVERIFIED' }],
      ['workspace_mutation', { seed: 'ui-audit-fixture', kind: 'worktree', ref: '/Users/operator/projects/atlas/vendor/plugin.js', summary: '??', harness: 'kilo' }],
      ['workspace_mutation', { seed: 'ui-audit-fixture', kind: 'worktree', ref: '/Users/operator/projects/atlas/vendor/plugin.js', summary: 'M', harness: 'kilo' }],
    ],
  },
];

let written = 0;
let clock = now - sessions.length * 3600_000;
for (const session of sessions) {
  for (const [type, payload] of session.events) {
    clock += 42_000;
    await client.request('ingestEvent', {
      sessionId: session.id,
      eventType: type,
      eventId: `audit-${session.id}-${type}-${written}`,
      // Milliseconds: the projection decodes both ms and ns.
      timestampNs: clock,
      payload,
    });
    written += 1;
  }
}

const verdicts = [];
for (const session of sessions) {
  verdicts.push({ session: session.id, ...(await client.request('verifyChain', { sessionId: session.id })) });
}

client.close();

fs.mkdirSync(path.join(root, 'evidence'), { recursive: true });
const receipts = path.join(process.env.HOME || '', '.kavach', 'evidence', 'dev-sync-receipts.jsonl');
if (fs.existsSync(receipts)) {
  fs.copyFileSync(receipts, path.join(root, 'evidence', 'dev-sync-receipts.jsonl'));
}

process.stdout.write(`[seed] core pid ${core.pid} on ${socketPath}\n`);
process.stdout.write(`[seed] wrote ${written} chained events across ${sessions.length} fixture sessions\n`);
for (const verdict of verdicts) {
  process.stdout.write(`[seed] ${verdict.session}: valid=${verdict.valid} events=${verdict.events} head=${verdict.headSeq ?? '—'}\n`);
}
process.stdout.write(`[seed] db ${dbPath}\n`);

// Tests for the bridge's HTTP surface.
//
// The server is started exactly as the app starts it: a real child process, a
// fixture CLI, an empty evidence directory and no Core socket. PATH is cleared
// so the runtime probes are deterministic (no claude, no kilo on this machine).

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const desktop = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-bridge-http-'));
const fixture = path.join(dir, 'fake-cli.mjs');
// The fixture answers the two commands these tests exercise. `verify-chain`
// returns a state-shaped payload (as the real CLI does) so the fallback path can
// be checked end to end: a missing Core must never turn into a green verdict.
fs.writeFileSync(
  fixture,
  `const args = process.argv.slice(2);
if (args[0] === 'verify-chain') {
  const payload = args[1] === 'cli-verified'
    ? { valid: true, state: 'verified', known: true, events: 1, lastValidSeq: 1, corruptedSeq: null,
        headSeq: 1, headHash: 'a'.repeat(64), schemaVersions: [1] }
    : { valid: false, state: 'empty', known: true, events: 0, lastValidSeq: 0, corruptedSeq: null,
        schemaVersions: [], reason: 'session is registered but has no evidence yet' };
  process.stdout.write(JSON.stringify(payload));
} else {
  process.stdout.write(JSON.stringify({ ok: true, sessions: [], events: [], checkpoints: [] }));
}\n`,
  { mode: 0o700 },
);

// The selected CLI owns this manifest. Its version must be the one reported for
// the CLI build, not this checkout's version.
const fixtureManifest = path.join(dir, 'package.json');
fs.writeFileSync(
  fixtureManifest,
  JSON.stringify({ name: 'kavach-cli-fixture', version: '9.8.7', bin: { kavach: './fake-cli.mjs' } }),
);
const checkoutVersion = JSON.parse(fs.readFileSync(path.join(desktop, '..', 'package.json'), 'utf8')).version;

const port = await new Promise((resolve, reject) => {
  const probe = net.createServer();
  probe.once('error', reject);
  probe.listen(0, '127.0.0.1', () => {
    const assigned = probe.address().port;
    probe.close(() => resolve(assigned));
  });
});

const origin = 'http://127.0.0.1:5273';
let server;
let base;

async function request(pathname, init = {}) {
  const response = await fetch(`${base}${pathname}`, {
    ...init,
    headers: { origin, ...(init.headers || {}) },
  });
  return { status: response.status, body: await response.json() };
}

before(async () => {
  server = spawn(process.execPath, [path.join(desktop, 'bridge', 'server.mjs')], {
    cwd: desktop,
    env: {
      ...process.env,
      PATH: '',
      KAVACH_UI_PORT: String(port),
      KAVACH_UI_CLI: fixture,
      KAVACH_UI_WORKSPACE: desktop,
      KAVACH_UI_INSTANCE: 'test instance',
      KAVACH_UI_ORIGINS: origin,
      KAVACH_DB_PATH: path.join(dir, 'events.db'),
      KAVACH_IPC_SOCKET: path.join(dir, 'core.sock'),
      KAVACH_EVIDENCE_ROOT: path.join(dir, 'evidence'),
      KAVACH_HOME: dir,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  server.stdout.resume();
  server.stderr.resume();
  base = `http://127.0.0.1:${port}`;

  const deadline = Date.now() + 15_000;
  for (;;) {
    try {
      const response = await fetch(`${base}/api/health`);
      if (response.ok) break;
    } catch { /* not listening yet */ }
    if (Date.now() > deadline) throw new Error('bridge did not start');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
});

after(() => {
  if (server && !server.killed) server.kill('SIGTERM');
});

test('a foreign origin is refused', async () => {
  const response = await fetch(`${base}/api/state`, { headers: { origin: 'https://evil.example' } });
  assert.equal(response.status, 403);
  const body = await response.json();
  assert.equal(body.error.code, 'ORIGIN_REFUSED');
});

test('state reports an absent Core and an absent evidence store honestly', async () => {
  const { status, body } = await request('/api/state');
  assert.equal(status, 200);
  assert.equal(body.data.core.reachable, false);
  assert.equal(body.data.core.code, 'NO_SOCKET');
  assert.equal(body.data.app.instance, 'test instance');
  assert.equal(body.data.platform.supported, process.platform === 'darwin' && process.arch === 'arm64');
  // The CLI build comes from the selected binary's own manifest, proven here by
  // making the override's version differ from this checkout's version.
  assert.equal(body.data.app.cliVersion, '9.8.7');
  assert.equal(body.data.app.cliVersionSource, fixtureManifest);
  assert.equal(body.data.app.cliSource, 'override');
  assert.equal(body.data.app.checkoutVersion, checkoutVersion);
  assert.notEqual(body.data.app.cliVersion, body.data.app.checkoutVersion);
  assert.equal(body.data.paths.cli, fixture);
});

test('the evidence projection reports unavailable rather than empty', async () => {
  const { status, body } = await request('/api/sessions');
  assert.equal(status, 200);
  assert.equal(body.data.available, false);
  assert.ok(body.data.code);
  assert.deepEqual(body.data.sessions, []);
});

test('state-changing requests require the UI header', async () => {
  const response = await request('/api/chain/verify', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sessionId: 's-1' }),
  });
  assert.equal(response.status, 403);
  assert.equal(response.body.error.code, 'FORBIDDEN');
});

test('verify without a Core falls back to the short-lived CLI Core and labels the provenance', async () => {
  const { status, body } = await request('/api/chain/verify', {
    method: 'POST',
    headers: { 'x-kavach-ui': '1' },
    body: JSON.stringify({ sessionId: 'cli-empty' }),
  });
  assert.equal(status, 200);
  assert.equal(body.data.state, 'empty');
  assert.equal(body.data.valid, false);
  assert.equal(body.data.via, 'cli');
  assert.equal(body.data.warning, 'No Core was answering, so this ran in a short-lived CLI Core.');
  assert.match(body.data.reason, /session is registered but has no evidence yet/);
  assert.equal(typeof body.data.durationMs, 'number');
});

test('verify through the CLI fallback still needs a verified payload to be green', async () => {
  const { status, body } = await request('/api/chain/verify', {
    method: 'POST',
    headers: { 'x-kavach-ui': '1' },
    body: JSON.stringify({ sessionId: 'cli-verified' }),
  });
  assert.equal(status, 200);
  assert.equal(body.data.state, 'verified');
  assert.equal(body.data.valid, true);
  assert.equal(body.data.via, 'cli');
  assert.equal(body.data.headSeq, 1);
  assert.equal(body.data.events, 1);
  assert.equal(body.data.warning, 'No Core was answering, so this ran in a short-lived CLI Core.');
});

test('a malformed body is rejected as malformed, not as an empty object', async () => {
  const response = await request('/api/policy/evaluate', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-kavach-ui': '1' },
    body: '{"capability":',
  });
  assert.equal(response.status, 400);
  assert.equal(response.body.error.code, 'MALFORMED_JSON');
});

test('a body over 64 KiB is refused', async () => {
  const response = await request('/api/policy/evaluate', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-kavach-ui': '1' },
    body: JSON.stringify({ capability: 'fs.read', resourceType: 'path', resourceValue: 'x'.repeat(70 * 1024) }),
  });
  assert.equal(response.status, 413);
});

test('a bad capability token is refused before any CLI call', async () => {
  const { status, body } = await request('/api/policy/evaluate', {
    method: 'POST',
    headers: { 'x-kavach-ui': '1' },
    body: JSON.stringify({ capability: 'fs read; rm -rf /', resourceType: 'path', resourceValue: '/x' }),
  });
  assert.equal(status, 400);
  assert.equal(body.error.code, 'INVALID_ARGUMENT');
});

test('launch preflight refuses a Kilo launch path and missing runtimes', async () => {
  const kilo = await request('/api/launch/preflight', {
    method: 'POST',
    headers: { 'x-kavach-ui': '1' },
    body: JSON.stringify({ runtime: 'kilo', roots: [desktop] }),
  });
  assert.equal(kilo.status, 200);
  assert.equal(kilo.body.data.allowed, false);
  assert.equal(kilo.body.data.argv, null);
  assert.match(kilo.body.data.blockers.join(' '), /offers no Kilo launch path/);
  assert.doesNotMatch(kilo.body.data.blockers.join(' '), /UNMANAGED|UNVERIFIED/);

  const runtimes = await request('/api/runtimes');
  assert.equal(runtimes.body.data.kilo.managed, false);
  assert.match(runtimes.body.data.kilo.note, /Working tree: managed Kilo CLI sessions are exercised by tests\/L1/);
  assert.match(runtimes.body.data.kilo.note, /Kilo Desktop is NO-GO/);
  assert.doesNotMatch(runtimes.body.data.kilo.note, /UNMANAGED|UNVERIFIED/);

  const claude = await request('/api/launch/preflight', {
    method: 'POST',
    headers: { 'x-kavach-ui': '1' },
    body: JSON.stringify({ runtime: 'claude', roots: [desktop] }),
  });
  assert.equal(claude.body.data.allowed, false);
  assert.match(claude.body.data.blockers.join(' '), /not on PATH/);

  // The adapter has no service mode at all; it must refuse the shape, not
  // silently treat it as a different runtime.
  const service = await request('/api/launch/preflight', {
    method: 'POST',
    headers: { 'x-kavach-ui': '1' },
    body: JSON.stringify({ runtime: 'service', roots: [desktop] }),
  });
  assert.equal(service.status, 400);
  assert.equal(service.body.error.code, 'INVALID_ARGUMENT');
});

test('launch preflight rejects a root that does not exist', async () => {
  const { body } = await request('/api/launch/preflight', {
    method: 'POST',
    headers: { 'x-kavach-ui': '1' },
    body: JSON.stringify({ runtime: 'claude', roots: ['/definitely/not/here'] }),
  });
  assert.equal(body.data.allowed, false);
  assert.match(body.data.blockers.join(' '), /does not exist/);
});

test('unknown routes and methods are refused', async () => {
  const missing = await request('/api/nope');
  assert.equal(missing.status, 404);
  assert.equal(missing.body.error.code, 'NOT_FOUND');

  const method = await request('/api/state', { method: 'PUT' });
  assert.equal(method.status, 405);
});

test('checkpoints and receipts never invent rows when the store is absent', async () => {
  const checkpoints = await request('/api/checkpoints');
  assert.equal(checkpoints.status, 200);
  assert.equal('available' in checkpoints.body.data, true);
  assert.ok(Array.isArray(checkpoints.body.data.checkpoints));

  const receipts = await request('/api/receipts');
  assert.equal(receipts.status, 200);
  assert.equal(receipts.body.data.available, false);
  assert.equal(receipts.body.data.code, 'NO_RECEIPTS');
  assert.deepEqual(receipts.body.data.receipts, []);
});

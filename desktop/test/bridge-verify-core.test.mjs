// Verification through the live Core channel.
//
// A real bridge child process talks to an in-process mock Core over the
// authenticated IPC socket. The mock answers health and verifyChain, so these
// tests cover the whole wire path: Core payload -> bridge normalisation -> HTTP
// envelope. The mock deliberately returns malformed and contradictory payloads
// to prove the bridge fails closed instead of relaying a green verdict.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const desktop = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-bridge-verify-core-'));
const origin = 'http://127.0.0.1:5273';
const socketPath = path.join(dir, 'core.sock');
const pskPath = path.join(dir, 'ipc-psk');
const psk = 'b'.repeat(64);
const fixtureMarker = path.join(dir, 'fixture-was-called');
const fixture = path.join(dir, 'fake-cli.mjs');
fs.writeFileSync(
  fixture,
  `import fs from 'node:fs';
   fs.writeFileSync(${JSON.stringify(fixtureMarker)}, JSON.stringify(process.argv.slice(2)));
   process.stdout.write(JSON.stringify({ ok: true }));\n`,
  { mode: 0o700 },
);
fs.writeFileSync(pskPath, psk, { mode: 0o600 });

// The guard in kavach-home.js needs to know which home is production before it
// can treat a temp path as safe. This test never touches either.
process.env.KAVACH_REAL_HOME = os.homedir();
const { IPCServer } = await import('../../src/ipc/ipc-server.js');

const HEAD_HASH = 'a'.repeat(64);
const CORRUPT_HASH = 'c'.repeat(64);

const payloads = {
  's-verified': {
    valid: true, state: 'verified', known: true, events: 3, lastValidSeq: 3,
    corruptedSeq: null, headSeq: 3, headHash: HEAD_HASH, schemaVersions: [1],
  },
  's-empty': {
    valid: false, state: 'empty', known: true, events: 0, lastValidSeq: 0,
    corruptedSeq: null, schemaVersions: [], reason: 'session is registered but has no evidence yet',
  },
  's-incomplete': {
    valid: false, state: 'incomplete', known: true, events: 1, lastValidSeq: 1,
    corruptedSeq: 2, headSeq: 3, headHash: HEAD_HASH, schemaVersions: [1],
    reason: 'registered evidence is missing from the chain',
  },
  's-corrupted': {
    valid: false, state: 'corrupted', known: true, events: 3, lastValidSeq: 2,
    corruptedSeq: 3, headSeq: 3, headHash: HEAD_HASH, schemaVersions: [1],
    reason: 'stored previous hash does not match the chain',
  },
  's-unsupported': {
    valid: false, state: 'unsupported', known: true, events: 2, lastValidSeq: 0,
    corruptedSeq: 1, schemaVersions: [3], reason: 'unsupported evidence schema version 3',
  },
  's-unavailable': {
    valid: false, state: 'unavailable', known: false, events: 0, lastValidSeq: 0,
    corruptedSeq: null, schemaVersions: [], reason: 'evidence store is locked',
  },
  // A Core-side failure is described by the bridge, not passed through as a
  // chain verdict.
  's-throws': new Error('recorder offline: SQLITE_BUSY'),
  // Old-style payloads that looked like a pass without evidence.
  's-legacy': { valid: true, lastValidSeq: 0, events: 0 },
  's-legacy-head': { valid: true, events: 2, lastValidSeq: 2 },
  // Contradictory payloads: the normaliser must not trust the `valid` flag.
  's-lying-valid': {
    valid: true, state: 'corrupted', known: true, events: 3, lastValidSeq: 2,
    corruptedSeq: 3, schemaVersions: [1], reason: 'hash link does not match',
  },
  's-verified-no-events': {
    valid: true, state: 'verified', known: true, events: 0, lastValidSeq: 0,
    corruptedSeq: null, schemaVersions: [1],
  },
};

const calls = [];
const server = new IPCServer((method, params) => {
  calls.push({ method, params });
  if (method === 'health') return { ok: true, version: '0.0.0-test' };
  if (method === 'verifyChain') {
    const payload = payloads[params?.sessionId];
    if (payload === undefined) return { valid: false, state: 'empty', events: 0, lastValidSeq: 0 };
    if (payload instanceof Error) throw payload;
    return payload;
  }
  throw new Error(`unexpected method ${method}`);
}, psk);
server.socketPath = socketPath;

const port = await new Promise((resolve, reject) => {
  const probe = net.createServer();
  probe.once('error', reject);
  probe.listen(0, '127.0.0.1', () => {
    const assigned = probe.address().port;
    probe.close(() => resolve(assigned));
  });
});
let base;
let bridge;

async function request(sessionId, headers = { 'x-kavach-ui': '1' }) {
  const response = await fetch(`${base}/api/chain/verify`, {
    method: 'POST',
    headers: { origin, 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ sessionId }),
  });
  return { status: response.status, body: await response.json() };
}

async function verify(sessionId) {
  const { status, body } = await request(sessionId);
  assert.equal(status, 200, `unexpected HTTP ${status}: ${JSON.stringify(body)}`);
  assert.equal(body.ok, true);
  return body.data;
}

before(async () => {
  await server.start();

  bridge = spawn(process.execPath, [path.join(desktop, 'bridge', 'server.mjs')], {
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
      KAVACH_IPC_SOCKET: socketPath,
      KAVACH_PSK_PATH: pskPath,
      KAVACH_EVIDENCE_ROOT: path.join(dir, 'evidence'),
      KAVACH_HOME: dir,
      KAVACH_REAL_HOME: os.homedir(),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  bridge.stdout.resume();
  bridge.stderr.resume();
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

after(async () => {
  if (bridge && !bridge.killed) bridge.kill('SIGTERM');
  server.stop();
});

test('verified is relayed with the Core channel recorded as provenance', async () => {
  const data = await verify('s-verified');
  assert.equal(data.state, 'verified');
  assert.equal(data.valid, true);
  assert.equal(data.known, true);
  assert.equal(data.events, 3);
  assert.equal(data.lastValidSeq, 3);
  assert.equal(data.headSeq, 3);
  assert.equal(data.headHash, HEAD_HASH);
  assert.deepEqual(data.schemaVersions, [1]);
  assert.equal(data.corruptedSeq, null);
  assert.equal(data.via, 'core');
  assert.equal(data.warning, null);
  assert.equal(typeof data.durationMs, 'number');
  assert.ok(data.durationMs >= 0);
  assert.ok(calls.some((call) => call.method === 'health'), 'health must be probed before verify');
  assert.deepEqual(
    calls.filter((call) => call.method === 'verifyChain').at(-1).params,
    { sessionId: 's-verified' },
  );
});

test('every non-verified state passes through as itself and is never valid', async () => {
  const expected = {
    's-empty': { reason: 'session is registered but has no evidence yet' },
    's-incomplete': {
      reason: 'registered evidence is missing from the chain', corruptedSeq: 2, headSeq: 3,
    },
    's-corrupted': {
      reason: 'stored previous hash does not match the chain', corruptedSeq: 3, headSeq: 3,
    },
    's-unsupported': { reason: 'unsupported evidence schema version 3', corruptedSeq: 1, schemaVersions: [3] },
    's-unavailable': { reason: 'evidence store is locked' },
  };
  for (const [sessionId, fields] of Object.entries(expected)) {
    const data = await verify(sessionId);
    assert.equal(data.state, sessionId.slice(2), sessionId);
    assert.equal(data.valid, false, `${sessionId} must not be valid`);
    assert.equal(data.via, 'core');
    for (const [key, value] of Object.entries(fields)) {
      assert.deepEqual(data[key], value, `${sessionId}.${key}`);
    }
  }
});

test('a Core-side verify failure becomes unavailable, not corrupted or verified', async () => {
  const data = await verify('s-throws');
  assert.equal(data.state, 'unavailable');
  assert.equal(data.valid, false);
  assert.equal(data.via, 'core');
  assert.match(data.reason, /The live Core could not verify this chain: recorder offline: SQLITE_BUSY/);
});

test('an old verified-looking payload is rejected as unavailable', async () => {
  for (const sessionId of ['s-legacy', 's-legacy-head']) {
    const data = await verify(sessionId);
    assert.equal(data.state, 'unavailable', sessionId);
    assert.equal(data.valid, false, sessionId);
    assert.equal(data.via, 'core');
    assert.match(data.reason, /did not declare a recognised state|no result/i);
  }
});

test('a lying valid=true on a failing state is not trusted', async () => {
  const data = await verify('s-lying-valid');
  assert.equal(data.state, 'corrupted');
  assert.equal(data.valid, false);
  assert.equal(data.via, 'core');
  assert.equal(data.corruptedSeq, 3);
  assert.match(data.reason, /hash link does not match/);
});

test('a verified label without a populated chain is rejected', async () => {
  const data = await verify('s-verified-no-events');
  assert.equal(data.state, 'unavailable');
  assert.equal(data.valid, false);
  assert.equal(data.via, 'core');
  assert.match(data.reason, /without a populated event set/);
});

test('an invalid sessionId is rejected before any Core call is made', async () => {
  const before = calls.filter((call) => call.method === 'verifyChain').length;
  for (const sessionId of ['../etc/passwd', '', 'has space', null, 42, 'x'.repeat(129)]) {
    const { status, body } = await request(sessionId);
    assert.equal(status, 400, `sessionId=${JSON.stringify(sessionId)}`);
    assert.equal(body.ok, false);
    assert.equal(body.error.code, 'INVALID_ARGUMENT');
  }
  assert.equal(
    calls.filter((call) => call.method === 'verifyChain').length,
    before,
    'no invalid request may reach the Core',
  );
});

test('the CLI fallback was never invoked while the Core was answering', () => {
  assert.equal(fs.existsSync(fixtureMarker), false, 'the bridge must not launch the CLI beside a live Core');
});

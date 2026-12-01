'use strict';

// SR-2 Stage 2C-A: filesystem reads are authorized by the roots the Core bound
// to the authenticated managed session, not by a Core-wide root and not by any
// path or session id in the request.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { fileURLToPath } from 'node:url';
import { KavachCore } from '../src/core/kavach-core.js';

const FIXTURE = fileURLToPath(new URL('./fixtures/raw-managed-client.mjs', import.meta.url));
const PSK = 'sr2-stage2c-a-test-psk-not-a-secret';

describe('SR-2 Stage 2C-A filesystem authorization', () => {
  let dir;
  let core;
  const spawned = [];
  let counter = 0;

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2c-a-'));
    core = new KavachCore({
      workspaceRoot: dir,
      authorizedRoot: path.join(dir, 'legacy-root'),
      dbPath: path.join(dir, 'events.db'),
      pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
      psk: PSK,
      isolatedTestDb: true,
      admissionTimeout: 500,
    });
    fs.mkdirSync(core.authorizedRoot, { recursive: true });
    core.policyEngine.policies = [{ capabilities: ['fs.read'], allow: [{ pattern: '**' }], deny: [] }];
    await core.start();
  });

  after(() => {
    for (const child of spawned) {
      try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
    }
    core.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function makeRoot(label) {
    const root = fs.mkdtempSync(path.join(dir, `${label}-`));
    return fs.realpathSync(root);
  }

  function client(scenario, options = {}) {
    const child = spawn(process.execPath, [FIXTURE, core.ipcServer.getSocketPath(), scenario, JSON.stringify(options)], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    spawned.push(child);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    const done = new Promise((resolve) => child.on('close', (code) => resolve({ code, stdout, stderr })));
    return { child, pid: child.pid, done };
  }

  function lines(stdout) {
    return stdout.split('\n').filter((line) => line.trim().startsWith('{')).map((line) => JSON.parse(line));
  }

  function response(stdout) {
    const entries = lines(stdout).filter((entry) => entry.received
      && (entry.received.result !== undefined || entry.received.error !== undefined));
    return entries.length ? entries[entries.length - 1].received : null;
  }

  async function register(c, roots) {
    return core.registerManagedSession({ pid: c.pid, roots });
  }

  async function readAs(roots, value, extra = {}) {
    counter += 1;
    const c = client('request', {
      method: 'readProtected',
      params: {
        capability: 'fs.read',
        resource: { type: 'path', value },
        ...extra,
      },
    });
    const session = await register(c, roots);
    const { stdout } = await c.done;
    return { session, response: response(stdout) };
  }

  async function readOn(c, value) {
    const { stdout } = await c.done;
    return response(stdout);
  }

  test('a session reads only its own root; another session root is outside', async () => {
    const rootA = makeRoot('a');
    const rootB = makeRoot('b');
    fs.writeFileSync(path.join(rootA, 'a.txt'), 'A-CONTENT\n');
    fs.writeFileSync(path.join(rootB, 'b.txt'), 'B-CONTENT\n');

    const own = await readAs([rootA], path.join(rootA, 'a.txt'));
    assert.equal(own.response.result.decision, 'ALLOW');
    assert.equal(own.response.result.content, 'A-CONTENT\n');

    const ownB = await readAs([rootB], path.join(rootB, 'b.txt'));
    assert.equal(ownB.response.result.decision, 'ALLOW');

    const cross = await readAs([rootA], path.join(rootB, 'b.txt'));
    assert.equal(cross.response.result.decision, 'DENY');
    assert.equal(cross.response.result.code, 'OUTSIDE_ROOT');
    assert.equal(Object.prototype.hasOwnProperty.call(cross.response.result, 'content'), false);

    const absolute = await readAs([rootA], '/etc/passwd');
    assert.equal(absolute.response.result.decision, 'DENY');
    assert.equal(absolute.response.result.code, 'OUTSIDE_ROOT');

    const traversal = await readAs([rootA], `${rootA}/../${path.basename(rootB)}/b.txt`);
    assert.equal(traversal.response.result.decision, 'DENY');
    assert.equal(traversal.response.result.code, 'OUTSIDE_ROOT');

    const relative = await readAs([rootA], 'a.txt');
    assert.equal(relative.response.result.decision, 'ALLOW');
    assert.equal(relative.response.result.content, 'A-CONTENT\n');
  });

  test('two sessions with different roots stay isolated', async () => {
    const rootA = makeRoot('concurrent-a');
    const rootB = makeRoot('concurrent-b');
    fs.writeFileSync(path.join(rootA, 'a.txt'), 'A\n');
    fs.writeFileSync(path.join(rootB, 'b.txt'), 'B\n');

    const [a, b, crossA, crossB] = await Promise.all([
      readAs([rootA], path.join(rootA, 'a.txt')),
      readAs([rootB], path.join(rootB, 'b.txt')),
      readAs([rootA], path.join(rootB, 'b.txt')),
      readAs([rootB], path.join(rootA, 'a.txt')),
    ]);
    assert.equal(a.response.result.decision, 'ALLOW');
    assert.equal(b.response.result.decision, 'ALLOW');
    assert.equal(crossA.response.result.decision, 'DENY');
    assert.equal(crossB.response.result.decision, 'DENY');
  });

  test('a caller cannot substitute another session id on a read', async () => {
    const rootA = makeRoot('claim-a');
    const rootB = makeRoot('claim-b');
    fs.writeFileSync(path.join(rootA, 'a.txt'), 'A\n');
    fs.writeFileSync(path.join(rootB, 'b.txt'), 'B\n');

    const bClient = client('health');
    const bSession = await register(bClient, [rootB]);
    await bClient.done;

    const forged = await readAs([rootA], path.join(rootA, 'a.txt'), { sessionId: bSession.sessionId });
    assert.equal(forged.response.result, undefined);
    assert.match(forged.response.error, /KAVACH_IDENTITY_MISMATCH: sessionId/);
    assert.equal(forged.response.error.includes('A\n'), false);
    assert.equal(forged.response.error.includes(bSession.sessionId), false);
  });

  test('direct and intermediate symlinks cannot escape a root', async () => {
    const rootA = makeRoot('link-a');
    const rootB = makeRoot('link-b');
    fs.writeFileSync(path.join(rootA, 'inside.txt'), 'INSIDE\n');
    fs.writeFileSync(path.join(rootB, 'secret.txt'), 'SECRET\n');
    fs.symlinkSync(path.join(rootB, 'secret.txt'), path.join(rootA, 'direct-link'));
    fs.mkdirSync(path.join(rootA, 'sub'));
    fs.symlinkSync(rootB, path.join(rootA, 'sub', 'out'));
    fs.symlinkSync(path.join(rootA, 'inside.txt'), path.join(rootA, 'inside-link'));
    fs.symlinkSync(path.join(rootA, 'loop'), path.join(rootA, 'loop'));

    const direct = await readAs([rootA], path.join(rootA, 'direct-link'));
    assert.equal(direct.response.result.decision, 'DENY');
    assert.equal(direct.response.result.code, 'OUTSIDE_ROOT');

    const intermediate = await readAs([rootA], path.join(rootA, 'sub', 'out', 'secret.txt'));
    assert.equal(intermediate.response.result.decision, 'DENY');
    assert.equal(intermediate.response.result.code, 'OUTSIDE_ROOT');

    const inside = await readAs([rootA], path.join(rootA, 'inside-link'));
    assert.equal(inside.response.result.decision, 'ALLOW');
    assert.equal(inside.response.result.content, 'INSIDE\n');

    const loop = await readAs([rootA], path.join(rootA, 'loop'));
    assert.equal(loop.response.result.decision, 'DENY');
    assert.equal(loop.response.result.code, 'ENOENT');
  });

  test('a renamed or replaced root does not transfer its authority', async () => {
    const root = makeRoot('rename');
    fs.writeFileSync(path.join(root, 'a.txt'), 'ORIGINAL\n');

    const c = client('request', {
      method: 'readProtected',
      params: { capability: 'fs.read', resource: { type: 'path', value: path.join(root, 'a.txt') } },
      delayMs: 150,
    });
    await register(c, [root]);
    fs.renameSync(root, `${root}-moved`);
    fs.mkdirSync(root);
    fs.writeFileSync(path.join(root, 'a.txt'), 'REPLACEMENT\n');

    const reply = await readOn(c);
    assert.equal(reply.result.decision, 'DENY');
    assert.equal(reply.result.code, 'ROOT_CHANGED');
    assert.equal(Object.prototype.hasOwnProperty.call(reply.result, 'content'), false);
  });

  test('symlink replacement is bounded stress, and never releases outside bytes', async () => {
    const root = makeRoot('race');
    const outside = makeRoot('race-outside');
    const safe = path.join(root, 'safe.txt');
    const secret = path.join(outside, 'secret.txt');
    const link = path.join(root, 'race.txt');
    fs.writeFileSync(safe, 'SAFE\n');
    fs.writeFileSync(secret, 'SECRET\n');
    fs.symlinkSync(safe, link);

    const c = client('repeat', {
      method: 'readProtected',
      params: { capability: 'fs.read', resource: { type: 'path', value: link } },
      count: 80,
    });
    await register(c, [root]);
    let flip = false;
    const timer = setInterval(() => {
      flip = !flip;
      try {
        fs.unlinkSync(link);
        fs.symlinkSync(flip ? secret : safe, link);
      } catch (_) { /* the next tick repairs it */ }
    }, 1);
    const { stdout } = await c.done;
    clearInterval(timer);

    const reply = lines(stdout).find((entry) => entry.result && Array.isArray(entry.result.responses));
    assert.ok(reply && Array.isArray(reply.result.responses), 'repeat responses missing');
    for (const frame of reply.result.responses) {
      const value = frame.result;
      if (value.decision === 'ALLOW') {
        assert.equal(value.content, 'SAFE\n', 'a raced read released outside content');
      } else {
        assert.equal(value.content, undefined);
        assert.ok(['OUTSIDE_ROOT', 'ENOENT', 'ROOT_CHANGED'].includes(value.code), `unexpected denial ${value.code}`);
      }
    }
  });

  test('path encodings, spaces, and non-ASCII resolve consistently', async () => {
    const root = makeRoot('paths');
    const space = path.join(root, 'space name.txt');
    const nonAscii = path.join(root, 'café.txt');
    const literalPercent = path.join(root, 'literal%20name.txt');
    fs.writeFileSync(space, 'SPACE\n');
    fs.writeFileSync(nonAscii, 'NONASCII\n');
    fs.writeFileSync(literalPercent, 'PERCENT\n');

    const spaceRead = await readAs([root], space);
    assert.equal(spaceRead.response.result.decision, 'ALLOW');
    assert.equal(spaceRead.response.result.content, 'SPACE\n');

    const asUrl = await readAs([root], pathToFileURL(space).href);
    assert.equal(asUrl.response.result.decision, 'ALLOW');
    assert.equal(asUrl.response.result.content, 'SPACE\n');

    const nonAsciiRead = await readAs([root], nonAscii);
    assert.equal(nonAsciiRead.response.result.decision, 'ALLOW');
    assert.equal(nonAsciiRead.response.result.content, 'NONASCII\n');

    // A plain path is literal: %20 is not decoded behind the caller's back.
    const literalRead = await readAs([root], literalPercent);
    assert.equal(literalRead.response.result.decision, 'ALLOW');
    assert.equal(literalRead.response.result.content, 'PERCENT\n');

    const badUrl = await readAs([root], 'https://example.invalid/x');
    assert.equal(badUrl.response.result.decision, 'DENY');
    assert.equal(badUrl.response.result.code, 'MALFORMED_RESOURCE');

    const nul = await readAs([root], 'a\0b');
    assert.equal(nul.response.result.decision, 'DENY');
    assert.equal(nul.response.result.code, 'MALFORMED_RESOURCE');

    const missing = await readAs([root], path.join(root, 'missing.txt'));
    assert.equal(missing.response.result.decision, 'DENY');
    assert.equal(missing.response.result.code, 'ENOENT');

    const directory = await readAs([root], root);
    assert.equal(directory.response.result.decision, 'DENY');

    const ambiguous = await readAs([root, makeRoot('paths-other')], 'space name.txt');
    assert.equal(ambiguous.response.result.decision, 'DENY');
    assert.equal(ambiguous.response.result.code, 'AMBIGUOUS_PATH');
  });
});

'use strict';

// End-to-end authorization tests for the controlled filesystem-read gateway.
// A real KavachCore listens on a private Unix socket in a throwaway temp
// directory, with a synthetic PSK and a synthetic authorized root. Nothing
// here touches the user's ~/.kavach.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import { ReadBroker, CAPABILITY_FS_READ } from '../src/core/read-broker.js';

// The pinned-helper store is machine state: keep it in a temp path so a test
// never writes to the real ~/.kavach.
if (!process.env.KAVACH_HELPER_PIN) {
  process.env.KAVACH_HELPER_PIN = path.join(os.tmpdir(), `kavach-helper-pin-${process.pid}.json`);
  process.env.KAVACH_RUN_DIR = path.join(os.tmpdir(), `kavach-helper-run-${process.pid}`);
}

const PSK = 'synthetic-broker-test-key-0123456789';
const BROKER_CHILD = fileURLToPath(new URL('./fixtures/managed-broker-child.mjs', import.meta.url));

// A mediated read is only available to a process the Core bound to a session,
// so the broker runs in a child the Core admits - the same shape as production,
// where the broker lives inside the agent.
async function runManagedBroker(core, f, spec) {
  const child = spawn(process.execPath, [BROKER_CHILD, JSON.stringify({
    socketPath: f.socketPath,
    authorizedRoot: f.authorized,
    ...spec,
  })], { stdio: ['ignore', 'pipe', 'pipe'] });

  const session = core.registerManagedSession({ pid: child.pid });
  let out = '';
  let err = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { err += d; });

  const parsed = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', () => {
      try {
        resolve(JSON.parse(out.trim().split('\n').pop()));
      } catch (e) {
        reject(new Error(`${e.message}: ${out}${err}`));
      }
    });
  });
  return { session, ...parsed };
}

function fixture() {
  // Realpath the root immediately: on macOS os.tmpdir() is /var/... which is a
  // symlink to /private/var/..., and policy patterns must match real paths.
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-broker-')));
  const authorized = path.join(root, 'authorized');
  const outside = path.join(root, 'outside');
  const socketPath = path.join(root, 'core.sock');
  const dbPath = path.join(root, 'events.db');

  fs.mkdirSync(path.join(authorized, 'sub'), { recursive: true });
  fs.mkdirSync(outside, { recursive: true });

  fs.writeFileSync(path.join(authorized, 'allowed.txt'), 'AUTHORIZED-CONTENT');
  fs.writeFileSync(path.join(authorized, 'sub', 'nested.txt'), 'NESTED-CONTENT');
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'PROTECTED-CONTENT');

  // A symlink inside the authorized root that points at a protected file.
  fs.symlinkSync(path.join(outside, 'secret.txt'), path.join(authorized, 'escape.txt'));

  return {
    root,
    authorized,
    outside,
    socketPath,
    dbPath,
    cleanup() {
      try { fs.rmSync(root, { recursive: true, force: true }); } catch (_) {}
    },
  };
}

// Only /authorized/** with the fs.read capability is allowed.
function policiesFor(authorized) {
  return [{
    capabilities: [CAPABILITY_FS_READ],
    allow: [{ pattern: path.join(authorized, '**') }],
    deny: [],
  }];
}

async function startCore(f) {
  const core = new KavachCore({
    workspaceRoot: f.authorized,
    dbPath: f.dbPath,
    psk: PSK,
  });
  core.ipcServer.socketPath = f.socketPath;
  await core.start();
  return core;
}

describe('Controlled filesystem read', () => {
  test('authorized read returns the expected content', async () => {
    const f = fixture();
    const core = await startCore(f);

    try {
      core.policyEngine.policies = policiesFor(f.authorized);

      const { results } = await runManagedBroker(core, f, { requests: [{ path: 'allowed.txt' }] });
      const [first] = results;

      assert.strictEqual(first.ok, true, first.error);
      assert.strictEqual(first.result.decision, 'ALLOW');
      assert.strictEqual(first.result.content, 'AUTHORIZED-CONTENT');
      assert.strictEqual(first.result.bytes, 'AUTHORIZED-CONTENT'.length);
      assert.strictEqual(first.result.path, fs.realpathSync(path.join(f.authorized, 'allowed.txt')));
    } finally {
      core.stop();
      f.cleanup();
    }
  });

  test('nested relative path under the authorized root is allowed', async () => {
    const f = fixture();
    const core = await startCore(f);

    try {
      core.policyEngine.policies = policiesFor(f.authorized);
      const { results } = await runManagedBroker(core, f, { requests: [{ path: path.join('sub', 'nested.txt') }] });
      assert.strictEqual(results[0].result.content, 'NESTED-CONTENT');
    } finally {
      core.stop();
      f.cleanup();
    }
  });

  test('unauthorized read returns no content', async () => {
    const f = fixture();
    const core = await startCore(f);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-deny',
    });

    try {
      // Policy denies everything: no capability granted.
      core.policyEngine.policies = [];

      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'allowed.txt' },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'DENY');
          assert.ok(!err.message.includes('AUTHORIZED-CONTENT'));
          return true;
        }
      );
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('core unavailable prevents access', async () => {
    const f = fixture();
    // No Core was started: the socket path does not exist.
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-down',
    });

    try {
      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'allowed.txt' },
        }),
        (err) => err.kavachCode === 'CORE_UNAVAILABLE'
      );
    } finally {
      broker.close();
      f.cleanup();
    }
  });

  test('invalid PSK prevents access', async () => {
    const f = fixture();
    const core = await startCore(f);
    core.policyEngine.policies = policiesFor(f.authorized);

    const broker = new ReadBroker({
      socketPath: f.socketPath,
      psk: 'wrong-key-entirely-different',
      authorizedRoot: f.authorized,
      sessionId: 's-psk',
    });

    try {
      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'allowed.txt' },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'UNAUTHENTICATED');
          assert.ok(!String(err.message).includes('AUTHORIZED-CONTENT'));
          return true;
        }
      );
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('path traversal is rejected', async () => {
    const f = fixture();
    const core = await startCore(f);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-traversal',
    });

    try {
      core.policyEngine.policies = policiesFor(f.authorized);

      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: path.join('..', 'outside', 'secret.txt') },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'OUTSIDE_ROOT');
          assert.ok(!String(err.message).includes('PROTECTED-CONTENT'));
          return true;
        }
      );
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('symlink escape is rejected', async () => {
    const f = fixture();
    const core = await startCore(f);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-symlink',
    });

    try {
      // The policy would allow this path by name, so only the broker's
      // realpath containment check can stop it.
      core.policyEngine.policies = policiesFor(f.authorized);

      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'escape.txt' },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'OUTSIDE_ROOT');
          assert.ok(!String(err.message).includes('PROTECTED-CONTENT'));
          return true;
        }
      );
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('malformed IPC response prevents access', async () => {
    const f = fixture();
    // A server that authenticates correctly but answers with junk.
    const server = net.createServer((socket) => {
      socket.setEncoding('utf8');
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk;
        while (buffer.includes('\n')) {
          const line = buffer.slice(0, buffer.indexOf('\n'));
          buffer = buffer.slice(buffer.indexOf('\n') + 1);
          if (!line.trim()) continue;
          const req = JSON.parse(line);
          socket.write(JSON.stringify({ requestId: req.requestId, result: 'ALLOW' }) + '\n');
        }
      });
    });
    await new Promise((r) => server.listen(f.socketPath, r));

    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-malformed',
    });

    try {
      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'allowed.txt' },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'UNKNOWN_DECISION');
          return true;
        }
      );
    } finally {
      broker.close();
      await new Promise((r) => server.close(r));
      f.cleanup();
    }
  });

  test('unknown decision prevents access', async () => {
    const f = fixture();
    const server = net.createServer((socket) => {
      socket.setEncoding('utf8');
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk;
        while (buffer.includes('\n')) {
          const line = buffer.slice(0, buffer.indexOf('\n'));
          buffer = buffer.slice(buffer.indexOf('\n') + 1);
          if (!line.trim()) continue;
          const req = JSON.parse(line);
          socket.write(JSON.stringify({
            requestId: req.requestId,
            result: { decision: 'ALLOW_MAYBE', reason: 'not a real decision' },
          }) + '\n');
        }
      });
    });
    await new Promise((r) => server.listen(f.socketPath, r));

    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-unknown',
    });

    try {
      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'allowed.txt' },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'ALLOW_MAYBE');
          return true;
        }
      );
    } finally {
      broker.close();
      await new Promise((r) => server.close(r));
      f.cleanup();
    }
  });

  test('require-approval is not access', async () => {
    const f = fixture();
    const core = await startCore(f);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-approval',
    });

    try {
      core.policyEngine.policies = policiesFor(f.authorized);
      core.policyEngine.requireApproval = new Set([CAPABILITY_FS_READ]);

      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'allowed.txt' },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'REQUIRE_APPROVAL');
          return true;
        }
      );
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('flight recorder records the decision and the result', async () => {
    const f = fixture();
    const core = await startCore(f);

    try {
      core.policyEngine.policies = policiesFor(f.authorized);

      const { session } = await runManagedBroker(core, f, { requests: [{ path: 'allowed.txt' }] });

      const { events } = await core.ipcServer.handler('getEvents', { sessionId: session.sessionId });
      const types = events.map((e) => e.event_type);
      assert.ok(types.includes('fs.read.decision'), 'decision event must be recorded');
      assert.ok(types.includes('fs.read.result'), 'result event must be recorded');

      const decision = events.find((e) => e.event_type === 'fs.read.decision');
      const payload = JSON.parse(decision.payload_json);
      assert.strictEqual(payload.decision, 'ALLOW');
      assert.strictEqual(payload.capability, CAPABILITY_FS_READ);
      assert.strictEqual(payload.path, fs.realpathSync(path.join(f.authorized, 'allowed.txt')));

      const result = events.find((e) => e.event_type === 'fs.read.result');
      assert.strictEqual(JSON.parse(result.payload_json).bytes, 'AUTHORIZED-CONTENT'.length);

      const chain = await core.ipcServer.handler('verifyChain', { sessionId: session.sessionId });
      assert.strictEqual(chain.valid, true, 'evidence chain must verify');

      // Attribution came from the Core, not from anything the broker sent.
      assert.ok(events.every((e) => e.actor_id === session.actorId), 'events carry the Core-assigned actor');
    } finally {
      core.stop();
      f.cleanup();
    }
  });

  test('a denied read is recorded as evidence too', async () => {
    const f = fixture();
    const core = await startCore(f);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-evidence-deny',
    });

    try {
      core.policyEngine.policies = [];
      await assert.rejects(broker.read({
        capability: CAPABILITY_FS_READ,
        resource: { type: 'path', value: 'allowed.txt' },
      }));

      const { events } = await core.ipcServer.handler('getEvents', { sessionId: 's-evidence-deny' });
      const decision = events.find((e) => e.event_type === 'fs.read.decision');
      assert.ok(decision, 'denial must be recorded');
      assert.strictEqual(JSON.parse(decision.payload_json).decision, 'DENY');
      assert.ok(!typesIncludeContent(events));
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('a non-path request is rejected before any policy call', async () => {
    const f = fixture();
    const core = await startCore(f);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-cap',
    });

    try {
      core.policyEngine.policies = policiesFor(f.authorized);
      await assert.rejects(
        broker.read({ capability: 'fs.write', resource: { type: 'path', value: 'allowed.txt' } }),
        (err) => err.kavachCode === 'UNSUPPORTED_CAPABILITY'
      );
      await assert.rejects(
        broker.read({ capability: CAPABILITY_FS_READ, resource: { type: 'command', name: 'cat' } }),
        (err) => err.kavachCode === 'MALFORMED_RESOURCE'
      );
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });
  test('an allow that cannot be recorded is not granted', async () => {
    const f = fixture();

    // This Core would hand over the bytes: it answers the policy call with
    // ALLOW and would return content. Only the failed evidence write stands
    // between the caller and the content.
    const server = net.createServer((socket) => {
      socket.setEncoding('utf8');
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk;
        while (buffer.includes('\n')) {
          const line = buffer.slice(0, buffer.indexOf('\n'));
          buffer = buffer.slice(buffer.indexOf('\n') + 1);
          if (!line.trim()) continue;
          const req = JSON.parse(line);
          let result;
          if (req.method === 'evaluatePolicy') {
            result = { decision: 'ALLOW', reason: 'stub allow' };
          } else if (req.method === 'readProtected') {
            result = { decision: 'ALLOW', path: path.join(f.authorized, 'allowed.txt'), bytes: 21, content: 'SHOULD-NOT-ESCAPE' };
          } else {
            result = { status: 'corrupted', error: 'disk full' };
          }
          socket.write(JSON.stringify({ requestId: req.requestId, result }) + '\n');
        }
      });
    });
    await new Promise((r) => server.listen(f.socketPath, r));

    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-evidence-fail',
    });

    try {
      await assert.rejects(
        broker.read({
          capability: CAPABILITY_FS_READ,
          resource: { type: 'path', value: 'allowed.txt' },
        }),
        (err) => {
          assert.strictEqual(err.kavachCode, 'EVIDENCE');
          assert.ok(!err.message.includes('SHOULD-NOT-ESCAPE'));
          return true;
        }
      );
    } finally {
      broker.close();
      await new Promise((r) => server.close(r));
      f.cleanup();
    }
  });

  test('a file replaced between resolution and read is denied', async () => {
    const f = fixture();
    const core = await startCore(f);
    core.policyEngine.policies = policiesFor(f.authorized);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-replaced',
    });

    try {
      const target = path.join(f.authorized, 'allowed.txt');
      const resolved = fs.realpathSync(target);
      const fd = fs.openSync(resolved, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);

      try {
        // The swap lands after the open: the fd still points at the original
        // inode while the authorized path now names a different one.
        fs.writeFileSync(target + '.tmp', 'SWAPPED-CONTENT');
        fs.renameSync(target + '.tmp', target);

        assert.throws(
          () => broker._verifyUnchanged(fd, target, resolved),
          (err) => err.kavachCode === 'OUTSIDE_ROOT'
        );
      } finally {
        fs.closeSync(fd);
      }
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('an intermediate directory replaced by a symlink is denied', async () => {
    const f = fixture();
    const core = await startCore(f);
    core.policyEngine.policies = policiesFor(f.authorized);
    const broker = new ReadBroker({
      socketPath: f.socketPath, psk: PSK, authorizedRoot: f.authorized, sessionId: 's-dirswap',
    });

    try {
      const requested = path.join(f.authorized, 'sub', 'nested.txt');
      const resolved = fs.realpathSync(requested);
      const fd = fs.openSync(resolved, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);

      try {
        // The intermediate directory is swapped for a symlink after the open.
        fs.rmSync(path.join(f.authorized, 'sub'), { recursive: true, force: true });
        fs.symlinkSync(f.outside, path.join(f.authorized, 'sub'));

        assert.throws(
          () => broker._verifyUnchanged(fd, requested, resolved),
          (err) => err.kavachCode === 'OUTSIDE_ROOT'
        );
      } finally {
        fs.closeSync(fd);
      }
    } finally {
      broker.close();
      core.stop();
      f.cleanup();
    }
  });

  test('concurrent reads share one connection and all succeed', async () => {
    const f = fixture();
    const core = await startCore(f);
    core.policyEngine.policies = policiesFor(f.authorized);

    try {
      const { session, results } = await runManagedBroker(core, f, {
        requests: [{ path: 'allowed.txt' }],
        concurrent: 8,
      });
      for (const r of results) {
        assert.strictEqual(r.result.content, 'AUTHORIZED-CONTENT');
      }

      const chain = await core.ipcServer.handler('verifyChain', { sessionId: session.sessionId });
      assert.strictEqual(chain.valid, true);
    } finally {
      core.stop();
      f.cleanup();
    }
  });

  // Phase I-B: the contract mode of the broker. The same read, expressed once as
  // a Runtime Contract v1 capability request, so the Core owns containment,
  // policy, the openat read and the evidence in a single call. It runs in a
  // managed child for the same reason every mediated read does: a contract read
  // is a protected read, and a psK session is not allowed to make one.
  test('contract mode: a managed ALLOW returns the bytes and one evidence event', async () => {
    const f = fixture();
    const core = await startCore(f);
    core.policyEngine.policies = policiesFor(f.authorized);

    try {
      const out = await runManagedBroker(core, f, {
        contract: true,
        requests: [{ path: 'allowed.txt' }],
      });
      assert.strictEqual(out.results.length, 1);
      assert.strictEqual(out.results[0].ok, true);
      assert.strictEqual(out.results[0].result.decision, 'ALLOW');
      assert.strictEqual(out.results[0].result.content, 'AUTHORIZED-CONTENT');
      assert.strictEqual(out.results[0].result.bytes, Buffer.byteLength('AUTHORIZED-CONTENT'));

      const events = core.recorder.getEvents(out.session.sessionId, 50)
        .filter((e) => e.event_type === 'runtime.capability');
      assert.strictEqual(events.length, 1, 'one contract call is one evidence event');
      const payload = JSON.parse(events[0].payload_json);
      assert.strictEqual(payload.decision, 'ALLOW');
      assert.strictEqual(payload.operation, 'fs.read');
      assert.strictEqual(payload.sessionId, out.session.sessionId);
      assert.ok(payload.resourceValue.endsWith('allowed.txt'));
    } finally {
      core.stop();
      f.cleanup();
    }
  });

  test('contract mode: a managed DENY carries no content', async () => {
    const f = fixture();
    // The denial below has to come from policy, not from a missing file.
    const deniedFile = path.join(f.authorized, 'denied.txt');
    fs.writeFileSync(deniedFile, 'DENIED-CONTENT');
    // The traversal target must exist, or the denial would be ENOENT rather than
    // the containment check this asserts.
    fs.writeFileSync(path.join(f.authorized, '..', 'outside.txt'), 'OUTSIDE-CONTENT');
    const core = await startCore(f);
    // Allow the tree, deny one file: the denial is policy, not absence.
    core.policyEngine.policies = [{
      capabilities: [CAPABILITY_FS_READ],
      allow: [{ pattern: path.join(f.authorized, '**') }],
      deny: [{ pattern: fs.realpathSync(deniedFile) }, { pattern: deniedFile }],
    }];

    try {
      const out = await runManagedBroker(core, f, {
        contract: true,
        requests: [{ path: 'denied.txt' }, { path: '../outside.txt' }],
      });
      for (const result of out.results) {
        assert.strictEqual(result.ok, false);
        assert.ok(!String(result.error).includes('DENIED-CONTENT'));
      }
      assert.strictEqual(out.results[0].kavachCode, 'DENY');
      assert.strictEqual(out.results[1].kavachCode, 'OUTSIDE_ROOT');
      // The policy denial is a Core decision and is recorded as one. The
      // traversal never reaches the Core: the broker refuses it locally and
      // records a denial of its own, which is why only one contract event exists.
      const events = core.recorder.getEvents(out.session.sessionId, 50);
      const capabilityEvents = events.filter((e) => e.event_type === 'runtime.capability');
      assert.strictEqual(capabilityEvents.length, 1);
      assert.strictEqual(JSON.parse(capabilityEvents[0].payload_json).decision, 'DENY');
      assert.ok(events.some((e) => e.event_type === 'fs.read.decision'
        && JSON.parse(e.payload_json).code === 'OUTSIDE_ROOT'), 'the local refusal is recorded too');
      for (const event of events) {
        assert.ok(!event.payload_json.includes('DENIED-CONTENT'), 'no denied bytes in evidence');
        assert.ok(!event.payload_json.includes('OUTSIDE-CONTENT'), 'no traversal bytes in evidence');
      }
    } finally {
      core.stop();
      f.cleanup();
    }
  });

});

function typesIncludeContent(events) {
  return events.some((e) => e.payload_json.includes('AUTHORIZED-CONTENT'));
}

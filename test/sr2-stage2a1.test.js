'use strict';

// SR-2.2 Stage 2A.1: close the three remaining authentication gaps.
//
//   1. Core classifies its resolved database, so direct embedding cannot omit
//      unsupportedExternalDb and keep managed execution with external evidence.
//   2. The response signing key is operator-provisioned, bound to trust.json,
//      loaded without ever being regenerated, and rotated explicitly.
//   3. Every managed response class is signed; an unsigned one closes the
//      client channel instead of being ignored.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import {
  provisionHelperPin,
  rotateCoreSigningKey,
} from '../src/native/helper-integrity.js';
import {
  CORE_PUBLIC_KEY_ENV,
  RESPONSE_SIGNING_FILE,
  createResponseSigningKey,
  loadResponseSigner,
  parseTrustedPublicKey,
  verifyResponse,
} from '../src/ipc/core-signing.js';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const CLIENT = path.join(REPO, 'test/fixtures/managed-signed-client.mjs');
const RAW_CLIENT = path.join(REPO, 'test/fixtures/raw-managed-client.mjs');
const PSK = 'stage2a1-synthetic-psk';

function scratch() {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-stage2a1-')));
}

function provision(root) {
  const pin = path.join(root, 'state', 'trust.json');
  const record = provisionHelperPin({ pin });
  return { pin, record };
}

function stateDirFor(pin) {
  return path.dirname(pin);
}

function keyPathFor(pin) {
  return path.join(stateDirFor(pin), RESPONSE_SIGNING_FILE);
}

function readTrust(pin) {
  return JSON.parse(fs.readFileSync(pin, 'utf8'));
}

function writeTrust(pin, trust) {
  fs.writeFileSync(pin, JSON.stringify(trust, null, 2) + '\n', { mode: 0o600 });
}

async function startCore(root, pin) {
  const core = new KavachCore({
    workspaceRoot: root,
    dbPath: path.join(root, 'events.db'),
    pin,
    psk: PSK,
    isolatedTestDb: true,
  });
  core.ipcServer.socketPath = path.join(root, 'core.sock');
  await core.start();
  return core;
}

function parseJson(text) {
  return JSON.parse(text.trim().split('\n').filter(Boolean).pop());
}

function runManaged(core, method, params = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLIENT], {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        KAVACH_IPC_SOCKET: core.ipcServer.getSocketPath(),
        [CORE_PUBLIC_KEY_ENV]: core.responsePublicKey,
        KAVACH_TEST_METHOD: method,
        KAVACH_TEST_PARAMS: JSON.stringify(params),
      },
    });
    const session = core.registerManagedSession({ pid: child.pid });
    assert.ok(session.sessionId);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (code) => resolve({ code, stdout, stderr, parsed: parseJson(stdout) }));
  });
}

describe('Core database classification', () => {
  test('direct embedding with an external DB does not bypass the restriction', () => {
    const root = scratch();
    try {
      const external = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'external', 'events.db'),
        pin: path.join(root, 'state', 'trust.json'),
        psk: PSK,
      });
      assert.equal(external.securityStatus, 'unsupported_external_db');
      assert.equal(external.unsupportedExternalDb, true);
      assert.throws(() => external.registerManagedSession({ pid: process.pid }), /KAVACH_UNSUPPORTED_EXTERNAL_DB/);
      assert.throws(() => external.launchAgent({ kiloPath: '/bin/echo', args: [] }), /KAVACH_UNSUPPORTED_EXTERNAL_DB/);

      // An explicit false is not an override either.
      const explicitFalse = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'external', 'events.db'),
        pin: path.join(root, 'state', 'trust.json'),
        psk: PSK,
        unsupportedExternalDb: false,
      });
      assert.equal(explicitFalse.securityStatus, 'unsupported_external_db');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('canonical and explicit isolated-test databases are classified separately', () => {
    const root = scratch();
    try {
      const pin = path.join(root, 'state', 'trust.json');
      const canonical = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'state', 'events.db'),
        pin,
        psk: PSK,
      });
      assert.equal(canonical.securityStatus, 'managed');
      assert.equal(canonical.unsupportedExternalDb, false);

      const isolated = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'test-events.db'),
        pin,
        psk: PSK,
        isolatedTestDb: true,
      });
      assert.equal(isolated.securityStatus, 'isolated_test');
      assert.equal(isolated.unsupportedExternalDb, false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('Core signing identity lifecycle', () => {
  test('provisioning atomically binds the key, and re-provisioning does not regenerate it', () => {
    const root = scratch();
    try {
      const { pin, record } = provision(root);
      const keyPath = keyPathFor(pin);
      const trust = readTrust(pin);
      assert.equal(trust.coreSigning.alg, 'ed25519');
      assert.equal(trust.coreSigning.keyId, record.coreSigning.keyId);
      assert.equal(trust.coreSigning.publicKey, record.coreSigning.publicKey);
      assert.equal(fs.statSync(keyPath).mode & 0o777, 0o600);
      assert.deepEqual(fs.readdirSync(path.dirname(keyPath)).filter((name) => name.includes('.tmp-')), []);
      assert.equal(parseTrustedPublicKey(trust.coreSigning.publicKey).keyId, trust.coreSigning.keyId);
      const firstKey = fs.readFileSync(keyPath, 'utf8');

      const again = provisionHelperPin({ pin });
      assert.equal(again.coreSigning.keyId, record.coreSigning.keyId);
      assert.equal(fs.readFileSync(keyPath, 'utf8'), firstKey);
      assert.deepEqual(readTrust(pin).coreSigning, trust.coreSigning);

      const loaded = loadResponseSigner(stateDirFor(pin), {
        keyId: trust.coreSigning.keyId,
        publicKey: trust.coreSigning.publicKey,
      });
      assert.equal(loaded.keyId, trust.coreSigning.keyId);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('start-up refuses a missing key and never recreates it', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const keyPath = keyPathFor(pin);
      fs.rmSync(keyPath);
      const core = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'events.db'),
        pin,
        psk: PSK,
        isolatedTestDb: true,
      });
      core.ipcServer.socketPath = path.join(root, 'core.sock');
      assert.throws(() => core.start(), /response signing key is missing|rotate-core-signing-key/);
      assert.equal(fs.existsSync(keyPath), false, 'start-up regenerated a missing key');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('start-up refuses a key that does not match the trust identity', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const keyPath = keyPathFor(pin);
      const otherDir = path.join(root, 'other');
      const other = createResponseSigningKey(otherDir);
      fs.writeFileSync(keyPath, fs.readFileSync(path.join(otherDir, RESPONSE_SIGNING_FILE)), { mode: 0o600 });
      fs.chmodSync(keyPath, 0o600);
      const replaced = fs.readFileSync(keyPath, 'utf8');
      assert.notEqual(other.keyId, readTrust(pin).coreSigning.keyId);

      const core = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'events.db'),
        pin,
        psk: PSK,
        isolatedTestDb: true,
      });
      core.ipcServer.socketPath = path.join(root, 'core.sock');
      assert.throws(() => core.start(), /identity mismatch|does not match/);
      assert.equal(fs.readFileSync(keyPath, 'utf8'), replaced, 'start-up changed the key');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('a Stage 2A record without coreSigning is adopted only by explicit provisioning', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const keyPath = keyPathFor(pin);
      const beforeKey = fs.readFileSync(keyPath, 'utf8');
      const trust = readTrust(pin);
      delete trust.coreSigning;
      writeTrust(pin, trust);

      const core = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'events.db'),
        pin,
        psk: PSK,
        isolatedTestDb: true,
      });
      core.ipcServer.socketPath = path.join(root, 'core.sock');
      assert.throws(() => core.start(), /no response signing identity|provision-helper-pin/);
      assert.equal(fs.readFileSync(keyPath, 'utf8'), beforeKey);

      const adopted = provisionHelperPin({ pin });
      assert.equal(adopted.coreSigning.publicKey, readTrust(pin).coreSigning.publicKey);
      assert.equal(fs.readFileSync(keyPath, 'utf8'), beforeKey, 'adoption replaced the key');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('rotation requires explicit confirmation and changes both key and trust together', () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const keyPath = keyPathFor(pin);
      const beforeKey = fs.readFileSync(keyPath, 'utf8');
      const beforeId = readTrust(pin).coreSigning.keyId;

      assert.throws(() => rotateCoreSigningKey({ pin }), /explicit confirmation/);
      assert.equal(fs.readFileSync(keyPath, 'utf8'), beforeKey);
      assert.equal(readTrust(pin).coreSigning.keyId, beforeId);

      const rotated = rotateCoreSigningKey({ pin, confirm: true });
      assert.notEqual(rotated.keyId, beforeId);
      assert.notEqual(fs.readFileSync(keyPath, 'utf8'), beforeKey);
      assert.equal(readTrust(pin).coreSigning.keyId, rotated.keyId);
      assert.equal(loadResponseSigner(stateDirFor(pin), {
        keyId: rotated.keyId,
        publicKey: rotated.publicKey,
      }).keyId, rotated.keyId);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('explicit rotation recovers a missing key and start-up then succeeds', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const keyPath = keyPathFor(pin);
      const beforeId = readTrust(pin).coreSigning.keyId;
      fs.rmSync(keyPath);
      const rotated = rotateCoreSigningKey({ pin, confirm: true });
      assert.notEqual(rotated.keyId, beforeId);
      assert.equal(fs.existsSync(keyPath), true);
      assert.equal(readTrust(pin).coreSigning.keyId, rotated.keyId);

      const core = await startCore(root, pin);
      try {
        assert.equal(core.responsePublicKey, rotated.publicKey);
      } finally {
        core.stop();
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('a group-readable private key is refused at start-up', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      fs.chmodSync(keyPathFor(pin), 0o644);
      const core = new KavachCore({
        workspaceRoot: root,
        dbPath: path.join(root, 'events.db'),
        pin,
        psk: PSK,
        isolatedTestDb: true,
      });
      core.ipcServer.socketPath = path.join(root, 'core.sock');
      assert.throws(() => core.start(), /must not be readable or writable by group or others/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('Managed response coverage', () => {
  test('ALLOW and DENY remain signed', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const core = await startCore(root, pin);
      try {
        core.policyEngine.policies = [{ capabilities: ['tool.exec'], allow: [{ pattern: 'Read' }], deny: [] }];
        const allow = await runManaged(core, 'capability', {
          requestId: 'a1-allow',
          operation: 'tool.exec',
          resource: { type: 'command', value: 'Read' },
        });
        assert.equal(allow.code, 0, allow.stderr);
        assert.equal(allow.parsed.ok, true, allow.parsed.error);
        assert.equal(allow.parsed.result.status, 'ALLOW');
        const deny = await runManaged(core, 'capability', {
          requestId: 'a1-deny',
          operation: 'tool.exec',
          resource: { type: 'command', value: 'Bash' },
        });
        assert.equal(deny.parsed.ok, true, deny.parsed.error);
        assert.equal(deny.parsed.result.status, 'DENY');
      } finally {
        core.stop();
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('unknown methods, malformed requests, channel denials and internal failures are signed errors', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const core = await startCore(root, pin);
      try {
        const unknown = await runManaged(core, 'noSuchMethod', {});
        assert.equal(unknown.parsed.ok, false);
        assert.match(unknown.parsed.error, /Unknown method: noSuchMethod/);

        const malformed = await runManaged(core, 'ingestEvent', {});
        assert.equal(malformed.parsed.ok, false);
        assert.match(malformed.parsed.error, /sessionId and eventType required/);

        const denied = await runManaged(core, 'launchAgent', { kiloPath: '/bin/echo' });
        assert.equal(denied.parsed.ok, false);
        assert.match(denied.parsed.error, /KAVACH_SESSION_DENIED/);
      } finally {
        core.stop();
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('an internal handler failure is still a signed error', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const core = await startCore(root, pin);
      const original = core.recorder.appendEventV2;
      try {
        core.recorder.appendEventV2 = () => { throw new Error('internal boom'); };
        const failed = await runManaged(core, 'ingestEvent', { eventType: 'agent.tool.read', eventId: 'a1-internal' });
        assert.equal(failed.parsed.ok, false);
        assert.match(failed.parsed.error, /internal boom/);
      } finally {
        core.recorder.appendEventV2 = original;
        core.stop();
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('a rejected managed frame is signed and closes the connection', async () => {
    const root = scratch();
    try {
      const { pin } = provision(root);
      const core = await startCore(root, pin);
      try {
        const child = spawn(process.execPath, [RAW_CLIENT, core.ipcServer.getSocketPath(), 'bad-mac'], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        core.registerManagedSession({ pid: child.pid });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (d) => { stdout += d; });
        child.stderr.on('data', (d) => { stderr += d; });
        const code = await new Promise((resolve) => child.on('close', resolve));
        assert.equal(code, 0, stderr);
        const lines = stdout.trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
        const challenge = lines.find((line) => line.received && line.received.op === 'challenge').received;
        const refused = lines.find((line) => line.received && line.received.error).received;
        const result = lines.find((line) => line.result).result;
        assert.equal(result.closed, true, 'the Core did not close a rejected managed frame');
        assert.ok(refused.auth, 'the refusal was unsigned');
        assert.equal(refused.auth.keyId, readTrust(pin).coreSigning.keyId);
        const check = verifyResponse({
          trusted: parseTrustedPublicKey(core.responsePublicKey),
          auth: refused.auth,
          channel: { connectionId: challenge.connectionId, nonce: challenge.nonce, clientNonce: challenge.clientNonce },
          session: { sessionId: challenge.sessionId, actorId: challenge.actorId },
          seq: refused.seq,
          method: 'health',
          params: {},
          payload: { error: refused.error },
        });
        assert.equal(check.ok, true, check.reason);
      } finally {
        core.stop();
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

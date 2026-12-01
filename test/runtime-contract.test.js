'use strict';

// Phase I-A: the universal runtime contract.
//
// These are the rules an adapter, a runtime and the supervisor each have to
// obey, tested without spawning anything. The end-to-end proof that a real
// non-Kilo agent runs under this contract lives in
// proofs/phase-i/generic-runtime-proof.mjs.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  CONTRACT_VERSION,
  SUPERVISOR_STATES,
  COMPAT_LEVELS,
  CAPABILITY_OPERATIONS,
  parseCapabilityRequest,
  canTransition,
} from '../src/runtime/contract.js';
import { defineAdapter, validateAdapter, ADAPTER_FORBIDDEN_MEMBERS } from '../src/runtime/adapters/base.js';
import { createSeatbeltBackend } from '../src/runtime/isolation.js';
import { classify, provenLevel } from '../src/runtime/compat.js';
import { createReferenceAdapter } from '../src/runtime/adapters/reference.js';
import { ManagedExecutionSupervisor } from '../src/runtime/supervisor.js';

const CAPABILITY = CAPABILITY_OPERATIONS.FS_READ;

function validRequest(overrides = {}) {
  return {
    contractVersion: CONTRACT_VERSION,
    requestId: 'req-1',
    operation: CAPABILITY,
    resource: { type: 'path', value: 'allow/ok.txt' },
    ...overrides,
  };
}

test('contract: a well-formed capability request parses', () => {
  const parsed = parseCapabilityRequest(validRequest());
  assert.equal(parsed.ok, true);
  assert.equal(parsed.request.operation, CAPABILITY);
  assert.deepEqual(parsed.request.resource, { type: 'path', value: 'allow/ok.txt' });
});

test('contract: a runtime cannot name its own identity', () => {
  const parsed = parseCapabilityRequest(validRequest({ sessionId: 'attacker-chosen', actorId: 'root' }));
  assert.equal(parsed.ok, false);
  assert.equal(parsed.code, 'IDENTITY_NOT_ACCEPTED');
});

test('contract: malformed requests are refused, not guessed at', () => {
  const cases = [
    [{ requestId: '' }, 'MALFORMED_REQUEST'],
    [{ operation: 'fs.write.everything' }, 'UNKNOWN_OPERATION'],
    [{ resource: { type: 'path', value: '' } }, 'MALFORMED_RESOURCE'],
    [{ resource: { type: 'path', value: 'a\u0000b' } }, 'MALFORMED_RESOURCE'],
    [{ resource: { type: 'url', value: 'http://x' } }, 'MALFORMED_RESOURCE'],
    [{ contractVersion: 'kavach.runtime/v2' }, 'CONTRACT_VERSION_UNSUPPORTED'],
  ];
  for (const [override, code] of cases) {
    const parsed = parseCapabilityRequest(validRequest(override));
    assert.equal(parsed.ok, false, `expected ${code}`);
    assert.equal(parsed.code, code);
  }
});

test('contract: the lifecycle only moves along declared edges', () => {
  assert.equal(canTransition('DISCOVERED', 'VALIDATED'), true);
  assert.equal(canTransition('DISCOVERED', 'READY'), false);
  assert.equal(canTransition('LAUNCHED', 'README'), false);
  // Nothing leaves CLOSED.
  assert.equal(SUPERVISOR_STATES.includes('CLOSED'), true);
  for (const state of SUPERVISOR_STATES) {
    assert.equal(canTransition('CLOSED', state), false, `CLOSED -> ${state} must be refused`);
  }
});

test('adapter: a declaration cannot carry a security decision', () => {
  for (const member of ADAPTER_FORBIDDEN_MEMBERS) {
    let threw = false;
    try {
      defineAdapter({
        id: 'kavach.test', version: '1.0.0', kind: 'test',
        capabilities: [CAPABILITY], declared: COMPAT_LEVELS.L1,
        resolveExecutable: () => process.execPath,
        launchArgs: () => [],
        [member]: true,
      });
    } catch (_) { threw = true; }
    assert.equal(threw, true, `adapter must refuse "${member}"`);
  }
});

test('adapter: a declaration is validated and frozen', () => {
  const adapter = createReferenceAdapter({ agentPath: '/tmp/agent.mjs' });
  assert.equal(Object.isFrozen(adapter), true);
  const validated = validateAdapter(adapter);
  assert.equal(validated.ok, true);
  assert.equal(validated.adapter.id, 'kavach.reference');
  assert.deepEqual(validated.adapter.args ?? validated.adapter.launchArgs(), ['/tmp/agent.mjs']);
  assert.equal(validateAdapter({ ...adapter, contractVersion: 'kavach.runtime/v9' }).ok, false);
});

test('adapter: the reference runtime declares nothing it cannot back', () => {
  const adapter = createReferenceAdapter({ agentPath: '/tmp/agent.mjs' });
  assert.equal(adapter.declared, COMPAT_LEVELS.L1);
  assert.deepEqual(adapter.capabilities, [CAPABILITY]);
  assert.equal(adapter.resolveExecutable(), process.execPath);
});

test('isolation: the macOS backend claims only what it enforces, and says it is deprecated', () => {
  const backend = createSeatbeltBackend();
  assert.equal(backend.id, 'macos-seatbelt');
  const guarantees = backend.guarantees();
  assert.equal(guarantees.protectedReadDenied, true);
  assert.equal(guarantees.externalProcessContained, false);
  assert.equal(guarantees.sameUidIsolation, false);
  assert.equal(guarantees.deprecated, true);
  assert.equal(backend.exitCodeMeaning(97), 'isolation-not-enforced');
  assert.equal(backend.exitCodeMeaning(98), 'agent-unreadable-inside-profile');
  assert.equal(backend.exitCodeMeaning(0), null);
});

test('isolation: the profile also refuses the launch-client pivot', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-i-contract-'));
  try {
    const profile = createSeatbeltBackend().profileFor([root]);
    for (const client of ['/usr/bin/open', '/usr/bin/osascript', '/bin/launchctl']) {
      assert.match(profile, new RegExp(`process-exec \\(literal "${client}"\\)`));
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('compatibility: a declared level is not a proven level', () => {
  assert.equal(provenLevel({ managedProcess: true }), COMPAT_LEVELS.L0);
  assert.equal(provenLevel({}), COMPAT_LEVELS.UNSUPPORTED);
  // Declared L2, proven L0: the report says L0.
  const result = classify({
    adapter: { declared: COMPAT_LEVELS.L2 },
    evidence: { managedProcess: true },
  });
  assert.equal(result.level, COMPAT_LEVELS.L0);
  assert.equal(result.downgraded, true);
  // Missing one L1 requirement drops the whole level rather than averaging it.
  const partial = classify({
    adapter: { declared: COMPAT_LEVELS.L1 },
    evidence: { managedProcess: true, mediatedAllow: true, mediatedDeny: true },
  });
  assert.equal(partial.level, COMPAT_LEVELS.L0);
});

test('supervisor: a launch that produces no Core-assigned session closes the run', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-i-contract-'));
  try {
    let spawned = 0;
    const supervisor = new ManagedExecutionSupervisor({
      launch: () => { spawned += 1; return { pid: 1234 }; },
      verify: () => ({ uid: process.getuid(), start: 1, ppid: process.pid }),
      isolation: createSeatbeltBackend(),
    });
    const run = await supervisor.start(createReferenceAdapter({ agentPath: '/tmp/agent.mjs' }), {
      protectedRoots: [root],
    });
    assert.equal(run.state, 'CLOSED');
    assert.match(run.reason, /no Core-assigned session/);
    assert.equal(spawned, 1);
    supervisor.stop();
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('supervisor: a peer that is not this Core\'s child closes the run', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-i-contract-'));
  try {
    const supervisor = new ManagedExecutionSupervisor({
      launch: () => ({ pid: 4321, sessionId: 'kavach-deadbeefdeadbeef' }),
      verify: () => ({ uid: process.getuid(), start: 7, ppid: 1 }),
      isolation: createSeatbeltBackend(),
    });
    const run = await supervisor.start(createReferenceAdapter({ agentPath: '/tmp/agent.mjs' }), {
      protectedRoots: [root],
    });
    assert.equal(run.state, 'CLOSED');
    assert.match(run.reason, /ppid 1 is not the launching Core/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('supervisor: no isolation backend means no session, not a degraded session', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-i-contract-'));
  try {
    let launched = 0;
    const supervisor = new ManagedExecutionSupervisor({
      launch: () => { launched += 1; return { pid: 1, sessionId: 'kavach-x' }; },
      verify: () => ({ uid: process.getuid(), start: 1, ppid: process.pid }),
      isolation: {
        id: 'absent',
        available: () => false,
        prepare: ({ protectedRoots }) => ({ protectedRoots }),
        guarantees: () => ({}),
      },
    });
    const run = await supervisor.start(createReferenceAdapter({ agentPath: '/tmp/agent.mjs' }), {
      protectedRoots: [root],
    });
    assert.equal(run.state, 'CLOSED');
    assert.match(run.reason, /no isolation backend/);
    assert.equal(launched, 0, 'nothing is spawned when isolation cannot be guaranteed');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('supervisor: a runtime with no protected root never starts', async () => {
  const supervisor = new ManagedExecutionSupervisor({
    launch: () => ({ pid: 1, sessionId: 'kavach-x' }),
    verify: () => ({ uid: process.getuid(), start: 1, ppid: process.pid }),
    isolation: createSeatbeltBackend(),
  });
  const run = await supervisor.start(createReferenceAdapter({ agentPath: '/tmp/agent.mjs' }), { protectedRoots: [] });
  assert.equal(run.state, 'CLOSED');
  assert.match(run.reason, /no protected roots/);
});

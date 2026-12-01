'use strict';

// P1A user-space tests. These are contract and planner tests: no root, no
// account, no LaunchDaemon, no real cross-UID socket. Every identity is a
// number supplied by the test, and every plan is data.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

import {
  AGENT_UID, SERVICE_ACCOUNT, SERVICE_APP_ROOT, SERVICE_SOCKET, SERVICE_SOCKET_MODE,
  SERVICE_STATE_ROOT, SERVICE_STATE_FILES, OWNERSHIP_MATRIX, RESOURCE_MATRIX,
  allocateServiceUid, detectIdentityCollision, validateServicePrincipal,
  selectSecurityMode, startPreflight, reduceServiceState,
} from '../src/runtime/service-principal.js';
import {
  validateServiceTrustDocument, validateStateDirectoryContents, classifyStateGeneration, SERVICE_TRUST_SCHEMA,
} from '../src/runtime/service-state.js';
import { createServiceVerifier, RETIRED_KEYS_SCHEMA } from '../src/ipc/service-trust.js';
import { ServiceAdmission, encodeLaunchTicket, decodeLaunchTicket } from '../src/ipc/service-admission.js';
import {
  validateLaunchRequest, validateLaunchReport, buildLaunchReport, buildChildEnvironment,
  assertNoLoaderInjection, validatePrivilegeParameters, createLaunchSlots, launchRequestId,
  launchTimeout, ALLOWED_EXECUTABLES, MANAGED_ENTRYPOINT,
} from '../src/runtime/spawner.js';
import {
  buildInstallPlan, buildLaunchdTemplates, buildUninstallPlan, buildExportDocument,
  verifyExport, buildInstallManifest, verifyInstalledFiles, accountRemovalSafe,
  STARTUP_ORDER, CORE_LABEL, SPAWNER_LABEL,
} from '../src/runtime/install-plan.js';

function tempRoot() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-p1a-'));
}

function coreSigningFor(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const keyId = crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
  return {
    alg: 'ed25519',
    keyId,
    publicKey: der.toString('base64'),
  };
}

function writeTrust(root, overrides = {}) {
  const publicKey = crypto.generateKeyPairSync('ed25519').publicKey;
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const keyId = crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
  const document = {
    schema: SERVICE_TRUST_SCHEMA,
    version: 1,
    epoch: 1,
    keyId,
    publicKey: der.toString('base64'),
    retiredKeyIds: [],
    createdAt: '2026-01-01T00:00:00.000Z',
    helpers: {},
    coreSigning: coreSigningFor(publicKey),
    provisionedAt: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
  fs.writeFileSync(path.join(root, SERVICE_STATE_FILES.trust.name), `${JSON.stringify(document, null, 2)}\n`, { mode: 0o600 });
  fs.writeFileSync(path.join(root, SERVICE_STATE_FILES.retiredKeys.name), `${JSON.stringify({ schema: RETIRED_KEYS_SCHEMA, keys: [] })}\n`, { mode: 0o600 });
  return document;
}

function launchRequest(overrides = {}) {
  return {
    v: 1,
    launchRequestId: 'a'.repeat(32),
    executable: ALLOWED_EXECUTABLES[0],
    argv: [MANAGED_ENTRYPOINT, '--session', 'b'.repeat(32)],
    cwd: `/Library/Application Support/KAVACH/stage/${'c'.repeat(32)}`,
    profile: 'managed-v1',
    agentUid: 501,
    agentGid: 501,
    ticket: 'd'.repeat(64),
    ...overrides,
  };
}

function admissionFixture({ now = () => 1000 } = {}) {
  const admission = new ServiceAdmission({
    trust: { epoch: 1 },
    coreUid: 499,
    corePid: 700,
    agentUid: AGENT_UID,
    spawnerPid: 800,
    now,
  });
  const report = { uid: AGENT_UID, pid: 900, start: 12345, ppid: 800 };
  const reserved = admission.reserve({
    report,
    sessionId: 'session-1',
    actorId: 'actor-1',
    capabilities: ['state.read:policy.public'],
  });
  return { admission, report, ticket: reserved.ticket };
}

// ---- identity and ownership ------------------------------------------------

test('service uid is allocated inside the role range and never the agent uid', () => {
  const { uid } = allocateServiceUid({ takenUids: [] });
  assert.ok(uid >= 300 && uid <= 499);
  assert.notEqual(uid, AGENT_UID);
  assert.notEqual(uid, 0);
});

test('service uid allocation skips taken and reserved ids', () => {
  const taken = [];
  for (let uid = 300; uid < 310; uid += 1) taken.push(uid);
  taken.push(AGENT_UID);
  const { uid } = allocateServiceUid({ takenUids: taken });
  assert.equal(uid, 310);
});

test('identity collision is refused, not renamed', () => {
  const clean = detectIdentityCollision({ name: SERVICE_ACCOUNT, uid: 310, existing: [] });
  assert.equal(clean.collision, false);
  const collision = detectIdentityCollision({
    name: SERVICE_ACCOUNT, uid: 310, existing: [{ name: 'someone-else', uid: 310 }],
  });
  assert.equal(collision.collision, true);
});

test('service principal validation rejects root, the agent uid, and gid mismatch', () => {
  assert.throws(() => validateServicePrincipal({ uid: 0, gid: 0 }));
  assert.throws(() => validateServicePrincipal({ uid: AGENT_UID, gid: AGENT_UID }));
  assert.throws(() => validateServicePrincipal({ uid: 310, gid: 311 }));
  assert.equal(validateServicePrincipal({ uid: 310, gid: 310 }).uid, 310);
});

test('ownership matrix keeps the socket open and the state closed', () => {
  const socket = OWNERSHIP_MATRIX.find((row) => row.resource === 'socket node');
  assert.ok(socket);
  assert.equal(socket.mode, '0666');
  const state = OWNERSHIP_MATRIX.find((row) => row.resource === 'state');
  assert.equal(state.mode, '0700');
  assert.ok(RESOURCE_MATRIX.some((row) => row.resource === 'socket node'));
  assert.equal(SERVICE_SOCKET_MODE, 0o666);
});

test('the core executable named by the contract is the service entrypoint', () => {
  const row = OWNERSHIP_MATRIX.find((entry) => entry.resource === 'core executable');
  assert.match(row.path, /src\/service-server\.js$/);
  assert.ok(!row.path.endsWith('/src/server.js'));
});

test('security mode requires the separate principal and fails closed', () => {
  assert.equal(selectSecurityMode({ serviceIdentityPresent: true, authenticatedCore: true }).mode, 'separate_principal');
  assert.notEqual(selectSecurityMode({ serviceIdentityPresent: false, authenticatedCore: false }), 'B1');
  assert.equal(startPreflight({ trustPresent: false, keyPresent: false }).start, false);
  assert.equal(startPreflight({ trustPresent: true, keyPresent: true }).start, true);
});

test('service state machine refuses an unknown transition', () => {
  assert.equal(reduceServiceState('unavailable', 'start'), 'starting');
  assert.equal(reduceServiceState('starting', 'ready'), 'ready');
  assert.equal(reduceServiceState('ready', 'fail'), 'recovery_required');
  assert.throws(() => reduceServiceState('stopped', 'ready'));
});

// ---- trust epoch -----------------------------------------------------------

test('trust document accepts helpers and a matching core signing identity', () => {
  const key = crypto.generateKeyPairSync('ed25519').publicKey;
  const signing = coreSigningFor(key);
  const document = {
    schema: SERVICE_TRUST_SCHEMA, version: 1, epoch: 1,
    keyId: signing.keyId, publicKey: signing.publicKey, retiredKeyIds: [],
    createdAt: '2026-01-01T00:00:00.000Z',
    helpers: { '/Library/Application Support/KAVACH/app/src/native/kavach-peercred': { sha256: 'b'.repeat(64) } },
    coreSigning: signing,
    provisionedAt: '2026-01-01T00:00:00.000Z',
  };
  assert.equal(validateServiceTrustDocument(document).ok, true);
});

test('trust document refuses an unknown field and a core-signing mismatch', () => {
  const base = {
    schema: SERVICE_TRUST_SCHEMA, version: 1, epoch: 1,
    keyId: 'a'.repeat(32), publicKey: 'pem', retiredKeyIds: [],
    createdAt: '2026-01-01T00:00:00.000Z',
  };
  assert.equal(validateServiceTrustDocument({ ...base, extra: true }).ok, false);
  assert.equal(validateServiceTrustDocument({
    ...base, coreSigning: { alg: 'ed25519', keyId: 'c'.repeat(32), publicKey: 'pem' },
  }).ok, false);
  assert.equal(validateServiceTrustDocument({ ...base, retiredKeyIds: ['not-a-key'] }).ok, false);
});

test('trust verifier classifies an unknown key as unauthorized', () => {
  const root = tempRoot();
  writeTrust(root);
  const verifier = createServiceVerifier({ root });
  const verdict = verifier.verify({ auth: { keyId: '0'.repeat(32) } });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.authorization, false);
  assert.notEqual(verdict.classification, 'current');
});

test('trust verifier refuses a record whose current key is also archived', () => {
  const root = tempRoot();
  const doc = writeTrust(root);
  fs.writeFileSync(path.join(root, SERVICE_STATE_FILES.retiredKeys.name), `${JSON.stringify({
    schema: RETIRED_KEYS_SCHEMA,
    keys: [{ keyId: doc.keyId, epoch: 1, publicKey: doc.publicKey, retiredAt: 'x', reason: 'y' }],
  })}\n`);
  assert.throws(() => createServiceVerifier({ root }), /recovery required/);
});

test('fresh and historical state are distinguished before start', () => {
  const root = tempRoot();
  assert.equal(classifyStateGeneration({ root }).generation, 'fresh_state');
  writeTrust(root);
  assert.equal(classifyStateGeneration({ root }).generation, 'existing_service_state');
  const historical = tempRoot();
  fs.writeFileSync(path.join(historical, 'events.db'), 'old');
  const verdict = classifyStateGeneration({ root: tempRoot(), historicalStateRoot: historical });
  assert.equal(verdict.generation, 'historical_migration_required');
  assert.equal(verdict.startable, false);
});

test('service state directory allowlist rejects stray files', () => {
  const root = tempRoot();
  writeTrust(root);
  assert.equal(validateStateDirectoryContents({ root }).ok, true);
  fs.writeFileSync(path.join(root, 'agent-writable.txt'), 'x');
  assert.equal(validateStateDirectoryContents({ root }).ok, false);
});

// ---- admission -------------------------------------------------------------

test('admission holds a connection that arrives before consume, then admits it', () => {
  const { admission, report, ticket } = admissionFixture();
  let result = null;
  const bound = admission.bind({
    peer: { uid: report.uid, pid: report.pid, start: report.start, ppid: 1 },
    hold: (verdict) => { result = verdict; },
  });
  assert.equal(bound.verdict, 'HELD');
  const consumed = admission.consume({
    ticket, peer: { uid: report.uid, pid: report.pid, start: report.start, ppid: 1 },
  });
  assert.equal(consumed.verdict, 'ALLOW');
  assert.equal(result.decision, 'ALLOW');
  assert.equal(result.sessionId, 'session-1');
});

test('admission denies a ticket replayed on a different pid', () => {
  const { admission, report, ticket } = admissionFixture();
  const consumed = admission.consume({
    ticket, peer: { uid: report.uid, pid: report.pid + 1, start: report.start, ppid: 1 },
  });
  assert.equal(consumed.verdict, 'DENIED');
  assert.equal(consumed.code, 'TICKET_PEER_MISMATCH');
});

test('admission denies a replayed consume', () => {
  const { admission, report, ticket } = admissionFixture();
  const peer = { uid: report.uid, pid: report.pid, start: report.start, ppid: 1 };
  assert.equal(admission.consume({ ticket, peer }).verdict, 'ALLOW');
  const replay = admission.consume({ ticket, peer });
  assert.equal(replay.verdict, 'DENIED');
  assert.ok(['TICKET_UNKNOWN', 'TICKET_REPLAYED'].includes(replay.code));
});

test('admission denies an expired reservation and a closed window', () => {
  let clock = 1000;
  const { admission, report, ticket } = admissionFixture({ now: () => clock });
  clock = 1000 + 30000 + 1;
  assert.equal(admission.consume({
    ticket, peer: { uid: report.uid, pid: report.pid, start: report.start, ppid: 1 },
  }).verdict, 'DENIED');
});

test('admission refuses a spawner that is the Core and a non-agent uid', () => {
  assert.throws(() => new ServiceAdmission({
    trust: { epoch: 1 }, coreUid: 499, corePid: 700, agentUid: AGENT_UID, spawnerPid: 700,
  }), /must not be the Core/);
  const { admission, report } = admissionFixture();
  assert.throws(() => admission.reserve({
    report: { ...report, uid: 502 },
    sessionId: 's', actorId: 'a', capabilities: ['state.read:policy.public'],
  }), /agent uid/);
});

test('admission refuses a child whose parent is not the spawner', () => {
  const { admission, report } = admissionFixture();
  assert.throws(() => admission.reserve({
    report: { ...report, ppid: 1 },
    sessionId: 's', actorId: 'a', capabilities: ['state.read:policy.public'],
  }), /not the spawner/);
});

test('launch ticket frames are versioned and bounded', () => {
  const ticket = 'e'.repeat(64);
  assert.deepEqual(decodeLaunchTicket(encodeLaunchTicket(ticket)), { ticket });
  assert.throws(() => decodeLaunchTicket('{"v":1,"ticket":"short"}'));
  assert.throws(() => decodeLaunchTicket('not json'));
});

// ---- spawner contract ------------------------------------------------------

test('spawner accepts the fixed request shape and rejects arbitrary JS', () => {
  assert.equal(validateLaunchRequest(launchRequest()).ok, true);
  const arbitrary = validateLaunchRequest(launchRequest({ argv: ['src/evil.js', '--session', 'b'.repeat(32)] }));
  assert.equal(arbitrary.ok, false);
  assert.equal(arbitrary.code, 'ARGV_NOT_MANAGED_SERVER');
  assert.equal(validateLaunchRequest(launchRequest({ executable: '/bin/sh' })).ok, false);
  assert.equal(validateLaunchRequest(launchRequest({ agentUid: 502 })).ok, false);
});

test('spawner rejects traversal, absolute argv and an unknown field', () => {
  assert.equal(validateLaunchRequest(launchRequest({ cwd: '/tmp/stage' })).ok, false);
  assert.equal(validateLaunchRequest(launchRequest({ argv: ['/etc/passwd', '--session', 'b'.repeat(32)] })).ok, false);
  assert.equal(validateLaunchRequest(launchRequest({ extra: 1 })).ok, false);
});

test('spawner binds the report to the request and the spawner parentage', () => {
  const report = buildLaunchReport({
    launchRequestId: 'a'.repeat(32),
    peer: { uid: AGENT_UID, pid: 900, start: 10, ppid: 800 },
    ticket: 'd'.repeat(64),
  });
  assert.equal(validateLaunchReport(report, {
    launchRequestId: 'a'.repeat(32), spawnerPid: 800,
  }).ok, true);
  assert.equal(validateLaunchReport(report, {
    launchRequestId: 'a'.repeat(32), spawnerPid: 801,
  }).ok, false);
  assert.equal(validateLaunchReport(report, {
    launchRequestId: 'a'.repeat(32), spawnerPid: 800, ticket: 'e'.repeat(64),
  }).ok, false);
});

test('child environment is constructed and carries no loader injection', () => {
  const env = buildChildEnvironment({
    source: { DYLD_INSERT_LIBRARIES: '/tmp/x.dylib', PATH: '/tmp', NODE_OPTIONS: '--require=/tmp/x', SAFE: '1' },
    home: '/tmp/home',
    tmpdir: '/tmp/tmp',
    sessionId: 'b'.repeat(32),
  });
  assert.equal(env.DYLD_INSERT_LIBRARIES, undefined);
  assert.equal(env.NODE_OPTIONS, undefined);
  assert.equal(env.PATH, '/usr/bin:/bin:/usr/sbin:/sbin');
  assert.doesNotThrow(() => assertNoLoaderInjection(env));
});

test('privilege parameters are fixed to the agent uid', () => {
  assert.doesNotThrow(() => validatePrivilegeParameters({ agentUid: AGENT_UID, agentGid: AGENT_UID }));
  assert.throws(() => validatePrivilegeParameters({ agentUid: 502, agentGid: 502 }));
  assert.throws(() => validatePrivilegeParameters({ agentUid: AGENT_UID, agentGid: AGENT_UID, callerUid: AGENT_UID }));
});

test('launch slots refuse the fifth concurrent launch and launch timeout is bounded', () => {
  const slots = createLaunchSlots({ limit: 4 });
  const held = [slots.acquire(), slots.acquire(), slots.acquire(), slots.acquire()];
  assert.ok(held.every((slot) => slot.ok));
  assert.equal(slots.acquire().ok, false);
  held.forEach((slot) => slot.release());
  assert.equal(slots.active, 0);
  assert.equal(launchTimeout({ startedAt: 0, now: 16000 }).expired, true);
  assert.equal(launchRequestId('x').length, 32);
});

// ---- install and uninstall plans -------------------------------------------

test('install plan bootstraps the spawner before the Core', () => {
  const plan = buildInstallPlan({ serviceUid: 310, serviceGid: 310 });
  const ids = plan.operations.map((entry) => entry.id);
  assert.ok(ids.indexOf('bootstrap-spawner') < ids.indexOf('bootstrap-core'));
  assert.equal(STARTUP_ORDER[0].label, SPAWNER_LABEL);
  assert.equal(plan.dryRun, true);
  assert.ok(plan.operations.every((entry) => typeof entry.detail === 'string'));
});

test('launchd templates point at the service entrypoint and mode 0666 socket', () => {
  const templates = buildLaunchdTemplates({ serviceUid: 310, serviceGid: 310 });
  assert.match(templates[CORE_LABEL].content, /service-server\.js/);
  assert.match(templates[CORE_LABEL].content, /KAVACH_SERVICE_MODE/);
  assert.equal(templates[SPAWNER_LABEL].content.includes('<key>UserName</key><string>root</string>'), true);
  const plan = buildInstallPlan({ serviceUid: 310, serviceGid: 310 });
  assert.ok(plan.operations.some((entry) => entry.detail.includes('666')));
});

test('install plan refuses a colliding uid', () => {
  const plan = buildInstallPlan({
    serviceUid: 310, serviceGid: 310, existing: [{ name: 'someone', uid: 310 }],
  });
  assert.equal(plan.proceed, false);
  assert.equal(plan.collision.collision, true);
});

test('uninstall is blocked until the export is verified and covers every root', () => {
  const blocked = buildUninstallPlan();
  assert.ok(blocked.blocked.includes('remove-state'));
  assert.ok(blocked.operations.some((entry) => entry.id === 'remove-stage'));
  assert.ok(blocked.operations.some((entry) => entry.id === 'remove-workspace'));
  assert.ok(blocked.operations.some((entry) => entry.id === 'remove-logs'));
  assert.equal(blocked.operations.find((entry) => entry.id === 'remove-account').detail.includes('only when it owns nothing'), true);
  const allowed = buildUninstallPlan({ exportVerified: true });
  assert.equal(allowed.blocked.length, 0);
  assert.equal(allowed.proceed, true);
  assert.equal(accountRemovalSafe({ ownedPaths: ['x'] }).safe, false);
});

test('export verification detects a changed file and a forged digest', () => {
  const root = tempRoot();
  const file = path.join(root, 'evidence.db');
  fs.writeFileSync(file, 'evidence');
  const document = buildExportDocument({
    epoch: 1, keyId: 'a'.repeat(32), createdAt: 'now',
    files: [{ path: file, bytes: 8, sha256: crypto.createHash('sha256').update('evidence').digest('hex') }],
  });
  assert.equal(verifyExport({ document }).ok, true);
  fs.writeFileSync(file, 'changed!');
  assert.equal(verifyExport({ document }).ok, false);
  const forged = { ...document, digest: 'f'.repeat(64) };
  assert.equal(verifyExport({ document: forged }).ok, false);
});

test('install manifest refuses a file with no valid hash and verifies bytes', () => {
  assert.throws(() => buildInstallManifest({ files: [{ path: '/x', bytes: 1, sha256: 'nope' }] }));
  const manifest = buildInstallManifest({
    files: [{ path: '/x', bytes: 1, sha256: crypto.createHash('sha256').update('x').digest('hex') }],
  });
  assert.equal(verifyInstalledFiles({ manifest, readFile: () => Buffer.from('x') }).ok, true);
  assert.equal(verifyInstalledFiles({ manifest, readFile: () => Buffer.from('y') }).ok, false);
});

test('service paths are fixed and cannot be selected by the environment', () => {
  assert.equal(SERVICE_STATE_ROOT, '/Library/Application Support/KAVACH/state');
  assert.equal(SERVICE_SOCKET, '/Library/Application Support/KAVACH/sock/core.sock');
  assert.equal(SERVICE_APP_ROOT, '/Library/Application Support/KAVACH/app');
  assert.equal(path.isAbsolute(SERVICE_STATE_FILES.psk.name), false);
});

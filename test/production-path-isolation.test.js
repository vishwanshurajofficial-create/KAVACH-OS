'use strict';

// Phase I-C.1: production paths are refused before any filesystem access.
//
// The incident this file exists for: `kavach help` built a Core with no explicit
// database path, the Core's constructor read the shared key and `start()` opened
// the default database and bound the default socket, so printing a usage text
// wrote into the operator's real KAVACH home. Nothing here repeats that against
// production: every "production" path in these tests is a throwaway directory
// declared to the guard through KAVACH_REAL_HOME.
//
// The guard is a net against mistakes, not a boundary against an attacker. What
// is asserted is that the net now covers the routes that were open: a database
// open, a default socket, a default evidence root, the helper pin and run
// directory, and the environment a managed child receives.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

import { FlightRecorder, hashEvent } from '../src/core/flight-recorder.js';
import {
  GUARD_CODE, ISOLATION_UNSET_CODE, guardChildEnvironment, productionKavachHome,
} from '../src/core/kavach-home.js';
import { KavachCore } from '../src/core/kavach-core.js';
import { admitHelper, pinPath } from '../src/native/helper-integrity.js';
import { SOCKET_PATH, PSK_PATH } from '../src/ipc/ipc-server.js';

const REPO = path.resolve(import.meta.dirname, '..');

function tempRoot(label) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `kavach-c1-${label}-`));
}

// A fake "production" home: the guard is told this is the real home for the
// duration of one assertion, so the refusal is deterministic and touches nothing.
function withFakeProductionHome(assertions) {
  const saved = { real: process.env.KAVACH_REAL_HOME, run: process.env.KAVACH_RUN_DIR };
  const fake = tempRoot('prodhome');
  process.env.KAVACH_REAL_HOME = fake;
  try {
    return assertions({ fake, kavachHome: path.join(fake, '.kavach') });
  } finally {
    if (saved.real === undefined) delete process.env.KAVACH_REAL_HOME; else process.env.KAVACH_REAL_HOME = saved.real;
    if (saved.run === undefined) delete process.env.KAVACH_RUN_DIR; else process.env.KAVACH_RUN_DIR = saved.run;
    fs.rmSync(fake, { recursive: true, force: true });
  }
}

function runNode(script, { env = {}, keepTestMarkers = true } = {}) {
  const childEnv = { ...process.env, ...env };
  if (!keepTestMarkers) {
    delete childEnv.NODE_TEST_CONTEXT;
    delete childEnv.KAVACH_TEST_ISOLATION;
    delete childEnv.KAVACH_REAL_HOME;
    delete childEnv.KAVACH_HOME;
    delete childEnv.KAVACH_RUN_DIR;
    delete childEnv.KAVACH_HELPER_PIN;
    delete childEnv.KAVACH_DB_PATH;
    delete childEnv.KAVACH_IPC_SOCKET;
    delete childEnv.KAVACH_EVIDENCE_ROOT;
    delete childEnv.KAVACH_CHECKPOINT_ROOT;
  }
  return spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8', env: childEnv, timeout: 60000,
  });
}

// 1. The normal case still works: a fixture database opens, records and verifies.
test('1. an isolated database still opens, records and verifies', async () => {
  const root = tempRoot('isolated-db');
  try {
    const dbPath = path.join(root, 'events.db');
    const recorder = new FlightRecorder(dbPath);
    recorder.open();
    await recorder.appendEvent('session-1', {
      eventId: 'c1-isolated-1',
      eventType: 'capability',
      timestampNs: 1000,
      actorType: 'agent',
      actorId: 'agent:1',
      payload: { decision: 'ALLOW' },
    });
    const events = recorder.getEvents('session-1', 10);
    assert.equal(events.length, 1);
    let prev = '0'.repeat(64);
    for (const row of events) {
      assert.equal(row.prev_hash, prev);
      assert.equal(row.event_hash, hashEvent(prev, row.payload_json));
      prev = row.event_hash;
    }
    recorder.close();
    assert.equal(fs.existsSync(dbPath), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// 2. Resolving the production database path is refused in a test process.
test('2. the production database path is refused before it is resolved', () => {
  withFakeProductionHome(({ kavachHome }) => {
    const dbPath = path.join(kavachHome, 'events.db');
    assert.throws(() => new FlightRecorder(dbPath).open(), (err) => err.code === GUARD_CODE);
    assert.equal(fs.existsSync(dbPath), false, 'the database must not be created');
  });
});

// 3. SQLite is never reached, even when the production directory already exists.
//    The earlier guard only ran when the directory was missing, so an existing
//    home went straight to `new Database(...)`.
test('3. SQLite cannot open a forbidden path, and an existing directory does not unlock it', () => {
  withFakeProductionHome(({ kavachHome }) => {
    fs.mkdirSync(kavachHome, { recursive: true, mode: 0o700 });
    const dbPath = path.join(kavachHome, 'events.db');
    assert.throws(() => new FlightRecorder(dbPath).open(), (err) => err.code === GUARD_CODE);
    for (const suffix of ['', '-wal', '-shm']) {
      assert.equal(fs.existsSync(dbPath + suffix), false, `sqlite sidecar ${suffix || '(db)'} was created`);
    }
    // A sibling path is not affected: the guard is narrow on purpose.
    const sibling = path.join(path.dirname(kavachHome), 'sibling.db');
    const recorder = new FlightRecorder(sibling);
    recorder.open();
    recorder.close();
    assert.equal(fs.existsSync(sibling), true);
  });
});

// 4. A child that is moved to an arbitrary or operator HOME is refused before it
//    is spawned. Another *temporary* home is allowed on purpose: the Kilo proof
//    gives the agent one so Kilo's own config never lands in the operator's home.
test('4. a child with an altered HOME is rejected before the process exists', async () => {
  assert.throws(
    () => guardChildEnvironment({ ...process.env, HOME: '/root' }),
    (err) => err.code === GUARD_CODE,
  );
  // Moving a child into the recorded operator home is refused - tested in a child
  // process, because in this runner the stand-in HOME *is* the recorded home.
  const operatorHome = tempRoot('operator-home');
  try {
    const out = runNode(`
      const { guardChildEnvironment } = await import(${JSON.stringify(path.join(REPO, 'src/core/kavach-home.js'))});
      let code = 'ALLOWED';
      try { guardChildEnvironment({ ...process.env, HOME: ${JSON.stringify(operatorHome)} }); }
      catch (err) { code = err.code; }
      process.stdout.write(code);
    `, { env: { HOME: tempRoot('child-standin'), KAVACH_REAL_HOME: operatorHome } });
    assert.equal(out.stdout, GUARD_CODE, out.stderr);
  } finally {
    fs.rmSync(operatorHome, { recursive: true, force: true });
  }
  const throwaway = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-c1-child-'));
  try {
    assert.doesNotThrow(() => guardChildEnvironment({ ...process.env, HOME: throwaway }));
  } finally {
    fs.rmSync(throwaway, { recursive: true, force: true });
  }
  assert.throws(
    () => guardChildEnvironment({ ...process.env, KAVACH_REAL_HOME: '/elsewhere' }),
    (err) => err.code === GUARD_CODE,
  );
  // And through the real launch path: the Core refuses, so no session and no pid.
  const root = tempRoot('child-env');
  const core = new KavachCore({
    workspaceRoot: root,
    authorizedRoot: root,
    dbPath: path.join(root, 'events.db'),
    pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
    psk: 'c1-test-psk-not-a-secret',
    isolatedTestDb: true,
  });
  await core.start();
  try {
    assert.throws(
      () => core.launchAgent({
        kiloPath: process.execPath,
        args: ['-e', 'setTimeout(() => {}, 2000)'],
        protectedRoots: [root],
        cwd: root,
        env: { HOME: '/root' },
      }),
      (err) => err.code === GUARD_CODE,
    );
    assert.equal(core.managedSessions.size, 0, 'no session may be registered for a refused launch');
  } finally {
    core.stop();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// 5. The trust authority is canonical; only an explicit dependency moves it.
test('5. trust stays canonical, and a production pin is refused', () => {
  assert.equal(pinPath(), path.join(productionKavachHome(), 'trust.json'));
  const explicit = path.join(process.env.KAVACH_HOME, 'trust.json');
  assert.equal(pinPath(explicit), explicit, 'an explicit test dependency is used as given');
  withFakeProductionHome(({ kavachHome }) => {
    const runDir = path.join(kavachHome, 'run');
    // Admission only reaches the run-directory step once trust state exists, and
    // the preload put that in the test state directory, so the guard is what
    // refuses here.
    assert.throws(() => admitHelper({ pin: path.join(process.env.KAVACH_HOME, 'trust.json'), run: runDir }), (err) => err.code === GUARD_CODE);
    assert.equal(fs.existsSync(runDir), false, 'no helper copy may be written');
  });
});

// 6. The IPC defaults resolve inside the isolated home, not into production.
test('6. IPC defaults remain isolated', () => {
  const production = productionKavachHome();
  assert.equal(SOCKET_PATH, process.env.KAVACH_IPC_SOCKET);
  // The socket sits in the test root the preload created, which is not the home
  // this run started in.
  assert.equal(SOCKET_PATH.startsWith(process.env.KAVACH_HOME), true, `socket escaped the test root: ${SOCKET_PATH}`);
  assert.notEqual(path.resolve(process.env.KAVACH_HOME), path.resolve(path.dirname(production)));
  // The shared key follows HOME by design; what matters is that HOME is the home
  // this run was given, not some other one.
  assert.equal(PSK_PATH, path.join(production, 'ipc-psk'));

  // A test process that lost the record of the real home cannot decide which home
  // is production, so it refuses rather than defaulting to whatever HOME it has.
  const out = runNode(`
    delete process.env.KAVACH_REAL_HOME;
    const { productionKavachHome } = await import(${JSON.stringify(path.join(REPO, 'src/core/kavach-home.js'))});
    try { productionKavachHome(); process.stdout.write('ACCEPTED'); }
    catch (err) { process.stdout.write(err.code); }
  `);
  assert.equal(out.stdout, ISOLATION_UNSET_CODE, out.stderr);
});

// 7. The evidence defaults are refused at construction, before a directory is
//    made. The module itself still imports: a guarded default that throws during
//    module evaluation makes the module unloadable, which is a worse failure.
test('7. EvidencePipeline defaults remain isolated and refuse a production cursor directory', async () => {
  const fake = tempRoot('evidence');
  try {
    const out = runNode(`
      const mod = await import(${JSON.stringify(path.join(REPO, 'src/adapters/local/development-event-aggregator.js'))});
      const result = { imported: typeof mod.DevelopmentEventAggregator === 'function', code: null, isolated: null };
      try {
        new mod.DevelopmentEventAggregator({ cursorDir: ${JSON.stringify(path.join(fake, '.kavach', 'evidence', 'aggregator'))} });
        result.code = 'ACCEPTED';
      } catch (err) { result.code = err.code || err.message; }
      process.stdout.write(JSON.stringify(result));
    `, { env: { HOME: fake, KAVACH_REAL_HOME: fake } });
    assert.equal(out.status, 0, out.stderr);
    const result = JSON.parse(out.stdout);
    assert.equal(result.imported, true, 'the module must stay importable');
    assert.equal(result.code, GUARD_CODE, `construction was not refused: ${result.code}`);
    assert.equal(fs.existsSync(path.join(fake, '.kavach')), false, 'no directory may be created');

    // And the isolated default the preload gives it works.
    const { DevelopmentEventAggregator } = await import('../src/adapters/local/development-event-aggregator.js');
    const isolated = new DevelopmentEventAggregator();
    assert.equal(fs.existsSync(isolated.cursorDir), true);
    assert.equal(isolated.cursorDir.startsWith(process.env.KAVACH_HOME), true, `cursor dir escaped: ${isolated.cursorDir}`);
  } finally {
    fs.rmSync(fake, { recursive: true, force: true });
  }
});

// 8. The product path still works when no test marker is present, and a command
//    that needs no Core creates nothing at all (the Phase I-C incident).
test('8. the product path works outside test mode, and a usage text creates no state', () => {
  const home = tempRoot('product');
  try {
    const env = { HOME: home };

    const provision = runNode(`
      process.argv = [process.argv[0], ${JSON.stringify(path.join(REPO, 'src/cli.js'))}, 'provision-psk'];
      await import(${JSON.stringify(path.join(REPO, 'src/cli.js'))});
    `, { env, keepTestMarkers: false });
    assert.equal(provision.status, 0, provision.stderr);
    const pskPath = path.join(home, '.kavach', 'ipc-psk');
    assert.equal(fs.existsSync(pskPath), true);
    assert.equal(fs.statSync(pskPath).mode & 0o777, 0o600);

    const before = fs.readdirSync(path.join(home, '.kavach')).sort();
    const usage = runNode(`
      process.argv = [process.argv[0], ${JSON.stringify(path.join(REPO, 'src/cli.js'))}, 'help'];
      await import(${JSON.stringify(path.join(REPO, 'src/cli.js'))});
    `, { env, keepTestMarkers: false });
    assert.equal(usage.status, 1, 'usage exits 1, as before');
    assert.match(usage.stdout, /Usage: kavach <command>/);
    const after = fs.readdirSync(path.join(home, '.kavach')).sort();
    assert.deepEqual(after, before, `a usage text created state: ${after.filter((f) => !before.includes(f))}`);

    // The same command under test markers also creates nothing.
    const testMode = runNode(`
      process.argv = [process.argv[0], ${JSON.stringify(path.join(REPO, 'src/cli.js'))}, 'help'];
      await import(${JSON.stringify(path.join(REPO, 'src/cli.js'))});
    `, { env: { ...env, KAVACH_REAL_HOME: home, KAVACH_TEST_ISOLATION: '1' } });
    assert.equal(testMode.status, 1);
    assert.deepEqual(fs.readdirSync(path.join(home, '.kavach')).sort(), before);

    // And a command that does need the Core still creates its state, in that home.
    const health = runNode(`
      process.argv = [process.argv[0], ${JSON.stringify(path.join(REPO, 'src/cli.js'))}, 'health'];
      await import(${JSON.stringify(path.join(REPO, 'src/cli.js'))});
      await new Promise((done) => setTimeout(done, 600));
    `, { env, keepTestMarkers: false });
    assert.equal(health.status, 0, health.stderr);
    assert.equal(fs.existsSync(path.join(home, '.kavach', 'events.db')), true, 'the product database was not created');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

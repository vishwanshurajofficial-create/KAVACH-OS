'use strict';

// SR-2.2 Stage 1: one regression per authorized defect.
//
//   N-3  openat helper resolved with fileURLToPath (a path with a space works)
//   N-2  the present-but-unpinned openat helper is refused, never a JS fallback
//   N-10 --pid reports the target uid, read once from the kernel
//   N-12 a read-only command opens the store but never binds the IPC socket
//   N-13 singleton options are refused twice; --protect stays repeatable
//   F4   an agent binary in a writable directory is refused

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI = path.join(REPO_ROOT, 'src', 'cli.js');
const PEERCRED = path.join(REPO_ROOT, 'src', 'native', 'kavach-peercred');
const OPENAT = path.join(REPO_ROOT, 'src', 'native', 'kavach-openat');

const { admitHelper, pinPath, provisionHelperPin } = await import('../src/native/helper-integrity.js');
const { readContained } = await import('../src/core/protected-read.js');
const { assertAgentBinaryIntegrity } = await import('../src/native/kavach-launch.js');

function tmp(prefix) {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function runCli(args, env) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: REPO_ROOT, encoding: 'utf8', timeout: 60000, env,
  });
}

describe('SR-2.2 N-3: the openat helper path survives a path with a space', () => {
  test('a checkout under a spaced directory still finds the native helper', async () => {
    const dir = tmp('kavach-sr2-n3-');
    const root = path.join(dir, 'kavach stage one');
    try {
      for (const rel of [
        'src/core/protected-read.js',
        'src/native/helper-integrity.js',
        'src/core/kavach-home.js',
        'src/ipc/core-signing.js',
        'src/ipc/managed-channel.js',
      ]) {
        fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
        fs.copyFileSync(path.join(REPO_ROOT, rel), path.join(root, rel));
      }
      const helper = path.join(root, 'src', 'native', 'kavach-openat');
      fs.copyFileSync(OPENAT, helper);
      fs.chmodSync(helper, 0o755);

      const mod = await import(pathToFileURL(path.join(root, 'src', 'core', 'protected-read.js')).href);
      assert.equal(mod.NATIVE_HELPER_AVAILABLE, true,
        'URL.pathname leaves %20 in the path, so the helper looks absent and reads silently lose the walker');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2.2 N-2: the openat helper is admitted through trust.json', () => {
  test('a present but unpinned helper is refused, and a pinned one is used', () => {
    const dir = tmp('kavach-sr2-n2-');
    const root = path.join(dir, 'root');
    const pin = path.join(dir, 'trust.json');
    const run = path.join(dir, 'run');
    try {
      fs.mkdirSync(root, { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(root, 'note.txt'), 'stage one\n');
      const resolved = fs.realpathSync(path.join(root, 'note.txt'));

      // Only peer identity is pinned: the openat binary exists on disk, so the
      // old code executed it unverified. That must now be a refusal.
      provisionHelperPin({ helper: PEERCRED, pin });
      assert.throws(
        () => readContained(root, 'note.txt', resolved, { pin, run }),
        (err) => err.kavachCode === 'HELPER_UNTRUSTED' && /not pinned|path changed/.test(err.message),
        'an unpinned helper must not be a silent fallback to the JS read',
      );
      assert.equal(fs.existsSync(run), false, 'a refused helper is not admitted anywhere');

      provisionHelperPin({ helpers: [PEERCRED, OPENAT], pin });
      const stored = JSON.parse(fs.readFileSync(pin, 'utf8'));
      assert.equal(Object.keys(stored.helpers).length, 2, 'each helper has its own trust identity');

      const read = readContained(root, 'note.txt', resolved, { pin, run });
      assert.equal(read.content, 'stage one\n');
      const copied = fs.readdirSync(run).map((name) => path.join(run, name));
      assert.equal(copied.length, 1, 'admission copies the verified bytes once');

      // Two different programs: separate destinations, separate pinned names.
      const peer = admitHelper({ helper: PEERCRED, pin, run });
      const walker = admitHelper({ helper: OPENAT, pin, run });
      assert.equal(path.basename(peer.execPath), 'kavach-peercred');
      assert.equal(path.basename(walker.execPath), 'kavach-openat');
      assert.notEqual(path.dirname(peer.execPath), path.dirname(walker.execPath));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2.2 N-10: --pid reports the target identity', () => {
  test('the uid comes from the queried process, not from this process', () => {
    const own = spawnSync(PEERCRED, ['--pid', String(process.pid)], { encoding: 'utf8' });
    assert.equal(own.status, 0, own.stderr);
    assert.match(own.stdout, new RegExp(`uid=${process.getuid()} `));
    assert.match(own.stdout, new RegExp(`pid=${process.pid} `));
    assert.match(own.stdout, /start=\d+ ppid=\d+\n$/);

    const gone = spawnSync(PEERCRED, ['--pid', '999999'], { encoding: 'utf8' });
    assert.equal(gone.status, 2, 'a pid that does not exist is exit 2, not a uid of 0');

    // The defect was one call site passing getuid(): a cross-uid check needs a
    // second account, so the source is pinned as well as the behaviour.
    const source = fs.readFileSync(path.join(REPO_ROOT, 'src', 'native', 'kavach-peercred.c'), 'utf8');
    assert.doesNotMatch(source, /print_identity\(getuid\(\), pid\)/);
    assert.match(source, /print_identity\(info\.pbi_uid, pid\)/);
  });
});

describe('SR-2.2 trust: a missing record is an actionable refusal', () => {
  test('the production Core exits with the command that fixes it', () => {
    const dir = tmp('kavach-sr2-trust-');
    const socket = path.join(dir, 'core.sock');
    const env = {
      ...process.env,
      HOME: dir,
      KAVACH_HOME: path.join(dir, '.kavach'),
      KAVACH_DB_PATH: path.join(dir, '.kavach', 'events.db'),
      KAVACH_IPC_SOCKET: socket,
    };
    delete env.KAVACH_HELPER_PIN;
    delete env.KAVACH_TRUST_FILE;
    delete env.KAVACH_RUN_DIR;
    delete env.KAVACH_TEST_ISOLATION;
    delete env.NODE_TEST_CONTEXT;
    delete env.KAVACH_REAL_HOME;
    try {
      const psk = runCli(['provision-psk'], env);
      assert.equal(psk.status, 0, psk.stderr);

      const result = spawnSync(process.execPath, [path.join(REPO_ROOT, 'src', 'server.js')], {
        cwd: REPO_ROOT, encoding: 'utf8', timeout: 20000, env,
      });
      assert.equal(result.status, 1, `the Core must refuse, not start: ${result.stderr}`);
      assert.match(result.stderr, /no helper trust record/);
      assert.match(result.stderr, /kavach provision-helper-pin/);
      assert.equal(fs.existsSync(socket), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2.2 N-12: a read-only command never binds the production socket', () => {
  test('verify-chain opens the store and exits without a listener', () => {
    const dir = tmp('kavach-sr2-n12-');
    const socket = path.join(dir, 'core.sock');
    const trust = path.join(dir, 'trust.json');
    const env = {
      ...process.env,
      HOME: dir,
      KAVACH_HOME: path.join(dir, '.kavach'),
      KAVACH_DB_PATH: path.join(dir, '.kavach', 'events.db'),
      KAVACH_IPC_SOCKET: socket,
    };
    delete env.KAVACH_HELPER_PIN;
    delete env.KAVACH_TRUST_FILE;
    delete env.KAVACH_RUN_DIR;
    delete env.KAVACH_TEST_ISOLATION;
    delete env.NODE_TEST_CONTEXT;
    delete env.KAVACH_REAL_HOME;
    try {
      const psk = runCli(['provision-psk'], env);
      assert.equal(psk.status, 0, psk.stderr);

      // A sentinel occupies the socket path. A process that tries to listen
      // unlinks or replaces it; a process that never listens leaves it alone.
      fs.writeFileSync(socket, 'sentinel');

      const result = runCli(['verify-chain', 'session-n12'], env);
      assert.equal(result.status, 0, result.stderr);
      const json = result.stdout.slice(result.stdout.indexOf('{'), result.stdout.lastIndexOf('}') + 1);
      assert.equal(JSON.parse(json).valid, true);
      assert.equal(fs.readFileSync(socket, 'utf8'), 'sentinel',
        'a read-only command must not bind (or unlink) the production socket path');
      assert.equal(fs.existsSync(trust), false, 'a read-only command must not provision trust');
      assert.equal(fs.existsSync(path.join(dir, 'helper-pin.json')), false, 'no legacy pin either');
      assert.doesNotMatch(result.stdout, /Core started/);
      assert.doesNotMatch(result.stderr, /Core started/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2.2 N-13: singleton options are refused on repeat', () => {
  test('--kilo and --claude may each be given once', () => {
    const dir = tmp('kavach-sr2-n13-');
    const env = { ...process.env, HOME: dir };
    try {
      for (const [target, flag] of [['kilo', '--kilo'], ['claude', '--claude']]) {
        const result = runCli(['launch', target, flag, '/bin/echo', flag, '/bin/echo', '--protect', dir, '--', 'x'], env);
        assert.notEqual(result.status, 0, `${flag}: a repeated singleton must fail`);
        assert.match(`${result.stdout}${result.stderr}`, new RegExp(`${flag} may be given only once`));
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('--protect stays repeatable, and a missing value is an error', () => {
    const dir = tmp('kavach-sr2-n13b-');
    const env = { ...process.env, HOME: dir };
    try {
      const repeated = runCli(['launch', 'kilo', '--protect', dir, '--protect', dir, '--kilo', '/bin/echo', '--', 'x'], env);
      const output = `${repeated.stdout}${repeated.stderr}`;
      assert.doesNotMatch(output, /may be given only once|requires a value/,
        'more than one protected root is the documented form');

      const missing = runCli(['launch', 'kilo', '--protect'], env);
      assert.match(`${missing.stdout}${missing.stderr}`, /--protect requires a value/);

      // A following option is not a directory in either parser.
      for (const [agent, flag] of [['kilo', '--kilo'], ['claude', '--claude']]) {
        const option = runCli(['launch', agent, '--protect', flag, '/bin/echo'], env);
        assert.match(`${option.stdout}${option.stderr}`, /--protect requires a value/,
          `${agent}: --protect must not swallow ${flag}`);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2.2 trust path: the production record cannot be moved by env', () => {
  function resolvedPin(env) {
    const module = pathToFileURL(path.join(REPO_ROOT, 'src', 'native', 'helper-integrity.js')).href;
    const out = spawnSync(process.execPath, ['--input-type=module', '--eval',
      `import { pinPath } from '${module}'; console.log(pinPath());`],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20000, env });
    assert.equal(out.status, 0, out.stderr);
    return out.stdout.trim();
  }

  test('production ignores every trust-path variable, test markers included', () => {
    const dir = tmp('kavach-sr2-trustpath-');
    const stateDir = path.join(dir, '.kavach');
    const base = {
      ...process.env,
      HOME: dir,
      KAVACH_REAL_HOME: dir,
      KAVACH_DB_PATH: path.join(dir, 'relocated-state', 'events.db'),
      KAVACH_TRUST_FILE: path.join(dir, 'trust-override.json'),
      KAVACH_HELPER_PIN: path.join(dir, 'helper-pin-override.json'),
    };
    delete base.KAVACH_TEST_ISOLATION;
    delete base.NODE_TEST_CONTEXT;
    try {
      // Test-runner markers are not an authorization boundary: a process that
      // carries them still resolves the canonical record.
      for (const marker of [{}, { KAVACH_TEST_ISOLATION: '1' }, { NODE_TEST_CONTEXT: '1' }]) {
        assert.equal(resolvedPin({ ...base, ...marker }), path.join(stateDir, 'trust.json'));
      }
      assert.equal(fs.existsSync(base.KAVACH_TRUST_FILE), false);
      assert.equal(fs.existsSync(base.KAVACH_HELPER_PIN), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('an explicit pin is the only override, and it is used as given', () => {
    const dir = tmp('kavach-sr2-pin-');
    try {
      const explicit = path.join(dir, 'trust.json');
      assert.equal(pinPath(explicit), explicit);
      provisionHelperPin({ pin: explicit });
      assert.equal(fs.existsSync(explicit), true);
      assert.equal(fs.existsSync(path.join(dir, '.kavach', 'trust.json')), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SR-2.2 F4: the agent binary directory is part of the check', () => {
  test('a writable parent directory is refused even when the file is clean', () => {
    const dir = tmp('kavach-sr2-f4-');
    const agent = path.join(dir, 'agent');
    try {
      fs.copyFileSync('/bin/echo', agent);
      fs.chmodSync(agent, 0o755);
      fs.chmodSync(dir, 0o777);
      assert.throws(() => assertAgentBinaryIntegrity(agent), /directory is group\/world writable/);

      fs.chmodSync(dir, 0o700);
      assert.equal(assertAgentBinaryIntegrity(agent), fs.realpathSync(agent));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('a writable ancestor is refused even when its child is clean', () => {
    const outer = tmp('kavach-sr2-f4-up-');
    const inner = path.join(outer, 'bin');
    const agent = path.join(inner, 'agent');
    try {
      fs.mkdirSync(inner, { mode: 0o700 });
      fs.copyFileSync('/bin/echo', agent);
      fs.chmodSync(agent, 0o755);
      fs.chmodSync(outer, 0o777);
      assert.throws(() => assertAgentBinaryIntegrity(agent), /directory is group\/world writable/);
    } finally {
      fs.rmSync(outer, { recursive: true, force: true });
    }
  });
});

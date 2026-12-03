// Installed-layout contract tests (R5). A genuinely installed layout under a
// disposable HOME: the release is packaged with scripts/package-release.mjs,
// installed by the GENERATED installer, and every command runs through the
// installed shim — never the repository CLI. Covers the canonical layout
// contract (root = <prefix>/share/kavach; versions = <root>/versions; current =
// <root>/current; shim = <prefix>/bin/kavach), doctor/status over the real
// installed directories, redaction, update/downgrade refusals, uninstall state
// preservation, and missing/corrupt install states.

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIX = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-installed-layout-'));
const VERSION = '0.2.0';

let releaseDir;
let artifact;
let installer;

before(() => {
  releaseDir = path.join(FIX, 'release');
  const res = spawnSync(process.execPath, [path.join(REPO, 'scripts', 'package-release.mjs'), '--out', releaseDir], {
    encoding: 'utf8', timeout: 300000,
  });
  assert.equal(res.status, 0, `packaging: ${res.stderr}`);
  artifact = path.join(releaseDir, `kavach-${VERSION}-darwin-arm64.tar.gz`);
  installer = path.join(releaseDir, `install-kavach-${VERSION}.sh`);
  assert.ok(fs.existsSync(installer), 'generated installer exists');
});

after(() => {
  spawnSync('/bin/chmod', ['-R', 'u+w', FIX]);
  fs.rmSync(FIX, { recursive: true, force: true });
});

function rmrf(target) {
  spawnSync('/bin/chmod', ['-R', 'u+w', target]);
  fs.rmSync(target, { recursive: true, force: true });
}

function makeHome() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-installed-home-'));
  return {
    home,
    prefix: path.join(home, '.local'),
    root: path.join(home, '.local', 'share', 'kavach'),
    shim: path.join(home, '.local', 'bin', 'kavach'),
    cleanup: () => rmrf(home),
  };
}

// The generated installer, not the repository template.
function install(ctx, extra = '') {
  return spawnSync('/bin/bash', [installer, '--version', VERSION, '--artifact', artifact, ...extra.split(' ').filter(Boolean)], {
    encoding: 'utf8', timeout: 600000,
    env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, KAVACH_REAL_HOME: ctx.home, PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` },
  });
}

// The installed shim, not the repository CLI.
function kavach(ctx, args, env = {}) {
  return spawnSync(ctx.shim, args, {
    encoding: 'utf8', timeout: 600000,
    env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, KAVACH_REAL_HOME: ctx.home, ...env },
  });
}

describe('installed layout (generated installer + installed shim)', () => {
  it('release sidecar verifies the documented download filename from any cwd', () => {
    const sidecar = path.join(releaseDir, `install-kavach-${VERSION}.sh.sha256`);
    assert.ok(fs.existsSync(sidecar), 'packaging generates the documented sidecar');
    const recorded = fs.readFileSync(sidecar, 'utf8').trim().split(/\s+/);
    assert.equal(recorded[1], '/tmp/kavach-installer.sh', 'records the documented download path');
    // shasum -c resolves recorded names against the caller's cwd; the check
    // must pass from anywhere for the documented one-liner to work. The
    // documented path is shared: back up anything already there and restore it.
    const docPath = recorded[1];
    const pre = fs.existsSync(docPath) ? fs.readFileSync(docPath) : null;
    try {
      fs.copyFileSync(installer, docPath);
      const chk = spawnSync('/usr/bin/shasum', ['-a', '256', '-c', sidecar], { encoding: 'utf8', cwd: FIX });
      assert.equal(chk.status, 0, chk.stdout + chk.stderr);
      assert.match(chk.stdout, /kavach-installer\.sh: OK/);
    } finally {
      if (pre) fs.writeFileSync(docPath, pre); else fs.rmSync(docPath, { force: true });
    }
  });

  it('installs; shim works; canonical paths hold; doctor healthy; status detects version', () => {
    const ctx = makeHome();
    try {
      const ins = install(ctx);
      assert.equal(ins.status, 0, ins.stdout + ins.stderr);

      // canonical layout contract — no duplicated share/kavach anywhere
      assert.equal(fs.readlinkSync(path.join(ctx.root, 'current')), path.join(ctx.root, 'versions', VERSION), 'current -> versions/0.2.0');
      assert.ok(fs.existsSync(path.join(ctx.prefix, 'bin', 'kavach')), 'shim at <prefix>/bin/kavach');
      assert.ok(fs.existsSync(path.join(ctx.root, 'versions', VERSION)), 'versions at <root>/versions');

      const ver = kavach(ctx, ['--version']);
      assert.equal(ver.status, 0, ver.stdout + ver.stderr);
      assert.match(ver.stdout, new RegExp(`kavach ${VERSION}`));

      const doc = kavach(ctx, ['--json', 'doctor']);
      const docJson = JSON.parse(doc.stdout);
      assert.ok(!docJson.checks.some((c) => c.status === 'FAIL'), `doctor healthy, got: ${JSON.stringify(docJson.checks.filter((c) => c.status === 'FAIL'))}`);
      const perms = docJson.checks.find((c) => c.id === 'cli.permissions');
      assert.equal(perms.status, 'PASS', perms.detail);
      assert.ok(!doc.stdout.includes('share/kavach/share/kavach'), 'doctor never points at a duplicated share path');
      assert.ok(!doc.stdout.includes(ctx.home), 'doctor leaks no raw home path');

      const st = kavach(ctx, ['status']);
      assert.equal(st.status, 0, st.stdout + st.stderr);
      assert.match(st.stdout, new RegExp(`active .*${VERSION}`), 'status detects the installed version');

      const sj = kavach(ctx, ['status', '--json']);
      const payload = JSON.parse(sj.stdout);
      assert.equal(payload.install.activeVersion, VERSION, 'active version detected from the current symlink');
      assert.equal(payload.install.root, '~/.local/share/kavach', 'root is exactly the canonical install root, redacted');
      assert.equal(payload.install.bin, '~/.local/bin/kavach', 'shim is exactly <prefix>/bin/kavach, redacted');
      assert.ok(!sj.stdout.includes(ctx.home), 'status --json leaks no raw home path');
      assert.ok(!sj.stdout.includes('share/kavach/share/kavach'), 'status never points at a duplicated share path');

      const demo = kavach(ctx, ['demo']);
      assert.equal(demo.status, 0, demo.stdout + demo.stderr);
      assert.match(demo.stdout, /DEMO PASS/);

      // update refusals and downgrade protection
      const upd = kavach(ctx, ['update']);
      assert.notEqual(upd.status, 0);
      assert.match(upd.stderr, /requires an explicit --version/);
      const down = kavach(ctx, ['update', '--version', '0.1.9', '--base-url', 'file:///nonexistent-mirror']);
      assert.equal(down.status, 3, down.stdout + down.stderr);
      assert.match(down.stderr, /refusing to downgrade/);

      // permissions checks inspect the real installed directories
      fs.chmodSync(path.join(ctx.root, 'versions'), 0o777);
      const doc2 = kavach(ctx, ['--json', 'doctor']);
      const perms2 = JSON.parse(doc2.stdout).checks.find((c) => c.id === 'cli.permissions');
      assert.equal(perms2.status, 'FAIL', 'world-writable versions dir is flagged');
      fs.chmodSync(path.join(ctx.root, 'versions'), 0o555);
    } finally {
      ctx.cleanup();
    }
  });

  it('uninstall removes the install and preserves ~/.kavach', () => {
    const ctx = makeHome();
    try {
      assert.equal(install(ctx).status, 0);
      fs.mkdirSync(path.join(ctx.home, '.kavach'), { recursive: true });
      fs.writeFileSync(path.join(ctx.home, '.kavach', 'keepme'), 'user state');

      const un = kavach(ctx, ['uninstall']);
      assert.equal(un.status, 0, un.stdout + un.stderr);
      assert.ok(fs.existsSync(path.join(ctx.home, '.kavach', 'keepme')), 'user state preserved');
      assert.ok(!fs.existsSync(ctx.shim), 'shim removed');
      assert.ok(!fs.existsSync(ctx.root), 'install root removed');
    } finally {
      ctx.cleanup();
    }
  });

  it('missing install state: the shim fails safe and reinstall recovers', () => {
    const ctx = makeHome();
    try {
      assert.equal(install(ctx).status, 0);
      rmrf(path.join(ctx.root, 'versions'));
      // Version selection is the current symlink: a damaged tree fails closed
      // at exec (no hang, no partial output) and reinstall restores service.
      const dead = kavach(ctx, ['--version']);
      assert.notEqual(dead.status, 0, 'shim fails safe on a missing install');
      assert.equal(dead.stdout, '', 'no partial output on a broken tree');
      assert.ok(fs.existsSync(ctx.shim), 'the failed run deletes nothing');
      const again = install(ctx);
      assert.equal(again.status, 0, again.stdout + again.stderr);
      const doc = kavach(ctx, ['--json', 'doctor']);
      assert.ok(!JSON.parse(doc.stdout).checks.some((c) => c.status === 'FAIL'), 'reinstall restores a healthy install');
    } finally {
      ctx.cleanup();
    }
  });

  it('corrupt current symlink: the shim fails safe and reinstall recovers', () => {
    const ctx = makeHome();
    try {
      assert.equal(install(ctx).status, 0);
      fs.unlinkSync(path.join(ctx.root, 'current'));
      fs.writeFileSync(path.join(ctx.root, 'current'), 'not a symlink');
      const dead = kavach(ctx, ['status', '--json']);
      assert.notEqual(dead.status, 0, 'shim fails safe on a corrupt current');
      assert.equal(dead.stdout, '', 'no partial output on a broken tree');
      const again = install(ctx);
      assert.equal(again.status, 0, again.stdout + again.stderr);
      const sj = kavach(ctx, ['status', '--json']);
      assert.equal(JSON.parse(sj.stdout).install.activeVersion, VERSION, 'reinstall restores the active version');
    } finally {
      ctx.cleanup();
    }
  });
});
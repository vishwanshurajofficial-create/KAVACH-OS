// Installer tests — the full v0.2.0 matrix over disposable HOMEs: fresh and
// repeated install, upgrade, rollback, digest mismatch, corrupt archive, path
// traversal, symlink escape, wrong architecture, missing Node, permission
// failure, PATH guidance, uninstall with state preservation, and the
// write-scope guarantee. Nothing here touches real user state or needs root.

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIX = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-inst-fix-'));
const TAR = '/usr/bin/tar';

function sh(cmd, opts = {}) {
  return spawnSync('/bin/bash', ['-c', cmd], { encoding: 'utf8', timeout: 600000, ...opts });
}

function buildArtifact(tree, version, out, breakBin = false) {
  const copy = path.join(FIX, `tree-${version}`);
  sh(`mkdir -p "${copy}" && cd "${REPO}" && ${TAR} --exclude .git --exclude node_modules --exclude dist -cf - . | ${TAR} -C "${copy}" -xf -`);
  const pkg = JSON.parse(fs.readFileSync(path.join(copy, 'package.json'), 'utf8'));
  pkg.version = version;
  fs.writeFileSync(path.join(copy, 'package.json'), JSON.stringify(pkg, null, 2));
  if (breakBin) {
    fs.writeFileSync(path.join(copy, 'bin', 'kavach.js'), "console.log('broken build');\nprocess.exit(1);\n");
  }
  const res = spawnSync(process.execPath, [path.join(copy, 'scripts', 'package-release.mjs'), '--out', out], { encoding: 'utf8', timeout: 300000 });
  assert.equal(res.status, 0, `packaging ${version}: ${res.stderr}`);
  return path.join(out, `kavach-${version}-darwin-arm64.tar.gz`);
}

let artifact020; let artifact021; let artifact022bad;
let sha020; let sha021;

before(() => {
  const v020 = path.join(FIX, 'v020');
  const v021 = path.join(FIX, 'v021');
  const v022 = path.join(FIX, 'v022');
  const res = spawnSync(process.execPath, [path.join(REPO, 'scripts', 'package-release.mjs'), '--out', v020], { encoding: 'utf8', timeout: 300000 });
  assert.equal(res.status, 0, `packaging 0.2.0: ${res.stderr}`);
  artifact020 = path.join(v020, 'kavach-0.2.0-darwin-arm64.tar.gz');
  sha020 = fs.readFileSync(path.join(v020, 'SHA256SUMS'), 'utf8').split(' ')[0];
  artifact021 = buildArtifact(null, '0.2.1', v021);
  sha021 = fs.readFileSync(path.join(v021, 'SHA256SUMS'), 'utf8').split(' ')[0];
  // The installer downloads from <base>/v<version>/<name>; mirror that layout.
  fs.mkdirSync(path.join(FIX, 'v0.2.1'), { recursive: true });
  fs.copyFileSync(artifact021, path.join(FIX, 'v0.2.1', 'kavach-0.2.1-darwin-arm64.tar.gz'));
  fs.copyFileSync(path.join(v021, 'install-kavach-0.2.1.sh'), path.join(FIX, 'v0.2.1', 'install-kavach-0.2.1.sh'));
  artifact022bad = buildArtifact(null, '0.2.2', v022, true);
});

after(() => {
  rmrf(FIX);
});

function rmrf(target) {
  // Installed versions are immutable (a-w); restore owner-write before removal.
  spawnSync('/bin/chmod', ['-R', 'u+w', target]);
  fs.rmSync(target, { recursive: true, force: true });
}

function makeHome() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-inst-home-'));
  return {
    home,
    prefix: path.join(home, '.local'),
    cleanup: () => rmrf(home),
  };
}

function install(args, ctx, env = {}) {
  return sh(`bash "${path.join(REPO, 'install', 'install-kavach.sh')}" ${args}`, {
    env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin`, ...env },
  });
}

function listTree(root) {
  const out = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      out.push(path.relative(root, path.join(dir, e.name)));
      if (e.isDirectory()) walk(path.join(dir, e.name));
    }
  };
  if (fs.existsSync(root)) walk(root);
  return out;
}

describe('install-kavach.sh', () => {
  it('fresh install: pinned installer verifies, installs immutably, activates atomically', () => {
    const ctx = makeHome();
    try {
      const pinned = path.join(FIX, 'v020', 'install-kavach-0.2.0.sh');
      const res = sh(`bash "${pinned}" --version 0.2.0 --artifact "${artifact020}"`, {
        env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` },
      });
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.match(res.stdout, /sha256 ok/);
      assert.match(res.stdout, /kavach 0\.2\.0 installed/);
      const shim = path.join(ctx.prefix, 'bin', 'kavach');
      assert.ok(fs.existsSync(shim));
      const version = spawnSync(shim, ['--version'], { encoding: 'utf8', env: { ...process.env, HOME: ctx.home } });
      assert.equal(version.status, 0);
      assert.match(version.stdout, /kavach 0\.2\.0/);
      assert.equal(fs.readlinkSync(path.join(ctx.prefix, 'share', 'kavach', 'current')), path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.0'));
      // Installed versions are immutable after installation.
      assert.throws(() => fs.writeFileSync(path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.0', 'x'), 'x'));
      // The demo must fully work from the installed tree (through `current`).
      const demo = spawnSync(shim, ['demo'], { encoding: 'utf8', env: { ...process.env, HOME: ctx.home }, timeout: 300000 });
      assert.equal(demo.status, 0, demo.stdout + demo.stderr);
      assert.match(demo.stdout, /DEMO PASS/);
      assert.match(demo.stdout, /IPC audit/);
    } finally {
      ctx.cleanup();
    }
  });

  it('write scope: installation creates only installer-owned paths under the prefix', () => {
    const ctx = makeHome();
    try {
      fs.mkdirSync(path.join(ctx.home, '.kavach'), { recursive: true });
      fs.writeFileSync(path.join(ctx.home, '.kavach', 'keep'), 'evidence');
      const before = new Set(listTree(ctx.home));
      const res = install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx);
      assert.equal(res.status, 0, res.stderr);
      const added = listTree(ctx.home).filter((p) => !before.has(p));
      for (const p of added) {
        assert.ok(p === '.local' || p === path.join('.local', 'bin') || p === path.join('.local', 'share')
          || p.startsWith(`.local${path.sep}`), `unexpected write outside install scope: ${p}`);
      }
      assert.ok(fs.existsSync(path.join(ctx.home, '.kavach', 'keep')), 'user state untouched');
    } finally {
      ctx.cleanup();
    }
  });

  it('repeated install is idempotent', () => {
    const ctx = makeHome();
    try {
      assert.equal(install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx).status, 0);
      const again = install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx);
      assert.equal(again.status, 0);
      assert.match(again.stdout, /already installed/);
    } finally {
      ctx.cleanup();
    }
  });

  it('upgrade switches atomically and keeps the previous version', () => {
    const ctx = makeHome();
    try {
      assert.equal(install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx).status, 0);
      const up = install(`--version 0.2.1 --artifact "${artifact021}" --sha256 ${sha021}`, ctx);
      assert.equal(up.status, 0, up.stdout + up.stderr);
      assert.match(up.stdout, /kept\s+.*0\.2\.0/);
      const shim = path.join(ctx.prefix, 'bin', 'kavach');
      assert.match(spawnSync(shim, ['--version'], { encoding: 'utf8' }).stdout, /kavach 0\.2\.1/);
      assert.ok(fs.existsSync(path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.0')), 'previous version preserved');
    } finally {
      ctx.cleanup();
    }
  });

  it('a failed update preserves the previous installation (rollback)', () => {
    const ctx = makeHome();
    try {
      assert.equal(install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx).status, 0);
      const bad = install(`--version 0.2.2 --artifact "${artifact022bad}" --sha256 ${(fs.readFileSync(path.join(FIX, 'v022', 'SHA256SUMS'), 'utf8').split(' ')[0])}`, ctx);
      assert.notEqual(bad.status, 0);
      assert.match(bad.stderr, /smoke test|unexpected version/);
      const shim = path.join(ctx.prefix, 'bin', 'kavach');
      assert.match(spawnSync(shim, ['--version'], { encoding: 'utf8' }).stdout, /kavach 0\.2\.0/, 'still on the old version');
      assert.ok(!fs.existsSync(path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.2')), 'broken version removed');
    } finally {
      ctx.cleanup();
    }
  });

  it('digest mismatch is refused', () => {
    const ctx = makeHome();
    try {
      const res = install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${'0'.repeat(64)}`, ctx);
      assert.equal(res.status, 4);
      assert.match(res.stderr, /SHA-256 mismatch/);
      assert.ok(!fs.existsSync(path.join(ctx.prefix, 'bin', 'kavach')));
    } finally {
      ctx.cleanup();
    }
  });

  it('installing without a pinned digest is refused', () => {
    const ctx = makeHome();
    try {
      const res = sh(`bash "${path.join(REPO, 'install', 'install-kavach.sh')}" --version 0.2.0 --artifact "${artifact020}"`, {
        env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, KAVACH_PINNED_SHA256: '', PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` },
      });
      assert.equal(res.status, 4);
      assert.match(res.stderr, /no pinned digest/);
    } finally {
      ctx.cleanup();
    }
  });

  it('a corrupt archive is rejected before extraction', () => {
    const ctx = makeHome();
    try {
      const corrupt = path.join(FIX, 'kavach-0.2.0-darwin-arm64.tar.gz');
      fs.writeFileSync(corrupt, 'this is not a tarball');
      const res = install(`--version 0.2.0 --artifact "${corrupt}" --sha256 ${'a'.repeat(64)}`, ctx);
      assert.equal(res.status, 4); // digest check fires first for random bytes
      const res2 = sh(`bash "${path.join(REPO, 'install', 'install-kavach.sh')}" --version 0.2.0 --artifact "${corrupt}" --sha256 ${crypto.createHash('sha256').update('this is not a tarball').digest('hex')}`, {
        env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` },
      });
      assert.equal(res2.status, 4);
      assert.match(res2.stderr, /malformed archive/);
    } finally {
      ctx.cleanup();
    }
  });

  it('archive path traversal is rejected', () => {
    const ctx = makeHome();
    try {
      const stage = path.join(FIX, 'trav');
      fs.mkdirSync(stage, { recursive: true });
      fs.writeFileSync(path.join(stage, 'evil'), 'x');
      // The evil archive must carry the exact expected name so the content
      // scan — not the name check — is what rejects it.
      const evil = path.join(stage, 'kavach-0.2.0-darwin-arm64.tar.gz');
      const mk = sh(`cd "${stage}" && ${TAR} -czf "${evil}" -s '#^evil#../evil#' evil`);
      assert.equal(mk.status, 0, mk.stderr);
      const digest = sh(`shasum -a 256 "${evil}"`).stdout.split(' ')[0];
      const res = install(`--version 0.2.0 --artifact "${evil}" --sha256 ${digest}`, ctx);
      assert.equal(res.status, 4);
      assert.match(res.stderr, /path traversal|absolute path/);
      assert.ok(!fs.existsSync(path.join(ctx.home, 'evil')), 'nothing escaped');
    } finally {
      ctx.cleanup();
    }
  });

  it('symlink entries are rejected', () => {
    const ctx = makeHome();
    try {
      const stage = path.join(FIX, 'link');
      fs.mkdirSync(stage, { recursive: true });
      fs.symlinkSync('/etc/passwd', path.join(stage, 'escape'));
      const evil = path.join(stage, 'kavach-0.2.0-darwin-arm64.tar.gz');
      const mk = sh(`cd "${stage}" && ${TAR} -czf "${evil}" escape`);
      assert.equal(mk.status, 0, mk.stderr);
      const digest = sh(`shasum -a 256 "${evil}"`).stdout.split(' ')[0];
      const res = install(`--version 0.2.0 --artifact "${evil}" --sha256 ${digest}`, ctx);
      assert.equal(res.status, 4);
      assert.match(res.stderr, /link entry/);
    } finally {
      ctx.cleanup();
    }
  });

  it('wrong architecture is refused by artifact identity', () => {
    const ctx = makeHome();
    try {
      const wrong = path.join(FIX, 'kavach-0.2.0-darwin-x86_64.tar.gz');
      fs.copyFileSync(artifact020, wrong);
      const res = install(`--version 0.2.0 --artifact "${wrong}" --sha256 ${sha020}`, ctx);
      assert.equal(res.status, 3);
      assert.match(res.stderr, /platform\/version|architecture/);
    } finally {
      ctx.cleanup();
    }
  });

  it('missing Node is a prerequisite failure with instructions, not an auto-install', () => {
    const ctx = makeHome();
    try {
      // An explicit runtime is authoritative: if it is missing/unacceptable the
      // install refuses instead of silently falling back.
      const res = sh(`bash "${path.join(REPO, 'install', 'install-kavach.sh')}" --version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020} --node /nonexistent/node`, {
        env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, KAVACH_NODE: '/nonexistent/node', PATH: '/usr/bin:/bin' },
      });
      assert.equal(res.status, 3);
      assert.match(res.stderr, /Node\.js/);
      assert.match(res.stderr, /never installs developer tools/);
    } finally {
      ctx.cleanup();
    }
  });

  it('the installer never invokes a compiler', () => {
    const src = fs.readFileSync(path.join(REPO, 'install', 'install-kavach.sh'), 'utf8');
    for (const forbidden of ['clang', 'xcode-select', ' cc ', 'gcc', 'make ']) {
      assert.ok(!src.includes(forbidden), `installer must not reference ${forbidden}`);
    }
  });

  it('a permission failure aborts cleanly without partial activation', () => {
    const ctx = makeHome();
    try {
      const versions = path.join(ctx.prefix, 'share', 'kavach', 'versions');
      fs.mkdirSync(versions, { recursive: true });
      fs.chmodSync(versions, 0o555);
      const res = install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx);
      assert.notEqual(res.status, 0);
      assert.ok(!fs.existsSync(path.join(ctx.prefix, 'bin', 'kavach')), 'no activation on failure');
      fs.chmodSync(versions, 0o755);
    } finally {
      ctx.cleanup();
    }
  });

  it('a failed download aborts with a clear error', () => {
    const ctx = makeHome();
    try {
      const res = sh(`bash "${path.join(REPO, 'install', 'install-kavach.sh')}" --version 0.2.0 --base-url "file://${path.join(FIX, 'empty')}" --sha256 ${sha020}`, {
        env: { ...process.env, HOME: ctx.home, KAVACH_PREFIX: ctx.prefix, PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` },
      });
      assert.equal(res.status, 1);
      assert.match(res.stderr, /download failed/);
    } finally {
      ctx.cleanup();
    }
  });

  it('missing PATH entry is reported as guidance, and uninstall preserves state', () => {
    const ctx = makeHome();
    try {
      fs.mkdirSync(path.join(ctx.home, '.kavach'), { recursive: true });
      fs.writeFileSync(path.join(ctx.home, '.kavach', 'kavach.db'), 'evidence');
      const res = install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx);
      assert.equal(res.status, 0);
      assert.match(res.stdout, /not on your PATH/);
      const shim = path.join(ctx.prefix, 'bin', 'kavach');
      const un = spawnSync(shim, ['--json', 'uninstall'], { encoding: 'utf8', env: { ...process.env, HOME: ctx.home } });
      assert.equal(un.status, 0, un.stderr);
      const parsed = JSON.parse(un.stdout);
      assert.ok(!fs.existsSync(shim), 'shim removed');
      assert.ok(!fs.existsSync(path.join(ctx.prefix, 'share', 'kavach')), 'app removed');
      assert.ok(fs.existsSync(path.join(ctx.home, '.kavach', 'kavach.db')), 'evidence preserved');
      assert.match(JSON.stringify(parsed), /\.kavach/);
    } finally {
      ctx.cleanup();
    }
  });

  it('update adopts the target release\'s own pinned installer and verifies the new version', () => {
    const ctx = makeHome();
    try {
      assert.equal(install(`--version 0.2.0 --artifact "${artifact020}" --sha256 ${sha020}`, ctx).status, 0);
      const shim = path.join(ctx.prefix, 'bin', 'kavach');
      // Serve the 0.2.1 release layout the way a release URL would:
      // v0.2.1/install-kavach-0.2.1.sh (carrying its own pin) + the artifact.
      // Mirrors are an explicit flag, never ambient environment.
      const res = spawnSync(shim, ['update', '--version', '0.2.1', '--base-url', `file://${FIX}`], {
        encoding: 'utf8',
        env: {
          ...process.env, HOME: ctx.home,
          KAVACH_BASE_URL: 'https://attacker.invalid', // must be ignored
        },
      });
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.match(spawnSync(shim, ['--version'], { encoding: 'utf8' }).stdout, /kavach 0\.2\.1/);
    } finally {
      ctx.cleanup();
    }
  });
});

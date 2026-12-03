// Release-security regression suite — reproduces every demonstrated exploit
// from the independent v0.2.0 audit (F-01..F-15) and asserts it no longer
// succeeds. Tests run the REAL generated release installer and the REAL CLI in
// disposable HOMEs; nothing here mocks the vulnerable behavior. F-11/F-13/
// F-15 were static findings and keep static assertions where a live exploit
// was never demonstrated (marked below).

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIX = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sec-fix-'));
const TAR = '/usr/bin/tar';
const NODE_DIR = path.dirname(process.execPath);
const CLI = path.join(REPO, 'bin', 'kavach.js');

function sh(cmd, opts = {}) {
  return spawnSync('/bin/bash', ['-c', cmd], { encoding: 'utf8', timeout: 600000, ...opts });
}

function makeHome() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sec-home-'));
  return {
    home,
    prefix: path.join(home, '.local'),
    env: { ...process.env, HOME: home, KAVACH_PREFIX: path.join(home, '.local'), PATH: `${NODE_DIR}:/usr/bin:/bin` },
    cleanup: () => { spawnSync('/bin/chmod', ['-R', 'u+w', home]); fs.rmSync(home, { recursive: true, force: true }); },
  };
}

function buildArtifact(version, { breakBin = false, suid = false, xattr = false } = {}) {
  const copy = path.join(FIX, `tree-${version}-${crypto.randomBytes(3).toString('hex')}`);
  const out = path.join(FIX, `out-${path.basename(copy)}`);
  sh(`mkdir -p "${copy}" && cd "${REPO}" && ${TAR} --exclude .git --exclude node_modules --exclude dist -cf - . | ${TAR} -C "${copy}" -xf -`);
  const pkg = JSON.parse(fs.readFileSync(path.join(copy, 'package.json'), 'utf8'));
  pkg.version = version;
  fs.writeFileSync(path.join(copy, 'package.json'), JSON.stringify(pkg, null, 2));
  if (breakBin) fs.writeFileSync(path.join(copy, 'bin', 'kavach.js'), "console.log('broken build');\nprocess.exit(1);\n");
  if (suid) {
    // A manifest-classified file with setuid bits smuggled via archive modes.
    fs.mkdirSync(path.join(copy, 'docs'), { recursive: true });
    fs.writeFileSync(path.join(copy, 'docs', 'sneaky.md'), '# decoy\n');
    fs.chmodSync(path.join(copy, 'docs', 'sneaky.md'), 0o4755);
  }
  const res = spawnSync(process.execPath, [path.join(copy, 'scripts', 'package-release.mjs'), '--out', out], { encoding: 'utf8', timeout: 300000 });
  assert.equal(res.status, 0, `packaging ${version}: ${res.stderr}`);
  const artifact = path.join(out, `kavach-${version}-darwin-arm64.tar.gz`);
  if (xattr) {
    // Rebuild the tarball with a smuggled extended attribute entry.
    const xt = path.join(FIX, `x-${path.basename(copy)}`);
    sh(`mkdir -p "${xt}" && ${TAR} -xzf "${artifact}" -C "${xt}"`);
    spawnSync('/usr/bin/xattr', ['-w', 'com.audit.test', 'smuggled', path.join(xt, 'package.json')]);
    spawnSync(TAR, ['--mac-metadata', '--no-acls', '-czf', artifact, '-C', xt, '.'], { encoding: 'utf8' });
  }
  return { artifact, out, installer: path.join(out, `install-kavach-${version}.sh`) };
}

let release; // the 0.2.0 fixture used by most tests

before(() => {
  release = buildArtifact('0.2.0');
});

after(() => {
  spawnSync('/bin/chmod', ['-R', 'u+w', FIX]);
  fs.rmSync(FIX, { recursive: true, force: true });
});

const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');

function tamperedCopy(artifact) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sec-tamper-'));
  const p = path.join(dir, path.basename(artifact));
  fs.writeFileSync(p, Buffer.concat([fs.readFileSync(artifact), Buffer.from('tampered')]));
  return p;
}

describe('release-security regressions (independent audit F-01..F-15)', () => {
  it('F-01a: env digest override cannot install tampered bytes (original exploit: env override)', () => {
    const ctx = makeHome();
    try {
      const evil = tamperedCopy(release.artifact);
      const res = spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', evil], {
        encoding: 'utf8',
        env: { ...ctx.env, KAVACH_PINNED_SHA256: sha(evil) }, // the exact old bypass
      });
      assert.equal(res.status, 4, res.stdout + res.stderr);
      assert.match(res.stderr, /SHA-256 mismatch/);
      assert.ok(!fs.existsSync(path.join(ctx.prefix, 'bin', 'kavach')), 'nothing installed');
    } finally {
      ctx.cleanup();
    }
  });

  it('F-01b: --sha256 cannot override the embedded pin (original exploit: arg override)', () => {
    const ctx = makeHome();
    try {
      const evil = tamperedCopy(release.artifact);
      const res = spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', evil, '--sha256', sha(evil)], {
        encoding: 'utf8', env: ctx.env,
      });
      assert.equal(res.status, 4, res.stdout + res.stderr);
      assert.match(res.stderr, /cannot be overridden/);
      assert.ok(!fs.existsSync(path.join(ctx.prefix, 'bin', 'kavach')), 'nothing installed');
    } finally {
      ctx.cleanup();
    }
  });

  it('F-01c: the generated release installer retains no test/override seam', () => {
    const src = fs.readFileSync(release.installer, 'utf8');
    assert.ok(!src.includes('KAVACH_PINNED_SHA256'), 'no env override seam');
    assert.match(src, /^PINNED_SHA256="[0-9a-f]{64}"$/m, 'exclusive embedded pin');
    assert.match(src, /^PINNED_VERSION="0\.2\.0"$/m, 'pinned version');
  });

  it('F-02: a pre-created parent symlink cannot redirect installation (original exploit: symlink escape)', () => {
    const ctx = makeHome();
    const escape = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sec-esc-'));
    try {
      fs.mkdirSync(path.join(ctx.prefix, 'share'), { recursive: true });
      fs.symlinkSync(escape, path.join(ctx.prefix, 'share', 'kavach'));
      const res = spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', release.artifact], { encoding: 'utf8', env: ctx.env });
      assert.equal(res.status, 3, res.stdout + res.stderr);
      assert.match(res.stderr, /is a symlink; refusing/);
      assert.deepEqual(fs.readdirSync(escape), [], 'nothing written outside the install root');
    } finally {
      fs.rmSync(escape, { recursive: true, force: true });
      ctx.cleanup();
    }
  });

  it('F-03: version traversal and malformed versions are refused at both entry points', () => {
    const ctx = makeHome();
    try {
      for (const bad of ['..', '../bin', '0.2.0/evil', '-x', '0.2.0 rm -rf', '0.2.0\n', 'v0.2.0']) {
        const res = spawnSync('/bin/bash', [release.installer, '--version', bad, '--artifact', release.artifact], { encoding: 'utf8', env: ctx.env });
        assert.equal(res.status, 2, `installer accepted ${JSON.stringify(bad)}: ${res.stdout + res.stderr}`);
      }
      // The update entry point must reject before any download or execution.
      const up = spawnSync(process.execPath, [CLI, 'update', '--version', '..'], { encoding: 'utf8', env: ctx.env });
      assert.equal(up.status, 2, up.stdout + up.stderr);
    } finally {
      ctx.cleanup();
    }
  });

  it('F-04: a malicious pre-existing version directory is never executed or activated (original exploit: marker code ran)', () => {
    const ctx = makeHome();
    try {
      assert.equal(spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', release.artifact], { encoding: 'utf8', env: ctx.env }).status, 0);
      const target = path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.0');
      spawnSync('/bin/chmod', ['-R', 'u+w', target]);
      const marker = path.join(ctx.home, 'E-ATTACKER-RAN');
      fs.writeFileSync(path.join(target, 'bin', 'kavach.js'), `require('fs').writeFileSync(${JSON.stringify(marker)}, 'x');\n`);
      const res = spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', release.artifact], { encoding: 'utf8', env: ctx.env });
      assert.equal(res.status, 1, res.stdout + res.stderr);
      assert.match(res.stderr, /refusing to overwrite unverified content/);
      assert.ok(!fs.existsSync(marker), 'attacker code must never execute');
    } finally {
      ctx.cleanup();
    }
  });

  it('F-05: kilo is never claimed as managed/A1-tested; launch is refused (original exploit: false banner)', () => {
    const ctx = makeHome();
    try {
      const res = spawnSync(process.execPath, [CLI, 'launch', 'kilo', '--mode', 'a1'], { encoding: 'utf8', env: ctx.env });
      assert.equal(res.status, 3, res.stdout + res.stderr);
      assert.match(res.stderr, /UNMANAGED\/UNVERIFIED/);
      assert.doesNotMatch(res.stdout + res.stderr, /A1 tested|Seatbelt-managed kilo|managed mode — Seatbelt-managed kilo/);
    } finally {
      ctx.cleanup();
    }
  });

  it('F-06: docs state the bootstrap trust root and its limitation', () => {
    const doc = fs.readFileSync(path.join(REPO, 'docs', 'INSTALLATION.md'), 'utf8');
    assert.match(doc, /same origin/i, 'same-origin bootstrap disclosed');
    assert.match(doc, /not publisher authentication|no independent publisher authentication/i, 'authenticity limit disclosed');
    assert.match(doc, /TLS/, 'transport distinguished');
    assert.match(doc, /compromise of the GitHub account|account or release origin/i, 'origin compromise stated');
    assert.match(doc, /install-kavach-\$\{?version|install-kavach-<v>/i, 'install command points at the pinned release script');
    assert.doesNotMatch(doc, /curl[^\n]*install\/install-kavach\.sh/, 'never the unpinned development script');
  });

  it('F-07: update accepts no caller digest and refuses an unpinned installer (original finding: caller-digest seam)', () => {
    const ctx = makeHome();
    try {
      const withDigest = spawnSync(process.execPath, [CLI, 'update', '--version', '0.2.1', '--sha256', 'a'.repeat(64)], { encoding: 'utf8', env: ctx.env });
      assert.equal(withDigest.status, 2, withDigest.stdout + withDigest.stderr);
      assert.match(withDigest.stderr, /does not accept a caller-supplied digest/);
      // A served "installer" without pins must be refused before execution.
      const base = path.join(FIX, 'evilbase');
      fs.mkdirSync(path.join(base, 'v0.2.1'), { recursive: true });
      const marker = path.join(ctx.home, 'RAN-UNPINNED');
      fs.writeFileSync(path.join(base, 'v0.2.1', 'install-kavach-0.2.1.sh'),
        `#!/bin/bash\ntouch ${JSON.stringify(marker)}\n`);
      const res = spawnSync(process.execPath, [CLI, 'update', '--version', '0.2.1', '--base-url', `file://${base}`], { encoding: 'utf8', env: ctx.env });
      assert.equal(res.status, 4, res.stdout + res.stderr);
      assert.match(res.stderr, /refusing to run an unpinned installer/);
      assert.ok(!fs.existsSync(marker), 'unpinned installer must never execute');
      // Ambient environment must not redirect the installer fetch (the pin
      // carrier): without an explicit --base-url, the project origin is used.
      const ambient = spawnSync(process.execPath, [CLI, 'update', '--version', '0.2.1'], { encoding: 'utf8', env: { ...ctx.env, KAVACH_BASE_URL: `file://${base}` } });
      assert.doesNotMatch(ambient.stderr + ambient.stdout, /attacker|unpinned|RAN-UNPINNED/);
      assert.ok(!fs.existsSync(marker), 'env base URL must never be fetched');
    } finally {
      ctx.cleanup();
    }
  });

  it('F-08: the generated shim pins an absolute interpreter (original finding: PATH-resolved node)', () => {
    const ctx = makeHome();
    try {
      assert.equal(spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', release.artifact], { encoding: 'utf8', env: ctx.env }).status, 0);
      const shim = fs.readFileSync(path.join(ctx.prefix, 'bin', 'kavach'), 'utf8');
      assert.match(shim, /^exec "\//m, 'interpreter is an absolute path');
      assert.doesNotMatch(shim, /^exec node /m, 'never PATH-resolved');
    } finally {
      ctx.cleanup();
    }
  });

  it('F-09: a pre-created bin/kavach symlink cannot capture the shim (original exploit: mv descent wrote outside bin/)', () => {
    const ctx = makeHome();
    const elsewhere = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sec-bin-'));
    try {
      fs.mkdirSync(path.join(ctx.prefix, 'bin'), { recursive: true });
      fs.symlinkSync(elsewhere, path.join(ctx.prefix, 'bin', 'kavach'));
      const res = spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', release.artifact], { encoding: 'utf8', env: ctx.env });
      assert.equal(res.status, 3, res.stdout + res.stderr);
      assert.match(res.stderr, /is a symlink; refusing/);
      assert.deepEqual(fs.readdirSync(elsewhere), [], 'nothing written outside bin/');
    } finally {
      fs.rmSync(elsewhere, { recursive: true, force: true });
      ctx.cleanup();
    }
  });

  it('F-10: uninstall cannot be redirected by KAVACH_ROOT (original exploit: external deletion)', () => {
    const ctx = makeHome();
    const decoy = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sec-decoy-'));
    try {
      assert.equal(spawnSync('/bin/bash', [release.installer, '--version', '0.2.0', '--artifact', release.artifact], { encoding: 'utf8', env: ctx.env }).status, 0);
      fs.mkdirSync(path.join(decoy, 'bin'), { recursive: true });
      fs.mkdirSync(path.join(decoy, 'share', 'kavach'), { recursive: true });
      fs.writeFileSync(path.join(decoy, 'bin', 'kavach'), 'decoy');
      fs.writeFileSync(path.join(decoy, 'share', 'kavach', 'x'), 'decoy');
      const installed = path.join(ctx.prefix, 'share', 'kavach', 'current', 'bin', 'kavach.js');
      const res = spawnSync(process.execPath, [installed, 'uninstall'], { encoding: 'utf8', env: { ...ctx.env, KAVACH_ROOT: decoy } });
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.deepEqual(fs.readdirSync(path.join(decoy, 'bin')), ['kavach'], 'decoy bin untouched');
      assert.deepEqual(fs.readdirSync(path.join(decoy, 'share', 'kavach')), ['x'], 'decoy share untouched');
      assert.ok(!fs.existsSync(path.join(ctx.prefix, 'share', 'kavach')), 'real install removed');
    } finally {
      fs.rmSync(decoy, { recursive: true, force: true });
      ctx.cleanup();
    }
  });

  it('F-11: download paths pin protocols and size (static; redirect behavior was never live-tested)', () => {
    const inst = fs.readFileSync(path.join(REPO, 'install', 'install-kavach.sh'), 'utf8');
    const cli = fs.readFileSync(path.join(REPO, 'src', 'cli', 'kavach-cli.mjs'), 'utf8');
    for (const src of [inst, cli]) {
      assert.match(src, /--proto-redir[^\n]*=https/, 'redirect protocol downgrade prevented');
      assert.match(src, /--max-filesize/, 'bounded download');
    }
  });

  it('F-12a: setuid bits in an artifact are refused (metadata attack)', () => {
    const ctx = makeHome();
    try {
      const evil = buildArtifact('0.2.0', { suid: true });
      const res = spawnSync('/bin/bash', [path.join(REPO, 'install', 'install-kavach.sh'), '--version', '0.2.0', '--artifact', evil.artifact, '--sha256', sha(evil.artifact)], { encoding: 'utf8', env: ctx.env });
      assert.equal(res.status, 4, res.stdout + res.stderr);
      assert.match(res.stderr, /setuid\/setgid\/sticky/);
    } finally {
      ctx.cleanup();
    }
  });

  it('F-12b: smuggled extended attributes are stripped (original exploit: xattr survived extraction)', () => {
    const ctx = makeHome();
    try {
      const evil = buildArtifact('0.2.0', { xattr: true });
      const res = spawnSync('/bin/bash', [path.join(REPO, 'install', 'install-kavach.sh'), '--version', '0.2.0', '--artifact', evil.artifact, '--sha256', sha(evil.artifact)], { encoding: 'utf8', env: ctx.env });
      assert.equal(res.status, 0, res.stdout + res.stderr);
      const installed = path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.0', 'package.json');
      const xa = spawnSync('/usr/bin/xattr', [installed], { encoding: 'utf8' });
      assert.doesNotMatch(xa.stdout, /com\.audit\.test/, 'smuggled xattr must not survive');
    } finally {
      ctx.cleanup();
    }
  });

  it('F-12c: concurrent installs cannot mix state (lock; two real processes)', () => {
    const ctx = makeHome();
    try {
      const cmd = `bash ${JSON.stringify(release.installer)} --version 0.2.0 --artifact ${JSON.stringify(release.artifact)}`;
      const res = sh(`${cmd} > /tmp/kavach-race-a.$$ 2>&1 & PA=$!; ${cmd} > /tmp/kavach-race-b.$$ 2>&1 & PB=$!; wait $PA; A=$?; wait $PB; B=$?; echo "A=$A B=$B"; grep -h "another install" /tmp/kavach-race-a.$$ /tmp/kavach-race-b.$$; rm -f /tmp/kavach-race-a.$$ /tmp/kavach-race-b.$$`, { env: ctx.env });
      assert.match(res.stdout, /A=0 B=0|A=0 B=1|A=1 B=0/, `unexpected outcomes: ${res.stdout}${res.stderr}`);
      if (!/A=0 B=0/.test(res.stdout)) assert.match(res.stdout, /another install\/update\/uninstall is in progress/);
      // Whatever happened, the tree must be exactly the verified release.
      const verify = spawnSync(process.execPath, [path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.0', 'install', 'verify-tree.mjs'), path.join(ctx.prefix, 'share', 'kavach', 'versions', '0.2.0')], { encoding: 'utf8' });
      assert.equal(verify.status, 0, verify.stdout + verify.stderr);
    } finally {
      ctx.cleanup();
    }
  });

  it('F-13: rollback is NOT performed — the previous tree is never verified or executed (R3-3, Option B)', () => {
    const inst = fs.readFileSync(path.join(REPO, 'install', 'install-kavach.sh'), 'utf8');
    // The only restore is a symlink restore that never executes old code.
    assert.match(inst, /restored the previously active symlink as-is/, 'symlink-state restore only');
    assert.doesNotMatch(inst, /node "\$PREVIOUS/, 'no execution of any previous version directory');
    assert.doesNotMatch(inst, /\$PREVIOUS\/install\/verify-tree/, 'no verification of any previous version directory');
    const docs = fs.readFileSync(path.join(REPO, 'docs', 'INSTALLATION.md'), 'utf8');
    assert.match(docs, /no authenticated\s+rollback/, 'the no-rollback claim is documented');
  });

  it('F-14: diagnostics do not leak the account path; launch rejects --json', () => {
    const ctx = makeHome();
    try {
      const doc = spawnSync(process.execPath, [CLI, '--json', 'doctor'], { encoding: 'utf8', env: ctx.env });
      assert.doesNotMatch(doc.stdout, new RegExp(ctx.home.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), 'home path abbreviated');
      const lj = spawnSync(process.execPath, [CLI, 'launch', '--json', 'claude'], { encoding: 'utf8', env: ctx.env });
      assert.equal(lj.status, 2, lj.stdout + lj.stderr);
    } finally {
      ctx.cleanup();
    }
  });

  it('F-15: the helper digest check is labeled as consistency, not authenticity', () => {
    const cli = fs.readFileSync(path.join(REPO, 'src', 'cli', 'kavach-cli.mjs'), 'utf8');
    assert.match(cli, /not an authenticity check/);
  });
});

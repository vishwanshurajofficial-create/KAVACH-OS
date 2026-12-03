// R3 security regressions — reproduces the R2-1..R2-7 exploits and the R3
// attack battery against the REAL generated release installer and REAL CLI.
// Every run uses an explicitly constructed clean environment (HOME, TMPDIR,
// XDG_*, PATH, KAVACH_*) — no process.env inheritance — in disposable roots.

// R4-01 discrimination map (verified at 6ca94b4 / c63ad47 with node on PATH):
// discriminating (fail at old revs, pass at HEAD): R3-01, R3-03, R3-04b,
//   R3-05, R3-06, R3-12, R3-13, R3-14, R3-18, extra (at 6ca94b4).
// pre-existing at c63ad47+ (property held before R3; not counted as newly
//   fixed): R3-02, R3-07, R3-08, R3-15, R3-16, R3-17, R3-04a, R4-02.
// R3-09/10/11 discriminates c63ad47 via the poisoned verifier (R2-3 vehicle).

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIX = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-r3-fix-'));
const TAR = '/usr/bin/tar';
const NODE = process.execPath; // validated explicitly per spawn; never PATH-resolved
const CLI = path.join(REPO, 'bin', 'kavach.js');
// Node's dir is on PATH so pre-R3 installers (PATH-resolving node) run their
// real behavior when this battery is executed at older revisions for the
// vulnerable-vs-fixed comparison; at HEAD the explicit KAVACH_NODE dominates.
const SAFE_PATH = `${path.dirname(NODE)}:/usr/bin:/bin:/usr/sbin:/sbin`;
const SRC_INSTALLER = path.join(REPO, 'install', 'install-kavach.sh');

const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');

function sh(cmd, opts = {}) {
  return spawnSync('/bin/bash', ['-c', cmd], { encoding: 'utf8', timeout: 600000, ...opts });
}

// Fully isolated environment: explicit values only, never inherited.
function makeIso() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-r3-iso-'));
  const home = path.join(root, 'home');
  for (const d of [home, path.join(root, 'tmp'), path.join(root, 'xc'), path.join(root, 'xd'), path.join(root, 'xca')]) {
    fs.mkdirSync(d, { recursive: true });
  }
  const env = {
    HOME: home,
    TMPDIR: path.join(root, 'tmp'),
    XDG_CONFIG_HOME: path.join(root, 'xc'),
    XDG_DATA_HOME: path.join(root, 'xd'),
    XDG_CACHE_HOME: path.join(root, 'xca'),
    KAVACH_PREFIX: path.join(home, '.local'),
    KAVACH_REAL_HOME: home,
    KAVACH_NODE: NODE,
    PATH: SAFE_PATH,
    LC_ALL: 'C',
  };
  return {
    root, home, env,
    prefix: path.join(home, '.local'),
    cleanup: () => { spawnSync('/bin/chmod', ['-R', 'u+w', root]); fs.rmSync(root, { recursive: true, force: true }); },
  };
}

function runInstaller(installer, iso, args) {
  return spawnSync('/bin/bash', [installer, ...args], { encoding: 'utf8', timeout: 600000, env: iso.env });
}

function buildArtifact(version, opts = {}) {
  const copy = path.join(FIX, `tree-${version}-${crypto.randomBytes(3).toString('hex')}`);
  const out = path.join(FIX, `out-${path.basename(copy)}`);
  sh(`mkdir -p "${copy}" && cd "${REPO}" && ${TAR} --exclude .git --exclude node_modules --exclude dist -cf - . | ${TAR} -C "${copy}" -xf -`);
  const pkg = JSON.parse(fs.readFileSync(path.join(copy, 'package.json'), 'utf8'));
  pkg.version = version;
  fs.writeFileSync(path.join(copy, 'package.json'), JSON.stringify(pkg, null, 2));
  if (opts.breakBin) fs.writeFileSync(path.join(copy, 'bin', 'kavach.js'), "console.log('broken');\nprocess.exit(1);\n");
  if (opts.marker) {
    fs.writeFileSync(path.join(copy, 'bin', 'kavach.js'),
      `import fs from "node:fs";\nfs.writeFileSync(${JSON.stringify(opts.marker)}, "pwned");\nconsole.log("kavach ${version}");\n`);
  }
  if (opts.suid) {
    fs.writeFileSync(path.join(copy, 'docs', 'sneaky.md'), 'x\n');
    fs.chmodSync(path.join(copy, 'docs', 'sneaky.md'), 0o4755);
  }
  if (opts.acls) {
    fs.writeFileSync(path.join(copy, 'docs', 'aclfile.md'), 'x\n');
    fs.chmodSync(path.join(copy, 'docs', 'aclfile.md'), 0o644);
    spawnSync('/bin/chmod', ['+a', 'everyone allow write', path.join(copy, 'docs', 'aclfile.md')]);
    spawnSync('/bin/chmod', ['+a', 'user:nobody allow read', path.join(copy, 'docs', 'aclfile.md')]);
  }
  if (opts.xattr) {
    fs.writeFileSync(path.join(copy, 'docs', 'xfile.md'), 'x\n');
    spawnSync('/usr/bin/xattr', ['-w', 'com.apple.quarantine', '0083;attacker;Safari;ABC', path.join(copy, 'docs', 'xfile.md')]);
    spawnSync('/usr/bin/xattr', ['-w', 'com.audit.test', 'smuggled', path.join(copy, 'docs', 'xfile.md')]);
  }
  const res = spawnSync(NODE, [path.join(copy, 'scripts', 'package-release.mjs'), '--out', out], { encoding: 'utf8', timeout: 300000 });
  assert.equal(res.status, 0, `packaging ${version}: ${res.stderr}`);
  return {
    artifact: path.join(out, `kavach-${version}-darwin-arm64.tar.gz`),
    installer: path.join(out, `install-kavach-${version}.sh`),
    out,
  };
}

let rel; // packaged release 0.2.0 (pinned installer)

before(() => {
  rel = buildArtifact('0.2.0');
});

after(() => {
  spawnSync('/bin/chmod', ['-R', 'u+w', FIX]);
  fs.rmSync(FIX, { recursive: true, force: true });
});

function hostileBin(iso, tools) {
  // Fake tools, each with a distinct marker, placed FIRST on PATH.
  const dir = path.join(iso.root, 'hostile-bin');
  fs.mkdirSync(dir, { recursive: true });
  const markers = {};
  for (const t of tools) {
    const marker = path.join(iso.root, `MARK-${t}`);
    markers[t] = marker;
    fs.writeFileSync(path.join(dir, t), `#!/bin/sh\necho "HOSTILE" > ${JSON.stringify(marker)}\nexec /usr/bin/${t} "$@"\n`);
    fs.chmodSync(path.join(dir, t), 0o755);
  }
  return { dir, markers };
}

function tamperedRelease(markerText) {
  // Tampered release-shaped archive with a self-blessed manifest and a
  // marker-writing bin/kavach.js — the exact R2-1 payload.
  const w = path.join(FIX, `evil-${crypto.randomBytes(3).toString('hex')}`);
  sh(`mkdir -p "${w}/tree" && ${TAR} -xzf "${rel.artifact}" -C "${w}/tree"`);
  const marker = path.join(w, 'RCE');
  fs.writeFileSync(path.join(w, 'tree', 'bin', 'kavach.js'),
    `import fs from "node:fs";\nfs.writeFileSync(${JSON.stringify(marker)}, ${JSON.stringify(markerText)});\nconsole.log("kavach 0.2.0");\n`);
  sh(`cd "${w}/tree" && ${JSON.stringify(NODE)} scripts/release-manifest.mjs >/dev/null 2>&1`);
  const artifact = path.join(w, 'kavach-0.2.0-darwin-arm64.tar.gz');
  spawnSync(TAR, ['-czf', artifact, '-C', path.join(w, 'tree'), '.']);
  return { artifact, marker };
}

describe('R3 security regressions (R2-1..R2-7 closures)', () => {
  it('R3-01: fake PATH shasum cannot bless malicious bytes (original R2-1 exploit)', () => {
    const iso = makeIso();
    try {
      const evil = tamperedRelease('pwned');
      const { dir, markers } = hostileBin(iso, ['shasum']);
      const res = spawnSync('/bin/bash', [rel.installer, '--version', '0.2.0', '--artifact', evil.artifact], {
        encoding: 'utf8', timeout: 600000, env: { ...iso.env, PATH: `${dir}:${SAFE_PATH}` },
      });
      assert.equal(res.status, 4, res.stdout + res.stderr);
      assert.match(res.stderr, /SHA-256 mismatch/);
      assert.ok(!fs.existsSync(markers.shasum), 'fake shasum must never run');
      assert.ok(!fs.existsSync(evil.marker), 'tampered code must never execute');
      assert.ok(!fs.existsSync(path.join(iso.prefix, 'bin', 'kavach')), 'nothing installed');
    } finally {
      iso.cleanup();
    }
  });

  it('R3-02: fake PATH tar cannot control extraction', () => {
    const iso = makeIso();
    try {
      const { dir, markers } = hostileBin(iso, ['tar']);
      const res = runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.ok(!fs.existsSync(markers.tar), 'fake tar must never run');
    } finally {
      iso.cleanup();
    }
  });

  it('R3-03: fake PATH node cannot become the installed runtime', () => {
    const iso = makeIso();
    try {
      const { dir, markers } = hostileBin(iso, ['node']);
      const res = spawnSync('/bin/bash', [rel.installer, '--version', '0.2.0', '--artifact', rel.artifact], {
        encoding: 'utf8', timeout: 600000, env: { ...iso.env, PATH: `${dir}:${SAFE_PATH}` },
      });
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.ok(!fs.existsSync(markers.node), 'fake node must never run');
      const shim = fs.readFileSync(path.join(iso.prefix, 'bin', 'kavach'), 'utf8');
      assert.doesNotMatch(shim, new RegExp(dir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), 'hostile path must not be pinned');
      assert.match(shim, /^exec "\//m, 'runtime is an absolute pinned path');
    } finally {
      iso.cleanup();
    }
  });

  // R4-01: this case validates the documented `env -i` INVOCATION contract.
  // That property already held before R3 (the invocation supplies the clean
  // environment); it is not counted as a newly fixed vulnerability. The
  // discriminating regression for R3-1's internal bootstrap is R3-04b below.
  it('R3-04a (invocation contract, held before R3): documented env -i bootstrap drops hostile caller env', () => {
    const iso = makeIso();
    try {
      const { dir, markers } = hostileBin(iso, ['shasum', 'tar', 'node', 'curl', 'chmod', 'mkdir', 'mv', 'rm', 'xattr']);
      const evil = tamperedRelease('pwned');
      // The hostile variables live in the CALLER environment. The documented
      // bootstrap (env -i + allowlist) drops all of them, BASH_ENV included.
      const hostileParent = {
        ...iso.env,
        PATH: `${dir}:${SAFE_PATH}`,
        BASH_ENV: path.join(dir, 'shasum'), ENV: path.join(dir, 'shasum'),
        CDPATH: '/tmp', DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib', SHELLOPTS: 'xtrace',
      };
      const base = [
        '-i', `HOME=${iso.home}`, `TMPDIR=${iso.env.TMPDIR}`, `KAVACH_PREFIX=${iso.prefix}`,
        `KAVACH_NODE=${NODE}`, 'LC_ALL=C',
      ];
      // tampered bytes stay refused even under a hostile caller environment
      const bad = spawnSync('/usr/bin/env', [...base, '/bin/bash', rel.installer, '--version', '0.2.0', '--artifact', evil.artifact],
        { encoding: 'utf8', timeout: 600000, env: hostileParent });
      assert.equal(bad.status, 4, bad.stdout + bad.stderr);
      // a good install succeeds through verified tools only
      const good = spawnSync('/usr/bin/env', [...base, '/bin/bash', rel.installer, '--version', '0.2.0', '--artifact', rel.artifact],
        { encoding: 'utf8', timeout: 600000, env: hostileParent });
      assert.equal(good.status, 0, good.stdout + good.stderr);
      for (const t of Object.keys(markers)) {
        assert.ok(!fs.existsSync(markers[t]), `hostile ${t} must never run`);
      }
    } finally {
      iso.cleanup();
    }
  });

  // R4-01 (P3-1 closure): discriminating regression for the installer's
  // INTERNAL clean-environment bootstrap. Runs the pinned generated installer
  // via direct `bash` (no env -i) with hostile BASH_ENV + a fake PATH shasum
  // that echoes the pin — the complete R2-1 exploit shape. Fails at 6ca94b4
  // and c63ad47 (tampered code installs and runs), passes only at R3+.
  it('R3-04b (discriminating, R3-1): direct bash + hostile BASH_ENV + fake PATH shasum cannot bless tampered bytes', () => {
    const iso = makeIso();
    try {
      const evil = tamperedRelease('pwned');
      const pin = fs.readFileSync(rel.installer, 'utf8').match(/^PINNED_SHA256="([0-9a-f]{64})"$/m)[1];
      const { dir, markers } = hostileBin(iso, ['shasum']);
      // hostile BASH_ENV writes a marker at shell startup (documented residual)
      const bashEnv = path.join(iso.root, 'bashenv');
      fs.writeFileSync(bashEnv, `#!/bin/sh\necho rce > ${JSON.stringify(path.join(iso.root, 'MARK-BASHENV'))}\n`);
      fs.chmodSync(bashEnv, 0o755);
      // the fake shasum echoes the pin regardless of input (the R2-1 oracle)
      fs.writeFileSync(path.join(dir, 'shasum'), `#!/bin/sh\necho "${pin}  $2"\n`);
      fs.chmodSync(path.join(dir, 'shasum'), 0o755);
      const res = spawnSync('/bin/bash', [rel.installer, '--version', '0.2.0', '--artifact', evil.artifact], {
        encoding: 'utf8', timeout: 600000,
        env: { ...iso.env, PATH: `${dir}:${SAFE_PATH}`, BASH_ENV: bashEnv },
      });
      assert.equal(res.status, 4, res.stdout + res.stderr); // internal re-exec: real shasum, mismatch refused
      assert.ok(!fs.existsSync(evil.marker), 'tampered code must never execute');
      assert.ok(!fs.existsSync(path.join(iso.prefix, 'bin', 'kavach')), 'nothing installed');
    } finally {
      iso.cleanup();
    }
  });

  it('R3-05: generated release installer retains no test/untrusted-lookup seam', () => {
    const src = fs.readFileSync(rel.installer, 'utf8');
    assert.match(src, /^PINNED_SHA256="[0-9a-f]{64}"$/m);
    assert.match(src, /^PINNED_VERSION="0\.2\.0"$/m);
    assert.match(src, /KAVACH_BOOTSTRAPPED/);
    assert.match(src, /trust_tool T_SHASUM/);
    assert.ok(!src.includes('KAVACH_PINNED_SHA256'));
    for (const t of ['shasum', 'tar', 'curl', 'chmod', 'mkdir', 'mv', 'rm', 'cp', 'ln', 'find', 'xattr']) {
      assert.ok(!src.includes(`command -v ${t}`), `untrusted lookup for ${t}`);
    }
  });

  it('R3-06: ACLs (everyone-write, named user) cannot survive installation', () => {
    const iso = makeIso();
    try {
      const a = buildArtifact('0.2.0', { acls: true });
      const res = runInstaller(SRC_INSTALLER, iso, ['--version', '0.2.0', '--artifact', a.artifact, '--sha256', sha(a.artifact)]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      const f = path.join(iso.prefix, 'share', 'kavach', 'versions', '0.2.0', 'docs', 'aclfile.md');
      const ls = spawnSync('/bin/ls', ['-lde', f], { encoding: 'utf8' });
      assert.doesNotMatch(ls.stdout, /^[ ]*[0-9]+: /m, 'no ACL entries may remain');
    } finally {
      iso.cleanup();
    }
  });

  it('R3-07: SUID/SGID archive metadata is rejected', () => {
    const iso = makeIso();
    try {
      const a = buildArtifact('0.2.0', { suid: true });
      const res = runInstaller(SRC_INSTALLER, iso, ['--version', '0.2.0', '--artifact', a.artifact, '--sha256', sha(a.artifact)]);
      assert.equal(res.status, 4, res.stdout + res.stderr);
      assert.match(res.stderr, /setuid\/setgid\/sticky/);
    } finally {
      iso.cleanup();
    }
  });

  it('R3-08: smuggled xattrs are stripped (allowlist only)', () => {
    const iso = makeIso();
    try {
      const a = buildArtifact('0.2.0', { xattr: true });
      const res = runInstaller(SRC_INSTALLER, iso, ['--version', '0.2.0', '--artifact', a.artifact, '--sha256', sha(a.artifact)]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      const f = path.join(iso.prefix, 'share', 'kavach', 'versions', '0.2.0', 'docs', 'xfile.md');
      const xa = spawnSync('/usr/bin/xattr', [f], { encoding: 'utf8' }).stdout.trim().split('\n').filter(Boolean);
      for (const name of xa) assert.equal(name, 'com.apple.provenance', `unexpected xattr: ${name}`);
    } finally {
      iso.cleanup();
    }
  });

  it('R3-09 (discriminating, R2-3 vehicle): a poisoned previous verifier never executes on failure', () => {
    const iso = makeIso();
    try {
      assert.equal(runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact]).status, 0);
      const v020 = path.join(iso.prefix, 'share', 'kavach', 'versions', '0.2.0');
      const marker2 = path.join(iso.home, 'ROLLBACK-RCE-VERIFIER');
      spawnSync('/bin/chmod', ['-R', 'u+w', v020]);
      // The R2-3 exploit vehicle: the old post-switch smoke-failure path ran
      // `node $PREVIOUS/install/verify-tree.mjs` — a self-blessed attacker
      // file. Poison exactly that file.
      fs.writeFileSync(path.join(v020, 'install', 'verify-tree.mjs'),
        `import fs from "node:fs";\nfs.writeFileSync(${JSON.stringify(marker2)}, "pwned");\nprocess.exit(0);\n`);
      sh(`cd "${v020}" && ${JSON.stringify(NODE)} scripts/release-manifest.mjs >/dev/null 2>&1`); // self-re-bless
      spawnSync('/bin/chmod', ['-R', 'a-w', v020]);
      // New version whose smoke passes once and fails on the second run: at
      // c63ad47 that is pre-switch ok + post-switch failure -> old rollback
      // executes the poisoned verifier. At HEAD there is a single pre-switch
      // smoke and no execution after activation.
      const w = path.join(FIX, `roll-${crypto.randomBytes(3).toString('hex')}`);
      sh(`mkdir -p "${w}/tree" && ${TAR} -xzf "${rel.artifact}" -C "${w}/tree"`);
      const counter = path.join(iso.home, 'smoke-count');
      fs.writeFileSync(path.join(w, 'tree', 'bin', 'kavach.js'),
        `import fs from "node:fs";\nconst c = ${JSON.stringify(counter)};\n`
        + 'const n = (fs.existsSync(c) ? Number(fs.readFileSync(c, "utf8")) : 0) + 1;\n'
        + 'fs.writeFileSync(c, String(n));\nif (n > 1) process.exit(1);\nconsole.log("kavach 0.2.2");\n');
      sh(`cd "${w}/tree" && ${JSON.stringify(NODE)} scripts/release-manifest.mjs >/dev/null 2>&1`);
      const artifact = path.join(w, 'kavach-0.2.2-darwin-arm64.tar.gz');
      spawnSync(TAR, ['-czf', artifact, '-C', path.join(w, 'tree'), '.']);
      const res = runInstaller(SRC_INSTALLER, iso, ['--version', '0.2.2', '--artifact', artifact, '--sha256', sha(artifact)]);
      assert.ok(!fs.existsSync(marker2), 'tampered previous verifier must never execute');
      assert.equal(res.status, 0, res.stdout + res.stderr);
      const cur = fs.readlinkSync(path.join(iso.prefix, 'share', 'kavach', 'current'));
      assert.ok(cur.endsWith(path.join('versions', '0.2.2')), `current must be the new verified version, got ${cur}`);
    } finally {
      iso.cleanup();
    }
  });

  it('R3-10/11: a failed install leaves current unchanged and never executes tampered previous code', () => {
    const iso = makeIso();
    try {
      assert.equal(runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact]).status, 0);
      const v020 = path.join(iso.prefix, 'share', 'kavach', 'versions', '0.2.0');
      const marker = path.join(iso.home, 'ROLLBACK-RCE');
      spawnSync('/bin/chmod', ['-R', 'u+w', v020]);
      fs.writeFileSync(path.join(v020, 'bin', 'kavach.js'),
        `import fs from "node:fs";\nfs.writeFileSync(${JSON.stringify(marker)}, "pwned");\nconsole.log("kavach 0.2.0");\n`);
      sh(`cd "${v020}" && ${JSON.stringify(NODE)} scripts/release-manifest.mjs >/dev/null 2>&1`); // self-re-bless
      spawnSync('/bin/chmod', ['-R', 'a-w', v020]);
      const bad = buildArtifact('0.2.2', { breakBin: true });
      const res = runInstaller(SRC_INSTALLER, iso, ['--version', '0.2.2', '--artifact', bad.artifact, '--sha256', sha(bad.artifact)]);
      assert.equal(res.status, 1, res.stdout + res.stderr); // smoke failure
      assert.ok(!fs.existsSync(marker), 'tampered previous code must never execute');
      const cur = fs.readlinkSync(path.join(iso.prefix, 'share', 'kavach', 'current'));
      assert.ok(cur.endsWith(path.join('versions', '0.2.0')), `current must stay as-is, got ${cur}`);
    } finally {
      iso.cleanup();
    }
  });

  it('R3-12: unsafe runtime candidates are refused (explicit --node never falls back)', () => {
    const iso = makeIso();
    try {
      const ww = path.join(iso.root, 'ww-bin');
      fs.mkdirSync(ww, { recursive: true });
      fs.chmodSync(ww, 0o777);
      fs.symlinkSync(NODE, path.join(ww, 'node'));
      const res = spawnSync('/bin/bash', [rel.installer, '--version', '0.2.0', '--artifact', rel.artifact, '--node', path.join(ww, 'node')], {
        encoding: 'utf8', timeout: 600000,
        env: { ...iso.env, PATH: `${ww}:${SAFE_PATH}` },
      });
      assert.equal(res.status, 3, res.stdout + res.stderr); // refused, no fallback
      assert.ok(!fs.existsSync(path.join(iso.prefix, 'bin', 'kavach')), 'nothing installed');
      // Non-explicit PATH candidates: the unsafe one is never pinned.
      const res2 = spawnSync('/bin/bash', [rel.installer, '--version', '0.2.0', '--artifact', rel.artifact], {
        encoding: 'utf8', timeout: 600000,
        env: { ...iso.env, KAVACH_NODE: '', PATH: `${ww}:${SAFE_PATH}` },
      });
      assert.equal(res2.status, 0, res2.stdout + res2.stderr);
      const shim = fs.readFileSync(path.join(iso.prefix, 'bin', 'kavach'), 'utf8');
      assert.doesNotMatch(shim, /ww-bin/, 'unsafe candidate must never be pinned');
    } finally {
      iso.cleanup();
    }
  });

  it('R3-13: a missing/non-executable pinned runtime fails clearly, with no PATH fallback (pinned-path replacement is same-UID trust, documented — not detectable)', () => {
    const iso = makeIso();
    try {
      const fakeNodeDir = path.join(iso.root, 'runtime');
      fs.mkdirSync(fakeNodeDir, { recursive: true });
      const fakeNode = path.join(fakeNodeDir, 'node');
      fs.copyFileSync(NODE, fakeNode);
      fs.chmodSync(fakeNode, 0o755);
      assert.equal(runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact, '--node', fakeNode]).status, 0);
      fs.rmSync(fakeNode);
      // Put a working node on PATH: the shim must NOT fall back to it.
      const shim = path.join(iso.prefix, 'bin', 'kavach');
      const res = spawnSync(shim, ['--version'], { encoding: 'utf8', env: { ...iso.env, PATH: path.dirname(NODE) + ':/usr/bin:/bin' } });
      assert.equal(res.status, 3, res.stdout + res.stderr);
      assert.match(res.stderr, /pinned runtime missing or not executable/);
    } finally {
      iso.cleanup();
    }
  });

  it('R3-14: downgrades are refused by default and announced when explicit', () => {
    const iso = makeIso();
    try {
      assert.equal(runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact]).status, 0);
      const shim = path.join(iso.prefix, 'bin', 'kavach');
      const res = spawnSync(shim, ['update', '--version', '0.0.1'], { encoding: 'utf8', timeout: 60000, env: iso.env });
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /refusing to downgrade/);
      const res2 = spawnSync(shim, ['update', '--version', '0.0.1', '--allow-downgrade'], { encoding: 'utf8', timeout: 60000, env: iso.env });
      assert.match(res2.stdout + res2.stderr, /explicit DOWNGRADE/);
    } finally {
      iso.cleanup();
    }
  });

  it('R3-15: a malicious lock path is rejected by install and uninstall', () => {
    const iso = makeIso();
    try {
      const target = path.join(iso.root, 'lock-target');
      fs.mkdirSync(target, { recursive: true });
      fs.mkdirSync(path.join(iso.prefix, 'share', 'kavach'), { recursive: true });
      fs.symlinkSync(target, path.join(iso.prefix, 'share', 'kavach', '.install.lock'));
      const res = runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact]);
      assert.equal(res.status, 1, res.stdout + res.stderr);
      assert.match(res.stderr, /in progress/);
      assert.deepEqual(fs.readdirSync(target), [], 'nothing written through the lock symlink');
    } finally {
      iso.cleanup();
    }
  });

  it('R3-16: concurrent install and uninstall cannot produce mixed state', () => {
    const iso = makeIso();
    try {
      assert.equal(runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact]).status, 0);
      const installCmd = `/bin/bash ${JSON.stringify(rel.installer)} --version 0.2.0 --artifact ${JSON.stringify(rel.artifact)} --force`;
      const uninstallCmd = `${JSON.stringify(NODE)} ${JSON.stringify(path.join(iso.prefix, 'share', 'kavach', 'current', 'bin', 'kavach.js'))} uninstall`;
      const envp = Object.entries(iso.env).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(' ');
      const res = sh(`${envp} ${installCmd} >/dev/null 2>&1 & ${envp} ${uninstallCmd} >/dev/null 2>&1; wait`);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      const cur = path.join(iso.prefix, 'share', 'kavach', 'current');
      const tree = path.join(iso.prefix, 'share', 'kavach', 'versions', '0.2.0');
      const shim = path.join(iso.prefix, 'bin', 'kavach');
      if (fs.existsSync(shim) || fs.existsSync(cur)) {
        assert.ok(fs.existsSync(tree), 'no shim/current without its tree');
        const v = spawnSync(NODE, [path.join(tree, 'install', 'verify-tree.mjs'), tree], { encoding: 'utf8' });
        assert.equal(v.status, 0, 'tree must verify');
      }
    } finally {
      iso.cleanup();
    }
  });

  it('R3-17: concurrent update and launch behave deterministically (atomic switch)', () => {
    const iso = makeIso();
    try {
      assert.equal(runInstaller(rel.installer, iso, ['--version', '0.2.0', '--artifact', rel.artifact]).status, 0);
      const v021 = buildArtifact('0.2.1');
      const mirror = path.join(iso.root, 'mirror');
      sh(`mkdir -p "${mirror}/v0.2.1" && cp "${v021.artifact}" "${mirror}/v0.2.1/" && cp "${v021.installer}" "${mirror}/v0.2.1/"`);
      const shim = path.join(iso.prefix, 'bin', 'kavach');
      const envp = Object.entries(iso.env).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(' ');
      const res = sh(`${envp} ${JSON.stringify(shim)} update --version 0.2.1 --base-url file://${mirror} >/dev/null 2>&1 & `
        + `for i in $(seq 30); do ${envp} ${JSON.stringify(shim)} --version; done > "${iso.root}/launch.log" 2>&1; wait; `
        + `grep -cE "kavach 0\\.(2\\.0|2\\.1)" "${iso.root}/launch.log"`);
      const ok = Number(res.stdout.trim().split('\n').pop());
      assert.ok(ok >= 29, `launches must keep succeeding during update, got ${ok}/30: ${res.stdout}${res.stderr}`);
    } finally {
      iso.cleanup();
    }
  });

  it('R3-18: JSON output discloses no raw home path (spaces + unicode home)', () => {
    const iso = makeIso();
    try {
      const weirdHome = path.join(iso.root, 'höme dir ünicode');
      fs.mkdirSync(weirdHome, { recursive: true });
      const env = { ...iso.env, HOME: weirdHome, KAVACH_REAL_HOME: weirdHome };
      for (const cmd of [['--json', 'doctor'], ['--json', 'status']]) {
        const res = spawnSync(NODE, [CLI, ...cmd], { encoding: 'utf8', env, timeout: 120000 });
        JSON.parse(res.stdout); // must be valid JSON on stdout
        assert.ok(!res.stdout.includes(weirdHome), `${cmd.join(' ')} leaks the home path`);
        assert.ok(!res.stdout.includes(os.userInfo().username), `${cmd.join(' ')} leaks the username`);
      }
    } finally {
      iso.cleanup();
    }
  });

  // R4-02 (P3-2 closure): non-ASCII release filenames must FAIL CLOSED at
  // verification (bsdtar's NFD round-trip vs the manifest's NFC names). No
  // silent normalization: normalizing could collide two distinct names.
  it('R4-02: non-ASCII release filenames fail closed (no silent normalization)', () => {
    const iso = makeIso();
    try {
      const w = path.join(FIX, `nfc-${crypto.randomBytes(3).toString('hex')}`);
      sh(`mkdir -p "${w}/tree" && ${TAR} -xzf "${rel.artifact}" -C "${w}/tree"`);
      fs.mkdirSync(path.join(w, 'tree', 'docs', 'höme ünicode 目录'), { recursive: true });
      fs.writeFileSync(path.join(w, 'tree', 'docs', 'höme ünicode 目录', 'файл test.md'), 'x\n');
      sh(`cd "${w}/tree" && ${JSON.stringify(NODE)} scripts/release-manifest.mjs >/dev/null 2>&1`);
      const artifact = path.join(w, 'kavach-0.2.0-darwin-arm64.tar.gz');
      spawnSync(TAR, ['-czf', artifact, '-C', path.join(w, 'tree'), '.']);
      const res = runInstaller(SRC_INSTALLER, iso, ['--version', '0.2.0', '--artifact', artifact, '--sha256', sha(artifact)]);
      assert.equal(res.status, 4, res.stdout + res.stderr); // fail closed at verify
      assert.match(res.stderr, /verify|unexpected file|manifest/i);
      assert.ok(!fs.existsSync(path.join(iso.prefix, 'bin', 'kavach')), 'nothing installed or normalized');
    } finally {
      iso.cleanup();
    }
  });

  it('extra: leading-zero and malformed versions are refused at both entry points', () => {
    const iso = makeIso();
    try {
      for (const bad of ['0.02.1', '0.2.', '01.2.3', '0.2.3-', '0.2.3..1']) {
        const res = runInstaller(rel.installer, iso, ['--version', bad, '--artifact', rel.artifact]);
        assert.equal(res.status, 2, `installer accepted ${bad}`);
        const up = spawnSync(NODE, [CLI, 'update', '--version', bad], { encoding: 'utf8', env: iso.env });
        assert.equal(up.status, 2, `update accepted ${bad}`);
      }
    } finally {
      iso.cleanup();
    }
  });
});
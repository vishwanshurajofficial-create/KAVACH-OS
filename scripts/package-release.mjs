// Builds the version-pinned release artifacts from the current tree:
//
//   kavach-<version>-darwin-arm64.tar.gz   the release tree (manifest-verified)
//   SHA256SUMS                             digest for the artifact
//   install-kavach-<version>.sh            installer with PINNED_SHA256 filled
//
//   node scripts/package-release.mjs --out <dir>
//
// The tarball contains exactly the release-manifest.json file set plus the
// manifest itself; install/verify-tree.mjs re-verifies it after extraction.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const ROOT = path.resolve(import.meta.dirname, '..');
const outIdx = process.argv.indexOf('--out');
const OUT = path.resolve(outIdx > -1 ? process.argv[outIdx + 1] : path.join(ROOT, 'dist'));
const PKG = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const VERSION = PKG.version;
const NAME = `kavach-${VERSION}-darwin-arm64`;
const TARBALL = `${NAME}.tar.gz`;

// The manifest must describe the tree being packaged, so it is regenerated first.
const regen = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'release-manifest.mjs')], { stdio: 'inherit' });
if (regen.status !== 0) process.exit(regen.status ?? 1);

const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'release-manifest.json'), 'utf8'));
const files = manifest.files.map((row) => row.path);
if (!files.includes('install/install-kavach.sh') || !files.includes('install/verify-tree.mjs')) {
  console.error('package-release: the manifest does not cover install/ scripts');
  process.exit(1);
}

fs.mkdirSync(OUT, { recursive: true });
const listFile = path.join(OUT, `.${NAME}.files`);
fs.writeFileSync(listFile, [...files, 'release-manifest.json'].join('\n') + '\n');

const tar = spawnSync('/usr/bin/tar', ['-czf', path.join(OUT, TARBALL), '-C', ROOT, '-T', listFile], { stdio: 'inherit' });
fs.unlinkSync(listFile);
if (tar.status !== 0) process.exit(tar.status ?? 1);

const digest = crypto.createHash('sha256').update(fs.readFileSync(path.join(OUT, TARBALL))).digest('hex');
fs.writeFileSync(path.join(OUT, 'SHA256SUMS'), `${digest}  ${TARBALL}\n`);

// The shipped installer carries the exclusive pin (F-01). The source installer
// refuses without --sha256, so the packaged copy is the trust anchor for the
// documented install flow. No override seam may survive packaging, and the
// trusted-toolchain bootstrap (R3-1) must be present in what ships.
const installerSrc = fs.readFileSync(path.join(ROOT, 'install', 'install-kavach.sh'), 'utf8');
const shaLine = 'PINNED_SHA256=""    # packaging fills: 64-hex digest of this release\'s artifact';
const verLine = 'PINNED_VERSION=""   # packaging fills: the only version this installer may install';
if (!installerSrc.includes(shaLine) || !installerSrc.includes(verLine)) {
  console.error('package-release: installer pin placeholder not found');
  process.exit(1);
}
const pinnedInstaller = installerSrc
  .replace(shaLine, `PINNED_SHA256="${digest}"`)
  .replace(verLine, `PINNED_VERSION="${VERSION}"`);
const requiredMarkers = [
  `PINNED_SHA256="${digest}"`,
  `PINNED_VERSION="${VERSION}"`,
  'KAVACH_BOOTSTRAPPED',
  'trust_tool T_SHASUM',
  'PATH=/usr/bin:/bin:/usr/sbin:/sbin',
];
const forbiddenMarkers = [
  'KAVACH_PINNED_SHA256',
  'which ',
  ...['shasum', 'tar', 'curl', 'chmod', 'mkdir', 'mv', 'rm', 'cp', 'ln', 'find', 'xattr', 'grep', 'cut', 'head', 'stat', 'mktemp', 'cmp', 'readlink', 'dirname']
    .map((t) => `command -v ${t}`),
];
for (const m of requiredMarkers) {
  if (!pinnedInstaller.includes(m)) {
    console.error(`package-release: generated installer lost required marker: ${m}`);
    process.exit(1);
  }
}
for (const m of forbiddenMarkers) {
  if (pinnedInstaller.includes(m)) {
    console.error(`package-release: generated installer retains an override/untrusted-lookup seam: ${m}`);
    process.exit(1);
  }
}
fs.writeFileSync(path.join(OUT, `install-kavach-${VERSION}.sh`), pinnedInstaller);
fs.chmodSync(path.join(OUT, `install-kavach-${VERSION}.sh`), 0o755);

// Sidecar for the documented `shasum -a 256 -c` step. It records the
// documented download path (/tmp/kavach-installer.sh) so the check passes from
// any working directory; a same-named entry would be resolved against the
// caller's cwd and silently fail.
const installerDigest = crypto.createHash('sha256').update(pinnedInstaller).digest('hex');
fs.writeFileSync(
  path.join(OUT, `install-kavach-${VERSION}.sh.sha256`),
  `${installerDigest}  /tmp/kavach-installer.sh\n`,
);

console.log(JSON.stringify({ version: VERSION, tarball: TARBALL, sha256: digest, installerSha256: installerDigest, files: files.length + 2, out: OUT }, null, 2));

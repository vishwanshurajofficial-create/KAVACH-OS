// Verifies an extracted release tree against its own release-manifest.json.
// Runs before activation, from the installer, on the trusted-by-digest tree:
// every manifest row must match the bytes on disk and no extra file may exist.
//
//   node install/verify-tree.mjs <tree-root>

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const root = path.resolve(process.argv[2] || '.');
const manifestPath = path.join(root, 'release-manifest.json');

function die(message) {
  console.error(`verify-tree: ${message}`);
  process.exit(1);
}

if (!fs.existsSync(manifestPath)) die('release-manifest.json is missing');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
if (!manifest || !Array.isArray(manifest.files) || !manifest.totals || manifest.totals.unclassified !== 0) {
  die('release-manifest.json is malformed or has unclassified files');
}

const expected = new Set(['release-manifest.json']);
for (const row of manifest.files) {
  if (!row || typeof row.path !== 'string' || !/^[0-9a-f]{64}$/.test(row.sha256)) die(`invalid row: ${JSON.stringify(row)}`);
  const rel = row.path;
  if (rel.startsWith('/') || rel.split('/').includes('..')) die(`unsafe path in manifest: ${rel}`);
  const file = path.join(root, rel);
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch {
    die(`missing file: ${rel}`);
  }
  if (!stat.isFile()) die(`not a regular file: ${rel}`);
  const digest = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  if (digest !== row.sha256) die(`digest mismatch: ${rel}`);
  if (stat.size !== row.bytes) die(`size mismatch: ${rel}`);
  expected.add(rel);
}

// No extra files beyond the manifest (catches archive surprises).
const walk = (dir) => {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = path.relative(root, path.join(dir, entry.name));
    if (entry.isDirectory()) walk(path.join(dir, entry.name));
    else if (!expected.has(rel)) die(`unexpected file in tree: ${rel}`);
  }
};
walk(root);

console.log(`verify-tree: ok (${manifest.files.length} files verified)`);

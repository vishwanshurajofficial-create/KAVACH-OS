'use strict';

// SR-2.2 Stage 2B: build a verified, read-only runtime stage outside the
// development tree.
//
// The agent may read and execute the client closure, but the Seatbelt profile
// denies every write below the stage root. The stage is a copy, never a
// symlink or a bind of the development tree: replacing a file in the workspace
// cannot change the code a managed runtime executes.
//
// The source of truth is the release manifest. The closure is derived from the
// real static imports of the two client entrypoints, not from a hand list, so a
// new import either appears here or the stage refuses to build.
//
// shortcut: A1 only. The profile binds the agent and its descendants; a
// same-UID process outside that profile can still rename HOME or swap the stage
// root. That is A2, and Stage 2B does not claim it.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const STAGE_VERSION = 1;
export const STAGE_PARENT_NAME = '.kavach-stage';
export const STAGE_SESSION_RE = /^[0-9a-f]{32}$/;
export const CLIENT_ENTRYPOINTS = Object.freeze([
  'src/native/kavach-claude-hook.js',
  'src/native/kavach-mcp-serve.js',
]);

const REPO_ROOT = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));
const O_NOFOLLOW = fs.constants.O_NOFOLLOW || 0;
const O_DIRECTORY = fs.constants.O_DIRECTORY || 0;

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function canonicalHome(home) {
  const raw = home || os.homedir();
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error('cannot resolve the canonical home directory');
  }
  const real = fs.realpathSync(raw);
  const stat = fs.lstatSync(real);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new Error(`home is not a real directory: ${real}`);
  }
  return real;
}

export function defaultStageRoot({ home } = {}) {
  return path.join(canonicalHome(home), STAGE_PARENT_NAME);
}

function ownUid() {
  return typeof process.getuid === 'function' ? process.getuid() : null;
}

function assertOwned(stat, what) {
  const uid = ownUid();
  if (uid !== null && stat.uid !== uid) {
    throw new Error(`${what} is owned by uid ${stat.uid}, not ${uid}`);
  }
}

function validateStageRoot(root, { home } = {}) {
  const canonical = path.resolve(root);
  const expected = defaultStageRoot({ home });
  if (canonical !== expected) {
    throw new Error(`stage root is not the canonical ${expected}: ${canonical}`);
  }
  let stat;
  try {
    stat = fs.lstatSync(canonical);
  } catch (err) {
    if (err.code === 'ENOENT') throw new Error(`stage root is missing: ${canonical}`);
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`stage root is not a real directory: ${canonical}`);
  }
  assertOwned(stat, 'stage root');
  if ((stat.mode & 0o022) !== 0) {
    throw new Error(`stage root is group/world writable (mode ${(stat.mode & 0o777).toString(8)}): ${canonical}`);
  }
  if (fs.realpathSync(canonical) !== canonical) {
    throw new Error(`stage root resolves through a symlink: ${canonical}`);
  }
  return canonical;
}

export function ensureStageRoot({ home } = {}) {
  const root = defaultStageRoot({ home });
  try {
    fs.mkdirSync(root, { mode: 0o700 });
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
  return validateStageRoot(root, { home });
}

function isInside(parent, child) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function assertRelative(rel) {
  if (typeof rel !== 'string' || rel.length === 0 || path.isAbsolute(rel)) {
    throw new Error(`invalid stage path: ${rel}`);
  }
  const parts = rel.split('/');
  if (parts.some((part) => part === '' || part === '.' || part === '..')) {
    throw new Error(`unsafe stage path: ${rel}`);
  }
  return rel;
}

function lstatNoFollow(target, what) {
  try {
    return fs.lstatSync(target);
  } catch (err) {
    if (err.code === 'ENOENT') throw new Error(`${what} is missing: ${target}`);
    throw err;
  }
}

function assertNoSymlinkComponents(root, rel) {
  assertRelative(rel);
  const parts = rel.split('/');
  let current = root;
  for (const part of parts.slice(0, -1)) {
    current = path.join(current, part);
    const stat = lstatNoFollow(current, 'stage source directory');
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`stage source path is not a real directory: ${current}`);
    }
  }
  const final = path.join(current, parts[parts.length - 1]);
  if (!isInside(root, final)) throw new Error(`stage source escapes the repository: ${rel}`);
  return final;
}

function readSourceFile(root, rel, expectedHash, expectedBytes) {
  const file = assertNoSymlinkComponents(root, rel);
  const linkStat = lstatNoFollow(file, 'stage source file');
  if (linkStat.isSymbolicLink() || !linkStat.isFile()) {
    throw new Error(`stage source is not a regular file: ${file}`);
  }
  if (linkStat.nlink !== 1) {
    throw new Error(`stage source is hard-linked: ${file}`);
  }
  const fd = fs.openSync(file, fs.constants.O_RDONLY | O_NOFOLLOW);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.dev !== linkStat.dev || stat.ino !== linkStat.ino) {
      throw new Error(`stage source changed while opening: ${file}`);
    }
    if (stat.size !== expectedBytes) {
      throw new Error(`stage source size does not match the manifest: ${file}`);
    }
    const buffer = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < buffer.length) {
      const read = fs.readSync(fd, buffer, offset, buffer.length - offset, offset);
      if (read === 0) break;
      offset += read;
    }
    if (offset !== buffer.length) throw new Error(`could not read the complete stage source: ${file}`);
    const digest = sha256(buffer);
    if (digest !== expectedHash) {
      throw new Error(`stage source does not match the release manifest: ${file}`);
    }
    return buffer;
  } finally {
    fs.closeSync(fd);
  }
}

function readManifest({ repoRoot = REPO_ROOT, manifestPath } = {}) {
  const file = manifestPath || path.join(repoRoot, 'release-manifest.json');
  const raw = fs.readFileSync(file, 'utf8');
  const record = JSON.parse(raw);
  if (!record || typeof record !== 'object' || !Array.isArray(record.files)) {
    throw new Error(`release manifest has no files array: ${file}`);
  }
  if (!record.totals || record.totals.unclassified !== 0) {
    throw new Error(`release manifest has unclassified files: ${file}`);
  }
  const rows = new Map();
  for (const row of record.files) {
    if (!row || typeof row.path !== 'string' || typeof row.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(row.sha256)) {
      throw new Error(`release manifest has an invalid row: ${JSON.stringify(row)}`);
    }
    if (typeof row.bytes !== 'number' || !Number.isInteger(row.bytes) || row.bytes < 0) {
      throw new Error(`release manifest has invalid bytes for ${row.path}`);
    }
    assertRelative(row.path);
    if (rows.has(row.path)) throw new Error(`release manifest has a duplicate path: ${row.path}`);
    rows.set(row.path, row);
  }
  return rows;
}

function importSpecifiers(text) {
  const specs = [];
  const staticImport = /(?:^|[\r\n])\s*(?:import|export)\s+(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/gm;
  const dynamicImport = /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const match of text.matchAll(staticImport)) specs.push(match[1]);
  for (const match of text.matchAll(dynamicImport)) specs.push(match[1]);
  return specs;
}

export function resolveClientClosure({ repoRoot = REPO_ROOT, entrypoints = CLIENT_ENTRYPOINTS } = {}) {
  const root = fs.realpathSync(repoRoot);
  const seen = new Set();
  const external = new Set();
  const queue = [...entrypoints];
  while (queue.length > 0) {
    const rel = assertRelative(queue.shift());
    if (seen.has(rel)) continue;
    seen.add(rel);
    const file = assertNoSymlinkComponents(root, rel);
    const stat = lstatNoFollow(file, 'client entrypoint');
    if (stat.isSymbolicLink() || !stat.isFile()) throw new Error(`client entrypoint is not a regular file: ${file}`);
    const text = fs.readFileSync(file, 'utf8');
    for (const spec of importSpecifiers(text)) {
      if (spec.startsWith('node:')) continue;
      if (!spec.startsWith('.')) { external.add(spec); continue; }
      const target = path.resolve(path.dirname(file), spec);
      if (!isInside(root, target)) throw new Error(`client import escapes the repository: ${spec} in ${rel}`);
      queue.push(path.relative(root, target).split(path.sep).join('/'));
    }
  }
  return {
    files: [...seen].sort(),
    external: [...external].sort(),
  };
}

function ensureRelativeDir(root, relDir, dirs) {
  if (relDir === '.' || relDir === '') return;
  let current = root;
  for (const part of relDir.split('/')) {
    current = path.join(current, part);
    let stat = null;
    try {
      stat = fs.lstatSync(current);
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
    if (!stat) {
      fs.mkdirSync(current, { mode: 0o700 });
      stat = fs.lstatSync(current);
    }
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`stage directory is not a real directory: ${current}`);
    }
    dirs.add(current);
  }
}

function writeDestination(dir, rel, buffer, mode) {
  const dest = path.join(dir, ...rel.split('/'));
  if (!isInside(dir, dest)) throw new Error(`stage destination escapes the session: ${rel}`);
  const fd = fs.openSync(dest, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW, 0o400);
  try {
    let offset = 0;
    while (offset < buffer.length) {
      offset += fs.writeSync(fd, buffer, offset, buffer.length - offset, offset);
    }
    fs.fchmodSync(fd, mode);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return dest;
}

function readDestination(file, expectedHash, expectedBytes, { requireSealed = true } = {}) {
  const stat = lstatNoFollow(file, 'staged file');
  if (stat.isSymbolicLink() || !stat.isFile()) throw new Error(`staged path is not a regular file: ${file}`);
  if (stat.nlink !== 1) throw new Error(`staged file is hard-linked: ${file}`);
  if (requireSealed && (stat.mode & 0o222) !== 0) throw new Error(`staged file is writable: ${file}`);
  if (stat.size !== expectedBytes) throw new Error(`staged file size does not match the manifest: ${file}`);
  const fd = fs.openSync(file, fs.constants.O_RDONLY | O_NOFOLLOW);
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      throw new Error(`staged file changed while opening: ${file}`);
    }
    const buffer = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < buffer.length) {
      const read = fs.readSync(fd, buffer, offset, buffer.length - offset, offset);
      if (read === 0) break;
      offset += read;
    }
    if (offset !== buffer.length) throw new Error(`could not read the staged file: ${file}`);
    if (sha256(buffer) !== expectedHash) throw new Error(`staged file does not match the release manifest: ${file}`);
    return buffer;
  } finally {
    fs.closeSync(fd);
  }
}

function walkStage(dir) {
  const files = [];
  const dirs = [dir];
  const visit = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const child = path.join(current, entry.name);
      const stat = fs.lstatSync(child);
      if (stat.isSymbolicLink()) throw new Error(`staged tree contains a symlink: ${child}`);
      if (stat.isDirectory()) {
        dirs.push(child);
        visit(child);
      } else if (stat.isFile()) {
        files.push(path.relative(dir, child).split(path.sep).join('/'));
      } else {
        throw new Error(`staged tree contains a non-regular entry: ${child}`);
      }
    }
  };
  visit(dir);
  return { files: files.sort(), dirs };
}

function normaliseExpectedFiles(files) {
  if (files === undefined) return {};
  if (!files || typeof files !== 'object' || Array.isArray(files)) {
    throw new Error('staged generated files must be a name-to-sha256 object');
  }
  const out = {};
  for (const [name, digest] of Object.entries(files)) {
    if (path.basename(name) !== name || name === '' || name === '.' || name === '..') {
      throw new Error(`invalid staged generated file name: ${name}`);
    }
    if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) {
      throw new Error(`invalid staged generated file digest: ${name}`);
    }
    out[name] = digest;
  }
  return out;
}

export function writeStageGeneratedFile(dir, name, content) {
  if (path.basename(name) !== name || name === '' || name === '.' || name === '..') {
    throw new Error(`invalid staged generated file name: ${name}`);
  }
  const buffer = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  const dest = path.join(dir, name);
  if (!isInside(dir, dest)) throw new Error(`staged generated file escapes the session: ${name}`);
  const fd = fs.openSync(dest, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW, 0o400);
  try {
    let offset = 0;
    while (offset < buffer.length) offset += fs.writeSync(fd, buffer, offset, buffer.length - offset, offset);
    fs.fchmodSync(fd, 0o400);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return sha256(buffer);
}

export function sealStageSession(dir, expectedFiles = {}) {
  const expected = normaliseExpectedFiles(expectedFiles);
  const closure = resolveClientClosure();
  const manifest = readManifest();
  const closureSet = new Set(closure.files);
  for (const name of Object.keys(expected)) {
    if (closureSet.has(name)) throw new Error(`generated file collides with the client closure: ${name}`);
  }
  const tree = walkStage(dir);
  const wanted = new Set([...closure.files, ...Object.keys(expected)]);
  for (const rel of tree.files) if (!wanted.has(rel)) throw new Error(`staged tree has an extra file: ${rel}`);
  for (const rel of wanted) if (!tree.files.includes(rel)) throw new Error(`staged tree is missing a file: ${rel}`);
  for (const rel of closure.files) {
    const row = manifest.get(rel);
    if (!row) throw new Error(`release manifest has no entry for staged closure: ${rel}`);
    const mode = row.mode === '755' ? 0o555 : 0o444;
    fs.chmodSync(path.join(dir, ...rel.split('/')), mode);
  }
  for (const name of Object.keys(expected)) fs.chmodSync(path.join(dir, name), 0o400);
  for (const current of tree.dirs.sort((a, b) => b.length - a.length)) {
    if (current === dir) continue;
    fs.chmodSync(current, 0o555);
  }
  fs.chmodSync(dir, 0o500);
  return verifyStageSession({ root: path.dirname(dir), dir, expectedFiles: expected });
}

export function verifyStageSession({ root, dir, expectedFiles = {}, home } = {}) {
  const session = path.resolve(dir);
  const parent = path.resolve(root || path.dirname(session));
  validateStageRoot(parent, { home });
  if (path.dirname(session) !== parent) throw new Error(`stage session is not a direct child of the stage root: ${session}`);
  const id = path.basename(session);
  if (!STAGE_SESSION_RE.test(id)) throw new Error(`invalid stage session id: ${id}`);
  let stat;
  try {
    stat = fs.lstatSync(session);
  } catch (err) {
    if (err.code === 'ENOENT') throw new Error(`stage session is missing: ${session}`);
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error(`stage session is not a real directory: ${session}`);
  if ((stat.mode & 0o022) !== 0) throw new Error(`stage session is writable: ${session}`);
  if (fs.realpathSync(session) !== session) throw new Error(`stage session resolves through a symlink: ${session}`);
  const expected = normaliseExpectedFiles(expectedFiles);
  const closure = resolveClientClosure();
  if (closure.external.length > 0) {
    throw new Error(`client closure has external imports that cannot be staged: ${closure.external.join(', ')}`);
  }
  const manifest = readManifest();
  const wanted = new Set([...closure.files, ...Object.keys(expected)]);
  const tree = walkStage(session);
  for (const rel of tree.files) if (!wanted.has(rel)) throw new Error(`staged tree has an extra file: ${rel}`);
  for (const rel of wanted) if (!tree.files.includes(rel)) throw new Error(`staged tree is missing a file: ${rel}`);
  for (const rel of closure.files) {
    const row = manifest.get(rel);
    if (!row) throw new Error(`release manifest has no entry for staged closure: ${rel}`);
    readDestination(path.join(session, ...rel.split('/')), row.sha256, row.bytes);
  }
  for (const [name, digest] of Object.entries(expected)) {
    const file = path.join(session, name);
    const stat = lstatNoFollow(file, 'staged generated file');
    readDestination(file, digest, stat.size);
  }
  return { root: parent, dir: session, closure: closure.files, expectedFiles: expected, files: tree.files };
}

export function createStageSession({ home, repoRoot = REPO_ROOT, manifestPath, entrypoints = CLIENT_ENTRYPOINTS } = {}) {
  const root = ensureStageRoot({ home });
  const manifest = readManifest({ repoRoot, manifestPath });
  const closure = resolveClientClosure({ repoRoot, entrypoints });
  if (closure.external.length > 0) {
    throw new Error(`client closure has external imports that cannot be staged: ${closure.external.join(', ')}`);
  }
  const id = crypto.randomBytes(16).toString('hex');
  const dir = path.join(root, id);
  fs.mkdirSync(dir, { mode: 0o700 });
  const dirs = new Set([dir]);
  try {
    for (const rel of closure.files) {
      const row = manifest.get(rel);
      if (!row) throw new Error(`release manifest has no entry for staged closure: ${rel}`);
      ensureRelativeDir(dir, path.posix.dirname(rel), dirs);
      const buffer = readSourceFile(repoRoot, rel, row.sha256, row.bytes);
      const mode = row.mode === '755' ? 0o555 : 0o444;
      const dest = writeDestination(dir, rel, buffer, mode);
      readDestination(dest, row.sha256, row.bytes);
    }
    for (const current of [...dirs].sort((a, b) => b.length - a.length)) {
      if (current === dir) continue;
      fs.chmodSync(current, 0o555);
    }
    return { root, dir, id, closure: closure.files, entrypoints: [...entrypoints] };
  } catch (err) {
    const cleanup = cleanupStageSession(dir, { home });
    if (!cleanup.removed) {
      err.message += ` (stage cleanup failed: ${cleanup.error})`;
    }
    throw err;
  }
}

const ACTIVE_DIR = '.active';

function activeMarkerPath(root, id) {
  return path.join(root, ACTIVE_DIR, id);
}

function ensureActiveDir(root) {
  const dir = path.join(root, ACTIVE_DIR);
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
  const stat = fs.lstatSync(dir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`active stage directory is not a real directory: ${dir}`);
  }
  assertOwned(stat, 'active stage directory');
  if ((stat.mode & 0o022) !== 0) {
    throw new Error(`active stage directory is group/world writable (mode ${(stat.mode & 0o777).toString(8)}): ${dir}`);
  }
  return dir;
}

// A stage is marked active only after it is sealed and immediately before the
// agent is launched. The marker lives outside the session tree, so verification
// still sees only the manifest closure and the two generated config files. A
// stale-stage sweep treats a readable marker with a live pid as a hard stop: it
// never deletes a stage merely because it is old.
export function markStageActive(dir, { home } = {}) {
  const session = path.resolve(dir);
  const root = path.dirname(session);
  validateStageRoot(root, { home });
  if (!STAGE_SESSION_RE.test(path.basename(session))) {
    throw new Error(`invalid stage session id: ${path.basename(session)}`);
  }
  const stat = lstatNoFollow(session, 'stage session');
  if (stat.isSymbolicLink() || !stat.isDirectory() || fs.realpathSync(session) !== session) {
    throw new Error(`stage session is not a real directory: ${session}`);
  }
  ensureActiveDir(root);
  const marker = activeMarkerPath(root, path.basename(session));
  const fd = fs.openSync(marker, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW, 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify({ pid: process.pid, at: new Date().toISOString() })}\n`);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return marker;
}

function activeMarker(root, id) {
  const marker = activeMarkerPath(root, id);
  let fd;
  try {
    fd = fs.openSync(marker, fs.constants.O_RDONLY | O_NOFOLLOW);
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    if (err.code === 'ELOOP') return { malformed: true };
    throw err;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 4096) return { malformed: true };
    const record = JSON.parse(fs.readFileSync(fd, 'utf8'));
    if (!record || !Number.isInteger(record.pid) || record.pid <= 0) return { malformed: true };
    return { pid: record.pid };
  } catch (_) {
    return { malformed: true };
  } finally {
    fs.closeSync(fd);
  }
}

function pidIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}

function stageIsActive(root, id) {
  const marker = activeMarker(root, id);
  if (!marker) return false;
  // An unreadable marker is treated as active. Refusing to delete is the safe
  // direction; a corrupt marker must never turn into deletion of a live stage.
  if (marker.malformed) return true;
  return pidIsAlive(marker.pid);
}

function removeActiveMarker(root, id) {
  try {
    fs.unlinkSync(activeMarkerPath(root, id));
  } catch (_) {
    // Removing the session is what matters; a leftover marker is harmless
    // because its dead pid cannot protect a future stage.
  }
}

function removeTreeNoFollow(target, root) {
  const stat = fs.lstatSync(target);
  if (stat.isSymbolicLink()) {
    fs.unlinkSync(target);
    return;
  }
  if (stat.isDirectory()) {
    // Sealed directories are 0555 so the runtime cannot replace their entries.
    // Cleanup is the one operation that must first make the directory writable
    // again; it is still the same tree, never a path resolved through a link.
    fs.chmodSync(target, 0o700);
    for (const name of fs.readdirSync(target)) removeTreeNoFollow(path.join(target, name), root);
    fs.rmdirSync(target);
    return;
  }
  if (!isInside(root, target)) throw new Error(`refusing to delete outside the stage session: ${target}`);
  fs.unlinkSync(target);
}

function recordCleanupFailure(root, session, error) {
  try {
    const log = path.join(root, 'cleanup-failures.jsonl');
    const stat = fs.lstatSync(log);
    if (stat.isSymbolicLink() || !stat.isFile()) return false;
  } catch (err) {
    if (err.code !== 'ENOENT') return false;
  }
  try {
    const fd = fs.openSync(path.join(root, 'cleanup-failures.jsonl'), fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | O_NOFOLLOW, 0o600);
    try {
      fs.writeSync(fd, `${JSON.stringify({ at: new Date().toISOString(), session, error: String(error && error.message ? error.message : error) })}\n`);
    } finally {
      fs.closeSync(fd);
    }
    return true;
  } catch (_) {
    return false;
  }
}

export function cleanupStageSession(dir, { home } = {}) {
  const session = path.resolve(dir);
  const root = path.dirname(session);
  try {
    validateStageRoot(root, { home });
    if (!STAGE_SESSION_RE.test(path.basename(session))) throw new Error(`invalid stage session id: ${path.basename(session)}`);
    const stat = fs.lstatSync(session);
    if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error(`stage session is not a real directory: ${session}`);
    if (fs.realpathSync(session) !== session) throw new Error(`stage session resolves through a symlink: ${session}`);
    fs.chmodSync(session, 0o700);
    removeTreeNoFollow(session, session);
    removeActiveMarker(root, path.basename(session));
    return { removed: true, dir: session };
  } catch (err) {
    const recorded = recordCleanupFailure(root, session, err);
    return { removed: false, dir: session, error: err.message, recorded };
  }
}

export function cleanupStaleStageSessions({ home, activeDirs = [], olderThanMs = 24 * 60 * 60 * 1000, now = Date.now() } = {}) {
  const root = defaultStageRoot({ home });
  let stat;
  try {
    stat = fs.lstatSync(root);
  } catch (err) {
    if (err.code === 'ENOENT') return { removed: [], failed: [] };
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error(`stage root is not a real directory: ${root}`);
  validateStageRoot(root, { home });
  const active = new Set();
  for (const dir of activeDirs) {
    try { active.add(fs.realpathSync(dir)); } catch (_) { active.add(path.resolve(dir)); }
  }
  const removed = [];
  const failed = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
    if (!STAGE_SESSION_RE.test(entry.name)) continue;
    const dir = path.join(root, entry.name);
    if (active.has(dir)) continue;
    if (stageIsActive(root, entry.name)) continue;
    const entryStat = fs.lstatSync(dir);
    if (now - entryStat.mtimeMs < olderThanMs) continue;
    const result = cleanupStageSession(dir, { home });
    if (result.removed) removed.push(dir); else failed.push({ dir, error: result.error });
  }
  return { removed, failed };
}

export function stageLayout(dir) {
  return {
    root: path.dirname(dir),
    dir,
    hookScript: path.join(dir, 'src', 'native', 'kavach-claude-hook.js'),
    serverScript: path.join(dir, 'src', 'native', 'kavach-mcp-serve.js'),
    settingsPath: path.join(dir, 'settings.json'),
    mcpPath: path.join(dir, 'mcp.json'),
  };
}
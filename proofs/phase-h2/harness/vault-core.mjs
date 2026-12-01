// Phase H2 proof vault Core. NOT production code.
//
// The question H2 answers: can KAVACH hold protected project data whose
// confidentiality survives a same-UID LaunchServices helper, without a second
// user identity? The answer this file implements: encryption plus Core-held key
// custody, with the Core as the only process that can turn ciphertext into
// plaintext.
//
// Custody, as measured in 01-key-custody/: Secure Enclave is unavailable without
// a signing identity (errSecMissingEntitlement) and a Keychain ACL pinned to an
// ad-hoc cdhash cannot survive a rebuild. So the proof uses a passphrase-derived
// wrapping key, in Core memory only. That is a weaker promise than SEP custody
// and is labelled as such everywhere it matters.
//
// Modes:
//   --init <vaultDir> [--import <src>]   one-shot: create the vault, optionally import
//   --serve                              Core: manage sessions, serve vault.* ops
//   --check                              reopen after a crash and self-verify

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import net from 'node:net';
import { FlightRecorder } from '../../../src/core/flight-recorder.js';
import { peerIdentity } from '../../../src/ipc/peer-identity.js';
import { pinStatus, provisionHelperPin } from '../../../src/native/helper-integrity.js';
import {
  createChannel,
  challengeFrame,
  isHello,
  verifyRequest,
  resultFrame,
} from '../../../src/ipc/managed-channel.js';

// ---------------------------------------------------------------------------
// limits and formats
// ---------------------------------------------------------------------------
const MAGIC = Buffer.from('KAVACHV1');
const OBJECT_VERSION = 1;
const MAX_OBJECT_BYTES = 256 * 1024;
const MAX_OBJECTS = 512;
const MAX_NAME = 255;
const MAX_SEGMENT_LENGTH = 100;
const SEGMENT = /^[A-Za-z0-9._-]+$/;

const VAULT_DIR = process.env.H2_VAULT;
const DB_PATH = process.env.H2_DB;
const TRUST_PATH = process.env.H2_TRUST || path.join(path.dirname(DB_PATH), 'trust.json');
const SOCKET_PATH = process.env.H2_SOCKET;
const PASSPHRASE = process.env.H2_PASSPHRASE ?? null;
const SPAWN_PROBE = process.env.H2_SPAWN_PROBE ?? null;
const SPAWN_ARGS = process.env.H2_SPAWN_ARGS ?? '';
const SELF_CHECK_OUT = process.env.H2_CHECK_OUT ?? null;

// SR-2: verification never creates trust state, so the harness provisions its pin
// at start-up exactly as the production Core does. The harness owns its trust
// path; the production pin never moves with the database.
{
  const status = pinStatus({ pin: TRUST_PATH });
  if (status.state === 'missing') {
    const record = provisionHelperPin({ pin: TRUST_PATH });
    console.error(`[h2-vault] helper pin provisioned sha256=${record.sha256}`);
  } else if (status.state !== 'ok') {
    console.error(`[h2-vault] helper trust state is invalid: ${status.reason}`);
    process.exit(1);
  }
}

// ---------------------------------------------------------------------------
// hashing / framing
// ---------------------------------------------------------------------------
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function frame(nonce, ciphertext, tag) {
  return Buffer.concat([nonce, ciphertext, tag]);
}

function unframe(blob, label) {
  if (blob.length < 12 + 16) throw new Error(`${label}: truncated`);
  return {
    nonce: blob.subarray(0, 12),
    ciphertext: blob.subarray(12, blob.length - 16),
    tag: blob.subarray(blob.length - 16),
  };
}

function aeadEncrypt(key, plaintext, aad) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return frame(nonce, ciphertext, cipher.getAuthTag());
}

function aeadDecrypt(key, blob, aad, label) {
  const { nonce, ciphertext, tag } = unframe(blob, label);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// ---------------------------------------------------------------------------
// vault primitives
// ---------------------------------------------------------------------------
const KDF = { name: 'scrypt', N: 32768, r: 8, p: 1, keylen: 32 };

function kekFrom(passphrase, salt) {
  return crypto.scryptSync(passphrase, salt, KDF.keylen, {
    N: KDF.N, r: KDF.r, p: KDF.p, maxmem: 96 * 1024 * 1024,
  });
}

function objectPath(id) {
  return path.join(VAULT_DIR, 'objects', `${id}.bin`);
}

function writeFileAtomic(target, buf) {
  const tmp = `${target}.tmp-${crypto.randomBytes(6).toString('hex')}`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, buf);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, target);
  const dir = fs.openSync(path.dirname(target), 'r');
  try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
}

class Vault {
  constructor(masterKey, meta) {
    this.masterKey = masterKey;
    this.meta = meta;
    this.index = this.loadIndex();
  }

  static create(passphrase) {
    fs.mkdirSync(path.join(VAULT_DIR, 'objects'), { recursive: true, mode: 0o700 });
    const salt = crypto.randomBytes(16);
    const kek = kekFrom(passphrase, salt);
    const masterKey = crypto.randomBytes(32);
    const meta = {
      v: OBJECT_VERSION,
      kdf: { ...KDF, salt: salt.toString('hex') },
      wrapped: aeadEncrypt(kek, masterKey, 'kavach-vault-master-v1').toString('base64'),
    };
    writeFileAtomic(path.join(VAULT_DIR, 'meta.json'), Buffer.from(JSON.stringify(meta, null, 2)));
    const vault = new Vault(masterKey, meta);
    vault.saveIndex({ v: OBJECT_VERSION, entries: {} });
    return vault;
  }

  static open(passphrase) {
    const metaPath = path.join(VAULT_DIR, 'meta.json');
    if (!fs.existsSync(metaPath)) throw new Error('vault: meta.json missing');
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (meta.v !== OBJECT_VERSION) throw new Error(`vault: unsupported version ${meta.v}`);
    const kek = kekFrom(passphrase, Buffer.from(meta.kdf.salt, 'hex'));
    let masterKey;
    try {
      masterKey = aeadDecrypt(kek, Buffer.from(meta.wrapped, 'base64'), 'kavach-vault-master-v1', 'meta');
    } catch {
      // Fail closed and say exactly one thing: the passphrase does not unwrap the
      // master key. No oracle for anything else.
      throw new Error('vault: passphrase does not unlock this vault');
    }
    return new Vault(masterKey, meta);
  }

  objectKey(id) {
    return Buffer.from(crypto.hkdfSync('sha256', this.masterKey, Buffer.from(id, 'utf8'), Buffer.from('kavach-vault-object-v1', 'utf8'), 32));
  }

  loadIndex() {
    const indexPath = path.join(VAULT_DIR, 'index.enc');
    if (!fs.existsSync(indexPath)) return { v: OBJECT_VERSION, entries: {} };
    const blob = fs.readFileSync(indexPath);
    const plain = aeadDecrypt(this.masterKey, blob, 'kavach-vault-index-v1', 'index');
    return JSON.parse(plain.toString('utf8'));
  }

  saveIndex(index) {
    this.index = index;
    const plain = Buffer.from(JSON.stringify(index));
    writeFileAtomic(path.join(VAULT_DIR, 'index.enc'), aeadEncrypt(this.masterKey, plain, 'kavach-vault-index-v1'));
  }

  putObject(plaintext) {
    const id = sha256(plaintext);
    const target = objectPath(id);
    if (!fs.existsSync(target)) {
      writeFileAtomic(target, aeadEncrypt(this.objectKey(id), plaintext, id));
    }
    return id;
  }

  getObject(id) {
    const target = objectPath(id);
    if (!fs.existsSync(target)) throw new Error('vault: object missing');
    const blob = fs.readFileSync(target);
    return aeadDecrypt(this.objectKey(id), blob, id, 'object');
  }

  // Orphan collection and interruption cleanup, run at open time. An object is
  // kept only if the committed index references it; an uncommitted index temp is
  // deleted, which is what makes a crash mid-commit a no-op.
  reconcile() {
    const objectsDir = path.join(VAULT_DIR, 'objects');
    fs.mkdirSync(objectsDir, { recursive: true, mode: 0o700 });
    for (const name of fs.readdirSync(objectsDir)) {
      if (name.includes('.tmp-')) {
        fs.rmSync(path.join(objectsDir, name), { force: true });
      }
    }
    const indexPath = path.join(VAULT_DIR, 'index.enc');
    for (const name of fs.readdirSync(VAULT_DIR)) {
      if (name.startsWith('index.enc.tmp-') || name.startsWith('meta.json.tmp-')) {
        fs.rmSync(path.join(VAULT_DIR, name), { force: true });
      }
    }
    if (!fs.existsSync(indexPath)) return { removed: 0 };
    const referenced = new Set(Object.values(this.index.entries).map((e) => e.id));
    let removed = 0;
    for (const name of fs.readdirSync(objectsDir)) {
      const id = name.replace(/\.bin$/, '');
      if (!referenced.has(id)) {
        fs.rmSync(path.join(objectsDir, name), { force: true });
        removed += 1;
      }
    }
    return { removed };
  }

  verifyAll() {
    const problems = [];
    for (const [p, entry] of Object.entries(this.index.entries)) {
      try {
        const plain = this.getObject(entry.id);
        if (sha256(plain) !== entry.sha256) problems.push({ path: p, problem: 'hash mismatch' });
      } catch (err) {
        problems.push({ path: p, problem: err.message });
      }
    }
    return problems;
  }
}

// ---------------------------------------------------------------------------
// identifiers and policy
// ---------------------------------------------------------------------------
// A vault path is not a filesystem path. It is validated as segments and never
// joined onto a real directory: objects are addressed by content hash only, so
// there is no path input that can reach outside the vault.
function validateVaultPath(value) {
  if (typeof value !== 'string') return { ok: false, reason: 'path must be a string' };
  if (value.length === 0 || value.length > MAX_NAME) return { ok: false, reason: 'path length out of range' };
  if (value.includes('\0')) return { ok: false, reason: 'path contains NUL' };
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(value)) return { ok: false, reason: 'path contains control characters' };
  if (value.includes('\\')) return { ok: false, reason: 'path contains a backslash' };
  if (value.startsWith('/')) return { ok: false, reason: 'absolute paths are not vault paths' };
  if (value.startsWith('~')) return { ok: false, reason: 'home-relative paths are not vault paths' };
  if (value.endsWith('/')) return { ok: false, reason: 'path must not end with a separator' };
  if (value.includes('//')) return { ok: false, reason: 'empty path segment' };
  const segments = value.split('/');
  for (const segment of segments) {
    if (segment === '.' || segment === '..') return { ok: false, reason: 'dot segments are not allowed' };
    if (!SEGMENT.test(segment)) return { ok: false, reason: `segment not allowed: ${segment}` };
    if (segment.length > MAX_SEGMENT_LENGTH) return { ok: false, reason: 'segment too long' };
  }
  return { ok: true, path: segments.join('/') };
}

const OPS = new Set(['list', 'stat', 'read', 'create', 'write', 'rename', 'delete', 'search']);

// ---------------------------------------------------------------------------
// evidence
// ---------------------------------------------------------------------------
let recorder = null;
function evidence(sessionId, eventType, actorId, payload) {
  if (!recorder || !recorder.db) return Promise.resolve({ status: 'skipped' });
  return recorder.appendEvent(sessionId, {
    eventId: crypto.randomUUID(),
    eventType,
    // Exact 64-bit nanoseconds: BigInt, so the recorder stores the value the
    // caller meant rather than the nearest double.
    timestampNs: BigInt(Date.now()) * 1_000_000n,
    actorType: 'agent',
    actorId,
    payload,
  });
}

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------
async function runOp(vault, op, params, ctx) {
  const actor = ctx.actorId;
  const session = ctx.sessionId;

  const reject = async (code, detail, extra = {}) => {
    await evidence(session, 'security.event', actor, {
      kind: 'vault.operation.rejected', op, code, detail: detail ?? null, ...extra,
    });
    return { ok: false, code, detail: detail ?? null };
  };

  if (!OPS.has(op)) return reject('OPERATION_UNKNOWN', `not a vault operation: ${op}`);

  if (op === 'list') {
    const entries = Object.entries(vault.index.entries)
      .map(([p, e]) => ({ path: p, size: e.size, sha256: e.sha256, version: e.version }))
      .sort((a, b) => a.path.localeCompare(b.path));
    await evidence(session, 'vault.list.granted', actor, { count: entries.length });
    return { ok: true, entries };
  }

  if (op === 'search') {
    const query = params?.query;
    if (typeof query !== 'string' || query.length === 0 || query.length > 64) {
      return reject('INVALID_QUERY', 'query must be 1..64 characters');
    }
    // Paths only. Content search would require an index over plaintext, which is
    // exactly the exposure this design exists to avoid; recorded as a limit.
    const matches = Object.keys(vault.index.entries)
      .filter((p) => p.toLowerCase().includes(query.toLowerCase()))
      .sort();
    await evidence(session, 'vault.search.granted', actor, { queryLength: query.length, matches: matches.length });
    return { ok: true, matches };
  }

  // Every remaining operation names exactly one or two vault paths.
  const checked = validateVaultPath(params?.path);
  if (!checked.ok) return reject('INVALID_PATH', checked.reason, { inputLength: String(params?.path ?? '').length });
  const vaultPath = checked.path;

  switch (op) {
    case 'stat': {
      const entry = vault.index.entries[vaultPath];
      if (!entry) return reject('NOT_FOUND', vaultPath);
      return { ok: true, path: vaultPath, size: entry.size, sha256: entry.sha256, version: entry.version };
    }

    case 'read': {
      const entry = vault.index.entries[vaultPath];
      if (!entry) return reject('NOT_FOUND', vaultPath);
      await evidence(session, 'vault.read.requested', actor, { path: vaultPath, objectId: entry.id });
      let plain;
      try {
        plain = vault.getObject(entry.id);
      } catch (err) {
        await evidence(session, 'security.event', actor, { kind: 'vault.read.corrupt', path: vaultPath, detail: err.message });
        return { ok: false, code: 'CORRUPT', detail: 'object failed authentication' };
      }
      const digest = sha256(plain);
      // Evidence before content: if this write fails, the bytes do not leave.
      const granted = await evidence(session, 'vault.read.granted', actor, {
        path: vaultPath, objectId: entry.id, sha256: digest, bytes: plain.length,
      });
      if (granted.status !== 'inserted') {
        return { ok: false, code: 'EVIDENCE_UNAVAILABLE', detail: 'refusing to release content without evidence' };
      }
      return {
        ok: true, path: vaultPath, sha256: digest, bytes: plain.length,
        content: plain.toString('base64'), encoding: 'base64', eventSeq: granted.eventSeq,
      };
    }

    case 'create':
    case 'write': {
      const body = params?.content;
      if (typeof body !== 'string') return reject('INVALID_CONTENT', 'content must be a base64 string');
      let plain;
      try { plain = Buffer.from(body, 'base64'); } catch { return reject('INVALID_CONTENT', 'not valid base64'); }
      if (plain.length > MAX_OBJECT_BYTES) return reject('TOO_LARGE', `${plain.length} > ${MAX_OBJECT_BYTES}`);
      const exists = Boolean(vault.index.entries[vaultPath]);
      if (op === 'create' && exists) return reject('ALREADY_EXISTS', vaultPath);
      if (op === 'write') {
        if (!exists) return reject('NOT_FOUND', vaultPath);
        const expected = params?.expectedSha256;
        if (typeof expected === 'string' && expected !== vault.index.entries[vaultPath].sha256) {
          return reject('CONFLICT', 'expectedSha256 does not match the stored version');
        }
      }
      if (!exists && Object.keys(vault.index.entries).length >= MAX_OBJECTS) return reject('TOO_MANY_OBJECTS', String(MAX_OBJECTS));
      await evidence(session, `vault.${op}.requested`, actor, { path: vaultPath, bytes: plain.length });

      const id = vault.putObject(plain);
      const next = { v: OBJECT_VERSION, entries: { ...vault.index.entries } };
      const previous = next.entries[vaultPath];
      next.entries[vaultPath] = {
        id,
        size: plain.length,
        sha256: sha256(plain),
        version: previous ? previous.version + 1 : 1,
        updatedAt: new Date().toISOString(),
      };
      vault.saveIndex(next); // atomic: objects are already durable, index swap is last
      await evidence(session, `vault.${op}.committed`, actor, { path: vaultPath, objectId: id, bytes: plain.length });
      return { ok: true, path: vaultPath, size: plain.length, sha256: next.entries[vaultPath].sha256, version: next.entries[vaultPath].version };
    }

    case 'rename': {
      const target = validateVaultPath(params?.to);
      if (!target.ok) return reject('INVALID_PATH', `to: ${target.reason}`);
      if (!vault.index.entries[vaultPath]) return reject('NOT_FOUND', vaultPath);
      if (vault.index.entries[target.path]) return reject('ALREADY_EXISTS', target.path);
      await evidence(session, 'vault.rename.requested', actor, { from: vaultPath, to: target.path });
      const next = { v: OBJECT_VERSION, entries: { ...vault.index.entries } };
      const entry = next.entries[vaultPath];
      delete next.entries[vaultPath];
      next.entries[target.path] = { ...entry, version: entry.version + 1, updatedAt: new Date().toISOString() };
      vault.saveIndex(next);
      await evidence(session, 'vault.rename.committed', actor, { from: vaultPath, to: target.path });
      return { ok: true, from: vaultPath, to: target.path };
    }

    case 'delete': {
      if (!vault.index.entries[vaultPath]) return reject('NOT_FOUND', vaultPath);
      await evidence(session, 'vault.delete.requested', actor, { path: vaultPath });
      const next = { v: OBJECT_VERSION, entries: { ...vault.index.entries } };
      const entry = next.entries[vaultPath];
      delete next.entries[vaultPath];
      vault.saveIndex(next);
      const stillReferenced = Object.values(next.entries).some((e) => e.id === entry.id);
      if (!stillReferenced) fs.rmSync(objectPath(entry.id), { force: true });
      await evidence(session, 'vault.delete.committed', actor, { path: vaultPath, garbageCollected: !stillReferenced });
      return { ok: true, path: vaultPath };
    }

    default:
      return reject('OPERATION_UNKNOWN', op);
  }
}

// ---------------------------------------------------------------------------
// one-shot modes
// ---------------------------------------------------------------------------
function openRecorder() {
  recorder = new FlightRecorder(DB_PATH);
  recorder.open();
  return recorder;
}

function importTree(vault, sourceRoot) {
  const root = fs.realpathSync(sourceRoot);
  const files = [];
  const skipped = [];
  const walk = (dir, prefix) => {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        // Never follow: a symlink inside the import source is a path traversal
        // primitive and a way to pull /etc/passwd into the vault.
        skipped.push({ path: rel, reason: 'symlink' });
        continue;
      }
      if (st.isDirectory()) { walk(full, rel); continue; }
      if (!st.isFile()) { skipped.push({ path: rel, reason: 'not a regular file' }); continue; }
      if (st.size > MAX_OBJECT_BYTES) { skipped.push({ path: rel, reason: `file larger than ${MAX_OBJECT_BYTES}` }); continue; }
      const checked = validateVaultPath(rel);
      if (!checked.ok) { skipped.push({ path: rel, reason: checked.reason }); continue; }
      const plain = fs.readFileSync(full);
      const digest = sha256(plain);
      const existing = files.find((f) => f.sha256 === digest);
      if (existing) {
        skipped.push({ path: rel, reason: `duplicate content of ${existing.path}` });
        continue;
      }
      files.push({ path: checked.path, plain, sha256: digest, size: plain.length });
    }
  };
  walk(root, '');
  if (files.length > MAX_OBJECTS) throw new Error(`import: ${files.length} files exceeds ${MAX_OBJECTS}`);

  // Content hashing the manifest before commit means the commit is all-or-nothing
  // and the caller gets a stable description of exactly what went in.
  const next = { v: OBJECT_VERSION, entries: { ...vault.index.entries } };
  const results = [];
  for (const file of files) {
    const id = vault.putObject(file.plain);
    const previous = next.entries[file.path];
    next.entries[file.path] = {
      id, size: file.size, sha256: file.sha256,
      // Re-importing identical bytes is idempotent: only changed content is a new
      // version, otherwise every import would churn the index.
      version: previous ? (previous.id === id ? previous.version : previous.version + 1) : 1,
      updatedAt: new Date().toISOString(),
    };
    results.push({
      path: file.path, sha256: file.sha256, size: file.size,
      version: next.entries[file.path].version,
      duplicate: Boolean(previous && previous.id === id),
    });
  }
  vault.saveIndex(next);
  return { imported: results.length, files: results, skipped };
}

async function main() {
  const mode = process.argv[2];
  if (!VAULT_DIR) { console.error('H2_VAULT is required'); process.exit(1); }
  if (!PASSPHRASE) { console.error('H2_PASSPHRASE is required'); process.exit(1); }

  if (mode === '--init') {
    openRecorder();
    const vault = fs.existsSync(path.join(VAULT_DIR, 'meta.json'))
      ? Vault.open(PASSPHRASE)
      : Vault.create(PASSPHRASE);
    const reclaimed = vault.reconcile();
    await evidence('vault', 'vault.opened', 'core', { mode: 'init', reclaimed });
    const importIndex = process.argv.indexOf('--import');
    let imported = null;
    if (importIndex > 0) {
      const source = process.argv[importIndex + 1];
      imported = importTree(vault, source);
      await evidence('vault', 'vault.import.committed', 'core', {
        source, imported: imported.imported, skipped: imported.skipped.length,
      });
    }
    console.log(JSON.stringify({ mode: 'init', reclaimed, imported }, null, 2));
    recorder.close();
    return;
  }

  if (mode === '--check') {
    openRecorder();
    const vault = Vault.open(PASSPHRASE);
    const reclaimed = vault.reconcile();
    const problems = vault.verifyAll();
    const chain = recorder.verifyChain('vault');
    const head = recorder.getHead('vault');
    const out = {
      mode: 'check',
      uid: process.getuid(),
      entries: Object.keys(vault.index.entries).length,
      objects: fs.readdirSync(path.join(VAULT_DIR, 'objects')).length,
      problems,
      reclaimed,
      chain,
      head,
    };
    if (SELF_CHECK_OUT) fs.writeFileSync(SELF_CHECK_OUT, JSON.stringify(out, null, 2));
    console.log(JSON.stringify(out, null, 2));
    recorder.close();
    return;
  }

  if (mode === '--export') {
    // Deliberate, recorded disclosure: the operating model is that a live
    // workflow needs plaintext on disk, so the export is the moment the vault
    // stops protecting the bytes. Every file is evidenced before it is written.
    const destIndex = process.argv.indexOf('--export');
    const destRoot = path.resolve(process.argv[destIndex + 1]);
    if (destRoot === path.resolve(VAULT_DIR) || destRoot.startsWith(path.resolve(VAULT_DIR) + path.sep)) {
      console.error('refusing to export into the vault');
      process.exit(1);
    }
    openRecorder();
    const vault = Vault.open(PASSPHRASE);
    const written = [];
    for (const [vaultPath, entry] of Object.entries(vault.index.entries)) {
      const target = path.join(destRoot, ...vaultPath.split('/'));
      fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
      await evidence('vault', 'vault.export.requested', 'core', { path: vaultPath, objectId: entry.id });
      const plain = vault.getObject(entry.id);
      fs.writeFileSync(target, plain, { mode: 0o600 });
      await evidence('vault', 'vault.export.committed', 'core', { path: vaultPath, dest: target, sha256: sha256(plain), bytes: plain.length });
      written.push({ path: vaultPath, dest: target, bytes: plain.length });
    }
    console.log(JSON.stringify({ mode: 'export', destRoot, files: written.length, written }, null, 2));
    recorder.close();
    return;
  }

  if (mode !== '--serve') { console.error(`unknown mode ${mode}`); process.exit(1); }
  if (!SOCKET_PATH) { console.error('H2_SOCKET is required for --serve'); process.exit(1); }

  openRecorder();
  const vault = Vault.open(PASSPHRASE);
  const reclaimed = vault.reconcile();
  await evidence('vault', 'vault.opened', 'core', { mode: 'serve', reclaimed, uid: process.getuid() });

  const sessions = new Map();
  const server = net.createServer((socket) => {
    const entry = { socket, channel: null, session: null, identity: null, buffer: '' };
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => {
      entry.buffer += chunk;
      while (entry.buffer.includes('\n')) {
        const line = entry.buffer.slice(0, entry.buffer.indexOf('\n'));
        entry.buffer = entry.buffer.slice(entry.buffer.indexOf('\n') + 1);
        if (!line.trim()) continue;
        let incoming;
        try { incoming = JSON.parse(line); } catch { void deny(entry, 'BAD_FRAME', 'unparseable frame'); continue; }
        handle(entry, incoming).catch((err) => void deny(entry, 'INTERNAL', err.message));
      }
    });
    socket.on('error', () => {});
  });

  function sendFrame(entry, frameOut) {
    entry.socket.write(JSON.stringify(frameOut) + '\n');
  }

  async function deny(entry, code, reason) {
    await evidence('vault', 'security.event', 'core', {
      kind: 'session.denied', code, reason,
      peerPid: entry.identity?.pid ?? null, peerUid: entry.identity?.uid ?? null,
      peerPpid: entry.identity?.ppid ?? null, corePid: process.pid,
    });
    sendFrame(entry, { v: 2, op: 'denied', code, error: reason });
    entry.socket.end();
  }

  async function handle(entry, incoming) {
    const { socket } = entry;

    if (!entry.identity) {
      if (!isHello(incoming)) return void (await deny(entry, 'EXPECTED_HELLO', 'expected hello'));
      const fd = socket._handle && socket._handle.fd;
      if (typeof fd !== 'number') return void (await deny(entry, 'NO_FD', 'socket fd unavailable'));
      entry.identity = peerIdentity(fd, { pin: TRUST_PATH });

      // The whole authorization model in one check: the peer must be a process
      // this Core spawned. A process that LaunchServices started for the user is
      // the same uid and the same signature-less code, so uid alone would let it
      // in; parentage is what it cannot fake.
      if (entry.identity.uid !== process.getuid()) {
        return void (await deny(entry, 'PEER_UID_MISMATCH', `peer uid ${entry.identity.uid} != ${process.getuid()}`));
      }
      if (entry.identity.ppid !== process.pid) {
        return void (await deny(entry, 'NOT_SPAWNED_BY_CORE', `peer ppid ${entry.identity.ppid} != core pid ${process.pid}`));
      }

      entry.channel = createChannel();
      entry.session = {
        sessionId: `vault-${crypto.randomBytes(8).toString('hex')}`,
        actorId: `agent:${entry.identity.pid}:${entry.identity.start}`,
      };
      sessions.set(entry.session.sessionId, entry);
      await evidence('vault', 'session.issued', 'core', {
        sessionId: entry.session.sessionId, peerPid: entry.identity.pid, peerPpid: entry.identity.ppid,
      });
      sendFrame(entry, challengeFrame(entry.channel, entry.session));
      return;
    }

    const verdict = verifyRequest(entry.channel, incoming);
    if (!verdict.ok) {
      await evidence('vault', 'security.event', 'core', {
        kind: 'frame.rejected', reason: verdict.reason, method: incoming?.method ?? null,
        peerPid: entry.identity.pid,
      });
      sendFrame(entry, { v: 2, op: 'error', code: 'FRAME_REJECTED', error: verdict.reason });
      return;
    }

    if (incoming.method !== 'vault') {
      sendFrame(entry, { v: 2, op: 'error', code: 'METHOD_UNKNOWN', error: `not a Core method: ${incoming.method}` });
      return;
    }

    const { op, params } = incoming.params ?? {};
    const result = await runOp(vault, op, params ?? {}, entry.session);
    sendFrame(entry, resultFrame(entry.channel, incoming.seq, result));
  }

  try { fs.unlinkSync(SOCKET_PATH); } catch {}
  server.listen(SOCKET_PATH, async () => {
    fs.chmodSync(SOCKET_PATH, 0o666);
    console.log(`H2_CORE_READY uid=${process.getuid()} pid=${process.pid} socket=${SOCKET_PATH}`);
    if (SPAWN_PROBE) {
      // The Core is the launcher: the only way to get a session is to be a child
      // of this process. Mirrors Phase G3 in the production launcher.
      const args = SPAWN_ARGS ? SPAWN_ARGS.split(' ') : [];
      // The agent inherits nothing that can reconstruct the key. The passphrase
      // lives in this process only, so a spawned agent cannot read it out of its
      // own environment - measured, not assumed, by the probe's keyHunt step.
      const childEnv = { ...process.env };
      delete childEnv.H2_PASSPHRASE;
      const child = spawn(process.execPath, [SPAWN_PROBE, ...args], {
        env: { ...childEnv, H2_SOCKET: SOCKET_PATH, H2_VAULT: VAULT_DIR, H2_CHILD: '1' },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => { stdout += d; });
      child.stderr.on('data', (d) => { stderr += d; });
      child.on('exit', (code, signal) => {
        const out = {
          pid: child.pid, code, signal,
          stdoutTail: stdout.slice(-4000), stderrTail: stderr.slice(-2000),
        };
        if (process.env.H2_AGENT_OUT) fs.writeFileSync(process.env.H2_AGENT_OUT, JSON.stringify(out, null, 2));
      });
    }
  });

  const shutdown = () => {
    try { recorder.close(); } catch {}
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 400).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

await main();

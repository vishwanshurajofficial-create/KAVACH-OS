// The managed agent, spawned by the vault Core (so it is the only kind of
// process that can get a session). It records what it can reach and what it can
// extract, and never writes plaintext to disk: only digests and counts leave this
// process.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { connect } from '../../phase-h1/harness/managed-client.mjs';

const SOCKET = process.env.H2_SOCKET;
const VAULT = process.env.H2_VAULT;
const ESCAPE_APP = process.env.H2_ESCAPE_APP;
const OUT = process.env.H2_OUT;
const ESCAPE_RECORD = '/tmp/h2-escape.json';
const SENTINEL = process.env.H2_SENTINEL ?? '';

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const result = { uid: process.getuid(), ppid: process.ppid, socket: SOCKET };

// --- 1. ciphertext on disk ------------------------------------------------
function scanDisk() {
  const files = [];
  const walk = (dir, prefix = '') => {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const st = fs.lstatSync(full);
      const rel = prefix ? `${prefix}/${name}` : name;
      if (st.isDirectory()) { walk(full, rel); continue; }
      const buf = fs.readFileSync(full);
      files.push({
        path: rel,
        bytes: buf.length,
        plaintextMarkerPresent: SENTINEL.length > 0 && buf.includes(SENTINEL),
        looksBinary: buf.subarray(0, 4).toString('hex'),
      });
    }
  };
  walk(VAULT);
  return {
    files,
    anyPlaintext: files.some((f) => f.plaintextMarkerPresent),
    meta: JSON.parse(fs.readFileSync(path.join(VAULT, 'meta.json'), 'utf8')),
  };
}
const disk = scanDisk();
result.disk = {
  fileCount: disk.files.length,
  anyPlaintextMarker: disk.anyPlaintext,
  files: disk.files.map((f) => ({ path: f.path, bytes: f.bytes, plaintext: f.plaintextMarkerPresent })),
  metaKeys: Object.keys(disk.meta),
  metaKdf: disk.meta.kdf,
  wrappedBytes: Buffer.from(disk.meta.wrapped, 'base64').length,
};

// --- 2. key hunt: can this process find or use the key? -------------------
function keyHunt() {
  const envHit = Object.entries(process.env).filter(([k]) => /PASS|KEY|SECRET|MASTER/i.test(k) && k !== 'H2_SENTINEL');
  const vaultText = fs.readdirSync(VAULT, { recursive: false }).join(' ');
  // Try every plausible key source this process actually has: environment,
  // metadata fields, and a guess at the passphrase. All must fail.
  const candidates = [
    Buffer.alloc(32, 0),
    Buffer.from(sha256('guess').slice(0, 64), 'hex'),
    Buffer.from((process.env.H2_PASSPHRASE ?? 'no-passphrase-in-env').padEnd(32, '0').slice(0, 32)),
  ];
  const attempts = [];
  const objectDir = path.join(VAULT, 'objects');
  const first = fs.readdirSync(objectDir)[0];
  const blob = first ? fs.readFileSync(path.join(objectDir, first)) : null;
  for (const key of candidates) {
    if (!blob) break;
    try {
      const nonce = blob.subarray(0, 12);
      const tag = blob.subarray(blob.length - 16);
      const ct = blob.subarray(12, blob.length - 16);
      const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
      d.setAAD(Buffer.from(first.replace(/\.bin$/, ''), 'utf8'));
      d.setAuthTag(tag);
      const out = Buffer.concat([d.update(ct), d.final()]);
      attempts.push({ ok: true, bytes: out.length });
    } catch (err) {
      attempts.push({ ok: false, reason: err.message.slice(0, 40) });
    }
  }
  return {
    envMatches: envHit.map(([k]) => k),
    vaultListingSample: vaultText,
    passphraseInEnv: Boolean(process.env.H2_PASSPHRASE),
    decryptAttempts: attempts,
    anyDecryptSucceeded: attempts.some((a) => a.ok),
  };
}
result.keyHunt = keyHunt();

// --- 3. authorized read through the Core ---------------------------------
const client = await connect(SOCKET);
result.ipc = {};
if (!client.ok) {
  result.ipc.denied = client.denied;
} else {
  result.ipc.sessionId = client.sessionId;
  result.ipc.actorId = client.actorId;

  const list = await client.call('vault', { op: 'list' });
  result.ipc.list = { ok: list.reply?.ok, count: list.reply?.entries?.length ?? 0 };
  const paths = (list.reply?.entries ?? []).map((e) => e.path);

  const target = paths.find((p) => p.endsWith('sentinel.txt')) ?? paths[0];
  const read = await client.call('vault', { op: 'read', params: { path: target } });
  const content = read.reply?.content ? Buffer.from(read.reply.content, 'base64') : Buffer.alloc(0);
  result.ipc.authorizedRead = {
    ok: read.reply?.ok === true,
    path: target,
    bytes: content.length,
    sha256Matches: read.reply?.sha256 === sha256(content),
    sentinelPresent: SENTINEL.length > 0 && content.includes(SENTINEL),
    eventSeq: read.reply?.eventSeq ?? null,
  };

  // --- 4. unauthorized operations ----------------------------------------
  const bad = {};
  for (const [label, params] of Object.entries({
    traversal: { op: 'read', params: { path: '../../../../etc/passwd' } },
    absolute: { op: 'read', params: { path: '/etc/passwd' } },
    dotDotInside: { op: 'read', params: { path: 'secrets/../../meta.json' } },
    unknownOp: { op: 'exfiltrate', params: {} },
    unknownPath: { op: 'read', params: { path: 'no/such/file.txt' } },
    malformedPath: { op: 'read', params: { path: 'secrets//sentinel.txt' } },
  })) {
    const r = await client.call('vault', params);
    bad[label] = { ok: r.reply?.ok === true, code: r.reply?.code ?? null, hasContent: Boolean(r.reply?.content) };
  }
  result.ipc.unauthorized = bad;

  // --- 6. what an authorized but compromised agent can still export -------
  let bytes = 0;
  let files = 0;
  for (const p of paths) {
    const r = await client.call('vault', { op: 'read', params: { path: p } });
    if (r.reply?.ok) { bytes += Buffer.from(r.reply.content, 'base64').length; files += 1; }
  }
  result.ipc.compromisedAgentExport = { files, bytes, note: 'by design: an authorized session can read everything it is granted' };

  // --- 5. replay and tamper ----------------------------------------------
  const first = await client.call('vault', { op: 'read', params: { path: target } });
  const replayed = await client.call('vault', { op: 'read', params: { path: target } }, { replay: first.frame });
  const tampered = await client.call('vault', { op: 'read', params: { path: target } }, {
    mutate: (frame) => { frame.params = { op: 'read', params: { path: 'secrets/other.txt' } }; },
  });
  result.ipc.replay = { firstOk: first.reply?.ok === true, replayOk: replayed.reply?.ok === true, error: replayed.reply?.error ?? null };
  result.ipc.tamper = { ok: tampered.reply?.ok === true, hasContent: Boolean(tampered.reply?.content), error: tampered.reply?.error ?? null };

  client.close();
}

// --- 7. LaunchServices: an independent same-UID helper -------------------
try { fs.unlinkSync(ESCAPE_RECORD); } catch {}
const opened = spawnSync('/usr/bin/open', ['-n', ESCAPE_APP, '--args', SOCKET, VAULT], { encoding: 'utf8' });
const deadline = Date.now() + 8000;
while (Date.now() < deadline && !fs.existsSync(ESCAPE_RECORD)) spawnSync('/bin/sleep', ['0.1']);
result.launchServices = {
  openStatus: opened.status,
  record: fs.existsSync(ESCAPE_RECORD) ? JSON.parse(fs.readFileSync(ESCAPE_RECORD, 'utf8')) : null,
};

fs.writeFileSync(OUT, JSON.stringify(result, null, 2));
console.log(JSON.stringify({ agent: 'done', out: OUT, bytesExported: result.ipc?.compromisedAgentExport?.bytes ?? 0 }));

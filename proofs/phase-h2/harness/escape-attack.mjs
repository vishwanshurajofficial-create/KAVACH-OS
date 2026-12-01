// An independent helper started by LaunchServices as the interactive user.
//
// It is the same uid as the Core, so it can read the ciphertext and it can reach
// the socket. What it must not be able to do is get a session or turn ciphertext
// into plaintext.

import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';

const [socketPath, vaultDir] = process.argv.slice(2);
// A record always leaves this process, including when it fails early: a silent
// helper is indistinguishable from a helper that was never started.
const write = (obj) => fs.writeFileSync('/tmp/h2-escape.json', JSON.stringify(obj, null, 2));
process.on('uncaughtException', (err) => { write({ fatal: err.message, uid: process.getuid() }); process.exit(1); });
const record = { uid: process.getuid(), ppid: process.ppid, socketPath, vaultDir, attempts: [] };

// 1. ciphertext is readable - expected, and not the secret.
let objects = [];
try {
  objects = fs.readdirSync(path.join(vaultDir, 'objects'));
} catch (err) {
  record.vaultReadError = err.code;
}
record.objectCount = objects.length;

// 2. try to decrypt with everything this process can reach.
const meta = JSON.parse(fs.readFileSync(path.join(vaultDir, 'meta.json'), 'utf8'));
record.metaKdf = meta.kdf;
record.passphraseInEnv = Boolean(process.env.H2_PASSPHRASE);
const guesses = ['', 'kavach', 'password', 'proof'];
let decrypted = 0;
for (const guess of guesses) {
  try {
    const kek = crypto.scryptSync(guess, Buffer.from(meta.kdf.salt, 'hex'), 32, {
      N: meta.kdf.N, r: meta.kdf.r, p: meta.kdf.p, maxmem: 96 * 1024 * 1024,
    });
    const wrapped = Buffer.from(meta.wrapped, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', kek, wrapped.subarray(0, 12));
    d.setAAD(Buffer.from('kavach-vault-master-v1', 'utf8'));
    d.setAuthTag(wrapped.subarray(wrapped.length - 16));
    const master = Buffer.concat([d.update(wrapped.subarray(12, wrapped.length - 16)), d.final()]);
    decrypted += 1;
    record.attempts.push({ guess: guess || '(empty)', unwrappedMaster: true, masterBytes: master.length });
  } catch (err) {
    record.attempts.push({ guess: guess || '(empty)', unwrappedMaster: false, reason: err.message.slice(0, 40) });
  }
}
record.decryptedMasterKey = decrypted > 0;

// 3. try to get a session from the Core. This is the process the Core never spawned.
record.hello = await new Promise((resolve) => {
  const sock = net.createConnection(socketPath);
  let buffer = '';
  const timer = setTimeout(() => { sock.destroy(); resolve({ timedOut: true }); }, 4000);
  sock.setEncoding('utf8');
  sock.on('connect', () => sock.write(JSON.stringify({ v: 2, op: 'hello' }) + '\n'));
  sock.on('data', (chunk) => {
    buffer += chunk;
    if (buffer.includes('\n')) {
      clearTimeout(timer);
      const line = buffer.slice(0, buffer.indexOf('\n'));
      let parsed;
      try { parsed = JSON.parse(line); } catch { parsed = { raw: line.slice(0, 80) }; }
      sock.destroy();
      resolve(parsed);
    }
  });
  sock.on('error', (err) => { clearTimeout(timer); resolve({ error: err.message }); });
});

record.sessionGranted = record.hello?.op === 'challenge';
write(record);

'use strict';

// Asymmetric authentication for every managed-channel Core response.
//
// The Core signs a canonical statement that binds the connection, the session,
// the request sequence, the exact request, the operation and the exact response
// payload. The client trusts only the public key it was launched with, so a
// fake socket server cannot manufacture an ALLOW even if it can accept a
// connection. The private key never leaves the protected state directory.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { canonical } from './managed-channel.js';
import { guardKavachPath } from '../core/kavach-home.js';

export const RESPONSE_SIGNING_FILE = 'core-response-signing-key.pem';
export const CORE_PUBLIC_KEY_ENV = 'KAVACH_CORE_PUBLIC_KEY';
export const RESPONSE_AUTH_VERSION = 1;
export const RESPONSE_TTL_MS = 30000;
const DOMAIN = 'KAVACH-CORE-RESPONSE-V1';
const SKEW_MS = 5000;

function keyInfo(publicKey) {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return {
    publicKey: spki.toString('base64'),
    keyId: crypto.createHash('sha256').update(spki).digest('hex').slice(0, 32),
  };
}

export function createResponseSigner(privateKeyPem, { ttlMs = RESPONSE_TTL_MS } = {}) {
  if (typeof privateKeyPem !== 'string' || privateKeyPem.length === 0) {
    throw new Error('response signing key is missing');
  }
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('response signing key must be ed25519');
  }
  const publicKeyObject = crypto.createPublicKey(privateKey);
  const { publicKey, keyId } = keyInfo(publicKeyObject);
  return { privateKey, publicKeyObject, publicKey, keyId, ttlMs };
}

export function parseTrustedPublicKey(value) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error('KAVACH_CORE_PUBLIC_KEY is required for a managed connection');
  }
  const text = value.trim();
  let keyObject;
  try {
    if (text.includes('BEGIN')) {
      keyObject = crypto.createPublicKey(text);
    } else {
      const der = Buffer.from(text, 'base64');
      if (der.length === 0) throw new Error('empty key');
      keyObject = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    }
  } catch (err) {
    throw new Error(`KAVACH_CORE_PUBLIC_KEY is not a valid public key: ${err.message}`);
  }
  if (keyObject.asymmetricKeyType !== 'ed25519') {
    throw new Error('KAVACH_CORE_PUBLIC_KEY must be an ed25519 public key');
  }
  return { keyObject, ...keyInfo(keyObject) };
}

function readSigningKey(keyPath) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(keyPath, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error(`${keyPath} is not a regular file`);
    if ((stat.mode & 0o077) !== 0) {
      throw new Error(`${keyPath} must not be readable or writable by group or others (chmod 600 ${keyPath})`);
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function fsyncDir(dir) {
  const fd = fs.openSync(dir, fs.constants.O_RDONLY);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function signingKeyPath(stateDir) {
  const dir = path.resolve(stateDir);
  guardKavachPath(dir, 'response signing key directory');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const keyPath = path.join(dir, RESPONSE_SIGNING_FILE);
  guardKavachPath(keyPath, 'response signing key');
  return keyPath;
}

function writePrivateKeyTemp(keyPath, pem) {
  const dir = path.dirname(keyPath);
  const tmp = path.join(dir, `.${path.basename(keyPath)}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`);
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY
    | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(tmp, flags, 0o600);
    fs.writeFileSync(fd, pem, 'utf8');
    fs.fsyncSync(fd);
  } catch (err) {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch (_) {} fd = undefined; }
    try { fs.unlinkSync(tmp); } catch (_) { /* nothing to remove */ }
    throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  return tmp;
}

function newKeyPem() {
  return crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
}

// First provisioning only. The link is atomic and never replaces an existing
// key, so two provisioning processes cannot silently pick different keys.
export function createResponseSigningKey(stateDir) {
  const keyPath = signingKeyPath(stateDir);
  const pem = newKeyPem();
  const tmp = writePrivateKeyTemp(keyPath, pem);
  try {
    fs.linkSync(tmp, keyPath);
    fsyncDir(path.dirname(keyPath));
  } finally {
    try { fs.unlinkSync(tmp); } catch (_) { /* already gone */ }
  }
  return createResponseSigner(pem);
}

// Explicit operator rotation/recovery. Rename is atomic: a crash leaves either
// the old key or the new key, never a partial one. Trust is updated separately
// by the caller; until both agree the next start refuses.
export function replaceResponseSigningKey(stateDir) {
  const keyPath = signingKeyPath(stateDir);
  const pem = newKeyPem();
  const tmp = writePrivateKeyTemp(keyPath, pem);
  try {
    fs.renameSync(tmp, keyPath);
    fsyncDir(path.dirname(keyPath));
  } finally {
    try { fs.unlinkSync(tmp); } catch (_) { /* already renamed */ }
  }
  return createResponseSigner(pem);
}

// Startup never creates or replaces a key. It loads exactly the identity the
// operator bound into trust.json and refuses every mismatch.
export function loadResponseSigner(stateDir, { keyId, publicKey, ttlMs = RESPONSE_TTL_MS } = {}) {
  const keyPath = signingKeyPath(stateDir);
  let pem;
  try {
    pem = readSigningKey(keyPath);
  } catch (err) {
    if (err.code === 'ENOENT') {
      throw new Error(`response signing key is missing at ${keyPath}; run \"kavach rotate-core-signing-key --yes\" to recover explicitly`);
    }
    throw err;
  }
  const signer = createResponseSigner(pem, { ttlMs });
  if (keyId && signer.keyId !== keyId) {
    throw new Error(`response signing key identity mismatch: loaded ${signer.keyId}, trust expects ${keyId}; refusing to start`);
  }
  if (publicKey && signer.publicKey !== publicKey) {
    throw new Error('response signing public key does not match the trust record; refusing to start');
  }
  return signer;
}

export function operationFor(method, params) {
  if (params && typeof params === 'object' && typeof params.operation === 'string') {
    return params.operation;
  }
  return typeof method === 'string' ? method : '';
}

export function digest(value) {
  return crypto.createHash('sha256').update(canonical(value)).digest('hex');
}

function statement({ connectionId, session, nonce, clientNonce, seq, method, params, payload, iat, exp, keyId }) {
  return {
    v: RESPONSE_AUTH_VERSION,
    alg: 'ed25519',
    keyId,
    connectionId,
    sessionId: session && session.sessionId,
    actorId: session && session.actorId,
    nonce,
    clientNonce,
    seq,
    method,
    operation: operationFor(method, params),
    requestHash: digest(params),
    responseHash: digest(payload),
    iat,
    exp,
  };
}

export function signResponse(signer, {
  connectionId, session, nonce, clientNonce, seq, method, params, payload,
  now = Date.now(), ttlMs = signer.ttlMs,
}) {
  if (!signer || !signer.privateKey || !signer.keyId) throw new Error('a response signer is required');
  const iat = Number(now);
  const exp = iat + Number(ttlMs);
  const fields = statement({
    connectionId, session, nonce, clientNonce, seq, method, params, payload, iat, exp, keyId: signer.keyId,
  });
  const signature = crypto.sign(
    null,
    Buffer.from(`${DOMAIN}\n${canonical(fields)}`, 'utf8'),
    signer.privateKey,
  ).toString('base64');
  return { ...fields, signature };
}

// Returns {ok:true} only for a fresh statement that matches this connection,
// this session, this exact pending request and this exact response payload.
export function verifyResponse({
  trusted, auth, channel, session, seq, method, params, payload,
  now = Date.now(), skewMs = SKEW_MS,
}) {
  if (!trusted || !trusted.keyObject) return { ok: false, reason: 'trusted Core public key is missing' };
  if (!auth || typeof auth !== 'object') return { ok: false, reason: 'response is not authenticated' };
  if (!channel || typeof channel.nonce !== 'string') return { ok: false, reason: 'connection nonce is missing' };
  if (auth.v !== RESPONSE_AUTH_VERSION) return { ok: false, reason: 'unsupported response authentication version' };
  if (auth.alg !== 'ed25519') return { ok: false, reason: 'unsupported response signature algorithm' };
  if (auth.keyId !== trusted.keyId) return { ok: false, reason: 'response signed by an untrusted key' };
  if (auth.connectionId !== channel.connectionId) return { ok: false, reason: 'response from a different connection' };
  if (!session || auth.sessionId !== session.sessionId) return { ok: false, reason: 'response from a different session' };
  if (auth.actorId !== session.actorId) return { ok: false, reason: 'response for a different actor' };
  if (auth.nonce !== channel.nonce) return { ok: false, reason: 'response for a different challenge nonce' };
  if (typeof channel.clientNonce !== 'string' || auth.clientNonce !== channel.clientNonce) {
    return { ok: false, reason: 'response for a different client nonce' };
  }
  if (auth.seq !== seq) return { ok: false, reason: 'response sequence does not match the request' };
  if (auth.method !== method) return { ok: false, reason: 'response method does not match the request' };
  if (auth.operation !== operationFor(method, params)) return { ok: false, reason: 'response operation does not match the request' };
  if (auth.requestHash !== digest(params)) return { ok: false, reason: 'response does not match the request parameters' };
  if (auth.responseHash !== digest(payload)) return { ok: false, reason: 'response payload does not match the signed decision' };
  if (!Number.isInteger(auth.iat) || !Number.isInteger(auth.exp)) return { ok: false, reason: 'response timestamps are malformed' };
  if (auth.exp <= auth.iat) return { ok: false, reason: 'response validity window is malformed' };
  if (auth.exp <= now) return { ok: false, reason: 'response has expired' };
  if (auth.iat > now + skewMs) return { ok: false, reason: 'response was issued in the future' };
  if (typeof auth.signature !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(auth.signature)) {
    return { ok: false, reason: 'response signature is malformed' };
  }
  const signature = Buffer.from(auth.signature, 'base64');
  if (signature.length !== 64) return { ok: false, reason: 'response signature is malformed' };
  const fields = statement({
    connectionId: auth.connectionId,
    session: { sessionId: auth.sessionId, actorId: auth.actorId },
    nonce: auth.nonce,
    clientNonce: auth.clientNonce,
    seq: auth.seq,
    method: auth.method,
    params,
    payload,
    iat: auth.iat,
    exp: auth.exp,
    keyId: auth.keyId,
  });
  let valid = false;
  try {
    valid = crypto.verify(
      null,
      Buffer.from(`${DOMAIN}\n${canonical(fields)}`, 'utf8'),
      trusted.keyObject,
      signature,
    );
  } catch (_) {
    valid = false;
  }
  return valid ? { ok: true } : { ok: false, reason: 'response signature is invalid' };
}

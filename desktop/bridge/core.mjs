// The Core channel.
//
// The UI prefers the running Core's authenticated IPC channel over spawning a
// second CLI process: the CLI constructs a Core on every invocation, which binds
// the socket and fails outright while the operator's Core is running. Talking to
// the live Core is both cheaper and more truthful — and it is the same handler,
// the same policy engine and the same recorder.
//
// The shared key is read here, kept in memory for the duration of one request and
// never serialised toward the renderer.

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { config, REPO_ROOT } from './config.mjs';

let modulePromise = null;

function ipcModule() {
  if (!modulePromise) {
    modulePromise = import(pathToFileURL(path.join(REPO_ROOT, 'src', 'ipc', 'ipc-server.js')).href);
  }
  return modulePromise;
}

function readSharedKey() {
  try {
    const stat = fs.statSync(config.pskPath);
    if (!stat.isFile() || stat.size > 4096) return null;
    const value = fs.readFileSync(config.pskPath, 'utf8').trim();
    return value.length > 0 ? value : null;
  } catch {
    return null;
  }
}

function classify(err) {
  const message = String(err && err.message ? err.message : err);
  if (/ENOENT|ECONNREFUSED|no such file/i.test(message)) return 'NO_CORE';
  if (/timeout/i.test(message)) return 'TIMEOUT';
  if (/unauthor|psk|denied|refus/i.test(message)) return 'DENIED';
  return 'CHANNEL_ERROR';
}

async function withClient(fn) {
  const key = readSharedKey();
  if (!key) {
    const error = new Error(`No IPC shared key at ${config.pskPath}. Run "kavach provision-psk".`);
    error.code = 'PSK_MISSING';
    throw error;
  }
  const { createIPCClient } = await ipcModule();
  const client = createIPCClient({
    socketPath: config.socketPath,
    psk: key,
    connectionTimeout: 1500,
  });
  try {
    await client.connect();
    return await fn(client);
  } finally {
    try { client.close(); } catch { /* closing a dead socket is not an error */ }
  }
}

/** One question: is a Core answering on this socket right now? */
export async function probeCore() {
  const started = Date.now();
  if (!fs.existsSync(config.socketPath)) {
    return {
      reachable: false,
      code: 'NO_SOCKET',
      detail: `No socket at ${config.socketPath}`,
      latencyMs: null,
      health: null,
    };
  }
  try {
    const health = await withClient((client) => client.request('health', {}));
    return {
      reachable: true,
      code: 'OK',
      detail: null,
      latencyMs: Date.now() - started,
      health,
    };
  } catch (err) {
    return {
      reachable: false,
      code: err.code === 'PSK_MISSING' ? 'PSK_MISSING' : classify(err),
      detail: err.message,
      latencyMs: Date.now() - started,
      health: null,
    };
  }
}

/** Call one allowlisted Core method over the authenticated channel. */
export async function callCore(method, params = {}) {
  const allowed = new Set(['health', 'getEvents', 'countEvents', 'verifyChain', 'getHead', 'evaluatePolicy']);
  if (!allowed.has(method)) {
    const error = new Error(`method "${method}" is not in the bridge allowlist`);
    error.code = 'UNKNOWN_METHOD';
    throw error;
  }
  return withClient((client) => client.request(method, params));
}

export const CORE_METHODS = Object.freeze(['health', 'getEvents', 'countEvents', 'verifyChain', 'getHead', 'evaluatePolicy']);

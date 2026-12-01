#!/usr/bin/env node
'use strict';

// KAVACH MCP server, spoken over stdio to a managed agent.
//
// This is the runtime-independent read path: an agent that needs protected
// content calls a tool here, the call becomes a contract capability request, and
// the Core answers. The bridge holds no read primitive, no key, and no policy —
// on DENY it returns an error and nothing else.
//
// Claude Code starts this process itself, so it is a kernel-identified
// descendant of the managed agent. That descent, not any field on the wire, is
// what the Core authenticates.

import fs from 'node:fs';
import path from 'node:path';
import { createIPCClient, SOCKET_PATH } from '../ipc/ipc-server.js';
import { createTrustAnchor } from '../ipc/trust-epoch.js';
import { createResponseVerifier } from '../ipc/service-trust.js';
import { scrubUnsafeEnv, armAdmissionWatchdog } from '../runtime/spawner.js';

// P1A5-12: a manually started bridge inherits the caller's environment, where
// a loader or interpreter variable turns a benign exec into code loading.
scrubUnsafeEnv(process.env);

const SERVER_INFO = { name: 'kavach', version: '1.0.0' };
const TIMEOUT_MS = Number(process.env.KAVACH_MCP_TIMEOUT_MS || 8000);
const TRUST_DOMAIN = 'kavach-response-trust-epoch-v1';

// ---- Service mode (P1A-4) --------------------------------------------------
//
// When the spawner launched this process, the Core already issued its trust
// context in a file the agent cannot write: the stage session directory is
// service-owned. The fixed relative path is the provenance — not an environment
// variable, which the agent controls. Service mode and legacy mode are mutually
// exclusive: the marker the spawner sets selects service mode, and in service
// mode there is no fallback, no retry and no legacy verifier anywhere in this
// process. The anchor is used to verify Core responses; no response can ever
// supply or replace it.
const SERVICE_CONFIG_NAME = 'kavach-service.json';
const CONFIG_FIELDS = ['v', 'mode', 'socketPath', 'domain', 'epoch', 'keyId', 'publicKey', 'sessionId'];

function loadServiceConfig() {
  if (process.env.KAVACH_MANAGED !== '1') return null; // legacy A1 mode
  const dir = process.cwd();
  const file = path.join(dir, SERVICE_CONFIG_NAME);
  // P1A5-7: provenance is checked at the inode, not the path. The file must be
  // a regular file reached without following a symlink, a single link, not
  // writable by group or other, and owned by the same principal as the stage
  // directory that protects it — an agent-planted file fails the owner check.
  let raw;
  let dirStat;
  try {
    dirStat = fs.lstatSync(dir);
    if (!dirStat.isDirectory()) throw new Error('the stage directory is not a directory');
    if ((dirStat.mode & 0o022) !== 0) throw new Error('the stage directory is writable by group or other');
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1) throw new Error('the trust configuration is not a single regular file');
      if ((st.mode & 0o022) !== 0) throw new Error('the trust configuration is writable by group or other');
      if (st.uid !== dirStat.uid) throw new Error('the trust configuration is not owned by the principal that owns the stage');
      raw = fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') failClosed(`service mode: missing trust configuration at ${file}`);
    failClosed(`service mode: unusable trust configuration at ${file} (${err.message})`);
  }
  let config;
  try {
    config = JSON.parse(raw);
  } catch (_) {
    failClosed('service mode: trust configuration is not valid JSON');
  }
  for (const field of Object.keys(config || {})) {
    if (!CONFIG_FIELDS.includes(field)) failClosed(`service mode: unknown field in trust configuration: ${field}`);
  }
  for (const field of CONFIG_FIELDS) {
    if (!(field in config)) failClosed(`service mode: trust configuration is missing ${field}`);
  }
  if (config.v !== 1 || config.mode !== 'service' || config.domain !== TRUST_DOMAIN) {
    failClosed('service mode: trust configuration is for the wrong protocol');
  }
  if (typeof config.socketPath !== 'string' || !path.isAbsolute(config.socketPath)) {
    failClosed('service mode: endpoint is not an absolute path');
  }
  if (!Number.isInteger(config.epoch) || config.epoch < 1) failClosed('service mode: missing or invalid trust epoch');
  if (typeof config.keyId !== 'string' || !/^[0-9a-f]{32}$/.test(config.keyId)) {
    failClosed('service mode: invalid key id');
  }
  if (typeof config.sessionId !== 'string' || !/^[0-9a-f]{32}$/.test(config.sessionId)) {
    failClosed('service mode: invalid session id');
  }
  let anchor;
  try {
    anchor = createTrustAnchor({ epoch: config.epoch, publicKey: config.publicKey });
  } catch (_) {
    failClosed('service mode: invalid trust anchor');
  }
  // The key id must correspond to the key material, or the configuration is
  // internally inconsistent and nothing it says can be trusted.
  if (anchor.keyId !== config.keyId) failClosed('service mode: key id does not match the trust anchor');
  return { ...config, anchor };
}

function failClosed(message) {
  process.stderr.write(`KAVACH_MCP_REFUSED ${message}\n`);
  process.exit(2);
}

// The service child must have been dropped out of root before it serves
// anything. This is the self-check half of the privilege transition (the
// spawner performs the other half): identity matches, and privilege cannot
// come back.
function assertDroppedIdentity() {
  const uid = process.getuid();
  if (uid === 0 || process.geteuid() === 0) failClosed('service mode: running as root');
  if (uid !== process.geteuid() || process.getgid() !== process.getegid()) {
    failClosed('service mode: real and effective identities differ');
  }
  try {
    process.setuid(0);
    failClosed('service mode: root privilege can be regained');
  } catch (_) { /* the drop is irreversible, which is the point */ }
}

const service = process.env.KAVACH_MANAGED === '1' ? loadServiceConfig() : null;
if (service) assertDroppedIdentity();

// One tool. Every extra tool is another thing to keep honest.
const TOOLS = [
  {
    name: 'kavach_fs_read',
    description:
      'Read a file through KAVACH. Protected roots are readable only this way: the agent has no direct read primitive for them. Returns the file content on ALLOW, or an error on DENY.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path, or a path inside the KAVACH workspace root.' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
];

let client = null;
let clientError = null;
let clientReady = null;

// One connection for the life of the bridge: the Core binds identity to the
// connection, so reconnecting per call would multiply what it has to trust.
// Concurrent callers share one in-flight attempt: publishing the client before
// its handshake completes would hand out an unauthenticated channel.
async function core() {
  if (clientError) throw clientError;
  if (client) return client;
  if (!clientReady) {
    clientReady = (async () => {
      // Service mode: the endpoint and the verifier come from the Core-issued
      // configuration only. Legacy mode: the historical A1 path, unchanged.
      const next = service
        ? createIPCClient({
          socketPath: service.socketPath,
          managed: true,
          connectionTimeout: TIMEOUT_MS,
          // Every response must be signed in the trust-epoch domain by the key in
          // the configuration. A legacy-domain response is a rejected downgrade;
          // there is no second verifier in this process.
          responseVerifier: createResponseVerifier({ anchor: service.anchor }),
        })
        : createIPCClient({
          socketPath: process.env.KAVACH_IPC_SOCKET || SOCKET_PATH,
          managed: true,
          connectionTimeout: TIMEOUT_MS,
        });
      await next.connect();
      client = next;
      return client;
    })();
  }
  try {
    return await clientReady;
  } catch (err) {
    clientError = err;
    client = null;
    throw err;
  } finally {
    clientReady = null;
  }
}

let requestCounter = 0;
function nextRequestId() {
  requestCounter += 1;
  return `mcp-${process.pid}-${requestCounter}`;
}

// A capability call is bounded: if the Core does not answer, the tool fails
// instead of leaving the agent waiting on a bridge that cannot answer.
function withDeadline(promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((resolve) => setTimeout(() => resolve({
      content: [{ type: 'text', text: `KAVACH ${label} timed out after ${ms}ms; the operation did not happen` }],
      isError: true,
    }), ms)),
  ]);
}

async function callTool(name, args) {
  if (name !== 'kavach_fs_read') {
    return { content: [{ type: 'text', text: `unknown tool: ${name}` }], isError: true };
  }
  const target = args && typeof args.path === 'string' ? args.path : '';
  if (!target) {
    return { content: [{ type: 'text', text: 'kavach_fs_read requires a path' }], isError: true };
  }
  try {
    const conn = await core();
    const answer = await withDeadline(conn.request('capability', {
      requestId: nextRequestId(),
      operation: 'fs.read',
      resource: { type: 'path', value: target },
    }), TIMEOUT_MS, 'capability request');
    if (answer && answer.status === 'ALLOW' && typeof answer.content === 'string') {
      return { content: [{ type: 'text', text: answer.content }], isError: false };
    }
    const reason = answer && answer.reason ? answer.reason : 'no decision from the Core';
    const code = answer && answer.code ? answer.code : 'DENY';
    return { content: [{ type: 'text', text: `KAVACH denied the read (${code}): ${reason}` }], isError: true };
  } catch (err) {
    return {
      content: [{ type: 'text', text: `KAVACH Core unavailable (${err.message}); the read did not happen` }],
      isError: true,
    };
  }
}

function handle(msg) {
  const { id, method, params } = msg || {};
  // Notifications have no id and take no answer.
  const isNotification = id === undefined || id === null;

  if (method === 'initialize') {
    const asked = params && typeof params.protocolVersion === 'string' ? params.protocolVersion : '2024-11-05';
    return {
      result: {
        protocolVersion: asked,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
      },
    };
  }
  if (method === 'server/discover') {
    return { result: { serverInfo: SERVER_INFO, capabilities: { tools: { listChanged: false } } } };
  }
  if (method === 'ping') return { result: {} };
  if (method === 'tools/list') return { result: { tools: TOOLS } };
  if (method === 'tools/call') {
    // The result, not the reply: the caller adds the JSON-RPC envelope. Wrapping
    // it twice produces a frame the client rejects, and a rejected frame drops the
    // whole stdio connection - which the agent experiences as a hung tool.
    return callTool(params && params.name, params && params.arguments)
      .then((result) => ({ result }));
  }
  if (isNotification) return null;
  return { error: { code: -32601, message: `method not found: ${String(method)}` } };
}

let buffer = '';
process.stdin.on('data', (chunk) => {
  buffer += chunk.toString('utf8');
  let index;
  while ((index = buffer.indexOf('\n')) !== -1) {
    const line = buffer.slice(0, index).trim();
    buffer = buffer.slice(index + 1);
    if (!line) continue;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch (_) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) + '\n');
      continue;
    }
    Promise.resolve(handle(msg)).then((reply) => {
      if (!reply || msg.id === undefined) return;
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, ...reply }) + '\n');
    }).catch((err) => {
      if (msg.id === undefined) return;
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: err.message } }) + '\n');
    });
  }
});

process.stdin.on('end', () => {
  try { if (client) client.close(); } catch (_) { /* already closed */ }
  // F-3: exit only after stdout has drained; a fixed exit timer truncates a
  // final line larger than the pipe buffer at exactly the slice boundary.
  process.stdout.write('', () => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
});

// P1A5-8: the admission watchdog is the only mechanism that can terminate an
// unadmitted managed child — the Core runs as another uid and cannot kill it,
// and a process terminating itself cannot hit a reused pid. The timer is
// cancelled the moment the managed session is admitted; an admitted bridge is
// never touched by it. In production the environment is spawner-built, so the
// agent cannot stretch the window.
if (service) {
  const parsedTimeout = Number(process.env.KAVACH_ADMISSION_TIMEOUT_MS);
  const admissionTimeoutMs = Number.isFinite(parsedTimeout) && parsedTimeout > 0 ? parsedTimeout : 30000;
  const cancelAdmissionWatchdog = armAdmissionWatchdog({
    timeoutMs: admissionTimeoutMs,
    onExpire: () => {
      process.stderr.write('KAVACH: the managed session was not admitted in time; exiting\n');
      process.exit(3);
    },
  });
  // Service mode connects eagerly: the session the spawner launched for is
  // usually ready at startup, and connecting now cancels the watchdog even
  // when the first tool call comes late.
  core().then(() => cancelAdmissionWatchdog()).catch(() => {
    // A failed attempt must not poison later ones: reset so the first tool
    // call retries exactly as it did when the connection was lazy.
    clientError = null;
    client = null;
  });
}

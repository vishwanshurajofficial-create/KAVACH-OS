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
import { createIPCClient, SOCKET_PATH } from '../ipc/ipc-server.js';

const SERVER_INFO = { name: 'kavach', version: '1.0.0' };
const TIMEOUT_MS = Number(process.env.KAVACH_MCP_TIMEOUT_MS || 8000);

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

// One connection for the life of the bridge: the Core binds identity to the
// connection, so reconnecting per call would multiply what it has to trust.
async function core() {
  if (clientError) throw clientError;
  if (client) return client;
  try {
    client = createIPCClient({
      socketPath: process.env.KAVACH_IPC_SOCKET || SOCKET_PATH,
      managed: true,
      connectionTimeout: TIMEOUT_MS,
    });
    await client.connect();
    return client;
  } catch (err) {
    clientError = err;
    client = null;
    throw err;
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
  process.exit(0);
});

// The CLI boundary: a fixed executable, an explicit command allowlist, argv
// arrays only, no shell, bounded output, a hard timeout and redacted text.
//
// This module is the only place in the desktop application that starts a
// process, and it can only start one program: the KAVACH CLI.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { config } from './config.mjs';

export class BridgeError extends Error {
  constructor(status, code, message, detail) {
    super(message);
    this.status = status;
    this.code = code;
    this.detail = detail ?? null;
  }
}

const SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const CHECKPOINT_ID = /^[a-f0-9]{16,64}$/i;
// The policy engine has no capability enum: it matches whatever string a caller
// passes. The bridge therefore validates the *shape* of the token, not a list,
// and never narrows what the engine itself accepts.
const CAPABILITY = /^[A-Za-z][A-Za-z0-9._:-]{0,63}$/;
const RESOURCE_TYPES = new Set(['path', 'command']);
const VALUE = /^[^\u0000-\u001f\u007f]{1,512}$/;

function assertSessionId(value) {
  if (typeof value !== 'string' || !SESSION_ID.test(value)) {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'sessionId must match [A-Za-z0-9._-]{1,128}');
  }
  return value;
}

function assertCheckpointId(value) {
  if (typeof value !== 'string' || !CHECKPOINT_ID.test(value)) {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'checkpointId must be a 16–64 character hex id');
  }
  return value;
}

function assertResource(value) {
  if (typeof value !== 'string' || !VALUE.test(value)) {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'resource value must be 1–512 printable characters');
  }
  return value;
}

function assertCapability(value) {
  if (typeof value !== 'string' || !CAPABILITY.test(value)) {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'capability must be a token matching [A-Za-z][A-Za-z0-9._:-]{0,63}');
  }
  return value;
}

// id -> argv builder. A command that is not listed here cannot be run.
const COMMANDS = {
  usage: () => ['--help'],
  health: () => ['health'],
  'get-events': (p) => ['get-events', assertSessionId(p.sessionId)],
  'count-events': (p) => ['count-events', assertSessionId(p.sessionId)],
  'verify-chain': (p) => ['verify-chain', assertSessionId(p.sessionId)],
  'checkpoint-list': () => ['checkpoint', 'list'],
  'checkpoint-inspect': (p) => ['checkpoint', 'inspect', assertCheckpointId(p.checkpointId)],
  'evaluate-policy': (p) => {
    if (!RESOURCE_TYPES.has(p.resourceType)) {
      throw new BridgeError(400, 'INVALID_ARGUMENT', 'resourceType must be "path" or "command"');
    }
    return ['evaluate-policy', assertCapability(p.capability), p.resourceType, assertResource(p.resourceValue)];
  },
};

export const COMMAND_NAMES = Object.freeze(Object.keys(COMMANDS));

const MAX_OUTPUT_BYTES = 512 * 1024;
const DEFAULT_TIMEOUT_MS = 15_000;

// Anything that looks like a bearer secret is scrubbed before the text can
// reach the renderer. Digests and ids are evidence and are left intact.
const SECRET_PATTERNS = [
  [/\b(psk|secret|token|password|passwd)(\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9_\-./+=]{12,})/gi, '$1$2[redacted]'],
  // `authorization: Bearer <token>` carries the secret in the header, not in
  // the key, so the scheme word sits between the header and the value.
  [/\b(authorization\s*:\s*)(?:bearer\s+)?[A-Za-z0-9_\-./+=]{12,}/gi, '$1[redacted]'],
  [/\bbearer\s+[A-Za-z0-9_\-./+=]{12,}/gi, 'bearer [redacted]'],
  [/\b(ipc-psk|\.kavach\/ipc-psk)\b[^\n]*\b([a-f0-9]{32,})\b/gi, '$1 [redacted]'],
];

export function redact(text) {
  if (typeof text !== 'string' || text.length === 0) return text ?? '';
  let output = text;
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    output = output.replace(pattern, replacement);
  }
  return output;
}

/**
 * Run one allowlisted CLI command.
 * Resolves to a result object for every outcome, including a non-zero exit:
 * only a refused argument or a missing executable throws.
 */
export function runCli(name, params = {}, options = {}) {
  const build = COMMANDS[name];
  if (!build) {
    throw new BridgeError(400, 'UNKNOWN_COMMAND', `command "${name}" is not in the allowlist`);
  }
  const args = build(params || {});
  return spawnCli(args, {
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    label: name,
  });
}

export function cliAvailable() {
  try {
    fs.accessSync(config.cliPath, fs.constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

function spawnCli(args, { timeoutMs, label }) {
  return new Promise((resolve, reject) => {
    if (!cliAvailable()) {
      reject(new BridgeError(503, 'CLI_UNAVAILABLE', `KAVACH CLI not found at ${config.cliPath}`));
      return;
    }

    const started = Date.now();
    let stdout = '';
    let stderr = '';
    let bytes = 0;
    let truncated = false;
    let timedOut = false;
    let settled = false;

    const child = spawn(config.nodePath, [config.cliPath, ...args], {
      cwd: config.workspaceRoot,
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        // The child must read the same store the bridge reads.
        KAVACH_DB_PATH: config.dbPath,
        KAVACH_IPC_SOCKET: config.socketPath,
        NO_COLOR: '1',
      },
    });

    const finish = (exitCode, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        command: label,
        argv: [config.cliPath, ...args].map((part) => redact(String(part))),
        exitCode: timedOut ? 124 : exitCode,
        signal: signal ?? null,
        timedOut,
        truncated,
        durationMs: Date.now() - started,
        stdout: redact(stdout),
        stderr: redact(stderr),
      });
    };

    const collect = (stream) => (chunk) => {
      const text = chunk.toString('utf8');
      bytes += Buffer.byteLength(text);
      if (bytes > MAX_OUTPUT_BYTES) {
        truncated = true;
        if (stream === 'out') stdout += text.slice(0, 2048);
        else stderr += text.slice(0, 2048);
        try { child.kill('SIGKILL'); } catch { /* already gone */ }
        return;
      }
      if (stream === 'out') stdout += text;
      else stderr += text;
    };

    child.stdout.on('data', collect('out'));
    child.stderr.on('data', collect('err'));

    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGKILL'); } catch { /* already gone */ }
    }, timeoutMs);

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new BridgeError(503, 'CLI_SPAWN_FAILED', `could not start the KAVACH CLI: ${err.message}`));
    });

    child.on('close', (code, signal) => finish(code ?? 1, signal));
  });
}

/**
 * Parse the CLI's JSON envelope. The CLI writes JSON to stdout and diagnostics
 * to stderr, but a Core that fails mid-command can leave both interleaved, so
 * the first JSON value in stdout is extracted rather than assuming a clean body.
 */
export function parseJsonOutput(result) {
  const text = (result.stdout || '').trim();
  if (!text) {
    return { ok: false, reason: 'the command produced no JSON output', value: null };
  }
  try {
    return { ok: true, reason: null, value: JSON.parse(text) };
  } catch { /* fall through to extraction */ }

  const start = text.search(/[[{]/);
  if (start >= 0) {
    for (let end = text.length; end > start; end -= 1) {
      const slice = text.slice(start, end);
      if (!/[\]}]$/.test(slice)) continue;
      try {
        return { ok: true, reason: null, value: JSON.parse(slice) };
      } catch { /* keep shrinking */ }
    }
  }
  return { ok: false, reason: 'output was not valid JSON', value: null };
}

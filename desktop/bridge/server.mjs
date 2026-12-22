// The local bridge.
//
// Binds 127.0.0.1 only. Every privileged read goes through an allowlisted Core
// method or an allowlisted CLI command; the renderer receives JSON and nothing
// else. There is no shell, no path from the browser into argv, and no route that
// writes to the evidence store.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { config, REPO_ROOT, DESKTOP_ROOT, readPackageVersion, readDesktopVersion, readCliPackage, cliSource } from './config.mjs';
import { BridgeError, runCli, parseJsonOutput, cliAvailable } from './cli.mjs';
import { probeCore, callCore } from './core.mjs';
import { listSessions, listEvents, getEvent, summarise, readReceipts } from './projection.mjs';
import { runPreflight } from './preflight.mjs';
import { buildInsights } from './insights.mjs';
import { normalizeVerification } from '../src/lib/verification.mjs';

const MAX_BODY = 64 * 1024;
const startedAt = Date.now();

function readGitState() {
  try {
    const head = fs.readFileSync(path.join(REPO_ROOT, '.git', 'HEAD'), 'utf8').trim();
    if (!head.startsWith('ref: ')) return { branch: null, commit: head.slice(0, 12) };
    const ref = head.slice(5);
    const commit = fs.readFileSync(path.join(REPO_ROOT, '.git', ref), 'utf8').trim().slice(0, 12);
    return { branch: ref.replace('refs/heads/', ''), commit };
  } catch {
    return { branch: null, commit: null };
  }
}

function platformState() {
  const supported = process.platform === 'darwin' && process.arch === 'arm64';
  return {
    os: process.platform === 'darwin' ? 'macOS' : process.platform === 'win32' ? 'Windows' : 'Linux',
    release: process.getSystemVersion ? process.getSystemVersion() : null,
    arch: process.arch === 'arm64' ? 'Apple Silicon' : process.arch,
    node: process.versions.node,
    supported,
    supportNote: supported
      ? 'macOS Apple Silicon is the supported platform.'
      : 'This platform is not supported by the security implementation. The interface runs, the protection claims do not.',
  };
}

function which(binary) {
  for (const dir of (process.env.PATH || '').split(path.delimiter).filter(Boolean)) {
    const candidate = path.join(dir, binary);
    try {
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch { /* keep looking */ }
  }
  return null;
}

async function buildState() {
  const [core, preflight] = await Promise.all([probeCore(), Promise.resolve(null)]);
  const cliPackage = readCliPackage();
  return {
    app: {
      name: 'KAVACH',
      product: 'Security Command Centre',
      tagline: 'Your AI agents. Your rules. Your security.',
      version: readDesktopVersion(),
      // Version declared by the package that owns the selected CLI executable.
      // It is `null` when no manifest can be matched; it is never borrowed from
      // this checkout unless the selected executable is this checkout's CLI.
      cliVersion: cliPackage.version,
      cliVersionSource: cliPackage.manifestPath,
      cliSource: cliSource(),
      // Version of this repository's checkout, independent of the selected CLI.
      checkoutVersion: readPackageVersion(),
      instance: config.instanceLabel,
      git: readGitState(),
      uptimeMs: Date.now() - startedAt,
    },
    platform: platformState(),
    paths: {
      cli: config.cliPath,
      cliAvailable: cliAvailable(),
      workspace: config.workspaceRoot,
      home: config.home,
      db: config.dbPath,
      socket: config.socketPath,
      evidence: config.evidenceRoot,
      checkpoints: config.checkpointRoot,
    },
    core,
    operator: {
      user: (() => { try { return process.env.USER || null; } catch { return null; } })(),
      host: (() => { try { return process.env.HOSTNAME || null; } catch { return null; } })(),
    },
    preflightSummary: preflight,
    checkedAt: new Date().toISOString(),
  };
}

async function buildOverview() {
  const [state, sessionsResult, summary, eventsResult, receipts] = await Promise.all([
    buildState(),
    Promise.resolve(listSessions()),
    Promise.resolve(summarise()),
    Promise.resolve(listEvents({ limit: 8 })),
    Promise.resolve(readReceipts(10)),
  ]);

  const kiloInstalled = Boolean(which('kilo'));
  const claudeInstalled = Boolean(which('claude'));

  return {
    state,
    sessions: sessionsResult.sessions ?? [],
    sessionsError: sessionsResult.available ? null : { code: sessionsResult.code, detail: sessionsResult.detail },
    summary,
    summaryError: summary.available ? null : { code: summary.code, detail: summary.detail },
    recent: eventsResult.events ?? [],
    receipts,
    runtimes: {
      claude: { installed: claudeInstalled, path: which('claude'), managed: true, verified: true },
      kilo: { installed: kiloInstalled, path: which('kilo'), managed: false, verified: false },
    },
    insights: buildInsights({
      core: state.core,
      summary,
      sessions: sessionsResult.sessions ?? [],
      preflight: null,
      receipts,
      kiloInstalled,
    }),
  };
}

/**
 * A CLI fallback constructs a second Core. If a socket path exists, that second
 * Core cannot bind and (before the working-tree CORE-SOCKET fix) its shutdown
 * unlinked the path even when bind failed, taking the live Core offline. The
 * working-tree IPCServer now unlinks only the entry it published, but this
 * bridge still never removes an existing socket path: stale-socket recovery is
 * not implemented. So: fall back only when there is no socket to displace.
 */
function assertFallbackSafe(core) {
  if (fs.existsSync(config.socketPath)) {
    throw new BridgeError(
      503,
      'CORE_UNREACHABLE',
      `A Core socket exists at ${config.socketPath} but did not answer (${core.code}). Refusing to start a second Core: it cannot bind while this path exists, and this bridge does not remove an existing socket.`,
      { detail: core.detail },
    );
  }
}

async function verifyChain(sessionId) {
  if (typeof sessionId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(sessionId)) {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'sessionId must match [A-Za-z0-9._-]{1,128}');
  }
  const started = Date.now();
  const finish = (raw, meta) => normalizeVerification(raw, { ...meta, durationMs: Date.now() - started });
  const fallbackWarning = 'No Core was answering, so this ran in a short-lived CLI Core.';
  const failureMessage = (err) => (err instanceof Error ? err.message : String(err)).slice(0, 400);

  const core = await probeCore();
  if (core.reachable) {
    try {
      const value = await callCore('verifyChain', { sessionId });
      return finish(value, { via: 'core' });
    } catch (err) {
      // health answered but verifyChain did not: the evidence was never
      // examined. Report that as `unavailable`, not `corrupted`.
      return finish(
        { state: 'unavailable', reason: `The live Core could not verify this chain: ${failureMessage(err)}` },
        { via: 'core' },
      );
    }
  }

  try {
    assertFallbackSafe(core);
  } catch (err) {
    if (!(err instanceof BridgeError)) throw err;
    // A socket exists but did not answer, and starting a second Core beside it
    // is unsafe. No verification channel remains, so no conclusion is drawn.
    return finish(
      { state: 'unavailable', reason: `Verification could not run: ${failureMessage(err)}` },
      { via: 'none', warning: 'No verification channel was available.' },
    );
  }

  let result;
  try {
    result = await runCli('verify-chain', { sessionId }, { timeoutMs: 20_000 });
  } catch (err) {
    return finish(
      { state: 'unavailable', reason: `The short-lived CLI Core could not run verification: ${failureMessage(err)}` },
      { via: 'cli', warning: fallbackWarning },
    );
  }
  const parsed = parseJsonOutput(result);
  if (!parsed.ok) {
    return finish(
      {
        state: 'unavailable',
        reason: `The short-lived CLI Core did not return a readable verification result: ${parsed.reason}`,
      },
      { via: 'cli', warning: fallbackWarning },
    );
  }
  return finish(parsed.value, { via: 'cli', warning: fallbackWarning });
}

async function evaluatePolicy(body) {
  const { capability, resourceType, resourceValue } = body || {};
  if (typeof capability !== 'string' || capability.length === 0) {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'capability is required');
  }
  if (resourceType !== 'path' && resourceType !== 'command') {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'resourceType must be "path" or "command"');
  }
  if (typeof resourceValue !== 'string' || resourceValue.length === 0 || /[\u0000-\u001f]/.test(resourceValue)) {
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'resourceValue must be printable and non-empty');
  }
  const resource = resourceType === 'path'
    ? { type: 'path', value: resourceValue.slice(0, 512) }
    : { type: 'command', name: resourceValue.slice(0, 256) };

  const core = await probeCore();
  const started = Date.now();
  if (core.reachable) {
    const value = await callCore('evaluatePolicy', { capability, resource });
    return { via: 'core', durationMs: Date.now() - started, decision: value.decision, reason: value.reason };
  }
  assertFallbackSafe(core);
  const result = await runCli(
    'evaluate-policy',
    { capability, resourceType, resourceValue: resourceType === 'path' ? resource.value : resource.name },
    { timeoutMs: 20_000 },
  );
  const parsed = parseJsonOutput(result);
  if (!parsed.ok) {
    throw new BridgeError(502, 'DECISION_UNREADABLE', parsed.reason, {
      exitCode: result.exitCode,
      stderr: result.stderr.slice(0, 1200),
    });
  }
  return {
    via: 'cli',
    durationMs: Date.now() - started,
    decision: parsed.value.decision,
    reason: parsed.value.reason,
    warning: 'No Core was answering, so this ran in a short-lived CLI Core.',
  };
}

async function checkpoints() {
  const result = await runCli('checkpoint-list', {}, { timeoutMs: 20_000 });
  const parsed = parseJsonOutput(result);
  if (!parsed.ok) {
    return {
      available: false,
      error: { code: 'CHECKPOINT_UNREADABLE', message: parsed.reason, stderr: result.stderr.slice(0, 800), exitCode: result.exitCode },
      checkpoints: [],
      durationMs: result.durationMs,
    };
  }
  const list = Array.isArray(parsed.value) ? parsed.value.slice(0, 200) : [];
  return {
    available: true,
    error: null,
    checkpoints: list.map((entry) => ({
      id: typeof entry.id === 'string' ? entry.id : null,
      label: typeof entry.label === 'string' ? entry.label : null,
      timestamp: typeof entry.timestamp === 'string' ? entry.timestamp : null,
      commitHash: typeof entry.commitHash === 'string' ? entry.commitHash : null,
      projectId: typeof entry.projectId === 'string' ? entry.projectId : null,
      includedCount: Number(entry.includedCount) || 0,
      excludedCount: Number(entry.excludedCount) || 0,
    })),
    durationMs: result.durationMs,
  };
}

function launchPreflight(body) {
  const { runtime, roots } = body || {};
  const blockers = [];
  const notes = [];

  if (runtime !== 'claude') {
    if (runtime === 'kilo') {
      return {
        runtime,
        allowed: false,
        argv: null,
        blockers: ['The interface offers no Kilo launch path. Managed Kilo CLI sessions are exercised by tests/L1 in the working tree; no release claim is made, and Kilo Desktop integration is NO-GO.'],
        notes: [],
      };
    }
    throw new BridgeError(400, 'INVALID_ARGUMENT', 'runtime must be "claude"');
  }

  const claudePath = which('claude');
  if (!claudePath) blockers.push('Claude Code is not on PATH; the adapter would refuse to launch.');

  const rootList = Array.isArray(roots) ? roots.filter((root) => typeof root === 'string' && root.length > 0) : [];
  if (rootList.length === 0) blockers.push('At least one protected root is required.');
  for (const root of rootList) {
    if (!path.isAbsolute(root)) blockers.push(`Protected root must be absolute: ${root}`);
    else if (!fs.existsSync(root)) blockers.push(`Protected root does not exist: ${root}`);
    else if (root === '/') blockers.push('Refusing to protect the filesystem root.');
  }

  const argv = [
    'kavach', 'launch', 'claude',
    ...rootList.flatMap((root) => ['--protect', root]),
    '--',
  ];

  notes.push('KAVACH binds the session to the process the Core creates, so the Core must be running first.');
  notes.push('The launcher runs an interactive terminal agent. This interface composes and copies the command; it does not proxy an agent TTY.');

  return {
    runtime,
    allowed: blockers.length === 0,
    executable: claudePath,
    argv: argv.map((part) => (part.includes(' ') ? `"${part}"` : part)).join(' '),
    roots: rootList,
    blockers,
    notes,
  };
}

function json(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body),
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

function readBody(req) {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > MAX_BODY) {
    // Drain what the client is already sending, then answer 413: rejecting while
    // the upload is still in flight can make the client see a reset instead of
    // the error it needs to show.
    return new Promise((resolve, reject) => {
      const refuse = () => reject(new BridgeError(413, 'BODY_TOO_LARGE', 'request body exceeds 64 KiB'));
      req.on('data', () => {});
      req.on('end', refuse);
      req.on('error', refuse);
    });
  }
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new BridgeError(413, 'BODY_TOO_LARGE', 'request body exceeds 64 KiB'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new BridgeError(400, 'MALFORMED_JSON', 'request body was not valid JSON'));
      }
    });
    req.on('error', reject);
  });
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function serveStatic(req, res, pathname) {
  const dist = path.join(DESKTOP_ROOT, 'dist');
  const target = pathname === '/' ? '/index.html' : pathname;
  const resolved = path.resolve(dist, `.${target}`);
  if (!resolved.startsWith(dist + path.sep) && resolved !== path.join(dist, 'index.html')) {
    return false;
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) return false;
  const ext = path.extname(resolved).toLowerCase();
  res.writeHead(200, {
    'content-type': MIME[ext] || 'application/octet-stream',
    'cache-control': ext === '.html' ? 'no-store' : 'public, max-age=3600',
    'x-content-type-options': 'nosniff',
  });
  fs.createReadStream(resolved).pipe(res);
  return true;
}

async function route(req, res, url) {
  const { pathname, searchParams } = url;

  if (req.method === 'GET') {
    switch (pathname) {
      case '/api/health': {
        return json(res, 200, { ok: true, data: { bridge: 'up', uptimeMs: Date.now() - startedAt } });
      }
      case '/api/state': {
        return json(res, 200, { ok: true, data: await buildState() });
      }
      case '/api/overview': {
        return json(res, 200, { ok: true, data: await buildOverview() });
      }
      case '/api/sessions': {
        const result = listSessions();
        return json(res, 200, { ok: true, data: result });
      }
      case '/api/events': {
        const result = listEvents({
          sessionId: searchParams.get('session'),
          types: searchParams.getAll('type'),
          query: searchParams.get('q') ?? '',
          limit: Number(searchParams.get('limit') ?? 100),
          offset: Number(searchParams.get('offset') ?? 0),
        });
        return json(res, 200, { ok: true, data: result });
      }
      case '/api/checkpoints': {
        return json(res, 200, { ok: true, data: await checkpoints() });
      }
      case '/api/receipts': {
        return json(res, 200, { ok: true, data: readReceipts(50) });
      }
      case '/api/diagnostics': {
        return json(res, 200, { ok: true, data: await runPreflight() });
      }
      case '/api/runtimes': {
        const kiloPath = which('kilo');
        const claudePath = which('claude');
        return json(res, 200, {
          ok: true,
          data: {
            claude: { installed: Boolean(claudePath), path: claudePath, managed: true, verified: true, note: 'Managed launch requires a running Core and a protected root.' },
            kilo: {
              installed: Boolean(kiloPath),
              path: kiloPath,
              // No managed Kilo launch path is offered from this interface.
              managed: false,
              verified: false,
              note: "No Kilo launch path is offered. Working tree: managed Kilo CLI sessions are exercised by tests/L1 (npm run prove:managed). Kilo Desktop is NO-GO; this is not a release claim.",
            },
          },
        });
      }
      default: {
        if (pathname.startsWith('/api/events/')) {
          const id = decodeURIComponent(pathname.slice('/api/events/'.length));
          const result = getEvent(id);
          if (!result || !result.available) {
            return json(res, 404, { ok: false, error: { code: 'NOT_FOUND', message: 'No such event in this evidence store' } });
          }
          if (!result.event) {
            return json(res, 404, { ok: false, error: { code: 'NOT_FOUND', message: 'No such event in this evidence store' } });
          }
          return json(res, 200, { ok: true, data: { event: result.event } });
        }
        if (!serveStatic(req, res, pathname)) {
          return json(res, 404, { ok: false, error: { code: 'NOT_FOUND', message: 'No such route' } });
        }
        return undefined;
      }
    }
  }

  if (req.method === 'POST') {
    if (req.headers['x-kavach-ui'] !== '1') {
      return json(res, 403, { ok: false, error: { code: 'FORBIDDEN', message: 'missing x-kavach-ui header' } });
    }
    const body = await readBody(req);
    switch (pathname) {
      case '/api/chain/verify': {
        return json(res, 200, { ok: true, data: await verifyChain(body.sessionId) });
      }
      case '/api/policy/evaluate': {
        return json(res, 200, { ok: true, data: await evaluatePolicy(body) });
      }
      case '/api/launch/preflight': {
        return json(res, 200, { ok: true, data: launchPreflight(body) });
      }
      case '/api/diagnostics/run': {
        return json(res, 200, { ok: true, data: await runPreflight() });
      }
      default:
        return json(res, 404, { ok: false, error: { code: 'NOT_FOUND', message: 'No such route' } });
    }
  }

  return json(res, 405, { ok: false, error: { code: 'METHOD_NOT_ALLOWED', message: `${req.method} is not allowed here` } });
}

const server = http.createServer((req, res) => {
  // A browser tab from another origin must not be able to drive this bridge.
  const origin = req.headers.origin;
  if (origin && !config.allowedOrigins.has(origin)) {
    return json(res, 403, { ok: false, error: { code: 'ORIGIN_REFUSED', message: `origin ${origin} is not allowed` } });
  }
  const url = new URL(req.url || '/', `http://${config.host}:${config.port}`);
  route(req, res, url)
    .catch((err) => {
      if (err instanceof BridgeError) {
        return json(res, err.status, {
          ok: false,
          error: { code: err.code, message: err.message, detail: err.detail },
        });
      }
      return json(res, 500, {
        ok: false,
        error: { code: 'BRIDGE_ERROR', message: err && err.message ? err.message : 'bridge failure' },
      });
    })
    .catch(() => { try { res.destroy(); } catch { /* client is gone */ } });
});

server.listen(config.port, config.host, () => {
  process.stdout.write(`[kavach-ui] bridge listening on http://${config.host}:${config.port}\n`);
  process.stdout.write(`[kavach-ui] instance=${config.instanceLabel} db=${config.dbPath}\n`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

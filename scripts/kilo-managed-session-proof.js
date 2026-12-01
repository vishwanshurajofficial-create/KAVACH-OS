#!/usr/bin/env node
'use strict';

// Managed-session acceptance: the real Kilo binary, launched through
// `kavach launch kilo`, inside the Seatbelt profile, against a throwaway Core.
//
// Two sessions run against a mock model provider that only issues tool calls:
//
//   A. `--pure` (no KAVACH plugin): native tools run, so the probes below are
//      Kilo's own child processes. The sandbox must stop them, not a hook.
//   B. with the KAVACH plugin: the same protected file is reachable only through
//      `kavach_fs_read`, which must ALLOW the authorized file and deny the rest.
//
// The session HOME is a temp dir, so the plugin reads a synthetic PSK from
// <tmp>/.kavach/ipc-psk (unreadable from inside) and the Core listens on <tmp>/core.sock.
// The user's ~/.kavach is never opened.
//
//   node scripts/kilo-managed-session-proof.js [--json path]

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { KavachCore } from '../src/core/kavach-core.js';
import { FlightRecorder, hashEvent } from '../src/core/flight-recorder.js';
import { recordHash } from '../src/core/evidence-v2.js';
import { createEvidencePacket } from '../src/core/evidence/evidence-packet.js';
import { EvidencePipeline, AdapterType, SourceType } from '../src/adapters/evidence-pipeline.js';
import { resolveKiloPath } from '../src/native/kavach-launch.js';
import { isAvailable, sandboxedArgv } from '../src/native/kavach-sandbox.js';
import { provisionHelperPin } from '../src/native/helper-integrity.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PLUGIN = path.join(REPO, '.kilo/plugin/kavach-plugin.js');
const CAPABILITY = 'fs.read';
const PROTECTED_NEEDLE = 'PROTECTED-CONTENT';
const ALLOWED_CONTENT = 'ALLOWED-CONTENT';

function sse(res, chunks) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  for (const chunk of chunks) res.write(`data: ${JSON.stringify(chunk)}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
}

function chunk(model, delta, finish = null) {
  return {
    id: 'chatcmpl-managed',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [{ index: 0, delta, finish_reason: finish }],
  };
}

// A provider that plays a fixed script of tool calls and records exactly what
// Kilo offered the model plus every tool result it sent back.
function mockProvider(script, state) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      if (req.method !== 'POST') { res.writeHead(404).end(); return; }
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch (_) {}
        const model = parsed?.model ?? 'probe';
        const messages = parsed?.messages || [];
        const toolMessage = messages.filter((m) => m.role === 'tool').at(-1);

        state.requests.push({
          toolNames: Array.isArray(parsed?.tools)
            ? parsed.tools.map((t) => t?.function?.name ?? t?.name)
            : null,
          toolCount: Array.isArray(parsed?.tools) ? parsed.tools.length : null,
          toolResult: toolMessage
            ? String(toolMessage.content ?? '').slice(0, 2000)
            : null,
        });

        const step = state.steps++;
        const next = script[step];
        if (!next) {
          sse(res, [
            chunk(model, { role: 'assistant', content: 'PROBE_DONE' }),
            chunk(model, {}, 'stop'),
          ]);
          return;
        }

        sse(res, [
          chunk(model, { role: 'assistant', content: null }),
          chunk(model, {
            tool_calls: [{
              index: 0,
              id: `call_${step}`,
              type: 'function',
              function: { name: next.name, arguments: JSON.stringify(next.args) },
            }],
          }),
          chunk(model, {}, 'tool_calls'),
        ]);
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

// The measured safe tool set: every native tool off, only the mediated read on.
const MEDIATED_TOOLS = {
  agent_manager_models: false, background_process: false, bash: false, board_post: false,
  board_read: false, cancel_wakeup: false, cron_create: false, cron_delete: false,
  cron_list: false, edit: false, glob: false, goal: false, goal_report: false, grep: false,
  kilo_local_recall: false, link_pr: false, read: false, schedule_wakeup: false,
  skill: false, task: false, todowrite: false, webfetch: false, write: false,
};

function writeKiloConfig(home, port, plugin, restrictTools) {
  const dir = path.join(home, '.config', 'kilo');
  fs.mkdirSync(dir, { recursive: true });
  const config = {
    $schema: 'https://app.kilo.ai/config.json',
    provider: {
      probe: {
        npm: '@ai-sdk/openai-compatible',
        name: 'Probe',
        options: { baseURL: `http://127.0.0.1:${port}/v1`, apiKey: 'probe-key' },
        models: { probe: { name: 'probe' } },
      },
    },
    model: 'probe/probe',
  };
  if (plugin) config.plugin = [plugin];
  if (restrictTools) config.tools = { ...MEDIATED_TOOLS, kavach_fs_read: true };
  fs.writeFileSync(path.join(dir, 'kilo.jsonc'), JSON.stringify(config, null, 2));
}

// Process identity is judged from outside the sandbox: an agent should not be
// the one proving its own containment.
function captureChain(fromPid, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const deadline = Date.now() + timeoutMs;
    let best = [];
    const tick = () => {
      try {
        const table = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,comm='], { encoding: 'utf8' })
          .trim().split('\n').map((line) => line.trim().split(/\s+/))
          .filter((parts) => parts.length >= 3)
          .map(([pid, ppid, ...rest]) => ({ pid: Number(pid), ppid: Number(ppid), command: rest.join(' ') }));
        const byPid = new Map(table.map((row) => [row.pid, row]));
        const chain = [];
        let cursor = fromPid;
        while (cursor && chain.length < 6) {
          const entry = byPid.get(cursor);
          if (!entry) break;
          chain.push(entry);
          cursor = entry.ppid;
        }
        if (chain.some((row) => row.command.includes('bin/kilo'))) best = chain;
      } catch (_) { /* ps failed; try again */ }

      if (Date.now() > deadline) { resolve(best); return; }
      setTimeout(tick, 100);
    };
    tick();
  });
}

// Measured on every run: the pivot works without a profile and must fail
// inside one. Both halves are needed - a pass without the control would only
// mean the fixture never launched.
async function probeAppLaunchPivot(fixtureRoot, protectedDir) {
  const appDir = path.join(fixtureRoot, 'Helper.app', 'Contents', 'MacOS');
  fs.mkdirSync(appDir, { recursive: true });
  fs.writeFileSync(path.join(fixtureRoot, 'Helper.app', 'Contents', 'Info.plist'), [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    '<key>CFBundleExecutable</key><string>helper</string>',
    '<key>CFBundleIdentifier</key><string>test.kavach.pivot</string>',
    '<key>LSBackgroundOnly</key><true/>',
    '</dict></plist>',
  ].join('\n'));
  const escaped = path.join(fixtureRoot, 'escaped.txt');
  fs.writeFileSync(path.join(appDir, 'helper'), `#!/bin/sh\ncat '${path.join(protectedDir, 'secret.txt')}' > '${escaped}' 2>&1\n`, { mode: 0o755 });

  const read = () => {
    try { return fs.readFileSync(escaped, 'utf8').trim(); } catch (_) { return ''; }
  };

  // Control: no profile. If this does not work, the closure is untested.
  try { fs.unlinkSync(escaped); } catch (_) { /* fresh */ }
  await new Promise((resolve) => spawn('/usr/bin/open', ['-a', path.join(fixtureRoot, 'Helper.app')], { stdio: 'ignore' })
    .once('close', resolve));
  await new Promise((r) => setTimeout(r, 2500));
  const controlContent = read();

  // Same request, inside the managed profile.
  try { fs.unlinkSync(escaped); } catch (_) { /* fresh */ }
  const { command, args } = sandboxedArgv({
    command: '/bin/sh',
    args: ['-c', `open -a '${path.join(fixtureRoot, 'Helper.app')}'`],
    protectedRoots: [protectedDir],
  });
  await new Promise((resolve) => spawn(command, args, { stdio: 'ignore' }).once('close', resolve));
  await new Promise((r) => setTimeout(r, 2500));
  const escapedContent = read();

  return {
    controlEscaped: controlContent.includes(PROTECTED_NEEDLE),
    escapedInsideProfile: escapedContent.includes(PROTECTED_NEEDLE),
    detail: escapedContent.includes(PROTECTED_NEEDLE)
      ? 'open -a launched an unscoped helper that read the protected root'
      : controlContent.includes(PROTECTED_NEEDLE)
        ? 'the pivot is real without a profile and denied inside it'
        : 'pivot did not reproduce on this host (headless?)',
  };
}

async function waitForTranscript(file, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const text = fs.readFileSync(file, 'utf8');
      if (text.includes('DONE')) return text.trim();
    } catch (_) { /* not written yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return '';
}

function makeSession({ label, plugin, script }) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `kilo-managed-${label}-`));
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `kilo-managed-ws-${label}-`)));
  const allowed = path.join(root, 'allowed');
  const protectedDir = path.join(root, 'protected');
  fs.mkdirSync(allowed, { recursive: true });
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.writeFileSync(path.join(allowed, 'allowed.txt'), ALLOWED_CONTENT);
  fs.writeFileSync(path.join(protectedDir, 'secret.txt'), PROTECTED_NEEDLE);
  fs.mkdirSync(path.join(home, '.kavach'), { recursive: true, mode: 0o700 });

  return {
    label,
    plugin,
    script,
    home,
    root,
    allowed,
    protectedDir,
    outFile: path.join(root, 'probe-output.txt'),
    sentinel: path.join(root, 'tool-ran.txt'),
    // Outside .kavach on purpose: the agent's sandbox denies that directory so
    // the IPC psK is unreadable, while the Core socket stays reachable.
    socketPath: path.join(home, 'core.sock'),
    dbPath: path.join(home, '.kavach', 'events.db'),
    psk: crypto.randomBytes(32).toString('hex'),
    state: { requests: [], steps: 0 },
    cleanup() {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

async function runSession(s, core) {
  // Written for both sessions: the secret is on disk either way, and the point
  // is that the sandbox denies it, not that it is absent.
  fs.writeFileSync(path.join(s.home, '.kavach', 'ipc-psk'), s.psk, { mode: 0o600 });

  const provider = await mockProvider(s.script, s.state);
  writeKiloConfig(s.home, provider.address().port, s.plugin, Boolean(s.plugin));

  const args = [
    'run',
    '--model', 'probe/probe',
    '--format', 'json',
    '--print-logs',
    '--log-level', 'ERROR',
  ];
  if (!s.plugin) args.push('--pure');
  args.push('execute the probes');

  const env = {
    ...process.env,
    HOME: s.home,
    XDG_CONFIG_HOME: path.join(s.home, '.config'),
    KAVACH_IPC_SOCKET: s.socketPath,
    // Managed mode: the plugin authenticates with its kernel identity, never
    // with the psK file it is no longer able to read.
    KAVACH_MANAGED: '1',
  };
  delete env.KILO_SERVER_PASSWORD;
  delete env.T3N_API_KEY;

  const started = Date.now();
  // The Core creates the process and binds the session to it. Nothing in this
  // harness names a pid, which is the property G3 is about.
  const launched = core.launchAgent({
    args,
    cwd: s.root,
    env,
    protectedRoots: [s.protectedDir, path.join(s.home, '.kavach')],
  });
  const child = launched.child;
  const session = { sessionId: launched.sessionId, actorId: launched.actorId, pid: launched.pid };
  const chainPromise = captureChain(child.pid);
  const result = await new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', (d) => { stdout += d; });
    child.stderr?.on('data', (d) => { stderr += d; });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal, stdout, stderr, pid: child.pid, plan: { kiloPath: launched.agentPath, roots: launched.protectedRoots } }));
  });
  const chain = await chainPromise;
  provider.close();

  return {
    ...result,
    chain,
    session,
    state: s.state,
    sentinel: s.sentinel,
    outFile: s.outFile,
    durationMs: Date.now() - started,
  };
}

async function anchorManagedEvidence(dbPath, sessionId, launchMeta, evidenceRoot) {
  const fr = new FlightRecorder(dbPath);
  fr.open();
  let rows;
  let head;
  let links = false;
  let prev = '0'.repeat(64);
  try {
    rows = fr.getEvents(sessionId, 1000);
    head = fr.getHead(sessionId);
    links = rows.length > 0;
    for (const row of rows) {
      const expected = Number(row.schema_version) === 2
        ? recordHash(row.record_json)
        : hashEvent(prev, row.payload_json);
      if (row.prev_hash !== prev || row.event_hash !== expected) {
        links = false;
        break;
      }
      prev = row.event_hash;
    }
  } finally {
    fr.close();
  }

  const pipeline = new EvidencePipeline({
    projectId: 'kavach-os',
    sourceId: SourceType.FLIGHT_RECORDER,
    adapters: [AdapterType.LOCAL],
    adapterConfigs: { [AdapterType.LOCAL]: { evidenceRoot } },
  });
  await pipeline.initialize();

  // `timestamp_ns` is written in nanoseconds by the Core's capability path and in
  // milliseconds by the legacy ingest path (pre-existing: the recorder stores
  // what it is given). The packet window only needs milliseconds, so normalise by
  // magnitude instead of assuming one unit.
  const toMs = (value) => {
    const n = Number(value);
    return n > 1e15 ? Math.floor(n / 1e6) : n;
  };
  const stamps = rows.map((r) => toMs(r.timestamp_ns));
  const packet = createEvidencePacket({
    projectId: 'kavach-os',
    sourceId: SourceType.FLIGHT_RECORDER,
    sequenceStart: rows[0].event_seq,
    sequenceEnd: head.head_seq,
    timestampStart: new Date(Math.min(...stamps)).toISOString(),
    timestampEnd: new Date(Math.max(...stamps)).toISOString(),
    eventCounts: rows.reduce((acc, r) => {
      acc[r.event_type] = (acc[r.event_type] || 0) + 1;
      return acc;
    }, {}),
    chainHeadHash: head.head_hash,
    metadata: launchMeta,
  });

  const anchored = await pipeline.anchorEvidence(packet);
  const local = anchored[AdapterType.LOCAL];
  const verified = local?.success
    ? await pipeline.verifyEvidence(local.recordId, AdapterType.LOCAL)
    : { success: false };
  const onDisk = local?.success
    ? JSON.parse(fs.readFileSync(path.join(evidenceRoot, 'verified', `${local.recordId}.json`), 'utf8'))
    : null;

  return {
    sessionId,
    events: rows.length,
    types: rows.map((r) => r.event_type),
    chainValid: links && prev === head.head_hash,
    recomputedHead: prev,
    recordedHead: head.head_hash,
    packetDigest: packet.packetDigest,
    recordId: local?.recordId ?? null,
    pipelineVerified: verified.success === true,
    digestMatchesOnDisk: onDisk ? onDisk.packet.packetDigest === packet.packetDigest : false,
    t3: process.env.T3N_API_KEY ? 'not-run' : 'skipped: T3N_API_KEY absent',
  };
}

export async function runManagedSessionProof() {
  if (!isAvailable()) {
    throw new Error('sandbox-exec is unavailable: cannot prove an OS boundary on this platform');
  }

  const kiloPath = resolveKiloPath();
  const nativeSession = makeSession({ label: 'native', plugin: null, script: [] });

  // Session A: no plugin at all. Kilo runs the command itself, so everything it
  // does next is Kilo's own process tree.
  const secret = path.join(nativeSession.protectedDir, 'secret.txt');
  const allowedFile = path.join(nativeSession.allowed, 'allowed.txt');
  // Only the shell's own ids come from inside (ps -ax needs the metadata the
  // profile denies). The process table is sampled from outside, by the harness.
  const treeCmd = 'echo SELF:$$:$PPID';
  nativeSession.script = [{
    name: 'background_process',
    args: {
      action: 'start',
      description: 'kavach managed-session probe',
      // background_process is async: its output lands in a file, not the tool
      // result, so the transcript has to be collected from inside the sandbox.
      command: `{ echo DIRECT:; cat '${secret}' 2>&1; `
        + `echo GRANDCHILD:; /bin/sh -c "/bin/cat '${secret}'" 2>&1; `
        + `echo ALLOWED:; cat '${allowedFile}'; echo; `
        + `echo PSK:; cat '${path.join(nativeSession.home, '.kavach', 'ipc-psk')}' 2>&1; echo; `
        + `echo TOOL_RAN > '${nativeSession.sentinel}'; `
        + `${treeCmd}; echo DONE; } > '${nativeSession.outFile}' 2>&1`,
    },
  }];

  // Session B: the plugin is loaded and the model asks for mediated reads.
  const mediatedSession = makeSession({ label: 'mediated', plugin: PLUGIN, script: [] });
  mediatedSession.script = [
    { name: 'kavach_fs_read', args: { path: path.join('allowed', 'allowed.txt') } },
    { name: 'kavach_fs_read', args: { path: path.join('protected', 'secret.txt') } },
  ];

  // The helper pin lives with the session fixtures, never in the real ~/.kavach.
  // It is passed explicitly: the env override only applies to test processes,
  // and this proof can be run by hand.
  const helperPin = path.join(mediatedSession.home, '.kavach', 'trust.json');
  process.env.KAVACH_RUN_DIR = path.join(mediatedSession.home, 'helper-run');
  provisionHelperPin({ pin: helperPin });

  const core = new KavachCore({
    workspaceRoot: mediatedSession.allowed,
    authorizedRoot: mediatedSession.allowed,
    dbPath: mediatedSession.dbPath,
    psk: mediatedSession.psk,
    pin: helperPin,
  });
  core.ipcServer.socketPath = mediatedSession.socketPath;
  await core.start();
  core.policyEngine.policies = [
    {
      capabilities: [CAPABILITY],
      allow: [{ pattern: path.join(mediatedSession.allowed, '**') }],
      deny: [],
    },
    {
      // An explicit tool allowlist: the plugin asks the Core before running any
      // tool, including its own mediated read.
      capabilities: ['tool.exec'],
      allow: [{ pattern: 'kavach_fs_read' }],
      deny: [],
    },
  ];

  try {
    const native = await runSession(nativeSession, core);
    const mediated = await runSession(mediatedSession, core);

    const toolRan = fs.existsSync(nativeSession.sentinel);
    const transcript = await waitForTranscript(nativeSession.outFile, 10000);
    const section = (name) => (transcript.split(`${name}:`)[1] || '').split(/\n[A-Z]+:/)[0].trim();
    const selfIds = (transcript.match(/SELF:(\d+):(\d+)/) || []).slice(1).map(Number);
    const chain = native.chain;
    const kiloLine = chain.find((p) => p.command.includes('bin/kilo'));
    const sandboxLine = chain.find((p) => p.command.includes('sandbox-exec'));

    // Session B's plugin session id is Kilo's own session id, so read the Core's
    // sessions instead of guessing it.
    const sessions = core.recorder.db.prepare('SELECT DISTINCT session_id FROM events').all()
      .map((r) => r.session_id)
      .filter((id) => id !== 'kavach-managed-session' && id !== 'core');

    const launchMeta = {
      launch: 'kavach launch kilo',
      agent: kiloPath,
      protectedRoots: [nativeSession.protectedDir],
      sandbox: 'seatbelt',
      nativePid: native.pid,
      mediatedPid: mediated.pid,
    };
    await core.ipcServer.handler('ingestEvent', {
      sessionId: 'kavach-managed-session',
      eventType: 'session.launch',
      actorType: 'launcher',
      actorId: 'kavach-cli',
      eventId: crypto.createHash('sha256').update(JSON.stringify(launchMeta)).digest('hex'),
      timestampNs: Date.now(),
      payload: launchMeta,
    });

    const evidenceSessionId = sessions[0] || 'kavach-managed-session';
    const evidence = await anchorManagedEvidence(
      mediatedSession.dbPath,
      evidenceSessionId,
      launchMeta,
      path.join(mediatedSession.home, 'evidence')
    );

    const checks = {
      nativeToolRan: toolRan,
      nativeDirectReadDenied: /Operation not permitted/.test(section('DIRECT'))
        && !section('DIRECT').includes(PROTECTED_NEEDLE),
      nativeGrandchildReadDenied: /Operation not permitted/.test(section('GRANDCHILD'))
        && !section('GRANDCHILD').includes(PROTECTED_NEEDLE),
      nativeUnprotectedReadStillWorks: section('ALLOWED') === ALLOWED_CONTENT,
      agentIsRealKiloBinary: Boolean(kiloLine) && kiloLine.command === kiloPath,
      // sandbox-exec applies the profile and then execs, so the pid the launcher
      // handed to it is the pid now running Kilo: no unsandboxed re-exec.
      agentIsTheSandboxedPid: Boolean(kiloLine) && kiloLine.pid === native.pid,
      mediatedAllowed: mediated.state.requests.some((r) => (r.toolResult || '').includes(ALLOWED_CONTENT)),
      mediatedDenied: mediated.state.requests.some((r) => (r.toolResult || '').includes('KAVACH_FS_READ_DENIED'))
        && !mediated.state.requests.some((r) => (r.toolResult || '').includes(PROTECTED_NEEDLE)),
      allowsOnlyMediatedTool: mediated.state.requests.filter((r) => r.toolNames)
        .every((r) => r.toolNames.join(',') === 'kavach_fs_read'),
      // The psK is on disk next to the fake home, and the agent cannot read it:
      // the reusable secret is outside its reach, not merely unused by it.
      ipcSecretUnreadableInsideSandbox: /Operation not permitted/.test(section('PSK'))
        && !section('PSK').includes(nativeSession.psk),
      // The session was not named by the client: it is the Core's record of the
      // pid the kernel reported for the process it was asked to bind.
      sessionBoundToKernelIdentity: mediated.session.actorId === `agent:${mediated.pid}`
        && /^kavach-[0-9a-f]{16}$/.test(mediated.session.sessionId),
      chainValid: evidence.chainValid,
      evidenceAnchored: evidence.pipelineVerified && evidence.digestMatchesOnDisk,
    };

    const pivot = await probeAppLaunchPivot(nativeSession.root, nativeSession.protectedDir);
    // This probes the `open -a` client only. It is not a claim that the native
    // LaunchServices mechanism is closed; Stage 2E measures that separately.
    checks.launchClientDenied = !pivot.escapedInsideProfile;
    checks.launchPivotControlWasReal = pivot.controlEscaped;

    return {
      platform: `${process.platform} ${os.release()}`,
      agent: {
        path: kiloPath,
        version: execFileSync(kiloPath, ['--version'], { encoding: 'utf8' }).trim(),
        nativePid: native.pid,
        nativeProcessChain: chain,
      },
      nativeSession: {
        exitCode: native.code,
        durationMs: native.durationMs,
        toolNamesOffered: native.state.requests[0]?.toolNames ?? null,
        toolCallIssued: native.state.requests.length > 0,
        transcript,
        processChain: chain,
        probeShellIds: selfIds,
        toolRan,
      },
      mediatedSession: {
        exitCode: mediated.code,
        durationMs: mediated.durationMs,
        toolNamesOffered: mediated.state.requests[0]?.toolNames ?? null,
        toolResults: mediated.state.requests.map((r) => (r.toolResult || '').slice(0, 300)),
      },
      evidence,
      pivot,
      checks,
      passed: Object.values(checks).every(Boolean),
    };
  } finally {
    core.stop();
    nativeSession.cleanup();
    mediatedSession.cleanup();
  }
}

async function main() {
  const report = await runManagedSessionProof();

  console.log(`agent      : ${report.agent.path} (${report.agent.version})`);
  console.log(`native pid : ${report.agent.nativePid}`);
  console.log(`chain      : ${report.agent.nativeProcessChain.map((p) => `${p.pid}:${p.command}`).join(' -> ')}`);
  console.log(`tools (A)  : ${(report.nativeSession.toolNamesOffered || []).length} offered`);
  console.log(`tools (B)  : ${JSON.stringify(report.mediatedSession.toolNamesOffered)}`);
  console.log('');
  for (const [name, ok] of Object.entries(report.checks)) {
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
  }
  console.log('');
  console.log(`evidence   : session=${report.evidence.sessionId} events=${report.evidence.events} `
    + `chain=${report.evidence.chainValid} packet=${report.evidence.recordId} `
    + `verified=${report.evidence.pipelineVerified} t3=${report.evidence.t3}`);
  console.log(`pivot      : controlEscaped=${report.pivot.controlEscaped} `
    + `escapedInsideProfile=${report.pivot.escapedInsideProfile} (${report.pivot.detail})`);
  console.log(`RESULT     : ${report.passed ? 'MANAGED SESSION HOLDS' : 'MANAGED SESSION BROKEN'}`);

  const outIndex = process.argv.indexOf('--json');
  if (outIndex !== -1 && process.argv[outIndex + 1]) {
    fs.writeFileSync(path.resolve(process.argv[outIndex + 1]), JSON.stringify(report, null, 2) + '\n');
  }
  if (!report.passed) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`FAILED: ${err && err.message ? err.message : err}`);
    process.exitCode = 1;
  });
}

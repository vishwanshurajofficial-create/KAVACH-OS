'use strict';

// Phase I-C: the Claude Code integration surface.
//
// Three things are asserted here, and none of them trusts the runtime:
//
//   * the contract refuses a `tool.exec` request that is really a path or a
//     command line, so a tool permission can never be read as a content grant;
//   * a tool decision is policy only: ALLOW carries no content, ever;
//   * the hook and MCP bridges fail closed when the Core is unreachable, and a
//     descendant is admitted by kernel ancestry rather than by anything it says
//     about itself.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';

import { KavachCore } from '../src/core/kavach-core.js';
import { processIdentity } from '../src/ipc/peer-identity.js';
import { ManagedExecutionSupervisor } from '../src/runtime/supervisor.js';
import { createSeatbeltBackend } from '../src/runtime/isolation.js';
import { createReferenceAdapter } from '../src/runtime/adapters/reference.js';
import { parseCapabilityRequest, CAPABILITY_OPERATIONS } from '../src/runtime/contract.js';
import {
  createClaudeCodeAdapter,
  buildManagedSettings,
  buildManagedMcpConfig,
  CLAUDE_READ_TOOL,
} from '../src/runtime/adapters/claude-code.js';

const REPO = path.resolve(import.meta.dirname, '..');
const HOOK = path.join(REPO, 'src/native/kavach-claude-hook.js');
const MCP = path.join(REPO, 'src/native/kavach-mcp-serve.js');
const REFERENCE_AGENT = path.join(REPO, 'proofs/phase-i/agent/reference-agent.mjs');
const DESCENDANT = path.join(REPO, 'test/fixtures/descendant-client.mjs');

function makeRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-i-c-test-'));
  const protectedRoot = path.join(root, 'protected');
  fs.mkdirSync(path.join(protectedRoot, 'allow'), { recursive: true });
  fs.writeFileSync(path.join(protectedRoot, 'allow', 'ok.txt'), 'ALLOWED-TEXT\n');
  return { root, protectedRoot: fs.realpathSync(protectedRoot) };
}

async function startCore({ root, protectedRoot, policies }) {
  const core = new KavachCore({
    workspaceRoot: protectedRoot,
    authorizedRoot: protectedRoot,
    dbPath: path.join(root, 'events.db'),
    pin: path.join(process.env.KAVACH_HOME, 'trust.json'),
    isolatedTestDb: true,
    psk: 'i-c-test-psk-not-a-secret',
  });
  await core.start();
  core.policyEngine.policies = policies;
  return core;
}

test('contract: tool.exec takes a tool name, never a path or a command line', () => {
  const allowed = parseCapabilityRequest({
    requestId: 'r-1',
    operation: CAPABILITY_OPERATIONS.TOOL_EXEC,
    resource: { type: 'command', value: CLAUDE_READ_TOOL },
  });
  assert.equal(allowed.ok, true);
  assert.equal(allowed.request.resource.type, 'command');

  for (const resource of [
    { type: 'path', value: '/etc/passwd' },
    { type: 'command', value: 'bash -c "id"' },
    { type: 'command', value: '/usr/bin/env' },
    { type: 'command', value: '' },
  ]) {
    const parsed = parseCapabilityRequest({
      requestId: 'r-2', operation: CAPABILITY_OPERATIONS.TOOL_EXEC, resource,
    });
    assert.equal(parsed.ok, false, `accepted ${JSON.stringify(resource)}`);
    assert.equal(parsed.code, 'MALFORMED_RESOURCE');
  }

  // And the read operation does not accept a tool name as a path-shaped request.
  const asRead = parseCapabilityRequest({
    requestId: 'r-3', operation: CAPABILITY_OPERATIONS.FS_READ, resource: { type: 'command', value: 'Read' },
  });
  assert.equal(asRead.ok, false);
  assert.equal(asRead.code, 'MALFORMED_RESOURCE');
});

test('core: a tool decision is policy only and never carries content', async () => {
  const { root, protectedRoot } = makeRoot();
  const core = await startCore({
    root,
    protectedRoot,
    policies: [{ capabilities: ['tool.exec'], allow: [{ pattern: CLAUDE_READ_TOOL }], deny: [] }],
  });
  try {
    const allow = await core.capability({
      requestId: 'tool-allow',
      operation: 'tool.exec',
      resource: { type: 'command', value: CLAUDE_READ_TOOL },
    });
    assert.equal(allow.status, 'ALLOW');
    assert.equal(Object.prototype.hasOwnProperty.call(allow, 'content'), false, 'a tool grant carried content');

    const deny = await core.capability({
      requestId: 'tool-deny',
      operation: 'tool.exec',
      resource: { type: 'command', value: 'SomeToolNoPolicyNames' },
    });
    assert.equal(deny.status, 'DENY');
    assert.equal(deny.code, 'DENY');
    assert.equal(Object.prototype.hasOwnProperty.call(deny, 'content'), false);

    const events = core.recorder.getEvents('core', 200)
      .concat(...core.managedSessionIds.size ? [] : [])
      .filter((e) => e.event_type === 'runtime.capability');
    assert.ok(events.length >= 2, 'no capability evidence was recorded');
    const operations = events.map((e) => JSON.parse(e.payload_json).operation);
    assert.ok(operations.every((op) => op === 'tool.exec'), `unexpected operation set: ${operations}`);
    const decisions = events.map((e) => JSON.parse(e.payload_json).decision);
    assert.ok(decisions.includes('ALLOW') && decisions.includes('DENY'));
  } finally {
    core.stop();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('hook: fails closed with no Core, on malformed input, and on the wrong event', () => {
  const socket = path.join(os.tmpdir(), `kavach-i-c-missing-${process.pid}.sock`);
  const run = (input) => {
    const out = execFileSync(process.execPath, [HOOK], {
      input,
      env: { ...process.env, KAVACH_IPC_SOCKET: socket },
      encoding: 'utf8',
      timeout: 30000,
    });
    return JSON.parse(out).hookSpecificOutput;
  };

  const noCore = run(JSON.stringify({
    hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/tmp/x' }, tool_use_id: 't1',
  }));
  assert.equal(noCore.permissionDecision, 'deny');
  assert.match(noCore.permissionDecisionReason, /Core unavailable|no registered session/i);

  const malformed = run('{not json');
  assert.equal(malformed.permissionDecision, 'deny');

  const wrongEvent = run(JSON.stringify({ hook_event_name: 'PostToolUse', tool_name: 'Read' }));
  assert.equal(wrongEvent.permissionDecision, 'deny');
});

test('mcp: answers the protocol and fails closed when the Core is unreachable', async () => {
  // The bridge is run where it is installed: it imports the managed-channel
  // client, and a copy elsewhere would not resolve that import.
  const socket = path.join(os.tmpdir(), `kavach-i-c-mcp-missing-${process.pid}.sock`);
  const proc = spawn(process.execPath, [MCP], {
    env: { ...process.env, KAVACH_IPC_SOCKET: socket },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const send = (msg) => proc.stdin.write(JSON.stringify(msg) + '\n');
  const read = () => new Promise((resolve) => {
    let buffer = '';
    proc.stdout.on('data', (chunk) => {
      buffer += chunk;
      const line = buffer.split('\n').find((l) => l.trim());
      if (line) resolve(JSON.parse(line));
    });
  });

  try {
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25' } });
    const init = await read();
    assert.equal(init.result.serverInfo.name, 'kavach');

    const listed = read();
    send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = await listed;
    assert.equal(tools.result.tools.length, 1);
    assert.equal(tools.result.tools[0].name, 'kavach_fs_read');

    // A tools/call reply must be a JSON-RPC result, not a bare payload: a bare
    // payload is rejected by the client and drops the whole connection.
    const called = read();
    send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'kavach_fs_read', arguments: { path: '/etc/hosts' } } });
    const call = await called;
    assert.equal(call.jsonrpc, '2.0');
    assert.equal(call.id, 3);
    assert.ok(call.result, `no result envelope: ${JSON.stringify(call)}`);
    assert.equal(call.result.isError, true);
    assert.match(call.result.content[0].text, /Core unavailable|denied/i);
  } finally {
    proc.stdin.end();
    proc.kill();
  }
});

test('descendant: kernel ancestry admits a child of a managed process, and only that', async () => {
  const { root, protectedRoot } = makeRoot();
  const core = await startCore({
    root,
    protectedRoot,
    policies: [{ capabilities: ['tool.exec'], allow: [{ pattern: 'Read' }], deny: [] }],
  });
  let supervisor = null;
  try {
    // A process that is not a descendant: same uid, same machine, no managed
    // ancestor. It must not get a session.
    const outsider = await new Promise((resolve) => {
      const proc = spawn(process.execPath, ['--input-type=module', '-e', `
        import { createIPCClient } from ${JSON.stringify(path.join(REPO, 'src/ipc/ipc-server.js'))};
        const c = createIPCClient({ socketPath: process.env.KAVACH_IPC_SOCKET, managed: true, connectionTimeout: 1500 });
        try { await c.connect(); process.stdout.write(JSON.stringify({ admitted: true, sessionId: c.session?.sessionId ?? null })); }
        catch (err) { process.stdout.write(JSON.stringify({ admitted: false, error: err.message })); }
        finally { try { c.close(); } catch (_) {} process.exit(0); }
      `], {
        env: {
          ...process.env,
          KAVACH_IPC_SOCKET: core.ipcServer.getSocketPath(),
          KAVACH_CORE_PUBLIC_KEY: core.responsePublicKey,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '';
      proc.stdout.on('data', (c) => { out += c; });
      proc.on('exit', () => { try { resolve(JSON.parse(out)); } catch (_) { resolve({ admitted: null, out }); } });
    });
    assert.equal(outsider.admitted, false, `an unrelated process was admitted: ${outsider.sessionId}`);

    // The managed process and its child, through the shipped launch path.
    supervisor = new ManagedExecutionSupervisor({
      isolation: createSeatbeltBackend(),
      launch: (req) => core.launchAgent({
        kiloPath: req.executable,
        args: req.args,
        protectedRoots: req.protectedRoots,
        cwd: protectedRoot,
        env: { KAVACH_DESCENDANT_SCRIPT: DESCENDANT },
        runtime: req.runtime,
      }),
      verify: (pid) => processIdentity(pid, core.peerAuth),
    });
    const run = await supervisor.start(createReferenceAdapter({ agentPath: DESCENDANT }), {
      protectedRoots: [protectedRoot],
      cwd: protectedRoot,
      env: {},
    });
    assert.equal(run.state, 'READY', run.reason);
    const exit = await core.waitForAgent(run.session.pid);
    const report = JSON.parse(exit.stdout.trim());
    assert.equal(report.self.admitted, true);
    assert.equal(report.self.sessionId, run.session.sessionId);
    assert.equal(report.child.admitted, true, `descendant refused: ${report.child.error}`);
    assert.match(report.child.sessionId, new RegExp(`^${run.session.sessionId}\\.d${report.child.pid}$`));
    // The descendant's identity is derived from the kernel, not from the child.
    assert.notEqual(report.child.sessionId, report.self.sessionId);
  } finally {
    if (supervisor && supervisor.state === 'READY') supervisor.stop();
    core.stop();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('adapter: the mediation flags are required and the translation never guesses', () => {
  const adapter = createClaudeCodeAdapter({
    claudePath: process.execPath,
    versionRunner: () => '2.1.330 (Claude Code)',
  });
  const settings = buildManagedSettings({ hookScript: '/tmp/h.mjs', nodePath: process.execPath });
  assert.equal(settings.hooks.PreToolUse.length, 1);
  assert.equal(settings.hooks.PreToolUse[0].hooks[0].command.includes('/tmp/h.mjs'), true);
  const mcp = buildManagedMcpConfig({ serverScript: '/tmp/s.mjs', nodePath: process.execPath });
  assert.equal(mcp.mcpServers.kavach.args[0], '/tmp/s.mjs');

  const complete = ['--settings', '/tmp/s.json', '--mcp-config', '/tmp/m.json', '--strict-mcp-config', '--setting-sources', ''];
  assert.deepEqual(adapter.launchArgs(complete), complete);
  for (const missing of ['--settings', '--mcp-config', '--strict-mcp-config', '--setting-sources']) {
    const partial = complete.filter((token, index) => token !== missing
      && complete[index - 1] !== missing);
    assert.throws(() => adapter.launchArgs(partial), new RegExp(missing), `argv without ${missing} was accepted`);
  }

  // A read tool becomes a read; a built-in becomes a permission question; an
  // unknown tool is refused.
  assert.equal(adapter.translateToolRequest({ tool: CLAUDE_READ_TOOL, args: { path: '/x' } }).operation, 'fs.read');
  const bash = adapter.translateToolRequest({ tool: 'Bash', args: { command: 'id' } });
  assert.equal(bash.operation, 'tool.exec');
  assert.equal(bash.resource.type, 'command');
  assert.equal(adapter.translateToolRequest({ tool: 'Task', args: {} }).operation, 'tool.exec');
  assert.equal(adapter.translateToolRequest({ tool: 'Unknown', args: {} }).code, 'UNSUPPORTED_CAPABILITY');
  // A read tool with no path is a malformed request, not an allow.
  assert.equal(adapter.translateToolRequest({ tool: CLAUDE_READ_TOOL, args: {} }).code, 'MALFORMED_RESOURCE');

  // No policy surface: the adapter declares, it does not decide.
  for (const forbidden of ['evaluatePolicy', 'authorize', 'grant', 'sessionId', 'psk', 'readProtected']) {
    assert.equal(adapter[forbidden], undefined, `adapter exposes ${forbidden}`);
  }
});

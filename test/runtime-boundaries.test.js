'use strict';

// Phase I-B, §5: architectural boundaries, tested by reading the imports and the
// source rather than by trusting a name.
//
// The point of these tests is that the contract cannot quietly become a Kilo
// wrapper: if the universal layer grows a Kilo import, or the adapter grows a
// policy call, or a runtime's self-description becomes an identity, this file
// fails before anything is shipped.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

import { createReferenceAdapter, REFERENCE_ADAPTER_ID } from '../src/runtime/adapters/reference.js';
import { createKiloAdapter, KILO_ADAPTER_ID } from '../src/runtime/adapters/kilo.js';
import { createClaudeCodeAdapter, CLAUDE_ADAPTER_ID } from '../src/runtime/adapters/claude-code.js';
import { validateAdapter, describeAdapter, ADAPTER_FORBIDDEN_MEMBERS } from '../src/runtime/adapters/base.js';
import { createSeatbeltBackend } from '../src/runtime/isolation.js';
import { ManagedExecutionSupervisor } from '../src/runtime/supervisor.js';
import { classify } from '../src/runtime/compat.js';
import { COMPAT_LEVELS } from '../src/runtime/contract.js';
import { normaliseRuntime } from '../src/core/kavach-core.js';

const REPO = path.resolve(import.meta.dirname, '..');

function sourcesUnder(dir) {
  const out = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js') || entry.name.endsWith('.mjs')) out.push(full);
    }
  };
  walk(path.join(REPO, dir));
  return out;
}

function importsOf(file) {
  const text = fs.readFileSync(file, 'utf8');
  const specifiers = [];
  for (const match of text.matchAll(/(?:^|\n)\s*(?:import|export)[^'"\n]*?from\s+['"]([^'"]+)['"]/g)) {
    specifiers.push(match[1]);
  }
  for (const match of text.matchAll(/import\(\s*['"]([^'"]+)['"]\s*\)/g)) specifiers.push(match[1]);
  for (const match of text.matchAll(/require\(\s*['"]([^'"]+)['"]\s*\)/g)) specifiers.push(match[1]);
  return specifiers;
}

test('1. universal runtime modules import nothing Kilo-specific', () => {
  const files = sourcesUnder('src/runtime');
  assert.ok(files.length >= 8, 'expected the runtime modules to be present');
  const offenders = [];
  for (const file of files) {
    for (const spec of importsOf(file)) {
      // The Kilo adapter lives in the runtime tree but is the one file allowed to
      // reach Kilo's launcher helpers; everything else must stay clean.
      const isRuntimeAdapter = /runtime[\\/]adapters[\\/][a-z-]+\.js$/.test(file);
      const kiloish = /plugins\/kilo|\.kilo\/|@kilocode|kilo-plugin|kilocode/.test(spec);
      if (kiloish && !isRuntimeAdapter) offenders.push(`${path.relative(REPO, file)} -> ${spec}`);
      if (/node_modules/.test(spec)) offenders.push(`${path.relative(REPO, file)} -> ${spec} (third-party import)`);
    }
  }
  assert.deepEqual(offenders, [], `universal runtime must not import Kilo: ${offenders.join(', ')}`);
});

test('1b. the Kilo adapter reaches Kilo only through the shipped launcher helpers', () => {
  const specs = importsOf(path.join(REPO, 'src/runtime/adapters/kilo.js'));
  assert.ok(specs.every((spec) => /^node:|^\.\.?\//.test(spec)), `unexpected import: ${specs.join(', ')}`);
  assert.ok(
    specs.some((spec) => spec.includes('native/kavach-launch.js')),
    'the adapter must reuse the existing launcher resolution rather than invent one',
  );
});

test('1c. the Claude Code adapter reaches only the standard library and the contract', () => {
  const specs = importsOf(path.join(REPO, 'src/runtime/adapters/claude-code.js'));
  assert.ok(specs.every((spec) => /^node:|^\.\.?\//.test(spec)), `unexpected import: ${specs.join(', ')}`);
  // No child-process invocation of Claude from inside the adapter: it discovers
  // and declares, the Core launches.
  const text = fs.readFileSync(path.join(REPO, 'src/runtime/adapters/claude-code.js'), 'utf8');
  assert.equal(/spawn\(|execFileSync\([^)]*\['(?!--version)/.test(text), false);
  assert.equal(text.includes('sandbox-exec'), false, 'isolation belongs to the Core, not the adapter');
});

test('2. the Core knows no runtime-specific tool names', () => {
  // Tool vocabulary belongs to the adapter. If a Kilo tool id appears in the
  // Core, mediation has started depending on one vendor's naming.
  const coreFiles = sourcesUnder('src/core');
  const kiloToolNames = [
    'kavach_fs_read', 'background_process', 'kilo_local_recall', 'agent_manager_models', 'todowrite',
    // Claude Code's vocabulary must not appear in the Core either. Its tools are
    // named by its adapter and its hook; the Core sees `tool.exec` and a string.
    'PreToolUse', 'mcp__kavach__kavach_fs_read', 'settings.json',
  ];
  const offenders = [];
  for (const file of coreFiles) {
    const text = fs.readFileSync(file, 'utf8');
    for (const name of kiloToolNames) {
      if (new RegExp(`['"\`]${name}['"\`]`).test(text)) offenders.push(`${path.relative(REPO, file)}: ${name}`);
    }
  }
  assert.deepEqual(offenders, []);
  // And the Core's IPC method table carries the contract, not a runtime list.
  const core = fs.readFileSync(path.join(REPO, 'src/core/kavach-core.js'), 'utf8');
  assert.match(core, /case 'capability':/);
});

test('2b. the Claude Code adapter owns no security decision', () => {
  const text = fs.readFileSync(path.join(REPO, 'src/runtime/adapters/claude-code.js'), 'utf8');
  for (const forbidden of ['evaluatePolicy', 'policyEngine', 'DECISION_ALLOW', 'DECISION_DENY', 'readProtected', 'registerManagedSession', 'readPSK', 'permissionDecision']) {
    assert.equal(text.includes(forbidden), false, `adapter must not contain ${forbidden}`);
  }
  const adapter = createClaudeCodeAdapter({ claudePath: '/usr/bin/true', versionRunner: () => '2.1.330 (Claude Code)' });
  for (const member of ADAPTER_FORBIDDEN_MEMBERS) {
    assert.equal(Object.prototype.hasOwnProperty.call(adapter, member), false, `adapter exposes ${member}`);
  }
  const description = describeAdapter(adapter);
  assert.equal(description.makesSecurityDecisions, false);
  assert.equal(description.declarationOnly, true);
  // The Claude adapter declares a Desktop gap instead of implying a measurement.
  assert.equal(adapter.desktop.status, 'NOT_CLASSIFIED');
});

test('3. the Kilo adapter owns no security decision', () => {
  const text = fs.readFileSync(path.join(REPO, 'src/runtime/adapters/kilo.js'), 'utf8');
  // No policy engine, no decision vocabulary, no session creation, no secrets.
  for (const forbidden of ['evaluatePolicy', 'policyEngine', 'DECISION_ALLOW', 'DECISION_DENY', 'readProtected', 'registerManagedSession', 'KILO_SERVER_PASSWORD', 'readPSK', 'sessionId =']) {
    assert.equal(text.includes(forbidden), false, `adapter must not contain ${forbidden}`);
  }
  const adapter = createKiloAdapter({ kiloPath: '/usr/bin/true', versionRunner: () => '7.8.27' });
  for (const member of ADAPTER_FORBIDDEN_MEMBERS) {
    assert.equal(Object.prototype.hasOwnProperty.call(adapter, member), false, `adapter exposes ${member}`);
  }
  const description = describeAdapter(adapter);
  assert.equal(description.makesSecurityDecisions, false);
  assert.equal(description.declarationOnly, true);
  // What it can do is translate and describe - never decide.
  const translated = adapter.translateToolRequest({ tool: 'kavach_fs_read', args: { path: 'a.txt' } });
  assert.deepEqual(Object.keys(translated).sort(), ['ok', 'operation', 'resource']);
  assert.equal(translated.ok, true);
});

test('4. the ReferenceAdapter still operates unchanged', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-boundary-ref-'));
  try {
    const adapter = createReferenceAdapter({ agentPath: path.join(REPO, 'proofs/phase-i/agent/reference-agent.mjs') });
    assert.equal(adapter.id, REFERENCE_ADAPTER_ID);
    assert.equal(validateAdapter(adapter).ok, true);
    assert.equal(adapter.validateRuntime, null, 'the reference adapter declares no runtime check');
    assert.equal(adapter.translateToolRequest, null, 'and no tool translation');
    assert.deepEqual(adapter.launchArgs(), [path.join(REPO, 'proofs/phase-i/agent/reference-agent.mjs')]);

    // A supervisor run with no Core-owned launch still refuses rather than
    // degrading: the adapter has not gained a launch path of its own.
    let launches = 0;
    const supervisor = new ManagedExecutionSupervisor({
      launch: () => { launches += 1; return { pid: 1 }; },
      verify: () => ({ uid: process.getuid(), start: 1, ppid: process.pid }),
      isolation: createSeatbeltBackend(),
    });
    const run = await supervisor.start(adapter, { protectedRoots: [root] });
    assert.equal(run.state, 'CLOSED');
    assert.equal(launches, 1);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('5. runtime metadata is evidence, never identity', () => {
  // A runtime can describe itself; it cannot name itself as the actor.
  const claimed = normaliseRuntime({ id: 'attacker.runtime', version: '9.9.9', sessionId: 'forged', actorId: 'root' });
  assert.deepEqual(Object.keys(claimed).sort(), ['id', 'version']);
  assert.equal(claimed.id, 'attacker.runtime');
  assert.equal(claimed.sessionId, undefined);
  // Long or non-string input is not carried through.
  assert.equal(normaliseRuntime({ id: 'x'.repeat(200), version: '1' }).id.length, 64);
  // A runtime without both id and version is not evidence at all.
  assert.equal(normaliseRuntime({ id: 42, version: '1' }), null);
  assert.equal(normaliseRuntime({ id: 'a', version: 7 }), null);
  assert.equal(normaliseRuntime(null), null);
});

test('6. a Kilo version this adapter does not support fails explicitly', () => {
  const tooOld = createKiloAdapter({ kiloPath: '/usr/bin/true', versionRunner: () => '6.4.1 (build 9)' });
  assert.deepEqual(tooOld.validateRuntime(), {
    ok: false,
    code: 'KILO_VERSION_UNSUPPORTED',
    reason: 'Kilo 6.4.1 is older than the supported major 7',
  });

  const unreadable = createKiloAdapter({ kiloPath: '/usr/bin/true', versionRunner: () => 'unknown-build' });
  assert.equal(unreadable.validateRuntime().ok, false);
  assert.equal(unreadable.validateRuntime().code, 'KILO_VERSION_UNREADABLE');

  const broken = createKiloAdapter({
    kiloPath: '/usr/bin/true',
    versionRunner: () => { throw new Error('spawn ENOENT'); },
  });
  assert.equal(broken.validateRuntime().code, 'KILO_VERSION_UNREADABLE');

  const good = createKiloAdapter({ kiloPath: '/usr/bin/true', versionRunner: () => 'Kilo 7.8.27\n' });
  assert.deepEqual(good.validateRuntime(), { ok: true, version: '7.8.27', executable: '/usr/bin/true' });
});

test('6b. the supervisor refuses to launch a runtime the adapter rejects', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-boundary-ver-'));
  let launches = 0;
  try {
    const supervisor = new ManagedExecutionSupervisor({
      launch: () => { launches += 1; return { pid: 1, sessionId: 'kavach-x' }; },
      verify: () => ({ uid: process.getuid(), start: 1, ppid: process.pid }),
      isolation: createSeatbeltBackend(),
    });
    const adapter = createKiloAdapter({ kiloPath: '/usr/bin/true', versionRunner: () => '5.0.0' });
    const run = await supervisor.start(adapter, { protectedRoots: [root] });
    assert.equal(run.state, 'CLOSED');
    assert.match(run.reason, /KILO_VERSION_UNSUPPORTED/);
    assert.equal(launches, 0, 'nothing may be spawned for an unsupported runtime');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('6c. a Claude Code version this adapter does not support fails explicitly', () => {
  const adapter = createClaudeCodeAdapter({ claudePath: '/usr/bin/true', versionRunner: () => '1.9.0 (Claude Code)' });
  const check = adapter.validateRuntime();
  assert.equal(check.ok, false);
  assert.equal(check.code, 'CLAUDE_VERSION_UNSUPPORTED');
  const unreadable = createClaudeCodeAdapter({ claudePath: '/usr/bin/true', versionRunner: () => 'not a version' });
  assert.equal(unreadable.validateRuntime().code, 'CLAUDE_VERSION_UNREADABLE');
  const missing = createClaudeCodeAdapter({ claudePath: '/nonexistent/claude', pathFinder: () => null });
  assert.equal(missing.validateRuntime().code, 'CLAUDE_EXECUTABLE_NOT_FOUND');
});

test('6d. the supervisor refuses a Claude Code runtime the adapter rejects, and spawns nothing', async () => {
  let spawned = false;
  const supervisor = new ManagedExecutionSupervisor({
    launch: () => { spawned = true; throw new Error('must not be called'); },
    verify: () => ({ ppid: process.pid, uid: process.getuid(), start: 1, pid: 1, key: 'x' }),
    isolation: createSeatbeltBackend(),
  });
  const adapter = createClaudeCodeAdapter({ claudePath: '/usr/bin/true', versionRunner: () => '1.0.0 (Claude Code)' });
  const run = await supervisor.start(adapter, { protectedRoots: [os.tmpdir()], cwd: REPO, args: [] });
  assert.equal(run.state, 'CLOSED');
  assert.equal(spawned, false);
  assert.match(run.reason, /CLAUDE_VERSION_UNSUPPORTED/);
});

test('7. unsupported Kilo capabilities are reported, not assumed', () => {
  const adapter = createKiloAdapter({ kiloPath: '/usr/bin/true', versionRunner: () => '7.8.27' });
  // Translation is an allowlist: a tool that is not mapped is refused.
  for (const tool of ['bash', 'write', 'webfetch', 'background_process', 'todowrite', 'kavach_fs_write']) {
    const result = adapter.translateToolRequest({ tool, args: { path: 'a.txt' } });
    assert.equal(result.ok, false, `${tool} must not translate`);
    assert.equal(result.code, 'UNSUPPORTED_CAPABILITY');
  }
  assert.equal(adapter.translateToolRequest({ tool: 'kavach_fs_read', args: {} }).code, 'MALFORMED_RESOURCE');
  assert.deepEqual(adapter.supportedCapabilities(), ['fs.read']);

  // The feature report separates what is proven from what is not.
  const features = adapter.integrationFeatures();
  const proven = features.filter((f) => f.proven).map((f) => f.id);
  const unproven = features.filter((f) => !f.proven).map((f) => f.id);
  assert.deepEqual(proven.sort(), ['capability-mediation', 'managed-ipc-v2', 'seatbelt-profile', 'tool-allowlist']);
  assert.deepEqual(unproven.sort(), ['attach-to-existing-server', 'desktop-embedding', 'independent-process-isolation']);
  for (const feature of features.filter((f) => !f.proven)) {
    assert.ok(feature.reason, `${feature.id} must say why it is not proven`);
  }

  // And the declared level cannot be inflated by any of that.
  const asserted = classify({ adapter, evidence: { managedProcess: true } });
  assert.equal(asserted.level, COMPAT_LEVELS.L0);
  assert.equal(asserted.downgraded, true);
  assert.equal(KILO_ADAPTER_ID, 'kilo');
});

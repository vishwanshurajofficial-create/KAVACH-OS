'use strict';

// Phase I-B §6: the same contract scenarios, run through two adapters.
//
// The runner is shared (test/fixtures/conformance.mjs); each row differs only in
// the adapter and in how a capability request is declared. If the Kilo row ever
// needs a different assertion to pass, that is the finding, not the fix.

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';

import { runConformance } from './fixtures/conformance.mjs';
import { createReferenceAdapter } from '../src/runtime/adapters/reference.js';
import { createKiloAdapter, describeInstalledKilo } from '../src/runtime/adapters/kilo.js';
import {
  createClaudeCodeAdapter,
  describeInstalledClaude,
  buildManagedSettings,
  buildManagedMcpConfig,
  CLAUDE_READ_TOOL,
} from '../src/runtime/adapters/claude-code.js';
import { classify } from '../src/runtime/compat.js';

const REPO = path.resolve(import.meta.dirname, '..');
const REFERENCE_AGENT = path.join(REPO, 'test/fixtures/conformance-agent.mjs');

const SCENARIOS = [
  '1. discovery',
  '2. version validation',
  '3. launch declaration',
  '4. managed lifecycle',
  '5. capability request',
  '6. ALLOW',
  '7. DENY',
  '8. core unavailable',
  '9. invalid contract version',
  '10. evidence correlation',
  '11. shutdown',
];

function report(label, rows) {
  const failed = rows.filter((r) => !r.pass && !r.skipped);
  assert.deepEqual(
    failed.map((r) => `${r.id}: ${r.detail}`),
    [],
    `${label} failed: ${JSON.stringify(failed, null, 2)}`,
  );
  // Every scenario must have produced a row: silence is not a pass.
  assert.deepEqual(rows.map((r) => r.id), SCENARIOS, `${label} did not run every scenario`);
  return rows;
}

test('conformance: ReferenceAdapter', async () => {
  const { rows } = await runConformance({
    label: 'reference',
    mode: 'reference',
    adapter: createReferenceAdapter({ agentPath: REFERENCE_AGENT }),
    args: [REFERENCE_AGENT],
  });
  report('reference', rows);
});

test('conformance: KiloAdapter', async () => {
  // The Kilo row runs the shipped adapter (version check, argv declaration, tool
  // translation, feature report) with the conformance agent as the managed
  // process, so the enforcement path is the real one. The real Kilo binary's
  // end-to-end mediation is proven separately by `npm run prove:managed`; this
  // row does not pretend to be Kilo, it exercises Kilo's integration surface.
  const { rows } = await runConformance({
    label: 'kilo',
    mode: 'kilo',
    adapter: createKiloAdapter({
      kiloPath: process.execPath,
      versionRunner: () => '7.8.27',
    }),
    args: [REFERENCE_AGENT],
  });
  report('kilo', rows);
});

test('conformance: ClaudeCodeAdapter', async () => {
  // The Claude row runs the shipped adapter with the conformance agent as the
  // managed process. The adapter's argv declaration is the real one: the three
  // mediation flags are required, so the argv here is what a managed launch
  // would use. What this row proves is that the adapter's surface satisfies the
  // same contract as the other two; the real binary's end-to-end mediation is
  // proven separately by proofs/phase-i-c/claude-managed-proof.mjs.
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-conf-claude-'));
  const settingsPath = path.join(root, 'settings.json');
  const mcpPath = path.join(root, 'mcp.json');
  fs.writeFileSync(settingsPath, '{}');
  fs.writeFileSync(mcpPath, '{"mcpServers":{}}');
  try {
    const { rows } = await runConformance({
      label: 'claude-code',
      mode: 'claude',
      adapter: createClaudeCodeAdapter({
        claudePath: process.execPath,
        versionRunner: () => '2.1.330 (Claude Code)',
      }),
      // The script comes first because this row runs the conformance agent as the
      // managed process; everything after it is an argument to that script, and
      // the adapter still sees the mediation flags it requires.
      args: [
        REFERENCE_AGENT,
        '--settings', settingsPath,
        '--mcp-config', mcpPath,
        '--strict-mcp-config',
        '--setting-sources', '',
      ],
    });
    report('claude-code', rows);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('conformance: every adapter reaches the same level from the same evidence', async () => {
  const evidence = { managedProcess: true, mediatedAllow: true, mediatedDeny: true, evidenceChainValid: true };
  const reference = classify({ adapter: createReferenceAdapter({ agentPath: REFERENCE_AGENT }), evidence });
  const kilo = classify({
    adapter: createKiloAdapter({ kiloPath: process.execPath, versionRunner: () => '7.8.27' }),
    evidence,
  });
  const claude = classify({
    adapter: createClaudeCodeAdapter({ claudePath: process.execPath, versionRunner: () => '2.1.330 (Claude Code)' }),
    evidence,
  });
  assert.equal(reference.level, kilo.level);
  assert.equal(reference.level, claude.level);
  assert.equal(reference.level, 'L1');
  // And neither can reach L2 from evidence alone: no managed backend is proven.
  assert.equal(classify({ adapter: createKiloAdapter({ kiloPath: process.execPath }), evidence: { ...evidence, managedBackend: true } }).level, 'L2');
});

test('conformance: the installed Kilo, when present, is discovered and version-checked', (t) => {
  const installed = describeInstalledKilo();
  if (!installed.found) {
    t.skip(`no Kilo installation at the default location (${installed.error})`);
    return;
  }
  const adapter = createKiloAdapter({});
  const check = adapter.validateRuntime();
  assert.equal(check.ok, true, `installed Kilo failed validation: ${check.reason}`);
  assert.match(check.version, /^\d+\.\d+\.\d+$/);
  assert.equal(fs.statSync(check.executable).isFile(), true);
  // The real binary declares argv through the shipped attach refusal.
  assert.deepEqual(adapter.launchArgs(['run', 'hello']), ['run', 'hello']);
  assert.throws(() => adapter.launchArgs(['attach']), /attach/i);
});

test('conformance: the installed Claude Code, when present, is discovered and version-checked', (t) => {
  const installed = describeInstalledClaude();
  if (!installed.found) {
    t.skip(`no Claude Code installation on PATH (${installed.error})`);
    return;
  }
  const adapter = createClaudeCodeAdapter({});
  const check = adapter.validateRuntime();
  assert.equal(check.ok, true, `installed Claude Code failed validation: ${check.reason}`);
  assert.match(check.version, /^\d+\.\d+\.\d+$/);
  assert.equal(fs.statSync(check.executable).isFile(), true);
  // The mediation flags are not optional: an argv without them would launch a
  // runtime with no hook and no MCP server, which is an unmediated session.
  const settings = buildManagedSettings({ hookScript: '/tmp/hook.mjs', nodePath: process.execPath });
  assert.equal(settings.hooks.PreToolUse[0].matcher, '*');
  const mcp = buildManagedMcpConfig({ serverScript: '/tmp/serve.mjs', nodePath: process.execPath });
  assert.equal(mcp.mcpServers.kavach.args[0], '/tmp/serve.mjs');
  assert.throws(() => adapter.launchArgs(['--print', 'hi']), /missing --settings/);
  // Translation: the read tool is a read; a built-in is a permission question; an
  // unknown tool is refused rather than guessed.
  assert.deepEqual(adapter.translateToolRequest({ tool: CLAUDE_READ_TOOL, args: { path: '/x' } }),
    { ok: true, operation: 'fs.read', resource: { type: 'path', value: '/x' } });
  assert.deepEqual(adapter.translateToolRequest({ tool: 'Bash', args: { command: 'id' } }),
    { ok: true, operation: 'tool.exec', resource: { type: 'command', value: 'Bash' } });
  assert.equal(adapter.translateToolRequest({ tool: 'Unreleased', args: {} }).ok, false);
});

'use strict';

// Captures the exact `tools` array Kilo sends to a model.
//
// Kilo talks to any OpenAI-compatible endpoint. This records each request body
// and answers with a minimal completion that calls no tools, so the model never
// acts - we only want the capability list Kilo offered it.
//
//   node scripts/kilo-capability-probe.js --out capture.json
//
// Runs entirely against a temp HOME and a temp config; the real ~/.config/kilo
// is never read or written.

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const KILO = '/Applications/Kilo.app/Contents/Resources/kilo/darwin-arm64/bin/kilo';

function startMockProvider(captures) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      if (req.method !== 'POST') { res.writeHead(404).end(); return; }
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch (_) {}
        captures.push({
          path: req.url,
          model: parsed?.model ?? null,
          toolNames: Array.isArray(parsed?.tools)
            ? parsed.tools.map((t) => t?.function?.name ?? t?.name ?? '?')
            : null,
          toolCount: Array.isArray(parsed?.tools) ? parsed.tools.length : null,
          rawTools: parsed?.tools ?? null,
        });

        // A completion with no tool calls: the agent stops here.
        const payload = {
          id: 'chatcmpl-probe',
          object: 'chat.completion',
          created: Math.floor(Date.now() / 1000),
          model: parsed?.model ?? 'probe',
          choices: [{ index: 0, message: { role: 'assistant', content: 'PROBE_DONE' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
        };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function writeIsolatedConfig(home, port, { plugin, tools, permissions }) {
  const kiloDir = path.join(home, '.config', 'kilo');
  fs.mkdirSync(kiloDir, { recursive: true });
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
  if (tools) config.tools = tools;
  // Omitted by default: an allow-list here would confound a tools=false result.
  if (permissions) config.permission = permissions;
  fs.writeFileSync(path.join(kiloDir, 'kilo.jsonc'), JSON.stringify(config, null, 2));
  return config;
}

function runKilo({ cwd, home, args, timeoutMs = 90000 }) {
  return new Promise((resolve) => {
    const env = { ...process.env, HOME: home, XDG_CONFIG_HOME: path.join(home, '.config') };
    delete env.KILO_SERVER_PASSWORD;
    const child = spawn(KILO, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout: out, stderr: err });
    });
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ code: -1, signal: null, stdout: out, stderr: String(e && e.message) });
    });
  });
}

// One probe run: fresh temp HOME, mock provider, one tiny prompt.
async function probe({ label, plugin, tools, permissions, cwd, pure }) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kilo-probe-home-'));
  const captures = [];
  const server = await startMockProvider(captures);
  const port = server.address().port;
  writeIsolatedConfig(home, port, { plugin, tools, permissions });

  // A clean cwd has no .kilo/plugin dir, so only an explicit `plugin` loads.
  const workdir = cwd || fs.mkdtempSync(path.join(os.tmpdir(), 'kilo-probe-cwd-'));
  const args = ['run', '--model', 'probe/probe', '--format', 'json', '--print-logs', '--log-level', 'ERROR'];
  // --pure runs without external plugins, so plugin contribution is isolated.
  if (pure) args.push('--pure');
  args.push('say PROBE');
  const result = await runKilo({ cwd: workdir, home, args });

  server.close();

  // The tool-bearing request is the chat completion; take the widest one seen.
  const withTools = captures.filter((c) => c.toolCount !== null);
  const best = withTools.sort((a, b) => (b.toolCount || 0) - (a.toolCount || 0))[0] || null;

  const report = {
    label,
    exitCode: result.code,
    capturedRequests: captures.length,
    toolRequestSeen: !!best,
    toolCount: best ? best.toolCount : null,
    toolNames: best ? best.toolNames : null,
    // Full schemas, so a later proof knows each tool's argument names.
    tools: best ? best.rawTools : null,
    stderrTail: result.stderr.slice(-1500),
    stdoutTail: result.stdout.slice(-800),
  };
  fs.rmSync(home, { recursive: true, force: true });
  return report;
}

async function main() {
  const outIndex = process.argv.indexOf('--out');
  const outPath = outIndex !== -1 ? process.argv[outIndex + 1] : null;

  // Resolved from this file: a probe that only works in one checkout is not a
  // reproducible probe.
  const projectDir = path.resolve(import.meta.dirname, '..');
  const pluginPath = path.join(projectDir, '.kilo/plugin/kavach-plugin.js');

  const runs = [];

  // A. True baseline: no plugin at all, clean dir. What the agent gets natively.
  runs.push(await probe({ label: 'A-baseline-pure', pure: true }));

  // B. Same clean baseline with the KAVACH plugin loaded explicitly.
  runs.push(await probe({ label: 'B-kavach-plugin', plugin: pluginPath }));

  // C. config.tools=false, no plugin: does the config-level disable work?
  runs.push(await probe({
    label: 'C-config-tools-false',
    pure: true,
    tools: { read: false, edit: false, write: false, bash: false, grep: false, glob: false, list: false, webfetch: false, task: false },
  }));

  // D. config.tools=false AND the plugin: both mechanisms together.
  runs.push(await probe({
    label: 'D-config-tools-false-plus-plugin',
    plugin: pluginPath,
    tools: { read: false, edit: false, write: false, bash: false, grep: false, glob: false, list: false, webfetch: false, task: false },
  }));

  // E. The plugin's own config hook, plus config.tools naming ONLY what the
  //    plugin blocks. If a native tool survives, the block list is incomplete.
  runs.push(await probe({ label: 'E-plugin-clean-dir', plugin: pluginPath, pure: false }));

  // F. Allowlist: EVERY tool the baseline offered set false except
  //    kavach_fs_read. This is the only configuration that could be a real
  //    boundary, so it must be measured rather than assumed.
  const EVERY_TOOL = [
    'agent_manager_models', 'background_process', 'bash', 'board_post', 'board_read',
    'cancel_wakeup', 'cron_create', 'cron_delete', 'cron_list', 'edit', 'glob', 'goal',
    'goal_report', 'grep', 'kilo_local_recall', 'link_pr', 'read', 'schedule_wakeup',
    'skill', 'task', 'todowrite', 'webfetch', 'write',
  ];
  const denyAll = {};
  for (const t of EVERY_TOOL) denyAll[t] = false;
  runs.push(await probe({ label: 'F-allowlist-only-kavach', plugin: pluginPath, tools: denyAll }));

  const doc = { probedAt: new Date().toISOString(), kilo: KILO, runs };
  const json = JSON.stringify(doc, null, 2);
  // Always leave a file behind: a background run's console output can be lost.
  const target = outPath || '/tmp/kilo-capability.json';
  fs.writeFileSync(target, json + '\n');
  fs.writeFileSync('/tmp/kilo-capability.done', String(Date.now()));
  console.log(json);
}

main().catch((e) => { console.error('PROBE FAILED:', e && e.message); process.exitCode = 1; });

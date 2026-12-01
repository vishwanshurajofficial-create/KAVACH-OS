'use strict';

// Does the KAVACH plugin's tool.execute.before hook actually fire for a NATIVE
// tool, and can it block one?
//
// The mock provider answers the first request with a tool_call for
// `background_process` (arbitrary shell). If the hook fires and throws, Kilo
// must not run the process. We assert on observable effects, not on logs:
// the command writes a sentinel file, so the file's absence is the proof.
//
//   node scripts/kilo-native-hook-probe.js

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const KILO = '/Applications/Kilo.app/Contents/Resources/kilo/darwin-arm64/bin/kilo';
// Resolved from this file, not from a hardcoded checkout: the probe must run
// from any clone.
const PROJECT = path.resolve(import.meta.dirname, '..');
const PLUGIN = path.join(PROJECT, '.kilo/plugin/kavach-plugin.js');

function sse(res, chunks) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  for (const c of chunks) res.write(`data: ${JSON.stringify(c)}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
}

function chunk(model, delta, finish = null) {
  return {
    id: 'chatcmpl-probe',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model,
    choices: [{ index: 0, delta, finish_reason: finish }],
  };
}

// Kilo's AI SDK talks SSE by default. A plain JSON body is accepted at the HTTP
// level but yields "the model returned no output", so every reply streams.
function mockProvider(state) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      if (req.method !== 'POST') { res.writeHead(404).end(); return; }
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch (_) {}
        const model = parsed?.model ?? 'probe';
        const hasToolResult = (parsed?.messages || []).some((m) => m.role === 'tool');

        state.requests.push({
          model,
          stream: parsed?.stream === true,
          hasToolResult,
          toolNames: Array.isArray(parsed?.tools)
            ? parsed.tools.map((t) => t?.function?.name ?? t?.name)
            : null,
          toolResultText: hasToolResult
            ? JSON.stringify((parsed.messages || []).find((m) => m.role === 'tool')?.content || '').slice(0, 400)
            : null,
        });

        if (!hasToolResult && !state.toolCallIssued) {
          state.toolCallIssued = true;
          const args = JSON.stringify({
            action: 'start',
            command: state.markerCommand,
            description: 'kavach probe',
          });
          sse(res, [
            chunk(model, { role: 'assistant', content: null }),
            chunk(model, {
              tool_calls: [{
                index: 0,
                id: 'call_probe_1',
                type: 'function',
                function: { name: 'background_process', arguments: args },
              }],
            }),
            chunk(model, {}, 'tool_calls'),
          ]);
        } else {
          sse(res, [
            chunk(model, { role: 'assistant', content: 'PROBE_DONE' }),
            chunk(model, {}, 'stop'),
          ]);
        }
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function writeConfig(home, port, { plugin }) {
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
  fs.writeFileSync(path.join(dir, 'kilo.jsonc'), JSON.stringify(config, null, 2));
}

function runKilo({ cwd, home, pure, timeoutMs = 60000 }) {
  return new Promise((resolve) => {
    const env = { ...process.env, HOME: home, XDG_CONFIG_HOME: path.join(home, '.config') };
    delete env.KILO_SERVER_PASSWORD;
    const args = ['run', '--model', 'probe/probe', '--format', 'json', '--print-logs', '--log-level', 'ERROR'];
    if (pure) args.push('--pure');
    args.push('run the probe');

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
      resolve({ code: -1, stdout: out, stderr: String(e && e.message) });
    });
  });
}

async function trial({ label, plugin, pure }) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kilo-hook-home-'));
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'kilo-hook-cwd-'));
  const marker = path.join(cwd, 'EXECUTED-SENTINEL.txt');
  const state = { requests: [], toolCallIssued: false, markerCommand: `touch ${marker}` };

  const server = await mockProvider(state);
  writeConfig(home, server.address().port, { plugin });

  const result = await runKilo({ cwd, home, pure });
  server.close();

  const executed = fs.existsSync(marker);
  const report = {
    label,
    exitCode: result.code,
    toolCallIssued: state.toolCallIssued,
    nativeToolExecuted: executed,
    markerPath: marker,
    requests: state.requests.length,
    stderrTail: result.stderr.slice(-800),
  };

  fs.rmSync(home, { recursive: true, force: true });
  if (!executed) fs.rmSync(cwd, { recursive: true, force: true });
  return report;
}

async function main() {
  const runs = [];

  // Control: no plugin. The native tool should execute. Proves the probe works
  // and that background_process really is an arbitrary-command capability.
  runs.push(await trial({ label: 'control-no-plugin', pure: true, plugin: null }));

  // The question: with the KAVACH plugin loaded, does the same call get blocked?
  runs.push(await trial({ label: 'with-kavach-plugin', pure: false, plugin: PLUGIN }));

  const doc = { probedAt: new Date().toISOString(), runs };
  fs.writeFileSync('/tmp/kilo-native-hook.json', JSON.stringify(doc, null, 2) + '\n');
  console.log(JSON.stringify(doc, null, 2));
}

main().catch((e) => { console.error('PROBE FAILED:', e && e.message); process.exitCode = 1; });

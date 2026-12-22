// One command to run the console: the bridge and the renderer, side by side.
// Both are killed together, so no orphaned Core-facing process is left behind.

import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');

const children = [];

function start(name, command, args) {
  const child = spawn(command, args, {
    cwd: root,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: process.env,
  });
  children.push(child);
  const prefix = name === 'bridge' ? '\x1b[32m[bridge]\x1b[0m' : '\x1b[36m[vite]\x1b[0m';
  const relay = (stream) => (chunk) => {
    for (const line of chunk.toString('utf8').split('\n')) {
      if (line.trim().length > 0) stream.write(`${prefix} ${line}\n`);
    }
  };
  child.stdout.on('data', relay(process.stdout));
  child.stderr.on('data', relay(process.stderr));
  child.on('exit', (code) => {
    if (code && code !== 0) {
      process.stderr.write(`${prefix} exited with code ${code}\n`);
    }
  });
  return child;
}

function shutdown() {
  for (const child of children) {
    try { child.kill('SIGTERM'); } catch { /* already gone */ }
  }
  setTimeout(() => process.exit(0), 300).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

start('bridge', process.execPath, [path.join(root, 'bridge', 'server.mjs')]);
start('vite', process.execPath, [path.join(root, 'node_modules', 'vite', 'bin', 'vite.js'), '--host', '127.0.0.1']);

process.stdout.write('\nKAVACH Security Command Centre\n');
process.stdout.write('  renderer  http://127.0.0.1:5273\n');
process.stdout.write('  bridge    http://127.0.0.1:8791\n\n');

// Tests for the one module that starts a process.
//
// Everything here runs the real spawn path against a fixture "CLI" that records
// its own argv, so an argv-injection attempt would show up as a started process
// rather than as a formatted error.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-cli-test-'));
const argvFile = path.join(dir, 'argv.json');

const fixture = path.join(dir, 'fake-cli.mjs');
fs.writeFileSync(
  fixture,
  `import fs from 'node:fs';
const args = process.argv.slice(2);
if (process.env.FAKE_ARGV_FILE) fs.writeFileSync(process.env.FAKE_ARGV_FILE, JSON.stringify(args));
const mode = process.env.FAKE_MODE || 'ok';
if (mode === 'sleep') await new Promise((resolve) => setTimeout(resolve, 5000));
if (mode === 'bad') { process.stdout.write('KAVACH starting core... not json'); process.exit(0); }
if (mode === 'huge') {
  await new Promise((resolve) => process.stdout.write('x'.repeat(600 * 1024), resolve));
  process.exit(0);
}
if (mode === 'secret') {
  process.stdout.write(JSON.stringify({ ok: true, psk: '0123456789abcdef0123456789abcdef' }));
  process.exit(0);
}
if (mode === 'exit3') { process.stdout.write(JSON.stringify({ ok: false })); process.exit(3); }
process.stdout.write(JSON.stringify({ ok: true, args }));
`,
  { mode: 0o700 },
);

process.env.KAVACH_UI_CLI = fixture;
const { runCli, parseJsonOutput, redact, BridgeError } = await import('../bridge/cli.mjs');

function reset() {
  fs.rmSync(argvFile, { force: true });
  process.env.FAKE_MODE = 'ok';
  process.env.FAKE_ARGV_FILE = argvFile;
}

test('a command outside the allowlist is refused before any process starts', () => {
  reset();
  // Argument and allowlist validation is synchronous: the refusal happens
  // before a promise (and therefore a process) can exist.
  assert.throws(() => runCli('rm-rf', {}), (err) => {
    assert.ok(err instanceof BridgeError);
    assert.equal(err.code, 'UNKNOWN_COMMAND');
    assert.equal(err.status, 400);
    return true;
  });
  assert.equal(fs.existsSync(argvFile), false);
});

test('a shell-injection attempt in a session id is refused and starts nothing', () => {
  reset();
  for (const candidate of ['x; touch /tmp/pwned', 'x && rm -rf /', '$(whoami)', '../escape']) {
    assert.throws(() => runCli('get-events', { sessionId: candidate }), (err) => {
      assert.equal(err.code, 'INVALID_ARGUMENT');
      return true;
    });
  }
  assert.equal(fs.existsSync(argvFile), false);
});

test('valid arguments are passed as an argv array, never through a shell', async () => {
  reset();
  const result = await runCli('evaluate-policy', {
    capability: 'fs.read',
    resourceType: 'path',
    resourceValue: '/Users/example/project',
  });
  assert.equal(result.exitCode, 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(argvFile, 'utf8')), [
    'evaluate-policy',
    'fs.read',
    'path',
    '/Users/example/project',
  ]);
  assert.deepEqual(JSON.parse(result.stdout).args, [
    'evaluate-policy',
    'fs.read',
    'path',
    '/Users/example/project',
  ]);
});

test('a valid session id is passed through unchanged', async () => {
  reset();
  const result = await runCli('count-events', { sessionId: 'claude-4f2a1c9e' });
  assert.equal(result.exitCode, 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(argvFile, 'utf8')), ['count-events', 'claude-4f2a1c9e']);
});

test('an unsupported resource type is refused', () => {
  reset();
  assert.throws(
    () => runCli('evaluate-policy', { capability: 'fs.read', resourceType: 'url', resourceValue: 'https://x' }),
    (err) => err.code === 'INVALID_ARGUMENT',
  );
  assert.equal(fs.existsSync(argvFile), false);
});

test('a checkpoint id must be hex', async () => {
  reset();
  assert.throws(() => runCli('checkpoint-inspect', { checkpointId: 'nope' }), (err) => err.code === 'INVALID_ARGUMENT');
  const ok = await runCli('checkpoint-inspect', { checkpointId: 'a'.repeat(16) });
  assert.equal(ok.exitCode, 0);
});

test('a command that overruns its timeout is killed and reported as 124', async () => {
  reset();
  process.env.FAKE_MODE = 'sleep';
  const result = await runCli('health', {}, { timeoutMs: 250 });
  assert.equal(result.timedOut, true);
  assert.equal(result.exitCode, 124);
});

test('a non-zero exit is returned, not thrown', async () => {
  reset();
  process.env.FAKE_MODE = 'exit3';
  const result = await runCli('health', {});
  assert.equal(result.exitCode, 3);
  assert.equal(result.timedOut, false);
});

test('output beyond the cap is truncated', async () => {
  reset();
  process.env.FAKE_MODE = 'huge';
  const result = await runCli('get-events', { sessionId: 's-1' });
  assert.equal(result.truncated, true);
});

test('a backend secret is redacted before it can reach the renderer', async () => {
  reset();
  process.env.FAKE_MODE = 'secret';
  const result = await runCli('health', {});
  assert.match(result.stdout, /\[redacted\]/);
  assert.doesNotMatch(result.stdout, /0123456789abcdef0123456789abcdef/);
  assert.equal(redact('authorization: Bearer abcdefghijklmnopqrstuvwx').includes('abcdefghijklmnopqrstuvwx'), false);
  assert.equal(redact('Bearer abcdefghijklmnopqrstuvwx').includes('abcdefghijklmnopqrstuvwx'), false);
});

test('malformed JSON is reported as missing data, and interleaved output is recovered', () => {
  const bad = parseJsonOutput({ stdout: 'KAVACH starting core... not json' });
  assert.equal(bad.ok, false);
  assert.equal(bad.value, null);

  const mixed = parseJsonOutput({ stdout: 'warn: log line\n{"ok":true,"value":42}\nwarning: tail' });
  assert.equal(mixed.ok, true);
  assert.deepEqual(mixed.value, { ok: true, value: 42 });

  const empty = parseJsonOutput({ stdout: '' });
  assert.equal(empty.ok, false);
});

test('a missing CLI is reported as unavailable, never as empty data', async () => {
  const cliModule = await import('../bridge/cli.mjs');
  const config = (await import('../bridge/config.mjs')).config;
  const original = config.cliPath;
  config.cliPath = path.join(dir, 'does-not-exist.mjs');
  try {
    await assert.rejects(cliModule.runCli('health', {}), (err) => {
      assert.equal(err.code, 'CLI_UNAVAILABLE');
      assert.equal(err.status, 503);
      return true;
    });
  } finally {
    config.cliPath = original;
  }
});

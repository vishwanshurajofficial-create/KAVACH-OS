// Preflight diagnostics.
//
// This build of the CLI exposes no `doctor` command, so the interface cannot
// "turn doctor into a screen". What it can do — and does — is run the checks that
// actually gate this installation: is the runtime new enough, is the CLI
// executable, is the state directory intact, is the shared key present, is a Core
// answering, can the checkpoint store be read. Every result below is measured at
// request time. Nothing is cached and nothing is assumed.
//
// Installation health is not security approval. The UI says that next to the
// summary, not in a footnote.

import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.mjs';
import { cliAvailable, runCli, parseJsonOutput } from './cli.mjs';
import { probeCore } from './core.mjs';

const PASS = 'PASS';
const FAIL = 'FAIL';
const SKIP = 'SKIP';
const NOT_SUPPORTED = 'NOT_SUPPORTED';

function which(binary) {
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const candidate = path.join(dir, binary);
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      }
    } catch { /* keep looking */ }
  }
  return null;
}

function check(id, label, status, detail, extra = {}) {
  return { id, label, status, detail, ...extra };
}

export async function runPreflight() {
  const started = Date.now();
  const checks = [];

  // 1 — platform
  if (process.platform === 'darwin' && process.arch === 'arm64') {
    checks.push(check('platform', 'Supported platform', PASS, `macOS on Apple Silicon (${process.arch})`));
  } else if (process.platform === 'darwin') {
    checks.push(check('platform', 'Supported platform', FAIL, `macOS ${process.arch} is outside the supported platform. Only Apple Silicon is tested.`));
  } else {
    checks.push(check('platform', 'Supported platform', NOT_SUPPORTED, `${process.platform}/${process.arch}: the security implementation targets macOS Apple Silicon. Windows and Linux are not implemented.`));
  }

  // 2 — runtime
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  checks.push(
    nodeMajor >= 22
      ? check('runtime', 'Node runtime', PASS, `Node ${process.versions.node} provides node:sqlite`)
      : check('runtime', 'Node runtime', FAIL, `Node ${process.versions.node} lacks node:sqlite (needs 22 or newer)`),
  );

  // 3 — CLI executable
  checks.push(
    cliAvailable()
      ? check('cli', 'CLI executable', PASS, config.cliPath)
      : check('cli', 'CLI executable', FAIL, `Not readable at ${config.cliPath}`),
  );

  // 4 — CLI actually runs
  if (cliAvailable()) {
    try {
      const result = await runCli('usage', {}, { timeoutMs: 10_000 });
      const recognised = /KAVACH OS/.test(result.stdout) && /Usage: kavach/.test(result.stdout);
      checks.push(
        recognised
          ? check('cli-usage', 'CLI usage surface', PASS, `Command surface printed in ${result.durationMs} ms`)
          : check('cli-usage', 'CLI usage surface', FAIL, `Unexpected output (exit ${result.exitCode})`, { evidence: result.stderr.slice(0, 400) }),
      );
    } catch (err) {
      checks.push(check('cli-usage', 'CLI usage surface', FAIL, err.message));
    }
  } else {
    checks.push(check('cli-usage', 'CLI usage surface', SKIP, 'CLI not available to run'));
  }

  // 5/6 — commands the separate local v0.2.0 candidate CLI is described as
  // having, but this build does not implement. Reported as not supported rather
  // than faked; no published release is claimed from this repository.
  checks.push(check('doctor', 'doctor command', NOT_SUPPORTED, 'This CLI build exposes no doctor command. These checks are the interface\'s own preflight.'));
  checks.push(check('status', 'status command', NOT_SUPPORTED, 'This CLI build prints usage for status. Core health is the supported signal.'));

  // 7 — state directory
  try {
    const stat = fs.statSync(config.home);
    checks.push(check('home', 'State directory', PASS, `${config.home} (mode ${(stat.mode & 0o777).toString(8)})`));
  } catch (err) {
    checks.push(
      err.code === 'ENOENT'
        ? check('home', 'State directory', SKIP, `${config.home} does not exist yet; the first Core start creates it`)
        : check('home', 'State directory', FAIL, err.message),
    );
  }

  // 8 — shared key
  try {
    const stat = fs.statSync(config.pskPath);
    const mode = stat.mode & 0o777;
    checks.push(
      mode === 0o600
        ? check('psk', 'IPC shared key', PASS, `Present at ${config.pskPath}, mode 600`)
        : check('psk', 'IPC shared key', FAIL, `Present but mode ${mode.toString(8)} (expected 600)`),
    );
  } catch {
    checks.push(check('psk', 'IPC shared key', FAIL, `Missing at ${config.pskPath}. Run "kavach provision-psk".`));
  }

  // 9 — evidence store
  try {
    const stat = fs.statSync(config.dbPath);
    checks.push(check('evidence-store', 'Evidence store', PASS, `${config.dbPath} · ${(stat.size / 1024).toFixed(1)} KiB`));
  } catch (err) {
    checks.push(
      err.code === 'ENOENT'
        ? check('evidence-store', 'Evidence store', SKIP, `No database at ${config.dbPath}; no event has been recorded yet`)
        : check('evidence-store', 'Evidence store', FAIL, err.message),
    );
  }

  // 10 — Core channel
  const core = await probeCore();
  checks.push(
    core.reachable
      ? check('core', 'Core channel', PASS, `Answered health in ${core.latencyMs} ms on ${config.socketPath}`)
      : check('core', 'Core channel', FAIL, `${core.code}: ${core.detail}`, { hint: 'Start one with KAVACH_IPC_SOCKET=<socket outside ~/.kavach> node src/server.js' }),
  );

  // 11 — checkpoint store
  try {
    const result = await runCli('checkpoint-list', {}, { timeoutMs: 20_000 });
    const parsed = parseJsonOutput(result);
    checks.push(
      parsed.ok && Array.isArray(parsed.value)
        ? check('checkpoints', 'Checkpoint store', PASS, `${parsed.value.length} checkpoint(s) readable`)
        : check('checkpoints', 'Checkpoint store', FAIL, parsed.reason || `exit ${result.exitCode}`, { evidence: result.stderr.slice(0, 400) }),
    );
  } catch (err) {
    checks.push(check('checkpoints', 'Checkpoint store', FAIL, err.message));
  }

  // 12 — helper pin
  try {
    const pin = JSON.parse(fs.readFileSync(path.join(config.home, 'helper-pin.json'), 'utf8'));
    const count = Object.keys(pin).length;
    checks.push(check('helper-pin', 'Native helper pin', PASS, `Pin present with ${count} entr${count === 1 ? 'y' : 'ies'}`));
  } catch (err) {
    checks.push(
      err.code === 'ENOENT'
        ? check('helper-pin', 'Native helper pin', SKIP, 'No helper has been launched on this instalment')
        : check('helper-pin', 'Native helper pin', FAIL, err.message),
    );
  }

  // 13 — sandbox backend
  const sandboxExec = fs.existsSync('/usr/bin/sandbox-exec');
  checks.push(
    sandboxExec
      ? check('sandbox', 'Seatbelt sandbox backend', PASS, '/usr/bin/sandbox-exec present')
      : check('sandbox', 'Seatbelt sandbox backend', FAIL, '/usr/bin/sandbox-exec missing; managed launches cannot be isolated'),
  );

  // 14/15 — agent runtimes
  const claude = which('claude');
  checks.push(
    claude
      ? check('agent-claude', 'Claude Code runtime', PASS, claude)
      : check('agent-claude', 'Claude Code runtime', SKIP, 'Not on PATH; managed Claude launch will be refused'),
  );
  // Kilo is not launchable from this interface, but the runtime is no longer an
  // unproven path: the managed Kilo CLI session is exercised by tests/L1. The
  // probe is still SKIP because nothing here launches it, and Kilo Desktop
  // remains NO-GO for a published release.
  const kilo = which('kilo');
  const kiloNote = 'Managed Kilo CLI sessions are exercised by tests/L1 (npm run prove:managed); Kilo Desktop is NO-GO, and this interface has no Kilo launch path, so it does not present Kilo as protected.';
  checks.push(
    kilo
      ? check('agent-kilo', 'Kilo runtime', SKIP, `${kilo} — present. ${kiloNote}`)
      : check('agent-kilo', 'Kilo runtime', SKIP, `Not on PATH. ${kiloNote}`),
  );

  // 16 — service mode
  checks.push(check('service-mode', 'Privileged service mode', NOT_SUPPORTED, 'This distribution installs a user-space CLI. The privileged service architecture is not installed, and the UI never substitutes A1 for it.'));

  const ran = checks.filter((item) => item.status === PASS).length;
  const failed = checks.filter((item) => item.status === FAIL).length;
  const skipped = checks.filter((item) => item.status === SKIP).length;
  const unsupported = checks.filter((item) => item.status === NOT_SUPPORTED).length;

  return {
    ranAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    checks,
    summary: { total: checks.length, pass: ran, fail: failed, skip: skipped, notSupported: unsupported },
  };
}

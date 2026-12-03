// KAVACH CLI — the user-space command surface (v0.2.0).
//
// Design rules (from the v0.2.0 mission): predictable exit codes, --json where
// meaningful, --help for every command, no shell interpolation (every child is
// spawned with an argv array), no telemetry, no network unless the command is
// explicitly a network command (update). Diagnostics are read-only: doctor
// never changes security settings or state to fix an issue.
//
// Exit codes: 0 ok · 1 error · 2 usage · 3 prerequisite/unsupported · 4 verification.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { SPAWNER_SOCKET } from '../runtime/spawner.js';
import { buildProfile } from '../native/kavach-sandbox.js';

export const EXIT = Object.freeze({ OK: 0, ERROR: 1, USAGE: 2, PREREQ: 3, VERIFY: 4 });

// Versions are identifiers, never paths (F-03). Shared by every command that
// accepts a version.
export const VERSION_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.]+)?$/;

const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const PACKAGE = JSON.parse(fs.readFileSync(path.join(APP_ROOT, 'package.json'), 'utf8'));
export const VERSION = PACKAGE.version;

const PLATFORM = { os: 'darwin', arch: 'arm64' }; // the verified target of this build

function out(json, text) {
  if (json) console.log(JSON.stringify(text, null, 2));
}
function line(json, text) {
  if (!json) console.log(text);
}
// Shown paths abbreviate the home directory: diagnostics are often shared in
// bug reports and an account name is nobody's business (F-14).
function pretty(p) {
  const home = process.env.KAVACH_REAL_HOME || os.homedir();
  if (!p) return p;
  // Installed paths come from realpathSync (e.g. /var -> /private/var), so
  // redact against both the textual home and its resolved form.
  let real = home;
  try { real = fs.realpathSync(home); } catch { /* keep the textual home */ }
  for (const h of new Set([home, real])) {
    if (p.startsWith(h)) return `~${p.slice(h.length)}`;
  }
  return p;
}

// ---------------------------------------------------------------------------
// install layout discovery
// ---------------------------------------------------------------------------

// The install root is derived from this executable's real location — never
// from caller-controlled environment (F-10). Returns <prefix>/share/kavach.
export function deriveInstallRoot(appEntry = process.argv[1]) {
  try {
    const rp = fs.realpathSync(appEntry);
    const m = rp.match(/^(.*\/share\/kavach)\/versions\/[^/]+\/bin\/kavach\.js$/);
    if (m) return m[1];
  } catch { /* not an installed layout */ }
  return null;
}

// The generated shim exports KAVACH_ROOT; a dev checkout is detected by path
// shape. Nothing here guesses: an unknown layout is reported, never assumed.
// Derived location wins over the environment; the env path is a display
// fallback for read-only commands only — destructive commands use
// deriveInstallRoot() and refuse when it fails.
// One canonical layout contract for every consumer (doctor, status, update,
// uninstall, the generated shim): root = <prefix>/share/kavach; versions =
// <root>/versions; current = <root>/current; shim = <prefix>/bin/kavach.
// share/kavach is never appended twice.
export function layoutFromRoot(root) {
  const prefix = path.dirname(path.dirname(root));
  return {
    root,
    prefix,
    bin: path.join(prefix, 'bin', 'kavach'),
    current: path.join(root, 'current'),
    versions: path.join(root, 'versions'),
  };
}

export function installLayout(env = process.env, appRoot = APP_ROOT) {
  const root = deriveInstallRoot()
    || env.KAVACH_ROOT
    || (/[/\\]\.local[/\\]share[/\\]kavach[/\\]versions[/\\]/.test(appRoot)
      ? path.resolve(appRoot, '..', '..')
      : null);
  if (!root) return { installed: false, root: null, prefix: null, bin: null, current: null, versions: null };
  return { installed: true, ...layoutFromRoot(root) };
}

function which(binary, env = process.env) {
  for (const dir of String(env.PATH || '').split(':')) {
    if (!dir) continue;
    const candidate = path.join(dir, binary);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch { /* keep looking */ }
  }
  return null;
}

function claudePath() {
  return process.env.KAVACH_CLAUDE_BIN || which('claude');
}

// Service-principal deployment detection: the privileged deployment places a
// root-owned spawner socket at the fixed path. Absence means the only available
// runtime is the historical A1 managed mode — which the CLI states explicitly.
export function serviceDeploymentPresent() {
  try {
    return fs.statSync(SPAWNER_SOCKET).isSocket();
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

function helpCommand(args, json) {
  const topic = args[0];
  const topics = {
    'launch': 'kavach launch claude [--mode auto|a1|service] [--protect <dir>]... -- [agent args]\n\n'
      + 'Runs a managed agent inside the KAVACH sandbox. The mode banner always states\n'
      + 'which runtime is in use. auto selects service-principal mode only when the\n'
      + 'privileged deployment is present; it NEVER silently falls back to A1.\n'
      + 'service mode is refused in this build (cross-UID guarantees NOT RUN).\n'
      + 'kilo is UNMANAGED/UNVERIFIED and its launch is refused in this build.',
    'doctor': 'kavach doctor [--json]\n\nRead-only diagnostics. Every check is PASS, WARN, FAIL or UNSUPPORTED.\nNever changes state or security settings.',
    'status': 'kavach status [--json]\n\nInstallation, runtime mode, state and evidence overview. Read-only.',
    'demo': 'kavach demo [--json]\n\nDisposable-fixture demonstration: ALLOW, DENY, default-deny, signed decision\nverification, evidence v2 verification, IPC audit, cleanup.',
    'update': 'kavach update --version <v> [--base-url <url>] [--allow-downgrade]\n\nInstall <v> by running that release\'s own pinned installer (the release pin\nauthenticates the artifact), then atomically switch. A failed update leaves the\npreviously active version active — there is NO authenticated rollback: previous\nversion directories are not authenticated (a self-generated manifest proves\nconsistency, not identity). Downgrades are refused unless explicitly requested\nwith --allow-downgrade, and are announced on stdout. Deliberately pinned: no\nauto-discovery, and no caller-supplied digest is accepted. Network command.\nTrust root: GitHub + TLS plus the release-embedded pin — not independent\npublisher authentication (see docs/INSTALLATION.md).',
    'uninstall': 'kavach uninstall [--json]\n\nRemoves only installer-owned files (serialized with install/update via the\nmutation lock). Preserves ~/.kavach state and evidence.',
    'help': 'kavach help [command]',
  };
  if (topic && topics[topic]) {
    line(json, topics[topic]);
    out(json, { topic, usage: topics[topic] });
    return EXIT.OK;
  }
  if (topic) {
    console.error(`kavach: unknown help topic: ${topic}`);
    return EXIT.USAGE;
  }
  const text = `kavach ${VERSION} — experimental, agent-independent security supervisor for AI coding agents

Usage: kavach [--json] <command> [args]

Commands:
  --version, version       Print the version
  help [command]           Show help
  doctor                   Read-only diagnostics (PASS/WARN/FAIL/UNSUPPORTED)
  status                   Installation, runtime mode and state overview
  demo                     Disposable-fixture security demonstration
  update                   Verify and install a version (network)
  uninstall                Remove installer-owned files (preserves state)
  launch claude|kilo ...   Managed agent launch (see: kavach help launch)

Exit codes: 0 ok · 1 error · 2 usage · 3 prerequisite/unsupported · 4 verification

This is experimental security research software. A1 tested; A2/A3/F1
unresolved; cross-UID service-principal protection NOT RUN; production
containment release NO-GO. See SECURITY.md.`;
  line(json, text);
  out(json, { name: 'kavach', version: VERSION, commands: Object.keys(topics).concat(['--version']) });
  return EXIT.OK;
}

function doctorCommand(json) {
  const checks = [];
  const add = (id, status, detail) => checks.push({ id, status, detail });

  add('platform.os', process.platform === 'darwin' ? 'PASS' : 'UNSUPPORTED',
    `detected ${process.platform}; this build supports ${PLATFORM.os} only`);
  const arch = process.arch === 'arm64' ? 'arm64' : process.arch;
  add('platform.arch', arch === PLATFORM.arch ? 'PASS' : 'UNSUPPORTED',
    `detected ${arch}; the verified target is ${PLATFORM.arch} (Apple Silicon). Intel and other`
    + ' architectures are untested and unsupported.');

  const release = spawnSync('/usr/bin/sw_vers', ['-productVersion'], { encoding: 'utf8' });
  const macVersion = (release.stdout || '').trim();
  const major = Number.parseInt(macVersion.split('.')[0], 10);
  add('macos.version', Number.isFinite(major) ? (major >= 12 ? 'PASS' : 'WARN') : 'WARN',
    `macOS ${macVersion || 'unknown'} (native helpers require macOS 12+)`);

  const nodeVersion = Number(process.versions.node.split('.').slice(0, 2).join('.'));
  add('node.version', nodeVersion >= 22.5 ? 'PASS' : 'FAIL', `node ${process.versions.node} (>= 22.5 required for node:sqlite)`);

  const layout = installLayout();
  add('cli.install', layout.installed ? 'PASS' : 'WARN',
    layout.installed ? `installed at ${pretty(layout.root)}` : 'development checkout (not installed via the installer)');

  if (layout.installed) {
    let ownerOk = true;
    let detail = 'user-owned, not group/world-writable';
    for (const dir of [path.dirname(layout.bin), layout.versions]) {
      try {
        const st = fs.statSync(dir);
        if (st.uid !== process.getuid() || (st.mode & 0o022)) ownerOk = false;
      } catch {
        ownerOk = false;
        detail = `missing install directory: ${pretty(dir)}`;
      }
    }
    add('cli.permissions', ownerOk ? 'PASS' : 'FAIL', detail);
  }

  const helperBin = path.join(APP_ROOT, 'src', 'native', 'kavach-peercred');
  const helperMeta = path.join(APP_ROOT, 'src', 'native', 'kavach-peercred.build.json');
  let helperBuilt = false;
  try {
    fs.accessSync(helperBin, fs.constants.X_OK);
    helperBuilt = true;
  } catch { /* not built */ }
  add('helpers.built', helperBuilt ? 'PASS' : 'WARN',
    helperBuilt
      ? 'native peer-identity helper built (required for service mode; A1 mode does not need it)'
      : 'helper not built — run scripts/build-native.sh; only service mode needs it');
  if (helperBuilt) {
    add('helpers.integrity', helperDigestMatches(helperBin, helperMeta) ? 'PASS' : 'FAIL',
      'helper binary matches its build metadata digest (build-consistency check against same-user metadata; not an authenticity check)');
  }

  const clang = which('clang') || fs.existsSync('/usr/bin/clang');
  add('compiler', clang ? 'PASS' : 'WARN',
    clang ? 'clang available (required only to build native helpers)' : 'no clang — install Xcode Command Line Tools to build helpers');

  const claude = claudePath();
  add('claude.cli', claude ? 'PASS' : 'WARN', claude ? `found: ${pretty(claude)}` : 'Claude CLI not found (needed only for `kavach launch claude`)');

  add('runtime.mode', serviceDeploymentPresent() ? 'UNSUPPORTED' : 'PASS',
    serviceDeploymentPresent()
      ? 'a privileged service deployment is present but service-principal mode is not verified in this build (cross-UID guarantees NOT RUN); this CLI refuses to fall back silently — use --mode a1 explicitly'
      : 'historical A1 managed mode available (Seatbelt profile + mediated reads; A1 tested in the documented configuration)');

  const home = process.env.KAVACH_REAL_HOME || os.homedir();
  const policyFile = path.join(home, '.kavach', 'policy.json');
  add('policy', fs.existsSync(policyFile) ? 'PASS' : 'WARN',
    fs.existsSync(policyFile) ? `policy installed: ${pretty(policyFile)}` : 'no policy installed in ~/.kavach');

  const db = path.join(home, '.kavach', 'kavach.db');
  add('evidence', fs.existsSync(db) ? 'PASS' : 'WARN',
    fs.existsSync(db) ? `evidence database present: ${pretty(db)}` : 'no evidence database yet');

  add('sandbox', sandboxEnforces() ? 'PASS' : 'FAIL',
    'behavioral Seatbelt canary: a deny-profile must actually deny');

  const failing = checks.some((c) => c.status === 'FAIL');
  const unsupported = checks.some((c) => c.status === 'UNSUPPORTED');
  if (json) {
    console.log(JSON.stringify({ version: VERSION, checks, summary: { fail: failing, unsupported } }, null, 2));
  } else {
    for (const c of checks) console.log(`${c.status.padEnd(11)} ${c.id.padEnd(18)} ${c.detail}`);
    console.log(`\n${failing ? 'FAIL' : unsupported ? 'UNSUPPORTED' : 'PASS'} — diagnostics are read-only; nothing was changed.`);
  }
  return failing ? EXIT.ERROR : unsupported ? EXIT.PREREQ : EXIT.OK;
}

function helperDigestMatches(bin, meta) {
  try {
    const record = JSON.parse(fs.readFileSync(meta, 'utf8'));
    return record.binarySha256 === crypto.createHash('sha256').update(fs.readFileSync(bin)).digest('hex');
  } catch {
    return false;
  }
}

// Behavioral canary using the house profile builder: a protected root must
// really be unreadable from inside the profile. If the read succeeds, Seatbelt
// is not enforcing and the check FAILS — never assumed from headers.
function sandboxEnforces() {
  if (!fs.existsSync('/usr/bin/sandbox-exec')) return false;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sbx-'));
  try {
    const secret = path.join(tmp, 'secret');
    fs.writeFileSync(secret, 'x');
    const profile = buildProfile([tmp]);
    const probe = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '/bin/sh', '-c', `cat "$1" >/dev/null 2>&1 && exit 1 || exit 0`, 'sh', secret]);
    return probe.status === 0;
  } catch {
    return false;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function statusCommand(json) {
  const layout = installLayout();
  const home = process.env.KAVACH_REAL_HOME || os.homedir();
  const state = {
    kavachHome: path.join(home, '.kavach'),
    policy: fs.existsSync(path.join(home, '.kavach', 'policy.json')),
    evidence: fs.existsSync(path.join(home, '.kavach', 'kavach.db')),
    serviceState: fs.existsSync('/Library/Application Support/KAVACH'),
  };
  const mode = serviceDeploymentPresent()
    ? 'service-deployment-present (service mode unverified in this build)'
    : 'A1 (historical managed mode)';
  const payload = {
    version: VERSION,
    platform: `${PLATFORM.os}-${PLATFORM.arch}`,
    install: layout.installed
      ? { root: pretty(layout.root), activeVersion: safeReadlink(layout.current), bin: pretty(layout.bin) }
      : { root: null, note: 'development checkout' },
    mode,
    state: {
      kavachHome: pretty(state.kavachHome),
      policy: state.policy,
      evidence: state.evidence,
      serviceState: state.serviceState,
    },
    helpers: fs.existsSync(path.join(APP_ROOT, 'src', 'native', 'kavach-peercred')) ? 'built' : 'not built',
    claude: claudePath() ? pretty(claudePath()) : null,
  };
  if (json) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(`kavach ${VERSION} (${payload.platform})`);
    console.log(`install:  ${payload.install.root ? `${payload.install.root} — active ${payload.install.activeVersion || 'unknown'}` : 'development checkout'}`);
    console.log(`mode:     ${mode}`);
    console.log(`state:    ${pretty(state.kavachHome)} (policy: ${state.policy ? 'installed' : 'none'}, evidence: ${state.evidence ? 'present' : 'none'})`);
    console.log(`helpers:  ${payload.helpers}`);
    console.log(`claude:   ${payload.claude || 'not found'}`);
  }
  return EXIT.OK;
}

function safeReadlink(p) {
  try {
    return path.basename(fs.readlinkSync(p));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------

async function launchCommand(args, json) {
  const target = args[0];
  if (target !== 'claude' && target !== 'kilo') {
    console.error('kavach: launch requires claude or kilo (see: kavach help launch)');
    return EXIT.USAGE;
  }
  if (target === 'kilo') {
    // Kilo native tools are UNMANAGED/UNVERIFIED: no managed-mode validation
    // and no containment evidence exist for a kilo launch (see docs/CLI.md).
    // Until an independently verified integration exists, KAVACH refuses it.
    console.error('kavach: kilo launch is refused in this build: kilo native tools are UNMANAGED/UNVERIFIED.');
    console.error('KAVACH provides no verified protection for a kilo launch; no containment guarantee is claimed for it.');
    return EXIT.PREREQ;
  }
  let mode = 'auto';
  const rest = [];
  for (let i = 1; i < args.length; i += 1) {
    if (args[i] === '--mode') {
      mode = args[i + 1];
      i += 1;
    } else {
      rest.push(args[i]);
    }
  }
  if (!['auto', 'a1', 'service'].includes(mode)) {
    console.error(`kavach: unknown mode: ${mode}`);
    return EXIT.USAGE;
  }
  const deployed = serviceDeploymentPresent();
  if (mode === 'service' || (mode === 'auto' && deployed)) {
    // Never fall back to A1 from here: that would silently weaken the boundary
    // the caller asked for. Service mode itself is unverified in this build.
    console.error('kavach: service-principal mode is not available in this build.');
    console.error(deployed
      ? 'a privileged deployment was detected, but cross-UID service-principal protection is NOT RUN and unverified; refusing to use it and refusing to fall back to A1.'
      : 'no privileged deployment found at the fixed spawner socket path.');
    console.error('explicitly request the historical mode with: --mode a1');
    return EXIT.PREREQ;
  }
  line(json, `[kavach] mode: A1 (historical managed mode — Seatbelt-managed ${target}; `
    + 'A1 tested in the documented configuration; A2/A3/F1 unresolved; not a production boundary)');
  if (!claudePath()) {
    console.error('kavach: Claude CLI not found (set KAVACH_CLAUDE_BIN or add claude to PATH)');
    return EXIT.PREREQ;
  }
  // Delegate to the single existing launch implementation (src/cli.js). argv is
  // passed as an array: no shell, no interpolation.
  const child = spawn(process.execPath, [path.join(APP_ROOT, 'src', 'cli.js'), 'launch', target, ...rest], {
    stdio: json ? ['ignore', 'pipe', 'inherit'] : 'inherit',
    cwd: process.cwd(),
    env: process.env,
  });
  return new Promise((resolve) => {
    if (json) child.stdout.on('data', (c) => process.stdout.write(c));
    child.on('error', (err) => { console.error(`kavach: ${err.message}`); resolve(EXIT.ERROR); });
    child.on('close', (code, signal) => resolve(signal ? EXIT.ERROR : (code ?? EXIT.OK)));
  });
}

// ---------------------------------------------------------------------------

// update installs by running the TARGET release's own pinned installer: the
// digest that matters for version X ships inside X's installer. No caller-
// supplied digest is accepted anywhere in this path (F-07).
function updateCommand(args, json) {
  let version = null;
  let allowDowngrade = false;
  // The default is the project's release origin. Mirrors require an explicit
  // --base-url: ambient environment must not redirect the trust anchor (the
  // fetched installer IS the pin carrier for the target version).
  let baseUrl = 'https://github.com/vishwanshurajofficial-create/KAVACH-OS/releases/download';
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--version') { version = args[i + 1]; i += 1; }
    else if (args[i] === '--base-url') { baseUrl = args[i + 1]; i += 1; }
    else if (args[i] === '--allow-downgrade') { allowDowngrade = true; }
    else if (args[i] === '--sha256') {
      console.error('kavach: update does not accept a caller-supplied digest');
      console.error('the target release\'s own installer carries the pinned artifact digest; a caller digest would weaken that trust anchor');
      return EXIT.USAGE;
    } else {
      console.error(`kavach: unknown update argument: ${args[i]}`);
      return EXIT.USAGE;
    }
  }
  if (!version) {
    console.error('kavach: update requires an explicit --version (kavach update --version 0.2.1)');
    console.error('the version is pinned deliberately: automatic version discovery is not part of this release');
    return EXIT.USAGE;
  }
  if (!VERSION_RE.test(version)) {
    console.error(`kavach: not a release version: ${version}`);
    return EXIT.USAGE;
  }
  // R3-5: downgrades are refused by default. The comparison is against the
  // running (active) version; version substitution through a mirror is out of
  // scope for this check and is covered only by the release-embedded pin.
  const parseV = (v) => v.split('-')[0].split('.').map(Number);
  const [a1, a2, a3] = parseV(VERSION);
  const [t1, t2, t3] = parseV(version);
  const older = t1 !== a1 ? t1 < a1 : t2 !== a2 ? t2 < a2 : t3 < a3;
  if (older && !allowDowngrade) {
    console.error(`kavach: refusing to downgrade ${VERSION} -> ${version} (downgrades are never automatic)`);
    console.error('if you really intend this, re-run with --allow-downgrade; the downgrade will be announced on stdout');
    return EXIT.PREREQ;
  }
  if (older) {
    console.log(`kavach: WARNING — explicit DOWNGRADE requested: ${VERSION} -> ${version} (announced here per policy)`);
  }
  const root = deriveInstallRoot();
  const home = process.env.KAVACH_REAL_HOME || os.homedir();
  const prefix = root ? layoutFromRoot(root).prefix : path.join(home, '.local');

  const name = `install-kavach-${version}.sh`;
  const tmp = path.join(os.tmpdir(), `kavach-update-${process.pid}-${name}`);
  try {
    if (baseUrl.startsWith('file://')) {
      fs.copyFileSync(path.join(baseUrl.slice('file://'.length), `v${version}`, name), tmp);
    } else if (baseUrl.startsWith('https://')) {
      const res = spawnSync('/usr/bin/curl', [
        '-fsSL', '--proto', '=https', '--proto-redir', '=https', '--tlsv1.2',
        '--connect-timeout', '30', '--max-time', '300', '--max-filesize', '1048576',
        '-o', tmp, `${baseUrl}/v${version}/${name}`,
      ], { encoding: 'utf8' });
      if (res.status !== 0) {
        console.error(`kavach: failed to download ${name} from ${baseUrl}/v${version}/`);
        return EXIT.ERROR;
      }
    } else {
      console.error('kavach: unsupported base URL scheme (use https://, or file:// for a local mirror)');
      return EXIT.USAGE;
    }
    const script = fs.readFileSync(tmp, 'utf8');
    const pin = script.match(/^PINNED_SHA256="([0-9a-f]{64})"$/m);
    const pinVer = script.match(/^PINNED_VERSION="([^"]*)"$/m);
    if (!pin || !pinVer || pinVer[1] !== version) {
      console.error('kavach: refusing to run an unpinned installer (missing or mismatched embedded release pin)');
      return EXIT.VERIFY;
    }
    line(json, `[kavach] updating to ${version} via its own pinned installer (previous version is kept until validation passes)`);
    const res = spawnSync('/bin/bash', [tmp, '--version', version, '--prefix', prefix, '--base-url', baseUrl], {
      stdio: json ? ['ignore', 'pipe', 'inherit'] : 'inherit',
      env: process.env,
    });
    if (json && res.stdout) process.stdout.write(res.stdout);
    return res.status ?? EXIT.ERROR;
  } catch (err) {
    console.error(`kavach: update failed: ${err.message}`);
    return EXIT.ERROR;
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

function uninstallCommand(args, json) {
  // The deletion root comes from this executable's real location (F-10):
  // caller-controlled environment is never authority to choose what to delete.
  const root = deriveInstallRoot();
  if (!root) {
    console.error('kavach: this build is not installer-managed (no install root derivable from this executable); refusing to delete anything');
    return EXIT.PREREQ;
  }
  const share = path.basename(root);
  const bin = layoutFromRoot(root).bin;
  if (share !== 'kavach' || path.basename(path.dirname(root)) !== 'share') {
    console.error(`kavach: this build is not installer-managed (unexpected install root shape: ${pretty(root)}); refusing to delete anything`);
    return EXIT.PREREQ;
  }
  // R3-6: the same mutation lock serializes uninstall with install/update.
  const lock = path.join(root, '.install.lock');
  try {
    fs.mkdirSync(lock);
  } catch {
    let pid = 'unknown';
    try { pid = fs.readFileSync(path.join(lock, 'pid'), 'utf8').trim(); } catch { /* no pid */ }
    console.error(`kavach: another install/update/uninstall is in progress (lock: ${pretty(lock)}, owner pid ${pid})`);
    console.error('refusing to delete a possibly live lock; if no operation is running, remove that directory and retry');
    return EXIT.ERROR;
  }
  const releaseLock = () => {
    try {
      if (fs.readFileSync(path.join(lock, 'pid'), 'utf8').trim() === String(process.pid)) {
        fs.rmSync(lock, { recursive: true, force: true });
      }
    } catch { /* already gone */ }
  };
  fs.writeFileSync(path.join(lock, 'pid'), String(process.pid));
  try {
    const removed = [];
    for (const target of [bin, root]) {
      try {
        const st = fs.lstatSync(target);
        if (st.isSymbolicLink() || (!st.isDirectory() && target === root)) {
          console.error(`kavach: ${pretty(target)} is not a real directory; refusing to delete it`);
          releaseLock();
          return EXIT.PREREQ;
        }
      } catch { continue; } // absent is fine
      if (target === root) {
        // Installed versions are read-only; restore owner-write so the
        // recursive removal can unlink inside them.
        spawnSync('/bin/chmod', ['-R', 'u+w', target]);
      }
      fs.rmSync(target, { recursive: true, force: true });
      removed.push(target);
    }
    releaseLock();
    const home = process.env.KAVACH_REAL_HOME || os.homedir();
    const preserved = [path.join(home, '.kavach')];
    if (json) {
      console.log(JSON.stringify({ removed: removed.map(pretty), preserved: preserved.map(pretty), note: 'user state and evidence are preserved; system service state is never touched; no privileged cleanup was run' }, null, 2));
    } else {
      for (const p of removed) console.log(`removed  ${pretty(p)}`);
      console.log(`preserved ${pretty(path.join(home, '.kavach'))} (state and evidence)`);
      console.log('preserved /Library/Application Support/KAVACH (system service state — never touched)');
      console.log('no privileged cleanup was run.');
    }
    return EXIT.OK;
  } catch (err) {
    releaseLock();
    console.error(`kavach: uninstall failed: ${err.message}`);
    return EXIT.ERROR;
  }
}

// ---------------------------------------------------------------------------

export async function main(argv = process.argv.slice(2)) {
  const json = argv.includes('--json');
  const args = argv.filter((a) => a !== '--json');
  const command = args[0];

  if (!command || command === 'help' || command === '--help' || command === '-h') {
    return helpCommand(args.slice(1), json);
  }
  if (command === '--version' || command === 'version') {
    if (json) console.log(JSON.stringify({ name: 'kavach', version: VERSION, platform: `${PLATFORM.os}-${PLATFORM.arch}`, node: process.versions.node }, null, 2));
    else console.log(`kavach ${VERSION}`);
    return EXIT.OK;
  }
  if (command === 'doctor') return doctorCommand(json);
  if (command === 'status') return statusCommand(json);
  if (command === 'demo') {
    const { demoCommand } = await import('./demo.mjs');
    return demoCommand(args.slice(1), json);
  }
  if (command === 'update') return updateCommand(args.slice(1), json);
  if (command === 'uninstall') return uninstallCommand(args.slice(1), json);
  if (command === 'launch') {
    if (json) {
      console.error('kavach: --json is not supported on launch (the agent owns the output stream)');
      return EXIT.USAGE;
    }
    return launchCommand(args.slice(1), json);
  }

  console.error(`kavach: unknown command: ${command} (see: kavach help)`);
  return EXIT.USAGE;
}

// Only auto-run when executed as a script, not when imported by tests.
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().then((code) => { process.exitCode = code; }).catch((err) => {
    console.error(`kavach: ${err && err.message ? err.message : err}`);
    process.exitCode = EXIT.ERROR;
  });
}

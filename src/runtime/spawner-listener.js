'use strict';

// P1A-4: the spawner executable. The privileged side of the control channel.
//
// The process model is a persistent, narrowly scoped root listener — chosen and
// documented, not inherited: launchd keeps this one daemon alive, it accepts
// connections on one socket, and for each request it does exactly one thing:
// create the managed process under the fixed restrictions and report the kernel
// identity it observed. It supervises nothing: children are not reaped or
// restarted, and after the report the kernel reparents them to launchd. It is
// not a one-shot helper and this file does not pretend it is.
//
// The privilege transition is one reviewed function (`runPrivilegeDropSequence`)
// executed in a per-request child of this daemon (`--drop-exec`), ordered
//   setgroups -> setgid -> setuid -> identity verification -> no-regain check
// and only then exec. The transition is never simulated in production code and
// never executed by tests: tests drive the same function through an injected
// syscall adapter, which is simulated validation, not OS-level proof.
//
// Language decision (documented risk): this runs as root on Node with node
// builtins only. The alternative — a full native spawner — is a second runtime
// and a second build chain for the whole protocol layer. The mitigations are
// the sealed root-owned application tree, the closed request schema below, and
// that the only effect this process can have is the one launch transition.
// This is the main open question for the privileged review.
//
// Platform facts used here (Darwin, verified against the system headers and
// `src/native/kavach-peercred.c`, not copied from Linux):
//   - unix-domain SOCK_STREAM sockets (Node exposes no SOCK_SEQPACKET);
//     bounded line frames replace message-preserving packet boundaries,
//   - peer identity is LOCAL_PEERCRED + LOCAL_PEERPID on the accepted fd,
//     resolved through the pinned kavach-peercred helper (Node has no binding),
//   - connect(2) checks write permission on the socket inode (BSD semantics),
//     which is what makes the 0660 node in a 0710 directory a real boundary.
// Real cross-UID behavior remains NOT RUN.

import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { AGENT_UID, SERVICE_APP_ROOT } from './service-principal.js';
import {
  LAUNCH_REQUEST_FIELDS, MANAGED_ENTRYPOINT, SPAWNER_SOCKET, SPAWNER_SOCKET_DIR,
  LAUNCH_TIMEOUT_MS, SPAWNER_STAGE_ROOT,
  validateLaunchRequest, validateSpawnerPeer, buildLaunchReport,
  buildChildEnvironment, assertNoLoaderInjection, createLaunchSlots, staleSocketAction,
  scrubUnsafeEnv,
} from './spawner.js';

// One deliberate frame ceiling. A frame over it is refused deterministically
// before any parsing; the launch protocol has no message that needs more.
export const SPAWNER_FRAME_MAX_BYTES = 65536;
export const SPAWNER_REPLY_FIELDS = Object.freeze(['v', 'ok', 'report', 'code', 'reason']);
export const SPAWNER_REPLY_VERSION = 1;
// Where the installed peercred helper lives. The install plan places the
// hashed-pinned helpers in the sealed application root.
export const SPAWNER_PEERCRED_HELPER = path.join(SERVICE_APP_ROOT, 'kavach-peercred');
const SELF = path.join(SERVICE_APP_ROOT, 'spawner');

function refuse(code, reason) {
  return { ok: false, code, reason };
}

// The ordered privilege drop. One function, one order, one caller (the
// --drop-exec child). `sys` is the syscall adapter: production passes process,
// tests pass a recorder. Every step is fatal on failure — there is no partial
// drop that continues.
export function runPrivilegeDropSequence(sys, { agentUid = AGENT_UID, agentGid = AGENT_UID } = {}) {
  // Parameters are validated before any syscall: a wrong uid or the wheel
  // group is refused without touching a single transition.
  if (!Number.isInteger(agentUid) || agentUid !== AGENT_UID) {
    throw new Error(`the spawner only creates the fixed agent uid ${AGENT_UID}`);
  }
  if (!Number.isInteger(agentGid) || agentGid === 0 || agentGid !== agentUid) {
    throw new Error('agent gid must equal the dedicated agent uid and never be wheel');
  }
  const steps = [];
  const step = (name, fn) => { steps.push(name); fn(); };

  // 1. Only root may start this: the sequence is meaningless otherwise.
  step('verify-caller', () => {
    if (sys.geteuid() !== 0) throw new Error('drop-exec must start as root');
  });
  // 2. Supplementary groups first: after a gid change they cannot be cleared.
  step('setgroups-empty', () => sys.setgroups([]));
  // 3. Then the dedicated group.
  step('setgid', () => sys.setgid(agentGid));
  // 4. Then the uid. Last, because it is irreversible.
  step('setuid', () => sys.setuid(agentUid));
  // 5. The drop happened: every identity is exactly what was requested.
  step('verify-identity', () => {
    if (sys.getuid() !== agentUid || sys.geteuid() !== agentUid
      || sys.getgid() !== agentGid || sys.getegid() !== agentGid) {
      throw new Error('identity after the drop is not the requested agent identity');
    }
  });
  // 6. Privilege cannot come back. A regain is a fatal abort, not a warning.
  step('verify-no-regain', () => {
    if (sys.tryRegainRoot()) throw new Error('setuid(0) succeeded after the drop: aborting');
  });
  // 7. And the supplementary groups are still empty.
  step('verify-groups', () => {
    if (sys.getgroups().length !== 0) throw new Error('supplementary groups survived the drop');
  });
  return { ok: true, steps };
}

// The production adapter over node's process object.
export function processSys() {
  return {
    geteuid: () => process.geteuid(),
    getuid: () => process.getuid(),
    getgid: () => process.getgid(),
    getegid: () => process.getegid(),
    setgroups: (groups) => process.setgroups(groups),
    setgid: (gid) => process.setgid(gid),
    setuid: (uid) => process.setuid(uid),
    getgroups: () => process.getgroups(),
    tryRegainRoot: () => {
      try { process.setuid(0); return true; } catch (_) { return false; }
    },
  };
}

// The --drop-exec child: read the launch spec from the inherited fd 3 (never
// argv or the environment, where the agent could see it), drop, then exec the
// one approved runtime with the fixed environment. This process exists only for
// the transition; exec replaces it.
export function runDropExecChild({
  readSpec, sys, exec,
  buildLaunch = buildManagedLaunch,
  closeStray = closeStrayDescriptors,
} = {}) {
  const spec = JSON.parse(readSpec());
  if (!spec || typeof spec !== 'object') throw new Error('launch spec is missing');
  for (const field of ['executable', 'argv', 'env', 'cwd', 'agentUid', 'agentGid']) {
    if (!(field in spec)) throw new Error(`launch spec is missing ${field}`);
  }
  runPrivilegeDropSequence(sys, { agentUid: spec.agentUid, agentGid: spec.agentGid });
  assertNoLoaderInjection(spec.env);
  // P1A5-5: the service umask is set and verified explicitly, not inherited by
  // luck from whatever launched this process.
  if (sys.umask) {
    sys.umask(0o077);
    if (sys.umask() !== 0o077) throw new Error('umask is not 077 after the drop: refusing to exec');
  }
  // P1A5-4: every descriptor the listener handed over goes, and a failure here
  // stops the launch before anything is executed.
  closeStray({ fds: Array.isArray(spec.inheritedFds) ? spec.inheritedFds : [3] });
  const launch = buildLaunch(spec);
  exec(launch.command, launch.args, { env: spec.env, cwd: spec.cwd });
}

// The production exec step. process.execve replaces the image; the spawnSync
// fallback keeps the same semantics minus the exec (same uid, same env), used
// only on runtimes without execve.
function execOrSpawn(exe, argv, { env, cwd }) {
  if (typeof process.execve === 'function') {
    process.chdir(cwd);
    process.execve(exe, argv, env);
  }
  const result = spawnSync(exe, argv, { env, cwd, stdio: 'inherit' });
  process.exit(result.status === null ? 1 : result.status);
}

// What the listener sends to the --drop-exec child. The ticket never appears
// here: it travels only in the request frame on the protected connection.
export function buildLaunchSpec(request, { home = request.cwd, tmpdir = os.tmpdir() } = {}) {
  const sessionId = request.argv[request.argv.length - 1];
  const env = buildChildEnvironment({ source: process.env, home, tmpdir, sessionId });
  return {
    executable: request.executable,
    argv: [...request.argv],
    env,
    cwd: request.cwd,
    agentUid: request.agentUid,
    agentGid: request.agentGid,
    // The one descriptor this protocol hands to the child, named so the child
    // closes exactly what it inherited (P1A5-4).
    inheritedFds: [3],
  };
}

// Kernel identity of a connected socket, via the pinned helper: the fd is
// handed to kavach-peercred, which reads LOCAL_PEERCRED and LOCAL_PEERPID.
// Node cannot read either, and the request frame is never identity evidence.
export function socketPeerIdentity(socket, { helper = SPAWNER_PEERCRED_HELPER, fd = 3 } = {}) {
  const result = spawnSync(helper, [String(fd)], {
    stdio: ['ignore', 'ignore', 'pipe', socket],
    encoding: 'utf8',
  });
  return parseIdentity(result.stdout);
}

// Kernel identity of a pid (the child we just created).
export function pidPeerIdentity(pid, { helper = SPAWNER_PEERCRED_HELPER } = {}) {
  const result = spawnSync(helper, ['--pid', String(pid)], { encoding: 'utf8' });
  return parseIdentity(result.stdout);
}

function parseIdentity(output) {
  const match = /uid=(\d+) pid=(\d+) start=(\d+) ppid=(-?\d+)/.exec(output || '');
  if (!match) return null;
  return {
    uid: Number(match[1]),
    pid: Number(match[2]),
    start: Number(match[3]),
    ppid: Number(match[4]),
    key: `${match[2]}:${match[3]}`,
  };
}

// P1A5-6: two kernel reads must agree before the launch is reported. A
// same-uid process can kill the fresh child and race a replacement onto its
// pid between spawn and the identity read; the two reads bracket that window
// and a mismatch refuses the launch. Residual (documented): a replacement that
// lands before the first read still wins, so admission additionally binds
// uid:pid:start from the child's own connection.
export function readStableChildIdentity(pid, childIdentity = pidPeerIdentity, child = null) {
  const first = childIdentity(pid);
  if (!first) return null;
  const second = childIdentity(pid);
  if (!second) return null;
  if (second.uid !== first.uid || second.pid !== first.pid || second.start !== first.start) return null;
  if (child && (child.exitCode !== null || child.signalCode !== null || child.killed)) return null;
  return second;
}

// P1A5-4: the launch spec pipe and every descriptor the listener handed over
// must be gone before the managed runtime executes. This is an explicit
// allowlist, not a guess: the allowlist is stdio, the listener names exactly
// what it passed (the spec pipe), and everything else in this process is a
// libuv handle marked close-on-exec, which the execve below drops. A cleanup
// failure prevents execution: the spec must not survive into the agent.
export function closeStrayDescriptors({ fds = [], close = fs.closeSync, verify = fds } = {}) {
  for (const fd of fds) {
    if (fd <= 2) continue;
    try { close(fd); } catch (_) { /* already gone */ }
  }
  for (const fd of verify) {
    try { fs.fstatSync(fd); } catch (_) { continue; }
    throw new Error(`descriptor ${fd} survived cleanup: refusing to exec the managed runtime`);
  }
}

// P1A5-3: Seatbelt around the managed runtime, from the fixed, named, installed
// profile bundle — never a path or text the request chooses. The profile is
// applied before the agent executes (the canary below runs inside it), failure
// to apply means no agent execution (the canary aborts with kavach-launch's
// exit contract), and there is no unsandboxed fallback: the exec target is
// sandbox-exec or refusal.
export const MANAGED_PROFILE_BUNDLE_PATH = path.join(SERVICE_APP_ROOT, 'profiles', 'managed-v1.json');
const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

export function buildManagedLaunch(spec, {
  profilePath = MANAGED_PROFILE_BUNDLE_PATH,
  sandboxExec = SANDBOX_EXEC,
} = {}) {
  let raw;
  try {
    // O_NOFOLLOW: the profile is provenance, so a symlink is a refusal.
    const fd = fs.openSync(profilePath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile()) throw new Error('not a regular file');
      raw = fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    throw new Error(`managed profile bundle is unavailable: ${err.message}`);
  }
  let bundle;
  try {
    bundle = JSON.parse(raw);
  } catch (_) {
    throw new Error('managed profile bundle is not valid JSON');
  }
  if (!bundle || bundle.version !== 1 || bundle.name !== 'managed-v1'
    || typeof bundle.profile !== 'string' || !bundle.profile.startsWith('(version 1)')) {
    throw new Error('managed profile bundle has the wrong shape');
  }
  const roots = Array.isArray(bundle.protectedRoots) ? bundle.protectedRoots : [];
  if (roots.length === 0) throw new Error('managed profile bundle protects no root');
  for (const root of roots) {
    if (typeof root !== 'string' || !path.isAbsolute(root)) {
      throw new Error('managed profile protected root is not an absolute path');
    }
    // A missing root would make the canary below vacuous: refuse instead.
    if (!fs.statSync(root).isDirectory()) {
      throw new Error(`managed profile protected root is missing: ${root}`);
    }
  }
  const shQuote = (value) => `'${String(value).replace(/'/g, `'\\''`)}'`;
  const canaries = roots
    .map((root) => `if [ -e ${shQuote(root)} ]; then not_enforced ${shQuote(root)}; fi`)
    .join('\n');
  const script = [
    'not_enforced() { printf "KAVACH: sandbox not enforced for %s\\n" "$1" >&2; exit 97; }',
    `[ -x ${shQuote(spec.executable)} ] || { printf "KAVACH: runtime not executable inside the profile\\n" >&2; exit 98; }`,
    canaries,
    'exec "$@"',
  ].join('\n');
  return {
    command: sandboxExec,
    // After the script comes $0, then the real argv: the runtime keeps its
    // arguments untouched. sandbox-exec applies the profile to this shell and
    // every descendant, so the agent never exists outside it.
    args: ['-p', bundle.profile, '/bin/sh', '-c', script, 'kavach-launch', spec.executable, ...spec.argv],
    profile: bundle.profile,
    roots,
  };
}

// P1A5-11: the root listener executes the peercred helper only after its digest
// matches the install manifest's pin. A root listener with no manifest is a
// broken install and refuses to start; a non-root (development) run skips the
// check because the manifest is written by the installer.
export function verifyNativeHelper(helperPath, {
  manifestPath = path.join(SERVICE_APP_ROOT, 'install-manifest.json'),
  readFile = (p) => fs.readFileSync(p),
  hashOf = (p) => crypto.createHash('sha256').update(readFile(p)).digest('hex'),
} = {}) {
  let manifest;
  try {
    manifest = JSON.parse(readFile(manifestPath));
  } catch (_) {
    throw new Error(`the install manifest is missing at ${manifestPath}: refusing to run the native helpers`);
  }
  const entry = (manifest.files || []).find((row) => row.path === helperPath);
  if (!entry || typeof entry.sha256 !== 'string') {
    throw new Error(`the install manifest has no pin for ${helperPath}`);
  }
  const actual = hashOf(helperPath);
  if (actual !== entry.sha256) {
    throw new Error(`native helper failed its integrity pin: ${helperPath}`);
  }
  return { ok: true, path: helperPath, sha256: actual };
}

// The launch itself, as performed in production. The child is the --drop-exec
// entrypoint of this same sealed runtime; the spec travels on fd 3; the child
// drops privileges and execs the approved runtime. The identity in the report
// is read back from the kernel after the spawn, never taken from the request.
export function spawnManagedChild(request, {
  spawnImpl = spawn,
  childIdentity = pidPeerIdentity,
  selfPath = SELF,
  stdio = ['ignore', 'ignore', 'ignore'],
  timeoutMs = LAUNCH_TIMEOUT_MS,
} = {}) {
  const spec = buildLaunchSpec(request);
  const child = spawnImpl(process.execPath, [selfPath, '--drop-exec'], {
    cwd: request.cwd,
    // The child starts as root and drops itself: the ordered transition is one
    // reviewed function, not a spawn option whose ordering is libuv's secret.
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' },
    stdio: [...stdio, 'pipe'],
    detached: false,
  });
  child.stdio[3].end(JSON.stringify(spec));
  // P1A5-1: this timer bounds the launch operation (spawn -> identity
  // resolution), never the child. It is cleared the moment the identity is
  // resolved, so a completed launch leaves no timer that can terminate a
  // healthy managed child. Child lifetime is owned by the session, not here.
  const timer = setTimeout(() => {
    try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
  }, timeoutMs);
  timer.unref?.();
  try {
    const identity = readStableChildIdentity(child.pid, childIdentity, child);
    if (!identity) {
      throw new Error(`could not resolve a stable identity for the launched child (pid ${child.pid})`);
    }
    if (identity.uid !== request.agentUid) {
      throw new Error(`the launched child is uid ${identity.uid}, not the requested agent uid`);
    }
    return { child, identity, clearTimer: () => clearTimeout(timer) };
  } catch (err) {
    try { child.kill('SIGKILL'); } catch (_) { /* already gone */ }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// The listener. One request per connection, one reply, then close. Everything
// it can do is the single launch transition above.
export function createSpawnerListener({
  socketPath = SPAWNER_SOCKET,
  serviceUid,
  agentUid = AGENT_UID,
  stageRoot = SPAWNER_STAGE_ROOT,
  peerIdentity = socketPeerIdentity,
  launch = spawnManagedChild,
  slots = createLaunchSlots(),
  frameMaxBytes = SPAWNER_FRAME_MAX_BYTES,
  requestTimeoutMs = LAUNCH_TIMEOUT_MS,
  log = () => {},
} = {}) {
  const seenTickets = new Set();
  const children = [];

  function reply(socket, message) {
    const line = JSON.stringify(message);
    if (Buffer.byteLength(line) > frameMaxBytes) {
      socket.end(JSON.stringify(refuse('REPLY_TOO_LARGE', 'reply exceeds the frame ceiling')) + '\n');
      return;
    }
    socket.end(line + '\n');
  }

  async function handle(socket, request) {
    // 1. The peer is whatever the kernel says, never what the frame says.
    const peer = peerIdentity(socket);
    const peerCheck = validateSpawnerPeer(peer, { serviceUid });
    if (!peerCheck.ok) return refuse(peerCheck.code, peerCheck.reason);

    // 2. The frame has exactly one interpretation.
    const check = validateLaunchRequest(request, { agentUid, stageRoot });
    if (!check.ok) return refuse(check.code, check.reason);
    const value = check.value;

    // 3. The one-time ticket has never been used on this listener.
    if (seenTickets.has(value.ticket)) return refuse('TICKET_REPLAYED', 'launch ticket was already used');
    seenTickets.add(value.ticket);

    // 4. Bounded concurrency: refuse the (N+1)th simultaneous launch.
    const slot = slots.acquire();
    if (!slot.ok) return refuse(slot.code, slot.reason);

    try {
      // 5. The one privileged action this process can perform.
      const launched = await launch(value, { agentUid });
      const report = buildLaunchReport({
        launchRequestId: value.launchRequestId,
        // ppid is the listener's own pid: the report is bound to the process
        // that performed the launch, checked by the Core at report time.
        peer: { ...launched.identity, ppid: process.pid },
        ticket: value.ticket,
      });
      children.push(launched);
      // P1A5-8: a child that exits is forgotten here. Listener closure and
      // child lifetime stay independent: nothing in this process kills a child.
      launched.child?.once?.('close', () => {
        const index = children.indexOf(launched);
        if (index >= 0) children.splice(index, 1);
      });
      return { ok: true, report, v: SPAWNER_REPLY_VERSION };
    } catch (err) {
      return refuse('LAUNCH_FAILED', err.message);
    } finally {
      slot.release();
    }
  }

  const server = net.createServer((socket) => {
    let buffer = '';
    let handled = false;
    const timer = setTimeout(() => socket.destroy(), requestTimeoutMs);
    timer.unref?.();
    socket.on('data', async (chunk) => {
      if (handled) return;
      buffer += chunk.toString('utf8');
      if (Buffer.byteLength(buffer) > frameMaxBytes) {
        handled = true;
        clearTimeout(timer);
        reply(socket, refuse('FRAME_TOO_LARGE', `request exceeds ${frameMaxBytes} bytes`));
        return;
      }
      const newline = buffer.indexOf('\n');
      if (newline === -1) return;
      handled = true;
      clearTimeout(timer);
      const line = buffer.slice(0, newline).trim();
      let request;
      try {
        request = JSON.parse(line);
      } catch (_) {
        reply(socket, refuse('REQUEST_MALFORMED', 'request is not valid JSON'));
        return;
      }
      try {
        reply(socket, await handle(socket, request));
      } catch (err) {
        log('launch handler failed', err);
        reply(socket, refuse('LAUNCH_FAILED', 'the launch did not happen'));
      }
    });
    socket.on('error', () => { clearTimeout(timer); });
    socket.on('close', () => clearTimeout(timer));
  });

  return {
    server,
    socketPath,
    children,
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(socketPath, () => {
          server.removeListener('error', reject);
          resolve();
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        for (const entry of children) entry.clearTimer?.();
        server.close(() => resolve());
      });
    },
  };
}

// The daemon entrypoint: `spawner` (root) or `spawner --drop-exec` (the
// per-request transition child).
export function runSpawnerListener({ socketPath = SPAWNER_SOCKET, serviceUid } = {}) {
  // P1A5-12: a manual start inherits the caller's environment, where a loader
  // or interpreter variable turns a benign exec into code loading. The child
  // environment is allowlist-built either way; this protects the daemon itself.
  scrubUnsafeEnv(process.env);
  if (process.argv[2] === '--drop-exec') {
    // The spec is on fd 3, written by the listener before anything else.
    const readSpec = () => fs.readFileSync(3, 'utf8');
    runDropExecChild({ readSpec, sys: processSys(), exec: execOrSpawn });
    return null;
  }
  const uid = Number.isInteger(serviceUid) ? serviceUid : Number(process.env.KAVACH_SERVICE_GID ?? '');
  if (!Number.isInteger(uid) || uid <= 0) {
    throw new Error('the spawner needs the service uid/gid (KAVACH_SERVICE_GID) to protect its socket');
  }
  // P1A5-11: a root listener runs the peercred helper only after the helper
  // matches its installed hash pin. A development listener is unprivileged and
  // its tree has no install manifest; the check is mandatory where it matters.
  if (process.geteuid() === 0) verifyNativeHelper(SPAWNER_PEERCRED_HELPER);
  // The listener clears its own supplementary groups before any fork, so every
  // child starts with none even before the ordered drop runs.
  process.setgroups([]);
  const socketDir = path.dirname(socketPath);
  fs.mkdirSync(socketDir, { recursive: true, mode: 0o710 });
  const existing = fs.existsSync(socketPath) ? fs.lstatSync(socketPath) : null;
  const action = staleSocketAction(existing);
  if (action === 'refuse') throw new Error('refusing to take over the socket path at startup');
  if (action === 'unlink') fs.unlinkSync(socketPath);
  const listener = createSpawnerListener({ socketPath, serviceUid: uid });
  return listener.listen().then(() => {
    // Socket node: root:_kavach 0660 inside the 0710 directory. connect(2)
    // needs write on the node, so the agent uid fails both layers.
    fs.chmodSync(socketPath, 0o660);
    try { fs.chownSync(socketPath, 0, uid); } catch (_) { /* non-root test runs cannot chown */ }
    // P1A5-5: shutdown semantics — stop accepting on SIGTERM/SIGINT; children
    // live and die with their sessions, not with this daemon.
    const shutdown = () => { listener.close().then(() => process.exit(0)); };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
    return listener;
  });
}

'use strict';

// P1A-05: the launch authority.
//
// The spawner exists for one reason: macOS will not let a non-root process
// become another uid. Creating a uid-501 agent process from a uid-499 Core
// requires exactly one privileged action, and the design goal is that this
// action is a fixed, reviewable, single-purpose transition — not a root shell
// with a nicer name.
//
// ## Parentage decision: Option B (one-time launch admission)
//
// Option A (a long-lived root supervisor holding the child so `ppid` stays
// stable) is rejected, not on taste but on the execution restriction: it is a
// persistent privileged process. Option B is therefore the design: the spawner
// forks, drops privileges, execs, reports the kernel identity it observed, and
// exits. `ppid == spawner pid` is checked *at the moment of the report*, while
// the spawner is still the parent; after it exits the child is reparented to
// launchd and the Core never checks ppid again. A later check would be a check
// against a value the kernel is entitled to change.
//
// ## The control channel (NEW-3: one direction, one connection)
//
// The Core connects to the spawner's listening socket and the launch request
// and the spawn report travel over that same connection:
//
//   Core (uid _kavach) --connect--> spawner.sock (root:_kavach 0660, dir 0710)
//   Core --launch request (with the one-time admission ticket)--> spawner
//   spawner --fork/drop/exec, read child identity from the kernel--> report
//   spawner exits; the child is reparented to launchd (ppid 1)
//
// The spawner authenticates the connector with the kernel peer credential
// (LOCAL_PEERCRED): the peer uid must be the installed service uid. The Core
// authenticates the spawner by the negative property that matters: the socket
// node lives in a root-owned directory that no non-root principal can write,
// so only root could have created it. On macOS/BSD, connect(2) requires write
// permission on the socket inode, so 0660 root:_kavach plus a 0710 directory
// denies the agent uid at both layers. The admission ticket travels in the
// request frame on this connection — never in an agent-visible environment
// variable or argv. This authenticates "a root process", not "our root
// process"; a root process can already replace the spawner, so the meaningful
// property is the negative one: no non-root principal can produce a launch
// report, and therefore no non-root principal can cause a session to exist.
//
// Nothing in this file runs with privilege. It is the contract, the validator
// and the planner; the executor is described in
// `docs/P1A-05-SPAWNER-SECURITY-REVIEW.md` and remains NOT IMPLEMENTED as a
// privileged binary in this phase.

import path from 'node:path';
import crypto from 'node:crypto';
import { AGENT_UID, SERVICE_APP_ROOT } from './service-principal.js';

export const SPAWNER_CONTRACT_VERSION = 1;
export const SPAWNER_PATH = path.join(SERVICE_APP_ROOT, 'spawner');
export const SPAWNER_SOCKET_DIR = '/Library/Application Support/KAVACH/priv';
export const SPAWNER_SOCKET = path.join(SPAWNER_SOCKET_DIR, 'spawner.sock');
// Socket ownership contract (NEW-3). The directory is root:_kavach 0710 and
// the node is root:_kavach 0660: on macOS/BSD connect(2) checks write
// permission on the socket inode, and the directory check denies traversal to
// anyone outside root and the service group. The agent uid fails both.
export const SPAWNER_SOCKET_DIR_SPEC = Object.freeze({ owner: 'root:_kavach', mode: '0710' });
export const SPAWNER_SOCKET_NODE_SPEC = Object.freeze({ owner: 'root:_kavach', mode: '0660' });
export const SPAWNER_STAGE_ROOT = '/Library/Application Support/KAVACH/stage';
export const MANAGED_ENTRYPOINT = 'src/native/kavach-mcp-serve.js';
export const MAX_CONCURRENT_LAUNCHES = 4;
export const LAUNCH_TIMEOUT_MS = 15000;
export const MAX_ARGV = 32;
export const MAX_ARG_BYTES = 4096;

// The complete request schema. Every field is required; an unknown field is a
// refusal, so the request has exactly one interpretation.
export const LAUNCH_REQUEST_FIELDS = Object.freeze([
  'v', 'launchRequestId', 'executable', 'argv', 'cwd', 'profile', 'agentUid', 'agentGid', 'ticket',
]);

// The only executable the spawner will ever exec. A path is accepted only if it
// is this string, and the installer verifies the file it names.
export const ALLOWED_EXECUTABLES = Object.freeze([
  '/usr/local/bin/node',
  '/opt/homebrew/bin/node',
]);

// argv is not free-form. The managed client is started as a fixed shape:
//   <node> <stage>/src/native/kavach-mcp-serve.js --session <id>
// and nothing else. A spawner that accepts arbitrary argv is a root exec
// service; this one accepts a template and fills three bounded slots.
export const ARGV_TEMPLATE = Object.freeze(['--session']);
const SESSION_ID = /^[0-9a-f]{32}$/;

// Environment is built, never inherited. This is the allowlist; a variable not
// named here does not exist for the child, so DYLD_*, NODE_OPTIONS and friends
// are absent by construction rather than by a denylist someone must maintain.
export const CHILD_ENV_ALLOWLIST = Object.freeze([
  'PATH', 'LANG', 'LC_ALL', 'TZ', 'HOME', 'TMPDIR', 'SHELL', 'USER', 'LOGNAME',
]);
export const CHILD_PATH = '/usr/bin:/bin:/usr/sbin:/sbin';

// Named here so the review can point at them: these are the variables that turn
// a benign exec into arbitrary code loading. They are excluded by the allowlist
// above; the list exists so a future allowlist edit has a checklist to answer to.
export const LOADER_AND_INTERPRETER_VARS = Object.freeze([
  'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH', 'DYLD_FRAMEWORK_PATH', 'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FALLBACK_FRAMEWORK_PATH', 'DYLD_PRINT_LIBRARIES', 'DYLD_PRINT_ENV', 'DYLD_VERSIONED_LIBRARY_PATH',
  'NODE_OPTIONS', 'NODE_PATH', 'NODE_EXTRA_CA_CERTS', 'NODE_REPL_EXTERNAL_MODULE', 'NODE_DEBUG',
  'PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONHOME', 'PERL5LIB', 'PERL5OPT', 'RUBYOPT', 'RUBYLIB',
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'BASH_ENV', 'ENV', 'SHELLOPTS', 'PS4', 'IFS', 'GCONV_PATH',
  'GIT_CONFIG', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'GIT_EXEC_PATH', 'GIT_ALTERNATE_OBJECT_DIRECTORIES',
]);

function refuse(code, reason) {
  return { ok: false, code, reason };
}

// P1A5-12: a manually started entrypoint inherits the caller's environment,
// where a loader/interpreter variable turns a benign exec into code loading.
// The spawner builds its own allowlisted child env; this covers manual starts.
export function scrubUnsafeEnv(env = process.env) {
  for (const name of LOADER_AND_INTERPRETER_VARS) delete env[name];
  return env;
}

// P1A5-8: the admission watchdog is the only mechanism that can terminate an
// unadmitted managed child — the Core runs as another uid and cannot kill it,
// and a process terminating itself cannot hit the wrong process after a pid
// reuse. The returned cancel runs the moment the session is admitted; an
// admitted child is never touched by the timer.
export function armAdmissionWatchdog({ timeoutMs = 30000, onExpire, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const timer = setTimer(onExpire, timeoutMs);
  return () => clearTimer(timer);
}

export function validateLaunchRequest(request, { agentUid = AGENT_UID, ticket = null, stageRoot = SPAWNER_STAGE_ROOT } = {}) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) {
    return refuse('REQUEST_MALFORMED', 'launch request must be an object');
  }
  for (const field of Object.keys(request)) {
    if (!LAUNCH_REQUEST_FIELDS.includes(field)) return refuse('REQUEST_FIELD_UNKNOWN', `unknown field: ${field}`);
  }
  for (const field of LAUNCH_REQUEST_FIELDS) {
    if (!(field in request)) return refuse('REQUEST_FIELD_MISSING', `missing field: ${field}`);
  }
  if (request.v !== SPAWNER_CONTRACT_VERSION) return refuse('REQUEST_VERSION', 'unsupported contract version');
  if (typeof request.launchRequestId !== 'string' || !SESSION_ID.test(request.launchRequestId)) {
    return refuse('REQUEST_ID_MALFORMED', 'launchRequestId must be 32 hex characters');
  }
  if (!ALLOWED_EXECUTABLES.includes(request.executable)) {
    return refuse('EXECUTABLE_NOT_ALLOWED', 'executable is not one of the fixed interpreter paths');
  }
  if (request.agentUid !== agentUid || !Number.isInteger(request.agentUid)) {
    return refuse('AGENT_UID_NOT_ALLOWED', `the spawner only creates the agent uid ${agentUid}`);
  }
  if (!Number.isInteger(request.agentGid) || request.agentGid !== request.agentUid) {
    return refuse('AGENT_GID_NOT_ALLOWED', 'agent gid must equal the agent uid (dedicated group)');
  }
  if (typeof request.ticket !== 'string' || !/^[0-9a-f]{64}$/.test(request.ticket)) {
    return refuse('TICKET_MALFORMED', 'launch ticket must be 64 hex characters');
  }
  if (ticket !== null && request.ticket !== ticket) {
    return refuse('TICKET_MISMATCH', 'launch ticket does not match the private frame');
  }

  // cwd must be the stage session, which is the only directory the child needs.
  // The check runs on the resolved path: '..' and '.' are normalized away, so
  // testing raw segments for traversal would be dead code.
  if (typeof request.cwd !== 'string' || !path.isAbsolute(request.cwd)) {
    return refuse('CWD_NOT_ABSOLUTE', 'cwd must be absolute');
  }
  const resolvedCwd = path.resolve(request.cwd);
  const stagePrefix = `${stageRoot}/`;
  if (!resolvedCwd.startsWith(stagePrefix)
    || !/^[0-9a-f]{32}$/.test(resolvedCwd.slice(stagePrefix.length))) {
    return refuse('CWD_NOT_STAGE', 'cwd must be a stage session directory');
  }

  // The profile is a fixed, named, installed file — not a path the request
  // chooses and not a profile the request contains.
  if (typeof request.profile !== 'string' || request.profile !== 'managed-v1') {
    return refuse('PROFILE_NOT_ALLOWED', 'profile must be managed-v1');
  }

  const argv = request.argv;
  if (!Array.isArray(argv) || argv.length === 0 || argv.length > MAX_ARGV) {
    return refuse('ARGV_MALFORMED', 'argv must be a bounded non-empty array');
  }
  if (argv.some((arg) => typeof arg !== 'string' || arg.length === 0
    || Buffer.byteLength(arg, 'utf8') > MAX_ARG_BYTES || arg.includes('\u0000'))) {
    return refuse('ARGV_MALFORMED', 'argv entries must be bounded non-empty strings without NUL');
  }
  // argv[0] is exactly the one staged MCP server. Accepting any JS file under
  // the stage would let a compromised stage choose code the spawner executes.
  if (argv[0] !== MANAGED_ENTRYPOINT) {
    return refuse('ARGV_NOT_MANAGED_SERVER', `argv[0] must be exactly ${MANAGED_ENTRYPOINT}`);
  }
  const tail = argv.slice(1);
  if (tail.length !== ARGV_TEMPLATE.length + 1 || tail[0] !== ARGV_TEMPLATE[0]) {
    return refuse('ARGV_NOT_TEMPLATE', 'argv must match the fixed template');
  }
  if (!SESSION_ID.test(tail[1])) return refuse('ARGV_NOT_TEMPLATE', 'session argument must be 32 hex characters');

  return {
    ok: true,
    value: {
      v: request.v,
      launchRequestId: request.launchRequestId,
      executable: request.executable,
      argv: [...argv],
      cwd: resolvedCwd,
      profile: request.profile,
      agentUid: request.agentUid,
      agentGid: request.agentGid,
      ticket: request.ticket,
    },
  };
}

// NEW-3: the kernel peer credential is the connection's identity. The spawner
// accepts exactly one caller: the installed service principal. This is the
// user-space form of the LOCAL_PEERCRED check the privileged binary performs.
export function validateSpawnerPeer(peer, { serviceUid } = {}) {
  if (!peer || !Number.isInteger(peer.uid) || peer.uid < 0) {
    return refuse('PEER_UNIDENTIFIED', 'the connector has no kernel peer identity');
  }
  if (!Number.isInteger(serviceUid) || serviceUid <= 0) {
    return refuse('SERVICE_UID_UNKNOWN', 'the installed service uid is unknown');
  }
  if (peer.uid !== serviceUid) {
    return refuse('PEER_NOT_SERVICE', `connector uid ${peer.uid} is not the service uid ${serviceUid}`);
  }
  return { ok: true, uid: peer.uid };
}

// The Core's side: the socket node must be one only root could have created.
// A node or directory owned by any other principal — the agent included — is
// not the spawner's endpoint, whatever its mode says.
export function validateSpawnerSocketNode({ nodeStat, dirStat, agentUid = AGENT_UID } = {}) {
  if (!nodeStat || !dirStat) return refuse('SOCKET_MISSING', 'the spawner socket or its directory is missing');
  if (!dirStat.isDirectory()) return refuse('SOCKET_DIR_INVALID', 'the spawner socket parent is not a directory');
  if (dirStat.uid !== 0) return refuse('SOCKET_DIR_OWNER', `spawner socket directory is owned by uid ${dirStat.uid}, not root`);
  if ((dirStat.mode & 0o022) !== 0) return refuse('SOCKET_DIR_WRITABLE', 'spawner socket directory is group/world writable');
  if (nodeStat.isSymbolicLink()) return refuse('SOCKET_NODE_SYMLINK', 'spawner socket node is a symlink');
  if (nodeStat.uid !== 0) return refuse('SOCKET_NODE_OWNER', `spawner socket node is owned by uid ${nodeStat.uid}, not root`);
  return { ok: true };
}

// Stale socket handling (NEW-3): at spawner startup an existing node at the
// fixed path is removed only if it is a root-owned socket; anything else is a
// refusal, never a silent takeover of a path someone else prepared.
export function staleSocketAction(nodeStat) {
  if (!nodeStat) return 'bind';
  if (nodeStat.isSymbolicLink() || !nodeStat.isSocket()) return 'refuse';
  if (nodeStat.uid !== 0) return 'refuse';
  return 'unlink';
}

// The child environment, constructed from an allowlist. `source` is the
// spawner's own environment, which is the launchd job environment, not the
// agent's. A value the allowlist admits is passed through; everything else —
// including anything the agent could have influenced — is dropped.
export function buildChildEnvironment({ source = {}, home, tmpdir, sessionId } = {}) {
  const env = {};
  for (const name of CHILD_ENV_ALLOWLIST) {
    const value = source[name];
    if (typeof value !== 'string' || value.length === 0) continue;
    if (value.includes('\u0000')) continue;
    env[name] = value;
  }
  // PATH is fixed, never inherited: an inherited PATH is an executable-search
  // order an attacker can edit.
  env.PATH = CHILD_PATH;
  if (typeof home === 'string' && home.length > 0) env.HOME = home;
  if (typeof tmpdir === 'string' && tmpdir.length > 0) env.TMPDIR = tmpdir;
  // The managed marker is Core-assigned and derived from the session, so the
  // child can prove which launch it belongs to without being told a secret.
  env.KAVACH_MANAGED = '1';
  if (typeof sessionId === 'string' && SESSION_ID.test(sessionId)) env.KAVACH_SESSION = sessionId;
  for (const name of LOADER_AND_INTERPRETER_VARS) {
    if (name in env) delete env[name];
  }
  return env;
}

export function assertNoLoaderInjection(env) {
  for (const name of LOADER_AND_INTERPRETER_VARS) {
    if (Object.prototype.hasOwnProperty.call(env, name)) {
      throw new Error(`child environment carries ${name}`);
    }
  }
  if (env.PATH !== CHILD_PATH) throw new Error('child PATH is not the fixed search path');
  return env;
}

// The privilege transition, as an ordered plan. The order is the security
// property: supplementary groups must be cleared before the gid changes, and
// the uid must change last, because after setuid the process can no longer fix
// anything it got wrong.
export const PRIVILEGE_DROP_SEQUENCE = Object.freeze([
  { step: 'verify-caller', detail: 'geteuid() === 0 and the executable path equals the installed spawner' },
  { step: 'setgroups-empty', detail: 'setgroups(0, NULL) — drop every supplementary group before any gid change' },
  { step: 'setgid', detail: 'setgid(agentGid) — the dedicated agent group, never 0 or wheel' },
  { step: 'setuid', detail: 'setuid(agentUid) — last, because it is irreversible' },
  { step: 'verify-identity', detail: 'getuid/geteuid/getgid/getegid all equal the requested agent ids' },
  { step: 'verify-no-regain', detail: 'setuid(0) must fail with EPERM; a success is a fatal abort' },
  { step: 'verify-groups', detail: 'getgroups() returns an empty set' },
  { step: 'exec', detail: 'execv(executable, argv) with the constructed environment' },
]);

export function validatePrivilegeParameters({ agentUid, agentGid, callerUid = 0 } = {}) {
  if (callerUid !== 0) throw new Error('the spawner must run as root to drop privileges');
  if (!Number.isInteger(agentUid) || agentUid !== AGENT_UID) {
    throw new Error(`the spawner only creates the fixed agent uid ${AGENT_UID}`);
  }
  if (!Number.isInteger(agentGid) || agentGid !== AGENT_UID) throw new Error('agent gid must equal the agent uid');
  if (agentGid === 0) throw new Error('the spawner must never use the wheel group');
  return { agentUid, agentGid };
}

// What the spawner reports back, and the only thing the Core will accept.
export function buildLaunchReport({ launchRequestId, peer, ticket }) {
  if (!peer || !Number.isInteger(peer.uid) || !Number.isInteger(peer.pid)
    || !Number.isInteger(peer.start) || !Number.isInteger(peer.ppid)) {
    throw new Error('a launch report requires the kernel identity of the child');
  }
  if (!/^[0-9a-f]{32}$/.test(String(launchRequestId))) throw new Error('launchRequestId is malformed');
  if (typeof ticket !== 'string' || !/^[0-9a-f]{64}$/.test(ticket)) throw new Error('ticket is malformed');
  return {
    v: SPAWNER_CONTRACT_VERSION,
    launchRequestId,
    ticket,
    peer: { uid: peer.uid, pid: peer.pid, start: peer.start, ppid: peer.ppid },
  };
}

export function validateLaunchReport(report, { launchRequestId, spawnerPid, agentUid = AGENT_UID, ticket = null } = {}) {
  if (!report || typeof report !== 'object') return refuse('REPORT_MALFORMED', 'launch report must be an object');
  if (report.v !== SPAWNER_CONTRACT_VERSION) return refuse('REPORT_VERSION', 'unsupported report version');
  if (report.launchRequestId !== launchRequestId) return refuse('REPORT_REQUEST_MISMATCH', 'report answers a different launch request');
  if (typeof report.ticket !== 'string' || !/^[0-9a-f]{64}$/.test(report.ticket)) {
    return refuse('REPORT_TICKET_MALFORMED', 'report ticket is malformed');
  }
  if (ticket !== null && report.ticket !== ticket) {
    return refuse('REPORT_TICKET_MISMATCH', 'report ticket does not match the reserved launch');
  }
  const peer = report.peer;
  if (!peer || !Number.isInteger(peer.uid) || !Number.isInteger(peer.pid)
    || !Number.isInteger(peer.start) || !Number.isInteger(peer.ppid)) {
    return refuse('REPORT_MALFORMED', 'report is missing a complete kernel identity');
  }
  if (peer.uid !== agentUid) return refuse('REPORT_UID_MISMATCH', `child uid ${peer.uid} is not the agent uid`);
  if (peer.ppid !== spawnerPid) return refuse('REPORT_PARENTAGE', `child parent ${peer.ppid} is not the spawner`);
  if (peer.start <= 0) return refuse('REPORT_START_INVALID', 'child start time is invalid');
  return { ok: true, value: report };
}

// Bounded concurrency: the spawner refuses the (N+1)th simultaneous launch
// instead of queueing it, because a queue is a place a request can wait while
// its assumptions go stale.
export function createLaunchSlots({ limit = MAX_CONCURRENT_LAUNCHES } = {}) {
  let active = 0;
  return {
    get active() { return active; },
    acquire() {
      if (active >= limit) return { ok: false, code: 'SPAWNER_BUSY', reason: 'launch concurrency limit reached' };
      active += 1;
      let released = false;
      return {
        ok: true,
        release() {
          if (released) return;
          released = true;
          active -= 1;
        },
      };
    },
  };
}

// A launch request is only meaningful while it is fresh. The Core generates the
// id, so a stale id is an id the Core no longer remembers.
export function launchRequestId(seed) {
  return crypto.createHash('sha256').update(String(seed)).digest('hex').slice(0, 32);
}

export function launchTimeout({ startedAt, now = Date.now(), timeoutMs = LAUNCH_TIMEOUT_MS } = {}) {
  return { expired: now - startedAt > timeoutMs, timeoutMs };
}

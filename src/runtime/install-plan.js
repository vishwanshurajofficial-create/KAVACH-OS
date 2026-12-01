'use strict';

// P1A-06 / P1A-08 / P1A-09: installation integrity, the install plan, and the
// uninstall plan. All three are *planners*. Nothing here touches the machine.
//
// ## What "integrity" can honestly mean here
//
// Developer ID is unavailable, so there is no publisher signature to verify.
// Four different questions get four different answers, and conflating them is
// how a local hash gets sold as authentication:
//
//   publisher authenticity      NOT AVAILABLE. No signature, no claim.
//   install-time admin trust    the administrator chose to run the installer
//                               as root; that decision is the trust, and it is
//                               recorded, not verified.
//   post-install hash integrity a SHA-256 manifest of exact paths, sizes and
//                               bytes, re-checked at every start. This detects
//                               modification. It does not detect a manifest that
//                               was modified along with the files, because both
//                               are writable by the same principal (root).
//   runtime executable identity the Core re-hashes the bytes it is about to
//                               exec, and refuses a mismatch. This is the only
//                               one that binds a decision to actual bytes.
//
// ## What a dry run must not do
//
// A dry run produces a plan, a list of collisions and a set of preconditions.
// It must not create a directory, a symlink, an account, a plist or a file, and
// it must not read the live account database in a way that needs privilege.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  SERVICE_ACCOUNT, SERVICE_ACCOUNT_SPEC, SERVICE_ROOT, SERVICE_APP_ROOT, SERVICE_STATE_ROOT,
  SERVICE_SOCKET_DIR, SERVICE_SOCKET, SERVICE_STATE_FILES, SERVICE_SQLITE_SIDECARS,
  SERVICE_LOG_DIR, SERVICE_TEMP_DIR, SERVICE_EXPORT_DIR, SERVICE_UMASK, SERVICE_SOCKET_MODE,
  SERVICE_STAGE_ROOT, SERVICE_RUN_DIR, SERVICE_WORKSPACE_ROOT,
  AGENT_UID, allocateServiceUid, detectIdentityCollision,
} from './service-principal.js';
import { SPAWNER_PATH, SPAWNER_SOCKET_DIR, SPAWNER_SOCKET, SPAWNER_STAGE_ROOT } from './spawner.js';
import { buildProfile } from '../native/kavach-sandbox.js';

export const INSTALL_MANIFEST_SCHEMA = 'kavach.install-manifest/v1';
export const INSTALL_PLAN_SCHEMA = 'kavach.install-plan/v1';
export const UNINSTALL_PLAN_SCHEMA = 'kavach.uninstall-plan/v1';
export const CORE_LABEL = 'dev.kavach.core';
export const SPAWNER_LABEL = 'dev.kavach.spawner';
export const STAGE_ROOT = SERVICE_STAGE_ROOT;
if (SPAWNER_STAGE_ROOT !== STAGE_ROOT) throw new Error('spawner and installer disagree about the stage root');

// Every operation the installer would perform, in order, each one reversible or
// explicitly marked as not. `privileged` is true for everything that needs root;
// the dry run reports the count so the reviewer sees the size of the ask.
export function buildInstallPlan({
  serviceUid, serviceGid, existing = [], nodePath = '/usr/local/bin/node',
  repoRoot, appBytes = null,
} = {}) {
  if (!Number.isInteger(serviceUid)) {
    const allocation = allocateServiceUid({ takenUids: existing.map((entry) => entry.uid) });
    serviceUid = allocation.uid;
  }
  if (!Number.isInteger(serviceGid)) serviceGid = serviceUid;

  const collision = detectIdentityCollision({ name: SERVICE_ACCOUNT, uid: serviceUid, existing });
  const operations = [
    op('preflight-verify-baseline', 'verify the release manifest against the tree and record the commit', false, 'read-only'),
    op('account-create', `create role account ${SERVICE_ACCOUNT} uid ${serviceUid} gid ${serviceGid}, shell ${SERVICE_ACCOUNT_SPEC.shell}, home ${SERVICE_ACCOUNT_SPEC.home}`, true),
    op('parent-dir', `create ${SERVICE_ROOT} root:wheel 0755`, true),
    op('app-copy', `copy the application closure to ${SERVICE_APP_ROOT} root:wheel 0755`, true),
    op('app-seal', 'chmod the application tree to 0444/0555 (no write bit for any non-root principal)', true),
    op('node-runtime', `install the Node runtime at ${nodePath} root:wheel 0755`, true),
    op('native-helpers', 'install and hash-pin kavach-peercred and kavach-openat; record their digests in the install manifest', true),
    op('profile-install', `write ${SERVICE_APP_ROOT}/profiles/managed-v1.json root:wheel 0444 (the fixed managed-v1 Seatbelt profile the spawner applies before every agent exec)`, true),
    op('spawner-install', `install the spawner launcher and runtime at ${SPAWNER_PATH} root:wheel 0555 (persistent launch listener; --drop-exec is its per-request transition child)`, true),
    op('state-dir', `create ${SERVICE_STATE_ROOT} ${SERVICE_ACCOUNT}:${SERVICE_ACCOUNT} 0700`, true),
    op('socket-dir', `create ${SERVICE_SOCKET_DIR} ${SERVICE_ACCOUNT}:${SERVICE_ACCOUNT} 0711`, true),
    op('priv-dir', `create ${SPAWNER_SOCKET_DIR} root:_kavach 0710 (the Core reaches the spawner node; the agent uid fails both the directory and the 0660 node)`, true),
    op('stage-dir', `create ${STAGE_ROOT} ${SERVICE_ACCOUNT} 0700 with ACL user:${AGENT_UID}:r-x`, true),
    op('run-dir', `create ${SERVICE_RUN_DIR} ${SERVICE_ACCOUNT} 0700`, true),
    op('workspace-dir', `create ${SERVICE_WORKSPACE_ROOT} ${SERVICE_ACCOUNT} 0700`, true),
    op('log-dir', `create ${SERVICE_LOG_DIR} ${SERVICE_ACCOUNT} 0700`, true),
    op('temp-dir', `create ${SERVICE_TEMP_DIR} ${SERVICE_ACCOUNT} 0700`, true),
    op('export-dir', `create ${SERVICE_EXPORT_DIR} ${SERVICE_ACCOUNT} 0700`, true),
    op('trust-provision', 'as the service principal: generate one Ed25519 key, the service PSK, and publish epoch 1 with helper pins', true),
    op('policy-install', 'as the service principal: install the operator policy (deny-only if absent)', true),
    op('spawner-plist', `write /Library/LaunchDaemons/${SPAWNER_LABEL}.plist root:wheel 0644`, true),
    op('core-plist', `write /Library/LaunchDaemons/${CORE_LABEL}.plist root:wheel 0644`, true),
    // The spawner must exist before a Core that will ask it to launch anything.
    op('bootstrap-spawner', `launchctl bootstrap system /Library/LaunchDaemons/${SPAWNER_LABEL}.plist`, true),
    op('bootstrap-core', `launchctl bootstrap system /Library/LaunchDaemons/${CORE_LABEL}.plist`, true),
    op('socket-node', `verify ${SERVICE_SOCKET} exists as ${SERVICE_ACCOUNT} mode ${SERVICE_SOCKET_MODE.toString(8)} and is a socket; verify the spawner socket node is root-owned mode 0660`, true),
    op('verify-posture', 'assert owners, modes, ACLs, umask, loaded jobs and socket nodes', true),
  ];

  return {
    schema: INSTALL_PLAN_SCHEMA,
    dryRun: true,
    serviceUid,
    serviceGid,
    collision,
    // A collision is a stop, not a warning: reusing an existing uid would hand
    // the service whatever the previous owner could reach.
    proceed: !collision.collision,
    privilegedOperations: operations.filter((entry) => entry.privileged).length,
    operations,
    preconditions: [
      'the release manifest matches the tree (node scripts/release-manifest.mjs --check)',
      'the unprivileged test suite passes on this commit',
      `uid ${serviceUid} is free and in the role range 300-499`,
      `no ${SERVICE_ACCOUNT} account or group exists`,
      'the machine is disposable and contains no user data to lose',
    ],
    appBytes,
  };
}

function op(id, detail, privileged, note = null) {
  return { id, detail, privileged, note };
}

// The launchd templates are data, so the review reads the exact bytes that would
// be installed rather than a description of them.
export function buildLaunchdTemplates({ serviceUid, serviceGid, nodePath = '/usr/local/bin/node', appRoot = SERVICE_APP_ROOT } = {}) {
  const core = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${CORE_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${nodePath}</string>
    <string>${appRoot}/src/service-server.js</string>
  </array>
  <key>UserName</key><string>${SERVICE_ACCOUNT}</string>
  <key>GroupName</key><string>${SERVICE_ACCOUNT}</string>
  <key>Umask</key><integer>63</integer>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>${SERVICE_LOG_DIR}/core.log</string>
  <key>StandardErrorPath</key><string>${SERVICE_LOG_DIR}/core.err.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>KAVACH_SERVICE_MODE</key><string>1</string>
  </dict>
  <key>SoftResourceLimits</key>
  <dict>
    <key>MaxFiles</key><integer>1024</integer>
    <key>MaxProcesses</key><integer>256</integer>
  </dict>
  <key>ThrottleInterval</key><integer>10</integer>
</dict>
</plist>
`;
  const spawner = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${SPAWNER_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${nodePath}</string>
    <string>${SPAWNER_PATH}</string>
  </array>
  <key>UserName</key><string>root</string>
  <key>GroupName</key><string>wheel</string>
  <key>Umask</key><integer>63</integer>
  <key>WorkingDirectory</key><string>${appRoot}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>${SERVICE_LOG_DIR}/spawner.log</string>
  <key>StandardErrorPath</key><string>${SERVICE_LOG_DIR}/spawner.err.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>KAVACH_SERVICE_GID</key><string>${Number.isInteger(serviceGid) ? serviceGid : ''}</string>
    <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>SoftResourceLimits</key>
  <dict>
    <key>MaxFiles</key><integer>512</integer>
    <key>MaxProcesses</key><integer>128</integer>
  </dict>
  <key>ThrottleInterval</key><integer>10</integer>
</dict>
</plist>
`;
  return {
    [CORE_LABEL]: { path: `/Library/LaunchDaemons/${CORE_LABEL}.plist`, owner: 'root:wheel', mode: '0644', content: core },
    [SPAWNER_LABEL]: { path: `/Library/LaunchDaemons/${SPAWNER_LABEL}.plist`, owner: 'root:wheel', mode: '0644', content: spawner },
  };
}

// P1A5-2: the plists are validated programmatically before anything asks for
// privilege. The check is structural (balanced XML), semantic (the exact
// interpreter and script arguments, the service identity, the umask, the
// resource limits) and path-level (every referenced path is absolute,
// traversal-free, inside the installed roots, and the interpreter exists).
// It validates text; it does not install, load or bootstrap anything.
function plistStrings(content, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = new RegExp(`<key>${escaped}</key>\\s*<array>([\\s\\S]*?)</array>`).exec(content);
  return match ? [...match[1].matchAll(/<string>([^<]*)<\/string>/g)].map((m) => m[1]) : null;
}

function plistString(content, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = new RegExp(`<key>${escaped}</key>\\s*<string>([^<]*)<\/string>`).exec(content);
  return match ? match[1] : null;
}

export function validateLaunchdTemplates({
  nodePath = '/usr/local/bin/node',
  serviceGid,
  appRoot = SERVICE_APP_ROOT,
  templates = buildLaunchdTemplates({ nodePath, serviceGid, appRoot }),
  statOf = (p) => fs.statSync(p),
} = {}) {
  const problems = [];
  const check = (label, condition, problem) => { if (!condition) problems.push(`${label}: ${problem}`); };
  const allowedRoots = [SERVICE_ROOT, SERVICE_LOG_DIR];

  for (const [label, template] of Object.entries(templates)) {
    const content = template.content;
    check(label, content.startsWith('<?xml'), 'missing the XML declaration');
    // Structural: every non-self-closing element opens and closes in order.
    const stack = [];
    for (const match of content.matchAll(/<(\/?)([a-zA-Z]+)([^>]*?)(\/?)>/g)) {
      const [, close, tag, , selfClose] = match;
      if (close) {
        if (stack.pop() !== tag) problems.push(`${label}: unbalanced closing </${tag}>`);
      } else if (!selfClose && tag !== 'true' && tag !== 'false') {
        stack.push(tag);
      }
    }
    if (stack.length > 0) problems.push(`${label}: unclosed elements: ${stack.join(', ')}`);
    check(label, plistString(content, 'Label') === label, 'Label does not name this service');
    check(label, /<key>Umask<\/key><integer>63<\/integer>/.test(content), 'Umask is not 63 (077)');
    check(label, plistString(content, 'UserName') !== null, 'UserName is missing');
    check(label, plistString(content, 'GroupName') !== null, 'GroupName is missing');
    check(label, /<key>RunAtLoad<\/key><true\/>/.test(content), 'RunAtLoad is not set');
    check(label, /<key>SoftResourceLimits<\/key>/.test(content), 'SoftResourceLimits are missing');
    for (const limit of ['MaxFiles', 'MaxProcesses']) {
      check(label, new RegExp(`<key>${limit}<\/key><integer>[1-9][0-9]*<\/integer>`).test(content), `${limit} is missing or not a positive integer`);
    }
    // Path level: every referenced path is absolute, traversal-free and inside
    // the installed roots.
    for (const value of content.matchAll(/<string>([^<]*)<\/string>/g)) {
      const candidate = value[1];
      // Values with a colon are PATH-style lists, not file paths.
      if (!candidate.startsWith('/') || candidate.includes(':')) continue;
      check(label, !candidate.includes('..'), `referenced path contains '..': ${candidate}`);
      const allowed = candidate === nodePath
        || allowedRoots.some((root) => candidate === root || candidate.startsWith(`${root}/`));
      check(label, allowed, `referenced path is outside the installed roots: ${candidate}`);
    }
  }

  const spawnerPlist = templates[SPAWNER_LABEL] && templates[SPAWNER_LABEL].content;
  if (spawnerPlist) {
    // The exact launch shape: an explicit interpreter and the absolute script.
    // A shebang entrypoint would resolve node through launchd's PATH as root.
    const args = plistStrings(spawnerPlist, 'ProgramArguments') || [];
    check(SPAWNER_LABEL, args.length === 2 && args[0] === nodePath && args[1] === SPAWNER_PATH,
      'ProgramArguments must be exactly [absolute node path, absolute spawner script]');
    check(SPAWNER_LABEL, plistString(spawnerPlist, 'UserName') === 'root', 'the spawner must run as root');
    check(SPAWNER_LABEL, plistString(spawnerPlist, 'GroupName') === 'wheel', 'the spawner group must be wheel');
    const gid = plistString(spawnerPlist, 'KAVACH_SERVICE_GID');
    check(SPAWNER_LABEL, Number.isInteger(serviceGid) && gid === String(serviceGid),
      'KAVACH_SERVICE_GID must be present in the environment and match the service gid');
    check(SPAWNER_LABEL, plistString(spawnerPlist, 'PATH') === '/usr/bin:/bin:/usr/sbin:/sbin', 'the spawner PATH must be fixed');
    try {
      check(SPAWNER_LABEL, statOf(nodePath).isFile(), `the interpreter does not exist: ${nodePath}`);
    } catch (_) {
      problems.push(`${SPAWNER_LABEL}: the interpreter does not exist: ${nodePath}`);
    }
  } else {
    problems.push(`missing ${SPAWNER_LABEL} template`);
  }
  return { ok: problems.length === 0, problems };
}

// P1A5-3: the fixed managed-v1 profile, generated at install from the fixed
// roots and written as one named file the spawner reads at launch. The request
// never chooses the profile or any rule in it.
export function buildManagedProfileBundle({
  name = 'managed-v1',
  protectedRoots = [SERVICE_STATE_ROOT, SERVICE_SOCKET_DIR, SPAWNER_SOCKET_DIR],
  execDenyRoots = [SERVICE_STATE_ROOT],
  readOnlyRoots = [SPAWNER_STAGE_ROOT],
} = {}) {
  return {
    version: 1,
    name,
    protectedRoots: [...protectedRoots],
    readOnlyRoots: [...readOnlyRoots],
    profile: buildProfile(protectedRoots, execDenyRoots, readOnlyRoots),
  };
}

// Startup ordering is a dependency, not a preference: the Core connects to the
// spawner's listening control socket (root:_kavach 0660) during startup and for
// every launch, so the spawner must be listening first. A Core that starts first
// fails closed (which is correct) and is restarted by KeepAlive (which is slow).
// The installer bootstraps the spawner first.
export const STARTUP_ORDER = Object.freeze([
  { step: 1, label: SPAWNER_LABEL, reason: 'must be listening on its control socket before the Core starts' },
  { step: 2, label: CORE_LABEL, reason: 'asks the spawner for every managed launch over the protected control socket (one connection per launch; the Core is the connector)' },
]);

// Idempotent rerun: each operation declares what makes it already-satisfied, so
// a second run is a no-op rather than a second account or a second plist.
export const RERUN_RULES = Object.freeze({
  'account-create': 'skip if dscl reports the account with the recorded uid and gid',
  'parent-dir': 'skip if the directory exists with the recorded owner and mode',
  'app-copy': 'replace only if the installed hash differs from the manifest',
  'trust-provision': 'REFUSE if a trust record exists (never regenerate)',
  'policy-install': 'replace only if the policy digest differs',
  'core-plist': 'replace only if the bytes differ',
  'spawner-plist': 'replace only if the bytes differ',
  'bootstrap-core': 'skip if launchctl print system/<label> succeeds',
  'bootstrap-spawner': 'skip if launchctl print system/<label> succeeds',
});

// Partial-install detection: which operation ids are visible on disk. A run that
// stopped between two operations is recoverable by rerunning, except around the
// trust step, where a key without a trust record is a hard stop.
export function detectPartialInstall({ statOf = () => null } = {}) {
  const present = {
    appRoot: Boolean(statOf(SERVICE_APP_ROOT)),
    stateRoot: Boolean(statOf(SERVICE_STATE_ROOT)),
    socketDir: Boolean(statOf(SERVICE_SOCKET_DIR)),
    privDir: Boolean(statOf(SPAWNER_SOCKET_DIR)),
    key: Boolean(statOf(path.join(SERVICE_STATE_ROOT, SERVICE_STATE_FILES.signingKey.name))),
    trust: Boolean(statOf(path.join(SERVICE_STATE_ROOT, SERVICE_STATE_FILES.trust.name))),
    corePlist: Boolean(statOf(`/Library/LaunchDaemons/${CORE_LABEL}.plist`)),
    spawnerPlist: Boolean(statOf(`/Library/LaunchDaemons/${SPAWNER_LABEL}.plist`)),
  };
  const findings = [];
  if (present.key && !present.trust) {
    findings.push({
      code: 'KEY_WITHOUT_TRUST',
      fatal: true,
      reason: 'a signing key exists with no trust record; recovery is an operator decision, not a rerun',
    });
  }
  if (present.trust && !present.key) {
    findings.push({ code: 'TRUST_WITHOUT_KEY', fatal: true, reason: 'a trust record exists with no signing key' });
  }
  if (present.corePlist && !present.appRoot) {
    findings.push({ code: 'PLIST_WITHOUT_APP', fatal: false, reason: 'a plist exists but the application is missing' });
  }
  if (present.stateRoot && !present.appRoot) {
    findings.push({ code: 'STATE_WITHOUT_APP', fatal: false, reason: 'state exists but the application is missing' });
  }
  return { present, findings, rerunnable: !findings.some((entry) => entry.fatal) };
}

// The uninstall plan. The two invariants that matter: evidence is not deleted
// without a verified export, and the account is not deleted while anything it
// owns is still on disk or running.
export function buildUninstallPlan({ exportVerified = false, retentionDecision = null } = {}) {
  const stateNonEmpty = !exportVerified && retentionDecision === null;
  const operations = [
    op('stop-core', `launchctl bootout system/${CORE_LABEL}`, true),
    op('stop-spawner', `launchctl bootout system/${SPAWNER_LABEL}`, true),
    op('verify-no-processes', 'assert no process runs as the service uid and no Core or spawner pid remains', true),
    op('verify-no-sockets', `assert ${SERVICE_SOCKET} and ${SPAWNER_SOCKET} are gone`, true),
    op('export-state', 'export state to an operator path and verify the export before any deletion', true,
      exportVerified ? 'already verified' : 'REQUIRED before deletion'),
    op('remove-state', `remove ${SERVICE_STATE_ROOT} — only after a verified export`, true,
      stateNonEmpty ? 'BLOCKED: no verified export and no retention decision' : null),
    op('remove-app', `remove ${SERVICE_APP_ROOT}`, true),
    op('remove-stage', `remove ${STAGE_ROOT} and its agent ACL`, true),
    op('remove-workspace', `remove ${SERVICE_WORKSPACE_ROOT}`, true),
    op('remove-run-dir', `remove ${SERVICE_RUN_DIR}`, true),
    op('remove-logs', `remove ${SERVICE_LOG_DIR}`, true),
    op('remove-temp', `remove ${SERVICE_TEMP_DIR}`, true),
    op('remove-export', `remove ${SERVICE_EXPORT_DIR} (never an operator-chosen export path)`, true),
    op('remove-plists', `remove both plists from /Library/LaunchDaemons`, true),
    op('remove-acls', `remove the ACL entry for uid ${AGENT_UID} on the stage root and any residual ACL grant`, true),
    op('remove-account', `delete the ${SERVICE_ACCOUNT} account and group — only when it owns nothing`, true),
    op('verify-final', 'assert the final no-residue invariant', true),
  ];
  return {
    schema: UNINSTALL_PLAN_SCHEMA,
    dryRun: true,
    proceed: !stateNonEmpty || exportVerified || retentionDecision !== null,
    blocked: stateNonEmpty ? ['remove-state'] : [],
    operations,
    finalInvariant: [
      'no KAVACH LaunchDaemon is loaded',
      'no KAVACH LaunchDaemon plist remains',
      'no KAVACH process remains',
      'no KAVACH socket node remains',
      'no service account or group remains',
      'no service-owned file or ACL remains',
      'any retained evidence is documented and reachable through the verified export',
    ],
  };
}

// Would the account still own anything? Called with a snapshot, never by
// scanning the live filesystem as root.
export function accountRemovalSafe({ ownedPaths = [], runningProcesses = [] } = {}) {
  const blocking = [];
  if (ownedPaths.length > 0) blocking.push(`files remain: ${ownedPaths.join(', ')}`);
  if (runningProcesses.length > 0) blocking.push(`processes remain: ${runningProcesses.join(', ')}`);
  return { safe: blocking.length === 0, blocking };
}

// Export format. One JSON document and one digest over the manifest of hashes.
// The digest detects accidental corruption and a later edit that does not also
// rewrite the digest; it is not a signature, because no Developer ID exists on
// this host. Callers must not describe it as one.
export const EXPORT_SCHEMA = 'kavach.export/v1';

export function buildExportDocument({ epoch, keyId, files = [], createdAt } = {}) {
  if (!Number.isInteger(epoch) || epoch < 1) throw new Error('export requires the trust epoch');
  if (typeof keyId !== 'string' || !/^[0-9a-f]{32}$/.test(keyId)) throw new Error('export requires the trust key id');
  const entries = files.map((file) => {
    if (typeof file.path !== 'string' || typeof file.sha256 !== 'string' || !Number.isInteger(file.bytes)) {
      throw new Error('export file entry is malformed');
    }
    return { path: file.path, bytes: file.bytes, sha256: file.sha256 };
  });
  return {
    schema: EXPORT_SCHEMA,
    createdAt,
    epoch,
    keyId,
    files: entries,
    digest: crypto.createHash('sha256')
      .update(JSON.stringify(entries.map((entry) => [entry.path, entry.sha256, entry.bytes])))
      .digest('hex'),
  };
}

// Verify an export against the bytes it claims. A missing or altered file is a
// failure, and a failure blocks deletion.
export function verifyExport({ document, readFile = (p) => fs.readFileSync(p) } = {}) {
  if (!document || document.schema !== EXPORT_SCHEMA) return { ok: false, reason: 'not a KAVACH export document' };
  const failures = [];
  for (const entry of document.files) {
    let buffer;
    try { buffer = readFile(entry.path); } catch (err) {
      failures.push(`${entry.path}: ${err.code === 'ENOENT' ? 'missing' : err.message}`);
      continue;
    }
    const digest = crypto.createHash('sha256').update(buffer).digest('hex');
    if (buffer.length !== entry.bytes) failures.push(`${entry.path}: size ${buffer.length} != ${entry.bytes}`);
    else if (digest !== entry.sha256) failures.push(`${entry.path}: hash mismatch`);
  }
  const expected = crypto.createHash('sha256')
    .update(JSON.stringify(document.files.map((entry) => [entry.path, entry.sha256, entry.bytes])))
    .digest('hex');
  if (expected !== document.digest) failures.push('manifest digest does not match its own entries');
  return { ok: failures.length === 0, failures };
}

// The installed-file manifest: exact paths, versions, sizes, hashes. Distinct
// from the release manifest, which describes the source tree; this one describes
// what lands on the machine, including node_modules and the Node runtime.
export function buildInstallManifest({ appRoot = SERVICE_APP_ROOT, nodePath, nodeVersion, files = [], generatedAt } = {}) {
  const rows = files.map((file) => {
    if (typeof file.path !== 'string' || !file.path.startsWith('/')) {
      throw new Error('installed file paths must be absolute');
    }
    if (typeof file.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(file.sha256)) {
      throw new Error(`installed file has no valid hash: ${file.path}`);
    }
    return { path: file.path, bytes: file.bytes, sha256: file.sha256, category: file.category || 'app' };
  });
  return {
    schema: INSTALL_MANIFEST_SCHEMA,
    generatedAt,
    appRoot,
    nodePath: nodePath || null,
    nodeVersion: nodeVersion || null,
    totals: { files: rows.length, bytes: rows.reduce((sum, row) => sum + row.bytes, 0) },
    // Stated so nobody can quote this file as authentication.
    authenticity: {
      publisherSignature: 'unavailable (no Developer ID)',
      installTimeTrust: 'administrator executed the installer as root',
      hashIntegrity: 'detects modification by a non-root principal; root can rewrite manifest and files together',
      runtimeIdentity: 'the Core re-hashes the exact bytes it execs',
    },
    files: rows,
  };
}

// Walk the source tree and produce manifest rows. Excludes anything the install
// does not copy; includes node_modules because the app does not run without it.
export function manifestFromTree({ repoRoot, include = ['src', 'spawner', 'node_modules', 'package.json', 'package-lock.json', 'release-manifest.json'] } = {}) {
  const rows = [];
  const visit = (rel) => {
    const abs = path.join(repoRoot, rel);
    let stat;
    try { stat = fs.lstatSync(abs); } catch (_) { return; }
    if (stat.isSymbolicLink()) {
      rows.push({ path: abs, bytes: 0, sha256: crypto.createHash('sha256').update(fs.readlinkSync(abs)).digest('hex'), category: 'symlink' });
      return;
    }
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(abs)) visit(path.join(rel, entry));
      return;
    }
    if (!stat.isFile()) return;
    const buffer = fs.readFileSync(abs);
    rows.push({
      path: abs,
      bytes: buffer.length,
      sha256: crypto.createHash('sha256').update(buffer).digest('hex'),
      category: rel.startsWith('node_modules') ? 'dependency' : 'app',
    });
  };
  for (const entry of include) visit(entry);
  return rows;
}

// The per-start check. A file whose hash changed is a refusal to start, not a
// warning: the Core cannot reason about code it did not verify.
export function verifyInstalledFiles({ manifest, readFile = (p) => fs.readFileSync(p) } = {}) {
  if (!manifest || manifest.schema !== INSTALL_MANIFEST_SCHEMA) {
    return { ok: false, reason: 'install manifest is missing or malformed' };
  }
  const failures = [];
  for (const row of manifest.files) {
    let buffer;
    try { buffer = readFile(row.path); } catch (err) {
      failures.push(`${row.path}: ${err.code === 'ENOENT' ? 'missing' : err.message}`);
      continue;
    }
    if (crypto.createHash('sha256').update(buffer).digest('hex') !== row.sha256) {
      failures.push(`${row.path}: hash mismatch`);
    }
  }
  return { ok: failures.length === 0, failures };
}

export const INSTALL_UMASK = SERVICE_UMASK;
export const STATE_SIDECARS = SERVICE_SQLITE_SIDECARS;

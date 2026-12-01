'use strict';

// P1A-02/P1A-03: the service-mode Core.
//
// This is the only place that decides where a service Core keeps state. It is
// deliberately small: validate the service principal and the state store, read
// the PSK from protected state, verify the trust epoch, then construct the same
// KavachCore the A1 entrypoint uses. The Core itself learns three extra options
// (stateDir, socketPath, socketMode) and nothing about accounts or launchd.
//
// What this file does NOT do: it does not provision state, create an account,
// install a daemon, or start the spawner. Those are installer operations. It
// also does not claim that a real cross-UID launch works; that is the experiment
// this phase prepares and does not run.

import fs from 'node:fs';
import path from 'node:path';
import { KavachCore } from '../core/kavach-core.js';
import {
  SERVICE_STATE_ROOT, SERVICE_SOCKET, SERVICE_SOCKET_MODE, SERVICE_STATE_FILES,
  SERVICE_RUN_DIR, SERVICE_WORKSPACE_ROOT, SERVICE_ACCOUNT, AGENT_UID,
} from './service-principal.js';
import {
  resolveServiceState, validateServiceRuntime, applyServiceUmask, serviceFile,
} from './service-state.js';
import { createServiceVerifier, rotationStatus } from '../ipc/service-trust.js';
import { createTrustAnchor, signTrustedResponse } from '../ipc/trust-epoch.js';
import { ServiceAdmission } from '../ipc/service-admission.js';
import { requestLaunch } from './spawner-client.js';
import { SPAWNER_SOCKET } from './spawner.js';
import { SPAWNER_FRAME_MAX_BYTES } from './spawner-listener.js';

export const SERVICE_CORE_ENTRYPOINT = 'src/service-server.js';
export const SERVICE_CLIENT_CONFIG_NAME = 'kavach-service.json';
export const SERVICE_TRUST_DOMAIN = 'kavach-response-trust-epoch-v1';

// The Core-issued trust configuration a managed child reads at startup. The
// file's integrity is its location: the stage directory is service-owned and
// the agent cannot write it. The anchor is public — its provenance matters, not
// its secrecy.
export function writeServiceClientConfig({ anchor, socketPath = SERVICE_SOCKET }) {
  return ({ sessionId, stageDir }) => {
    fs.mkdirSync(stageDir, { recursive: true, mode: 0o700 });
    const file = path.join(stageDir, SERVICE_CLIENT_CONFIG_NAME);
    // Re-issue replaces the file (a 0444 file cannot be rewritten in place).
    fs.rmSync(file, { force: true });
    const config = {
      v: 1,
      mode: 'service',
      socketPath,
      domain: SERVICE_TRUST_DOMAIN,
      epoch: anchor.epoch,
      keyId: anchor.keyId,
      publicKey: anchor.publicKey,
      sessionId,
    };
    fs.writeFileSync(file, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o444 });
    return file;
  };
}

function readPsk(root) {
  const file = path.join(root, SERVICE_STATE_FILES.psk.name);
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('the service PSK is not a regular file');
  if ((stat.mode & 0o077) !== 0) throw new Error('the service PSK is readable by group or other');
  const value = fs.readFileSync(file, 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(value)) throw new Error('the service PSK is malformed');
  return value;
}

// Everything that must be true before a socket exists. The order matters:
// principal, then store, then trust, then key. A failure at any step writes
// nothing and opens nothing.
export function preflightServiceCore({ root = SERVICE_STATE_ROOT, uid = process.getuid(), gid = process.getgid() } = {}) {
  const resolved = resolveServiceState();
  if (resolved.root !== root) throw new Error('service state root disagreement');
  const verdict = validateServiceRuntime({
    uid, gid, root, agentUid: AGENT_UID,
    files: ['signingKey', 'trust', 'psk', 'evidence'],
    allowMissing: ['evidence'],
  });
  if (!verdict.ok) throw new Error(`service runtime is not startable (${verdict.state}): ${verdict.reason}`);
  const rotation = rotationStatus({ root });
  if (rotation.state !== 'clean') throw new Error(rotation.reason);
  const verifier = createServiceVerifier({ root });
  const psk = readPsk(root);
  return { verdict, verifier, psk };
}

export function buildServiceCore({ root = SERVICE_STATE_ROOT, uid = process.getuid(), gid = process.getgid(), workspaceRoot = SERVICE_WORKSPACE_ROOT } = {}) {
  const { verdict, verifier, psk } = preflightServiceCore({ root, uid, gid });
  applyServiceUmask();
  // NEW-5: service-mode managed responses are signed in the trust-epoch domain.
  // The anchor comes from the authoritative trust store validated above, and
  // the legacy response domain is never used in this mode: the strategy is a
  // construction decision, so no request can select the older domain.
  const anchor = createTrustAnchor({
    epoch: verdict.trust.epoch,
    publicKey: verdict.trust.publicKey,
    retiredKeyIds: verdict.trust.retiredKeyIds,
  });
  const core = new KavachCore({
    stateDir: root,
    workspaceRoot,
    authorizedRoot: workspaceRoot,
    dbPath: serviceFile('evidence'),
    pin: serviceFile('trust'),
    runDir: SERVICE_RUN_DIR,
    psk,
    socketPath: SERVICE_SOCKET,
    socketMode: SERVICE_SOCKET_MODE,
    signResponse: (signer, fields) => signTrustedResponse(anchor, signer, fields),
    // P1A-4 service mode: no legacy bearer channel, launches go through the
    // root spawner, and managed children get their trust anchor from a
    // Core-issued configuration file they cannot write.
    legacyChannel: false,
    spawner: (request) => requestLaunch({
      socketPath: SPAWNER_SOCKET,
      request,
      frameMaxBytes: SPAWNER_FRAME_MAX_BYTES,
    }),
    // The spawner's pid is only knowable from the first kernel report; the
    // ticket machine is created then, and every later report must agree.
    admissionFactory: (spawnerPid) => new ServiceAdmission({
      trust: { epoch: verdict.trust.epoch },
      coreUid: process.getuid(),
      corePid: process.pid,
      agentUid: AGENT_UID,
      spawnerPid,
    }),
    // The only way a managed child learns where the Core is and which key is
    // authoritative. The stage directory is service-owned, so the file's
    // location is its integrity: the agent can read it but cannot write it.
    writeClientConfig: writeServiceClientConfig({ anchor }),
  });
  return { core, verifier, principal: verdict.principal, trust: verdict.trust, anchor };
}

export function serviceReadiness({ core, principal, trust, socketPath = SERVICE_SOCKET, pskFile = null }) {
  const policy = core.policyStatus();
  return {
    account: SERVICE_ACCOUNT,
    uid: principal.uid,
    gid: principal.gid,
    security: core.securityStatus,
    socketPath,
    socketMode: SERVICE_SOCKET_MODE.toString(8),
    pskFile: pskFile || path.join(SERVICE_STATE_ROOT, SERVICE_STATE_FILES.psk.name),
    trustEpoch: trust.epoch,
    trustKeyId: trust.keyId,
    policy: policy.status,
    policyMode: policy.mode,
    policyDigest: policy.digest || null,
    agentUid: AGENT_UID,
  };
}

export function readinessLine(readiness) {
  return `KAVACH_CORE_READY mode=service account=${readiness.account} uid=${readiness.uid} `
    + `socket=${readiness.socketPath} socketMode=${readiness.socketMode} epoch=${readiness.trustEpoch} `
    + `security=${readiness.security} policy=${readiness.policy} policyMode=${readiness.policyMode}`;
}

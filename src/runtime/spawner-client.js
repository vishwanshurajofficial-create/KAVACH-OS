'use strict';

// P1A-4: the Core's side of the control channel.
//
// One connection per launch: connect to the protected socket, send the launch
// request with its one-time ticket, read exactly one report, verify it, close.
// The client never retries through another channel and never sends a second
// request on the same connection.
//
// What the socket namespace proves and what it does not: the node lives in a
// root-owned directory no non-root principal can write, so only a root process
// could have created it, and connect(2) needs write permission on the 0660 node
// so only root and the service group can open it at all. That authenticates "a
// root process we can reach at a fixed path", not "a particular live process":
// a root process can replace the endpoint, and no unprivileged client can tell.
// The report is therefore additionally checked for internal consistency and for
// a live root parent. The identity that matters is never the socket: it is the
// kernel identity of the child that arrives later over the IPC socket.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { AGENT_UID } from './service-principal.js';
import { validateAncestorChain } from './service-principal.js';
import {
  SPAWNER_FRAME_MAX_BYTES, SPAWNER_REPLY_FIELDS, pidPeerIdentity,
} from './spawner-listener.js';
import { validateSpawnerSocketNode, validateLaunchReport, LAUNCH_TIMEOUT_MS, SPAWNER_SOCKET } from './spawner.js';

function refuse(code, reason) {
  return { ok: false, code, reason };
}

// Everything the client checks before it will open a connection. The socket
// node, its directory and the whole ancestor chain must be root-owned and
// non-writable by group or other: a path an unprivileged principal can write
// is not the spawner's endpoint whatever its mode bits say.
export function verifySpawnerEndpoint({
  socketPath = SPAWNER_SOCKET,
  statOf = (p) => fs.lstatSync(p),
  realpathOf = (p) => fs.realpathSync(p),
  agentUid = AGENT_UID,
} = {}) {
  let nodeStat;
  let dirStat;
  try {
    nodeStat = statOf(socketPath);
    dirStat = statOf(path.dirname(socketPath));
  } catch (_) {
    return refuse('SOCKET_MISSING', 'the spawner socket or its directory is missing');
  }
  const node = validateSpawnerSocketNode({ nodeStat, dirStat, agentUid });
  if (!node.ok) return node;
  try {
    validateAncestorChain(socketPath, { statOf, realpathOf, ownerUid: 0, agentUid });
  } catch (err) {
    return refuse('SOCKET_ANCESTRY', err.message);
  }
  return { ok: true, socketPath };
}

// Ask the kernel (via the pinned helper) whether the reported parent is a live
// root process. The report claims a parentage the client cannot see directly;
// this is the sanity check, not the identity proof. P1A5-9: this is a real
// check now, not a no-op. Residual (documented): any live root pid passes, not
// only the listener that performed the launch — the identity that matters is
// the child's own, bound at admission from its connection.
function defaultParentProbe(ppid, { helper } = {}) {
  const identity = Number.isInteger(ppid) ? pidPeerIdentity(ppid, helper ? { helper } : {}) : null;
  return identity && identity.uid === 0
    ? { ok: true, checked: true }
    : { ok: false, reason: 'the reported parent is not a live root process' };
}
export { defaultParentProbe };

// One launch round trip. Fails closed on every deviation: wrong reply shape,
// unknown fields, oversized frame, timeout, disconnect, inconsistent report.
export function requestLaunch({
  socketPath = SPAWNER_SOCKET,
  request,
  connect = (target) => net.createConnection(target),
  statOf,
  realpathOf,
  agentUid = AGENT_UID,
  frameMaxBytes = SPAWNER_FRAME_MAX_BYTES,
  timeoutMs = LAUNCH_TIMEOUT_MS,
  parentProbe = defaultParentProbe,
} = {}) {
  const endpoint = verifySpawnerEndpoint({ socketPath, statOf, realpathOf, agentUid });
  if (!endpoint.ok) return Promise.resolve(endpoint);

  return new Promise((resolve) => {
    let settled = false;
    let buffer = '';
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch (_) { /* already gone */ }
      resolve(result);
    };
    const socket = connect(socketPath);
    const timer = setTimeout(() => finish(refuse('SPAWNER_TIMEOUT', 'the spawner did not answer in time')), timeoutMs);
    timer.unref?.();

    socket.on('error', (err) => {
      // A refused connection is a startup-order problem (the spawner is not up
      // yet or has exited), never something to paper over with a retry loop.
      finish(err.code === 'ECONNREFUSED'
        ? refuse('SPAWNER_UNAVAILABLE', 'the spawner is not listening: start order is spawner before Core')
        : refuse('SPAWNER_UNAVAILABLE', err.message));
    });
    socket.on('close', () => finish(refuse('SPAWNER_DISCONNECT', 'the spawner closed the connection before reporting')));
    socket.on('data', (chunk) => {
      if (settled) return;
      buffer += chunk.toString('utf8');
      if (Buffer.byteLength(buffer) > frameMaxBytes) {
        finish(refuse('FRAME_TOO_LARGE', 'the spawner reply exceeds the frame ceiling'));
        return;
      }
      const newline = buffer.indexOf('\n');
      if (newline === -1) return;
      const line = buffer.slice(0, newline).trim();
      let reply;
      try {
        reply = JSON.parse(line);
      } catch (_) {
        finish(refuse('REPORT_MALFORMED', 'the spawner reply is not valid JSON'));
        return;
      }
      for (const field of Object.keys(reply)) {
        if (!SPAWNER_REPLY_FIELDS.includes(field)) {
          finish(refuse('REPORT_FIELD_UNKNOWN', `unknown field in the spawner reply: ${field}`));
          return;
        }
      }
      if (reply.ok !== true || !reply.report) {
        finish(refuse(reply.code || 'LAUNCH_FAILED', reply.reason || 'the spawner refused the launch'));
        return;
      }
      const report = reply.report;
      // The report is checked against the request, the ticket and the kernel
      // shape. A report that answers any other request is refused even when
      // every field is individually well-formed.
      const checked = validateLaunchReport(report, {
        launchRequestId: request.launchRequestId,
        spawnerPid: report.peer && report.peer.ppid,
        agentUid,
        ticket: request.ticket,
      });
      if (!checked.ok) {
        finish(refuse(checked.code, checked.reason));
        return;
      }
      const parent = parentProbe(report.peer.ppid);
      if (!parent.ok) {
        finish(refuse('REPORT_PARENT_UNVERIFIED', parent.reason || 'the reported parent is not a live root process'));
        return;
      }
      finish({ ok: true, report: checked.value });
    });

    socket.write(JSON.stringify(request) + '\n');
  });
}

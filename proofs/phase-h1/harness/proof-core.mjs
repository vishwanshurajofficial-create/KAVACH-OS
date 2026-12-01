// Phase H1 proof Core. NOT production code.
//
// Runs as the service identity and owns the vault. It is deliberately small: the
// question is whether a *different UID* keeps the vault out of reach of the
// interactive user's whole process tree, not whether the production Core can be
// restructured. What it does reuse is the production wire format, peer-credential
// helper and hash-chained recorder, so the compatibility answer is about the real
// protocol rather than a lookalike.
//
//   KAVACH_IPC_SOCKET  socket to listen on
//   KAVACH_DB_PATH     hash-chained recorder database (service-owned)
//   KAVACH_VAULT_PATH  the single protected file this Core may release
//   KAVACH_AGENT_UID   the only uid allowed to open a session
//   KAVACH_SERVICE_UID the service uid this process is expected to run as

import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { FlightRecorder } from '../../../src/core/flight-recorder.js';
import { peerIdentity } from '../../../src/ipc/peer-identity.js';
import { pinStatus, provisionHelperPin } from '../../../src/native/helper-integrity.js';
import {
  createChannel,
  challengeFrame,
  isHello,
  verifyRequest,
  resultFrame,
} from '../../../src/ipc/managed-channel.js';

const socketPath = process.env.KAVACH_IPC_SOCKET;
const dbPath = process.env.KAVACH_DB_PATH;
const vaultPath = process.env.KAVACH_VAULT_PATH;
const agentUid = Number(process.env.KAVACH_AGENT_UID);
const serviceUid = Number(process.env.KAVACH_SERVICE_UID ?? process.getuid());

// SR-2: verification never creates trust state, so the Core provisions its pin
// at start-up exactly as production does. The harness owns its trust path; the
// production pin never moves with the database.
const trustPath = path.join(path.dirname(dbPath), 'trust.json');
{
  const status = pinStatus({ pin: trustPath });
  if (status.state === 'missing') {
    const record = provisionHelperPin({ pin: trustPath });
    console.error(`[h1-core] helper pin provisioned sha256=${record.sha256}`);
  } else if (status.state !== 'ok') {
    console.error(`[h1-core] helper trust state is invalid: ${status.reason}`);
    process.exit(1);
  }
}

for (const [name, value] of Object.entries({ KAVACH_IPC_SOCKET: socketPath, KAVACH_DB_PATH: dbPath, KAVACH_VAULT_PATH: vaultPath })) {
  if (!value) {
    console.error(`[h1-core] ${name} is required`);
    process.exit(1);
  }
}
if (!Number.isInteger(agentUid) || !Number.isInteger(serviceUid)) {
  console.error('[h1-core] KAVACH_AGENT_UID and KAVACH_SERVICE_UID must be numeric');
  process.exit(1);
}
if (process.getuid() !== serviceUid) {
  console.error(`[h1-core] running as uid ${process.getuid()}, configured for ${serviceUid}`);
  process.exit(1);
}

const recorder = new FlightRecorder(dbPath);
recorder.open();

await recorder.appendEvent('core', {
  eventId: crypto.randomUUID(),
  eventType: 'security.event',
  timestampNs: Date.now() * 1e6,
  actorType: 'system',
  actorId: 'core',
  payload: { kind: 'core.started', serviceUid, agentUid, vaultPath },
});

// Deliberately strict: the vault must be a plain file the service uid owns and
// nobody else can read. A misconfigured fixture must not silently produce a
// "protected" claim.
const stat = fs.statSync(vaultPath);
const mode = stat.mode & 0o777;
const protectedOk = stat.uid === serviceUid && (mode & 0o077) === 0;
if (!protectedOk) {
  console.error(`[h1-core] vault is not service-owned and 0600 (uid=${stat.uid} mode=${mode.toString(8)})`);
  process.exit(2);
}

const connections = new Set();

const server = net.createServer((socket) => {
  const entry = { socket, channel: null, session: null, identity: null, buffer: '' };
  connections.add(entry);

  const send = (frame) => socket.write(JSON.stringify(frame) + '\n');
  const deny = async (reason) => {
    await recorder.appendEvent(entry.session?.sessionId ?? 'core', {
      eventId: crypto.randomUUID(),
      eventType: 'security.event',
      timestampNs: Date.now() * 1e6,
      actorType: 'system',
      actorId: 'core',
      payload: { kind: 'connection.denied', reason, peerUid: entry.identity?.uid ?? null, peerPid: entry.identity?.pid ?? null },
    });
    send({ v: 2, op: 'denied', error: reason });
    socket.end();
  };

  socket.setEncoding('utf8');
  socket.on('data', (chunk) => {
    entry.buffer += chunk;
    while (entry.buffer.includes('\n')) {
      const line = entry.buffer.slice(0, entry.buffer.indexOf('\n'));
      entry.buffer = entry.buffer.slice(entry.buffer.indexOf('\n') + 1);
      if (!line.trim()) continue;
      let frame;
      try {
        frame = JSON.parse(line);
      } catch {
        void deny('unparseable frame');
        return;
      }
      handle(entry, frame).catch((err) => void deny(`handler error: ${err.message}`));
    }
  });
  socket.on('close', () => connections.delete(entry));
  socket.on('error', () => connections.delete(entry));
});

async function handle(entry, frame) {
  const { socket } = entry;

  if (!entry.identity) {
    if (!isHello(frame)) return void (await deny('expected hello'));
    const fd = socket._handle && socket._handle.fd;
    if (typeof fd !== 'number') return void (await deny('socket fd unavailable'));
    // Kernel-derived. The client cannot choose any of these fields.
    entry.identity = peerIdentity(fd, { pin: trustPath });
    if (entry.identity.uid !== agentUid) {
      return void (await deny(`peer uid ${entry.identity.uid} is not the configured agent uid ${agentUid}`));
    }
    entry.channel = createChannel();
    entry.session = {
      sessionId: `kavach-${crypto.randomBytes(8).toString('hex')}`,
      actorId: `agent:${entry.identity.uid}:${entry.identity.pid}`,
    };
    socket.write(JSON.stringify(challengeFrame(entry.channel, entry.session)) + '\n');
    return;
  }

  const verdict = verifyRequest(entry.channel, frame);
  if (!verdict.ok) {
    // Every rejected frame is an event; the sequence space is not advanced.
    await recorder.appendEvent(entry.session.sessionId, {
      eventId: crypto.randomUUID(),
      eventType: 'security.event',
      timestampNs: Date.now() * 1e6,
      actorType: 'system',
      actorId: 'core',
      payload: {
        kind: 'request.rejected',
        reason: verdict.reason,
        method: frame?.method ?? null,
        peerUid: entry.identity.uid,
        peerPid: entry.identity.pid,
      },
    });
    socket.write(JSON.stringify({ v: 2, op: 'error', error: verdict.reason }) + '\n');
    return;
  }

  switch (frame.method) {
    case 'health': {
      socket.write(JSON.stringify(resultFrame(entry.channel, frame.seq, {
        ok: true,
        serviceUid,
        sessionId: entry.session.sessionId,
        actorId: entry.session.actorId,
      })) + '\n');
      return;
    }

    case 'readProtected': {
      if (frame.params?.sessionId !== entry.session.sessionId) {
        await recorder.appendEvent(entry.session.sessionId, {
          eventId: crypto.randomUUID(),
          eventType: 'security.event',
          timestampNs: Date.now() * 1e6,
          actorType: 'system',
          actorId: 'core',
          payload: { kind: 'request.rejected', reason: 'session mismatch', peerUid: entry.identity.uid },
        });
        socket.write(JSON.stringify({ v: 2, op: 'error', error: 'session mismatch' }) + '\n');
        return;
      }

      const requested = await recorder.appendEvent(entry.session.sessionId, {
        eventId: crypto.randomUUID(),
        eventType: 'protected.read.requested',
        timestampNs: Date.now() * 1e6,
        actorType: 'agent',
        actorId: entry.session.actorId,
        payload: {
          path: vaultPath,
          peerUid: entry.identity.uid,
          peerPid: entry.identity.pid,
          peerStart: entry.identity.start,
        },
      });

      let content;
      try {
        content = fs.readFileSync(vaultPath, 'utf8');
      } catch (err) {
        socket.write(JSON.stringify({ v: 2, op: 'error', error: `vault read failed: ${err.code}` }) + '\n');
        return;
      }
      const sha256 = crypto.createHash('sha256').update(content).digest('hex');

      // Evidence before content: if the release event cannot be written, the
      // bytes do not leave the Core.
      const released = await recorder.appendEvent(entry.session.sessionId, {
        eventId: crypto.randomUUID(),
        eventType: 'protected.read.released',
        timestampNs: Date.now() * 1e6,
        actorType: 'agent',
        actorId: entry.session.actorId,
        payload: { path: vaultPath, sha256, bytes: Buffer.byteLength(content), requestSeq: requested.eventSeq },
      });
      if (released.status !== 'inserted') {
        socket.write(JSON.stringify({ v: 2, op: 'error', error: `evidence write failed: ${released.status}` }) + '\n');
        return;
      }

      socket.write(JSON.stringify(resultFrame(entry.channel, frame.seq, {
        ok: true,
        content,
        sha256,
        eventSeq: released.eventSeq,
        serviceUid,
      })) + '\n');
      return;
    }

    default:
      await recorder.appendEvent(entry.session.sessionId, {
        eventId: crypto.randomUUID(),
        eventType: 'security.event',
        timestampNs: Date.now() * 1e6,
        actorType: 'system',
        actorId: 'core',
        payload: { kind: 'request.rejected', reason: 'unknown method', method: frame.method, peerUid: entry.identity.uid },
      });
      socket.write(JSON.stringify({ v: 2, op: 'error', error: 'unknown method' }) + '\n');
  }
}

try { fs.unlinkSync(socketPath); } catch {}
server.listen(socketPath, () => {
  fs.chmodSync(socketPath, 0o666); // connectable by the interactive uid; identity is checked after
  console.log(`H1_CORE_READY uid=${process.getuid()} socket=${socketPath} db=${dbPath}`);
});

function shutdown() {
  for (const entry of connections) entry.socket.destroy();
  server.close(() => {
    recorder.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 500).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

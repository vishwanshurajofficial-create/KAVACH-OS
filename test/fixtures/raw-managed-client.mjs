'use strict';

// Raw managed-protocol client used by the adversarial IPC tests.
//
// It speaks the wire format itself instead of going through createIPCClient, so
// the tests can replay frames, alter signed fields, and claim identities that a
// well-behaved client never would. It prints every frame it sends and every
// frame it receives as JSON lines.
//
//   node raw-managed-client.mjs <socketPath> <scenario> [json]

import net from 'node:net';
import crypto from 'node:crypto';
import { canonical } from '../../src/ipc/managed-channel.js';

const [socketPath, scenario, rawOptions] = process.argv.slice(2);
const options = rawOptions ? JSON.parse(rawOptions) : {};

const sock = net.createConnection(socketPath);
let buffer = '';
const inbox = [];
const waiters = [];
let challenge = null;

function onFrame(msg) {
  if (waiters.length) waiters.shift()(msg);
  else inbox.push(msg);
}

function next() {
  return inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiters.push(r));
}

function mac(key, connectionId, seq, method, params) {
  return crypto.createHmac('sha256', key)
    .update([connectionId, String(seq), method, canonical(params)].join('\n'))
    .digest('hex');
}

function frame(seq, method, params = {}) {
  return {
    v: 2,
    connectionId: challenge.connectionId,
    seq,
    method,
    params,
    mac: mac(challenge.macKey, challenge.connectionId, seq, method, params),
  };
}

function send(f) {
  console.log(JSON.stringify({ sent: f }));
  sock.write(JSON.stringify(f) + '\n');
}

sock.setEncoding('utf8');
sock.on('data', (chunk) => {
  buffer += chunk;
  while (buffer.includes('\n')) {
    const line = buffer.slice(0, buffer.indexOf('\n'));
    buffer = buffer.slice(buffer.indexOf('\n') + 1);
    if (!line.trim()) continue;
    const msg = JSON.parse(line);
    console.log(JSON.stringify({ received: msg }));
    onFrame(msg);
  }
});
sock.on('error', (err) => {
  console.log(JSON.stringify({ socketError: err.message }));
});
sock.on('close', () => {
  onFrame({ op: 'closed' });
});

function finish(msg) {
  if (msg) console.log(JSON.stringify({ result: msg }));
  sock.end();
  // F-3: exit only after stdout has drained. A fixed exit timer truncates a
  // final line larger than the pipe buffer (64 KiB on Darwin) at exactly the
  // slice boundary, which the receiving side then fails to parse.
  process.stdout.write('', () => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}

async function main() {
  if (scenario === 'bigline') {
    // F-3 regression: a final result line larger than the pipe buffer must
    // arrive complete. This is the shape that used to truncate at 64 KiB.
    const bytes = Math.max(65537, Math.min(1024 * 1024, Number(options.bytes) || 200 * 1024));
    finish({ padding: 'x'.repeat(bytes) });
    return;
  }

  if (scenario === 'v1-register') {
    // Legacy protocol on purpose: this attempt is a caller with the psK trying
    // to register a process it did not spawn.
    sock.write(JSON.stringify({
      requestId: 'register-attempt',
      psk: options.psk,
      method: 'registerManagedSession',
      params: { pid: options.pid },
    }) + '\n');
    finish(await next());
    return;
  }

  send({ v: 2, op: 'hello' });
  const hello = await next();
  if (hello.op !== 'challenge') {
    finish({ denied: hello.error || hello.op });
    return;
  }
  challenge = hello;

  switch (scenario) {
    case 'health': {
      send(frame(1, 'health'));
      finish(await next());
      return;
    }

    case 'replay': {
      const f = frame(1, 'health');
      send(f);
      const first = await next();
      send(f); // byte-identical: same connection, same sequence
      const second = await next();
      finish({ first, second });
      return;
    }

    case 'alter-method': {
      const f = frame(1, 'health');
      f.method = 'ingestEvent'; // signature still covers "health"
      f.params = { eventType: 'forged', eventId: 'forged-method' };
      send(f);
      finish(await next());
      return;
    }

    case 'alter-params': {
      const params = { sessionId: challenge.sessionId, eventType: 'original', eventId: 'e-alter' };
      const f = frame(1, 'ingestEvent', params);
      f.params = { ...params, eventType: 'tampered-in-flight' };
      send(f);
      finish(await next());
      return;
    }

    case 'stale-connection': {
      // Capture a valid frame, reconnect, then replay it on the new channel.
      const f = frame(1, 'health');
      sock.end();
      await new Promise((r) => sock.once('close', r));

      const second = net.createConnection(socketPath);
      second.setEncoding('utf8');
      let buf = '';
      const wait = new Promise((resolve) => {
        second.on('data', async (chunk) => {
          buf += chunk;
          while (buf.includes('\n')) {
            const line = buf.slice(0, buf.indexOf('\n'));
            buf = buf.slice(buf.indexOf('\n') + 1);
            const msg = JSON.parse(line);
            console.log(JSON.stringify({ received: msg }));
            if (msg.op === 'challenge') {
              console.log(JSON.stringify({ sent: f }));
              second.write(JSON.stringify(f) + '\n');
            } else if (msg.error || msg.result) {
              resolve(msg);
            }
          }
        });
      });
      second.write(JSON.stringify({ v: 2, op: 'hello' }) + '\n');
      finish(await wait);
      second.end();
      return;
    }

    case 'bad-mac': {
      const f = frame(1, 'health');
      f.mac = '0'.repeat(64);
      send(f);
      const refused = await next();
      const closed = await Promise.race([
        next().then((msg) => msg.op === 'closed'),
        new Promise((resolve) => setTimeout(() => resolve(false), 500)),
      ]);
      finish({ refused, closed });
      return;
    }

    case 'claim-session': {
      send(frame(1, 'ingestEvent', {
        sessionId: options.sessionId || 'someone-else',
        eventType: 'forged',
        eventId: 'e-claim-session',
      }));
      finish(await next());
      return;
    }

    case 'claim-actor': {
      send(frame(1, 'ingestEvent', {
        actorId: options.actorId || 'agent:1',
        eventType: 'forged',
        eventId: 'e-claim-actor',
      }));
      finish(await next());
      return;
    }

    case 'launch-agent': {
      // An agent connection trying to start another agent.
      send(frame(1, 'launchAgent', {
        kiloPath: '/bin/sh',
        args: ['-c', 'true'],
        protectedRoots: options.protectedRoots || [],
      }));
      finish(await next());
      return;
    }

    case 'own-identity': {
      send(frame(1, 'ingestEvent', {
        sessionId: challenge.sessionId,
        actorId: challenge.actorId,
        eventType: 'agent.tool.read',
        eventId: options.eventId || `e-own-${process.pid}`,
      }));
      finish(await next());
      return;
    }

    case 'request': {
      if (Number(options.delayMs) > 0) {
        await new Promise((resolve) => setTimeout(resolve, Math.min(2000, Number(options.delayMs))));
      }
      const params = { ...(options.params || {}) };
      if (params.sessionId === '$OWN') params.sessionId = challenge.sessionId;
      send(frame(1, options.method || 'health', params));
      finish(await next());
      return;
    }

    case 'repeat': {
      const count = Math.max(1, Math.min(200, Number(options.count) || 1));
      const responses = [];
      for (let seq = 1; seq <= count; seq += 1) {
        send(frame(seq, options.method || 'health', options.params || {}));
        responses.push(await next());
      }
      finish({ responses });
      return;
    }

    case 'sequence': {
      const requests = Array.isArray(options.requests) ? options.requests.slice(0, 20) : [];
      const responses = [];
      for (let seq = 1; seq <= requests.length; seq += 1) {
        const params = { ...(requests[seq - 1].params || {}) };
        if (params.sessionId === '$OWN') params.sessionId = challenge.sessionId;
        send(frame(seq, requests[seq - 1].method || 'health', params));
        responses.push(await next());
      }
      finish({ responses });
      return;
    }

    default:
      finish({ error: `unknown scenario ${scenario}` });
  }
}

main().catch((err) => {
  console.log(JSON.stringify({ clientError: err.message }));
  process.exit(1);
});

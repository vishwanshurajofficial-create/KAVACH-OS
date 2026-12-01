// Managed protocol v2 client for the H1 proof.
//
// Wire format, MAC computation and sequence rules come from the production
// managed-channel module; this file only drives the socket, so the compatibility
// statement is about the real protocol rather than a lookalike.

import net from 'node:net';
import { canonical, PROTOCOL_VERSION } from '../../../src/ipc/managed-channel.js';
import crypto from 'node:crypto';

function mac(key, connectionId, seq, method, params) {
  return crypto.createHmac('sha256', key)
    .update([connectionId, String(seq), method, canonical(params)].join('\n'))
    .digest('hex');
}

export async function connect(socketPath) {
  const sock = net.createConnection(socketPath);
  let buffer = '';
  const inbox = [];
  const waiters = [];
  const push = (msg) => (waiters.length ? waiters.shift()(msg) : inbox.push(msg));
  const next = () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise((r) => waiters.push(r)));

  sock.setEncoding('utf8');
  sock.on('data', (chunk) => {
    buffer += chunk;
    while (buffer.includes('\n')) {
      const line = buffer.slice(0, buffer.indexOf('\n'));
      buffer = buffer.slice(buffer.indexOf('\n') + 1);
      if (line.trim()) push(JSON.parse(line));
    }
  });
  sock.on('error', (err) => push({ op: 'socket-error', error: err.message }));
  sock.on('close', () => push({ op: 'closed' }));

  sock.write(JSON.stringify({ v: PROTOCOL_VERSION, op: 'hello' }) + '\n');
  const challenge = await next();
  if (!challenge || challenge.op !== 'challenge') {
    sock.destroy();
    return { ok: false, denied: challenge?.error || challenge?.op || 'no challenge', close: () => {} };
  }

  let seq = 0;
  const client = {
    ok: true,
    sessionId: challenge.sessionId,
    actorId: challenge.actorId,
    denied: null,
    // Sends one signed request and returns the reply. `replay` re-sends the last
    // byte-identical frame instead of building a new one.
    async call(method, params = {}, options = {}) {
      const frame = options.replay ? options.replay : {
        v: PROTOCOL_VERSION,
        connectionId: challenge.connectionId,
        seq: ++seq,
        method,
        params,
        mac: mac(challenge.macKey, challenge.connectionId, seq, method, params),
      };
      // `mutate` runs after the MAC is computed, which is exactly the attacker
      // position: change a signed field in flight and see whether the server
      // still honours it.
      if (typeof options.mutate === 'function') options.mutate(frame);
      sock.write(JSON.stringify(frame) + '\n');
      return { frame, reply: await next() };
    },
    close() { sock.end(); },
  };
  return client;
}

// CLI: node managed-client.mjs <socket> <read|unknown|replay|wrong-session>
if (process.argv[1] && process.argv[1].endsWith('managed-client.mjs')) {
  const [socketPath, scenario] = process.argv.slice(2);
  const client = await connect(socketPath);
  if (!client.ok) {
    console.log(JSON.stringify({ scenario, denied: client.denied }));
    process.exit(0);
  }
  const out = { scenario, sessionId: client.sessionId, actorId: client.actorId };

  if (scenario === 'read') {
    out.result = (await client.call('readProtected', { sessionId: client.sessionId })).reply;
  } else if (scenario === 'unknown') {
    out.result = (await client.call('readArbitraryFile', { path: '/etc/master.passwd' })).reply;
  } else if (scenario === 'wrong-session') {
    out.result = (await client.call('readProtected', { sessionId: 'kavach-not-a-session' })).reply;
  } else if (scenario === 'replay') {
    const first = await client.call('readProtected', { sessionId: client.sessionId });
    const second = await client.call('readProtected', { sessionId: client.sessionId }, { replay: first.frame });
    out.first = first.reply;
    out.second = second.reply;
  } else {
    out.error = `unknown scenario ${scenario}`;
  }

  console.log(JSON.stringify(out));
  client.close();
  setTimeout(() => process.exit(0), 50);
}

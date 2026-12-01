'use strict';

// Raw legacy (protocol v1) client: a psK in the frame, no handshake.
//
// Used by the containment tests to ask for things the legacy channel is no
// longer allowed to do. It deliberately sends whatever it is told, including
// session ids it does not own.

import net from 'node:net';

const [socketPath, method, rawParams, psk] = process.argv.slice(2);
const params = rawParams ? JSON.parse(rawParams) : {};

const sock = net.createConnection(socketPath);
let buffer = '';

sock.setEncoding('utf8');
sock.on('connect', () => {
  sock.write(JSON.stringify({ requestId: 'legacy-probe', psk, method, params }) + '\n');
});
sock.on('data', (chunk) => {
  buffer += chunk;
  while (buffer.includes('\n')) {
    const line = buffer.slice(0, buffer.indexOf('\n'));
    buffer = buffer.slice(buffer.indexOf('\n') + 1);
    if (!line.trim()) continue;
    console.log(line);
    sock.end();
    return;
  }
});
sock.on('error', (err) => {
  console.log(JSON.stringify({ socketError: err.message }));
  process.exit(1);
});
sock.on('close', () => process.exit(0));
setTimeout(() => process.exit(2), 5000);

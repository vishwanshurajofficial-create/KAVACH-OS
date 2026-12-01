'use strict';

// Runs ReadBroker in a real managed session.
//
// A mediated read is only available to a process the Core bound to a session,
// so the broker cannot be exercised from the test process itself: it has to be
// a process the Core admitted. The spec comes from the caller; the results go
// back as one JSON line.

import { ReadBroker, CAPABILITY_FS_READ } from '../../src/core/read-broker.js';

const spec = JSON.parse(process.argv[2]);

const broker = new ReadBroker({
  socketPath: spec.socketPath,
  authorizedRoot: spec.authorizedRoot,
  // Replaced by the Core-assigned identity on connect.
  sessionId: 'broker-child',
  managed: true,
  // Phase I-B: express the read as one Runtime Contract v1 capability request.
  contract: spec.contract === true,
  connectionTimeout: 5000,
});

async function one(request) {
  try {
    const result = await broker.read({
      capability: CAPABILITY_FS_READ,
      resource: { type: 'path', value: request.path },
    });
    return { ok: true, result };
  } catch (err) {
    return { ok: false, error: err.message, code: err.code, kavachCode: err.kavachCode };
  }
}

async function main() {
  const requests = spec.requests || [];
  const results = spec.concurrent
    ? await Promise.all(Array.from({ length: spec.concurrent }, () => one(requests[0])))
    : [];
  if (!spec.concurrent) {
    for (const request of requests) results.push(await one(request));
  }
  process.stdout.write(JSON.stringify({ results }) + '\n');
}

main()
  .catch((err) => {
    process.stdout.write(JSON.stringify({ fatal: err.message }) + '\n');
  })
  .finally(() => {
    broker.close();
    setTimeout(() => process.exit(0), 25);
  });

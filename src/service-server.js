#!/usr/bin/env node
'use strict';

// Service-mode Core entrypoint. Started by launchd as the dedicated service
// account, never by the agent's shell. It refuses to run as root or as the agent
// uid because both would collapse the separation this mode exists to provide.
//
// No environment variable selects the state root, the socket or the trust file.
// The only supported invocation is:
//
//   /Library/Application Support/KAVACH/app/src/service-server.js
//
// and `install-plan.js` is the single place that writes the LaunchDaemon.

import { buildServiceCore, serviceReadiness, readinessLine } from './runtime/service-core.js';

if (process.env.KAVACH_SERVICE_MODE !== '1') {
  console.error('[KAVACH] service-server.js requires KAVACH_SERVICE_MODE=1 from its LaunchDaemon');
  process.exit(2);
}
if (typeof process.getuid === 'function' && process.getuid() === 0) {
  console.error('[KAVACH] the service Core must not run as root');
  process.exit(2);
}

let started;
try {
  const { core, principal, trust } = buildServiceCore({
    uid: process.getuid(),
    gid: process.getgid(),
  });
  started = core.start();
  started.then(() => {
    console.log(readinessLine(serviceReadiness({ core, principal, trust })));
  }).catch((err) => {
    console.error(`[KAVACH] service core failed to start: ${err.message}`);
    process.exit(1);
  });
} catch (err) {
  console.error(`[KAVACH] service preflight failed: ${err.message}`);
  process.exit(1);
}

function shutdown() {
  try { process.exit(0); } catch (_) { process.exit(1); }
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

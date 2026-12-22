'use strict';

// Runs the real Kilo plugin in a real managed session.
//
// A mediated read is only available to a process the Core bound to a session
// (Phase G1: the psK channel may not perform protected reads), so the plugin's
// tool cannot be exercised from the test process itself: it has to be a child
// the Core admits. The spec comes from the caller; the results go back as one
// JSON line.

import createKavachPlugin from '../../src/plugins/kilo/kilo-plugin.js';

const spec = JSON.parse(process.argv[2]);

const input = {
  project: { id: 'kilo-child', name: 'kilo-child' },
  directory: spec.directory,
  worktree: spec.directory,
  serverUrl: new URL('http://x'),
};

function context() {
  return {
    sessionID: spec.sessionId || 'kilo-child',
    directory: spec.directory,
    abort: new AbortController().signal,
    metadata() {},
    async ask() {},
  };
}

async function one(hooks, request) {
  try {
    const result = await hooks.tool.kavach_fs_read.execute({ path: request.path }, context());
    return { ok: true, result };
  } catch (err) {
    return { ok: false, error: err.message, code: err.code, kavachCode: err.kavachCode };
  }
}

async function main() {
  const hooks = await createKavachPlugin(input, {
    ipcSocket: spec.socketPath,
    authorizedRoot: spec.authorizedRoot,
    // The real launcher starts the agent with KAVACH_MANAGED=1; the proof sets
    // the same switch on the plugin explicitly so the wiring is unambiguous.
    managed: spec.managed !== false,
  });
  const results = [];
  try {
    for (const request of spec.requests || []) results.push(await one(hooks, request));
  } finally {
    await hooks.dispose();
  }
  return { results };
}

main()
  .then((out) => { process.stdout.write(JSON.stringify(out) + '\n'); })
  .catch((err) => { process.stdout.write(JSON.stringify({ fatal: err.message }) + '\n'); })
  .finally(() => setTimeout(() => process.exit(0), 25));

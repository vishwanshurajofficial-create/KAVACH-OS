#!/usr/bin/env node
'use strict';

// KAVACH PreToolUse hook for Claude Code.
//
// Claude Code runs this as a child process before every tool call and reads a
// JSON decision from stdout. This hook does not decide anything: it asks the
// Core, as a kernel-identified descendant of the managed agent, whether the
// tool may run, and repeats the answer.
//
// Every failure mode denies. No socket, no session, malformed event, timeout,
// unexpected answer: the tool does not run. A hook that cannot reach the Core
// must never be the reason a call proceeds.

import fs from 'node:fs';
import { createIPCClient, SOCKET_PATH } from '../ipc/ipc-server.js';
import { writeOrBlock } from './hook-verdict.js';

const TIMEOUT_MS = Number(process.env.KAVACH_HOOK_TIMEOUT_MS || 4000);

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch (_) {
    return '';
  }
}

// The decision Claude Code understands. `deny` carries the reason into the
// model's context, which is what makes a refusal legible instead of a hang.
function decision(verdict, reason) {
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: verdict,
      permissionDecisionReason: reason,
    },
  };
}

// Writing the answer and choosing what to do when it cannot be written are two
// decisions, and the second one is a security decision (hook-verdict.js).
function emit(payload) {
  const result = writeOrBlock(payload, (text) => fs.writeSync(1, text));
  // If stdout is gone there is nobody to tell, so the only safe answer is the
  // blocking exit code. Exiting 1 here would let the tool run.
  if (!result.written) process.exit(result.blockingExit);
}

async function main() {
  const raw = readStdin();
  let event = null;
  try {
    event = JSON.parse(raw);
  } catch (_) {
    emit(decision('deny', 'KAVACH: malformed hook event; refusing to run the tool'));
    return;
  }

  // Only a PreToolUse event is answered here. Anything else is a configuration
  // error on the runtime side and is denied rather than allowed by default.
  const eventName = event && event.hook_event_name;
  const toolName = event && typeof event.tool_name === 'string' ? event.tool_name : '';
  if (eventName !== 'PreToolUse' || !toolName) {
    emit(decision('deny', `KAVACH: unsupported hook event ${String(eventName)}; refusing to run the tool`));
    return;
  }

  const socketPath = process.env.KAVACH_IPC_SOCKET || SOCKET_PATH;
  let client = null;
  try {
    client = createIPCClient({ socketPath, managed: true, connectionTimeout: TIMEOUT_MS });
    await client.connect();
    const answer = await client.request('capability', {
      requestId: `hook-${event.tool_use_id || 'no-tool-use-id'}`.slice(0, 120),
      operation: 'tool.exec',
      // The tool name, not its arguments: path containment is the OS boundary and
      // the Core's read path, not this permission question.
      resource: { type: 'command', value: toolName },
    });
    if (answer && answer.status === 'ALLOW') {
      emit(decision('allow', String(answer.reason || 'allowed by KAVACH policy')));
      return;
    }
    const reason = answer && answer.reason ? answer.reason : 'no decision from the Core';
    emit(decision('deny', `KAVACH denied ${toolName}: ${reason}`));
  } catch (err) {
    emit(decision('deny', `KAVACH: Core unavailable (${err.message}); refusing to run ${toolName}`));
  } finally {
    try { if (client) client.close(); } catch (_) { /* already closed */ }
  }
}

main().then(
  () => process.exit(0),
  () => {
    emit(decision('deny', 'KAVACH: hook failed; refusing to run the tool'));
    process.exit(0);
  },
);

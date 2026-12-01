'use strict';

// The one security decision a hook makes about its own output.
//
// A PreToolUse hook answers with JSON on stdout. Claude Code blocks the tool call
// only on exit code 2; every other non-zero exit is a non-blocking error, which
// means the tool runs. So a hook that cannot write its answer has exactly one
// safe move: exit 2. Exiting 1 there reads as "hook had a problem, carry on".
//
// Kept in its own module so the decision can be tested directly, without closing
// a real pipe to produce EBADF.

export const BLOCKING_EXIT = 2;

// Returns {written:true} or {written:false, blockingExit:2}. The caller exits;
// this function never terminates the process, so a test can assert the value.
export function writeOrBlock(payload, write) {
  try {
    write(`${JSON.stringify(payload)}\n`);
    return { written: true };
  } catch (_) {
    return { written: false, blockingExit: BLOCKING_EXIT };
  }
}

'use strict';

// Real-session acceptance: the actual Kilo binary, launched through the managed
// launcher, inside the Seatbelt profile. Slow (two Kilo sessions) and only
// meaningful where sandbox-exec and Kilo exist, so it skips elsewhere.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { isAvailable } from '../src/native/kavach-sandbox.js';
import { resolveKiloPath } from '../src/native/kavach-launch.js';
import { runManagedSessionProof } from '../scripts/kilo-managed-session-proof.js';

function kiloInstalled() {
  try { resolveKiloPath(); return true; } catch (_) { return false; }
}

const skip = !isAvailable() ? 'sandbox-exec unavailable'
  : !kiloInstalled() ? 'Kilo not installed'
    : false;

describe('managed Kilo session', { skip }, () => {
  it('denies direct and grandchild reads, allows only the mediated read, and records it', async () => {
    const report = await runManagedSessionProof();

    const failing = Object.entries(report.checks).filter(([, ok]) => !ok).map(([name]) => name);
    assert.deepEqual(failing, [], 'every managed-session check must hold');

    // The process the launcher sandboxed is the Kilo binary itself.
    assert.equal(report.agent.path, resolveKiloPath());
    assert.match(report.agent.version, /^\d+\.\d+\.\d+$/);
    const kiloEntry = report.agent.nativeProcessChain.find((p) => p.command.includes('bin/kilo'));
    assert.ok(kiloEntry, 'the agent must appear in the process chain');
    assert.equal(kiloEntry.pid, report.agent.nativePid, 'no unsandboxed re-exec between sandbox and agent');

    // Native session: the sandbox, not a plugin hook, stopped the reads.
    assert.equal(report.nativeSession.toolRan, true, 'the tool really executed');
    assert.match(report.nativeSession.transcript, /Operation not permitted/);
    assert.doesNotMatch(report.nativeSession.transcript, /PROTECTED-CONTENT/);
    assert.equal(report.nativeSession.toolNamesOffered.length, 23, 'no plugin: every native tool is offered');

    // Mediated session: one tool, one allow, one denial with no content.
    assert.deepEqual(report.mediatedSession.toolNamesOffered, ['kavach_fs_read']);
    assert.ok(report.mediatedSession.toolResults.some((r) => r.includes('ALLOWED-CONTENT')));
    assert.ok(report.mediatedSession.toolResults.some((r) => r.includes('KAVACH_FS_READ_DENIED')));
    assert.ok(report.mediatedSession.toolResults.every((r) => !r.includes('PROTECTED-CONTENT')));

    // Evidence from the managed session, verified independently.
    assert.equal(report.evidence.chainValid, true);
    assert.equal(report.evidence.recomputedHead, report.evidence.recordedHead);
    assert.equal(report.evidence.pipelineVerified, true);
    assert.equal(report.evidence.digestMatchesOnDisk, true);
    assert.ok(fs.existsSync('/bin/ps'));
  });
});

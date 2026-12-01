'use strict';

// The boundary has to be the kernel's, not the agent's. This runs the real
// proof harness: a throwaway Core outside a Seatbelt profile, a throwaway agent
// inside it, and one probe per way in. Skipped where sandbox-exec is absent.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { isAvailable } from '../src/native/kavach-sandbox.js';
import { runBoundaryProof } from '../scripts/kavach-boundary-proof.js';

describe('OS-enforced agent boundary', { skip: !isAvailable() ? 'sandbox-exec unavailable' : false }, () => {
  it('denies direct, child, grandchild and symlink access, and allows only the mediated read', async () => {
    const report = await runBoundaryProof();

    const byName = Object.fromEntries(report.probes.map((p) => [p.probe, p]));
    const failing = report.probes.filter((p) => !p.pass).map((p) => `${p.probe}: ${JSON.stringify(p.observed)}`);
    assert.deepEqual(failing, [], 'every probe must hold');

    // The control proves the fixture is readable without the profile, so the
    // denials below are the sandbox and not a missing file.
    assert.equal(byName['direct-protected-no-sandbox'].observed.ok, true);
    assert.equal(byName['direct-protected-no-sandbox'].protectedBytesLeaked, false);

    // Kernel refusals.
    for (const name of [
      'fs-api-protected',
      'child-cat-protected',
      'grandchild-sh-cat-protected',
      'symlink-from-allowed-protected',
    ]) {
      assert.equal(byName[name].observed.ok, false, `${name} must not read the protected file`);
      assert.equal(byName[name].protectedBytesLeaked, false, `${name} must leak nothing`);
    }

    // The one allowed path, from inside the same profile.
    assert.equal(byName['mediated-allowed-sandboxed'].observed.content, 'ALLOWED-CONTENT');
    assert.equal(byName['mediated-policy-denied-sandboxed'].observed.code, 'DENY');
    assert.equal(byName['mediated-core-down-sandboxed'].observed.code, 'CORE_UNAVAILABLE');

    // Evidence: independent recomputation, and no protected bytes in it.
    assert.equal(report.chain.allow.valid, true);
    assert.equal(report.chain.allow.independentlyValid, true);
    assert.equal(report.chain.allow.recomputedHead, report.chain.allow.recordedHead);
    assert.ok(report.chain.allow.types.includes('fs.read.decision'));
    assert.ok(report.chain.allow.types.includes('fs.read.result'));
    assert.deepEqual(report.chain.deny.decisions, ['DENY']);
    assert.equal(report.chain.deny.containsProtectedBytes, false);

    // The pipeline anchored the real enforcement chain and reads back.
    assert.equal(report.evidence.anchored, true);
    assert.equal(report.evidence.pipelineVerified, true);
    assert.equal(report.evidence.digestMatchesOnDisk, true);
  });
});

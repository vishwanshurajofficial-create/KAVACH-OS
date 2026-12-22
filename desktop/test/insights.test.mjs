// The insights are generated UI claims. They must not resurrect the audit-era
// "Kilo is unmanaged/unverified" statement or describe this working tree as a
// release.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildInsights } from '../bridge/insights.mjs';

const core = { reachable: true, code: 'OK', detail: null };

test('the Kilo insight matches the working-tree claim and offers no launch path', () => {
  const items = buildInsights({
    core,
    summary: { total: 1 },
    sessions: [],
    preflight: null,
    receipts: null,
    kiloInstalled: false,
  });
  const kilo = items.find((item) => item.id === 'kilo-no-launch-path');
  assert.ok(kilo, 'expected a Kilo insight when Kilo is not on PATH');
  const text = [kilo.title, kilo.detected, kilo.why, kilo.propose, kilo.cannot].join(' ');
  assert.doesNotMatch(text, /unmanaged|unverified/i);
  assert.match(text, /no launch path/i);
  assert.match(text, /Kilo Desktop integration is NO-GO/);
  assert.match(text, /tests and prove:managed \(L1\)/);
  assert.match(text, /no release claim is made about Kilo/);
});

test('the experimental status insight is framed as this checkout, not a release', () => {
  const items = buildInsights({
    core,
    summary: { total: 0 },
    sessions: [],
    preflight: null,
    receipts: null,
    kiloInstalled: true,
  });
  const experimental = items.find((item) => item.id === 'experimental-checkout');
  assert.ok(experimental);
  assert.match(experimental.title, /checkout is experimental/i);
  assert.doesNotMatch(`${experimental.title} ${experimental.detected}`, /release/i);
});

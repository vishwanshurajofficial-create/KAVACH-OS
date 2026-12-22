// Verification descriptors: the state -> label/tone mapping and the fail-closed
// normaliser. No browser, no Core, no database — this is the contract the bridge
// and every screen share.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  VERIFICATION_STATES,
  VERIFICATION_COPY,
  normalizeVerification,
  describeVerification,
} from '../src/lib/verification.mjs';

const verified = {
  valid: true,
  state: 'verified',
  known: true,
  events: 3,
  lastValidSeq: 3,
  corruptedSeq: null,
  headSeq: 3,
  headHash: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
  schemaVersions: [1],
};

const empty = {
  valid: false,
  state: 'empty',
  known: true,
  events: 0,
  lastValidSeq: 0,
  reason: 'session is registered but has no evidence yet',
};

const incomplete = {
  valid: false,
  state: 'incomplete',
  known: true,
  events: 1,
  lastValidSeq: 1,
  corruptedSeq: 2,
  headSeq: 3,
  reason: 'registered evidence is missing from the chain',
};

const corrupted = {
  valid: false,
  state: 'corrupted',
  known: true,
  events: 3,
  lastValidSeq: 2,
  corruptedSeq: 3,
  reason: 'stored previous hash does not match the chain',
  headSeq: 3,
  headHash: 'ffff0123456789',
  schemaVersions: [2],
};

const unsupported = {
  valid: false,
  state: 'unsupported',
  known: true,
  events: 2,
  lastValidSeq: 0,
  corruptedSeq: 1,
  schemaVersions: [3],
  reason: 'unsupported evidence schema version 3',
};

const unavailable = {
  valid: false,
  state: 'unavailable',
  known: false,
  events: 0,
  lastValidSeq: 0,
  reason: 'SQLITE_BUSY: database is locked',
};

const META = { via: 'core', durationMs: 17 };

const CASES = [
  { name: 'verified', raw: verified, label: 'Chain verified' },
  { name: 'empty', raw: empty, label: 'No evidence yet' },
  { name: 'incomplete', raw: incomplete, label: 'Evidence incomplete' },
  { name: 'corrupted', raw: corrupted, label: 'Chain corrupted' },
  { name: 'unsupported', raw: unsupported, label: 'Unsupported evidence format' },
  { name: 'unavailable', raw: unavailable, label: 'Verification unavailable' },
];

test('there are exactly six states', () => {
  assert.deepEqual(VERIFICATION_STATES, [
    'verified', 'empty', 'incomplete', 'corrupted', 'unsupported', 'unavailable',
  ]);
});

test('every state has a distinct label and only verified is a pass', () => {
  const labels = new Set();
  for (const state of VERIFICATION_STATES) {
    const copy = VERIFICATION_COPY[state];
    assert.ok(copy, `missing copy for ${state}`);
    assert.ok(copy.label.length > 0);
    labels.add(copy.label);
    if (state === 'verified') {
      assert.equal(copy.label, 'Chain verified');
      assert.equal(copy.tone, 'pass');
      assert.equal(copy.stClass, 'st--pass');
      assert.equal(copy.statusMark, 'PASS');
    } else {
      assert.notEqual(copy.tone, 'pass', `${state} must not be green`);
      assert.notEqual(copy.statusMark, 'PASS', `${state} must not render PASS`);
    }
  }
  assert.equal(labels.size, VERIFICATION_STATES.length, 'labels must be distinguishable');
  assert.equal(Object.keys(VERIFICATION_COPY).length, VERIFICATION_STATES.length);
});

test('corrupted is the only fail tone; incomplete is the only warn tone', () => {
  assert.equal(VERIFICATION_COPY.corrupted.tone, 'fail');
  assert.equal(VERIFICATION_COPY.corrupted.statusMark, 'FAIL');
  assert.equal(VERIFICATION_COPY.incomplete.tone, 'warn');
  assert.equal(VERIFICATION_COPY.empty.tone, 'neutral');
  assert.equal(VERIFICATION_COPY.unsupported.tone, 'neutral');
  assert.equal(VERIFICATION_COPY.unavailable.tone, 'neutral');
});

for (const { name, raw, label } of CASES) {
  test(`describe(${name}) renders the canonical label and fails closed`, () => {
    const described = describeVerification({ ...raw, ...META });
    assert.equal(described.state, name);
    assert.equal(described.label, label);
    assert.equal(described.tone, VERIFICATION_COPY[name].tone);
    assert.equal(described.stClass, VERIFICATION_COPY[name].stClass);
    assert.equal(described.valid, name === 'verified');
    assert.equal(described.via, 'core');
    assert.equal(described.durationMs, 17);
    assert.ok(described.provenance.includes('live Core channel'));
    assert.ok(described.provenance.includes('17 ms'));
    assert.ok(described.explanation.length > 0);
  });
}

test('verified is the only explanation that claims a match against the head', () => {
  for (const { name, raw } of CASES) {
    const { explanation } = describeVerification({ ...raw, ...META });
    if (name === 'verified') {
      assert.match(explanation, /recomputed and matched the recorded head/);
      assert.match(explanation, /Head sequence #3/);
    } else {
      assert.doesNotMatch(explanation, /matched the recorded head/i);
      assert.doesNotMatch(explanation, /recomputed/i);
    }
  }
});

test('empty says it is not an error and not a pass, and carries the Core reason', () => {
  const { explanation, label, tone } = describeVerification(empty);
  assert.equal(label, 'No evidence yet');
  assert.equal(tone, 'neutral');
  assert.match(explanation, /No evidence has been recorded/);
  assert.match(explanation, /not an error/);
  assert.match(explanation, /not a verification pass/);
  assert.match(explanation, /session is registered but has no evidence yet/);
});

test('empty without a Core reason still avoids claiming verification', () => {
  const { explanation } = describeVerification({ valid: false, state: 'empty', events: 0 });
  assert.match(explanation, /No evidence has been recorded/);
  assert.doesNotMatch(explanation, /matched|verified|broken|corrupt/i);
});

test('incomplete names the missing/truncated range without saying corrupted', () => {
  const { explanation, label, tone } = describeVerification({ ...incomplete, ...META });
  assert.equal(label, 'Evidence incomplete');
  assert.equal(tone, 'warn');
  assert.match(explanation, /registered evidence is missing from the chain/);
  assert.match(explanation, /Missing or unverifiable from sequence #2/);
  assert.doesNotMatch(explanation, /tamper/i);
  assert.doesNotMatch(explanation, /Chain corrupted/i);
});

test('incomplete without a sequence still explains the missing evidence', () => {
  const { explanation } = describeVerification({
    valid: false, state: 'incomplete', known: true, events: 1, lastValidSeq: 1,
  });
  assert.match(explanation, /missing or truncated/i);
  assert.doesNotMatch(explanation, /sequence #/);
});

test('corrupted names the mismatching sequence and the Core reason', () => {
  const { explanation, label, tone, statusMark } = describeVerification({ ...corrupted, ...META });
  assert.equal(label, 'Chain corrupted');
  assert.equal(tone, 'fail');
  assert.equal(statusMark, 'FAIL');
  assert.match(explanation, /Mismatch at sequence #3: stored previous hash does not match the chain\./);
});

test('corrupted without a sequence still reports a failure', () => {
  const { explanation } = describeVerification({ valid: false, state: 'corrupted', events: 1 });
  assert.match(explanation, /Hash-chain verification failed/);
  assert.doesNotMatch(explanation, /matched/i);
});

test('unsupported is explicitly not treated as tampering', () => {
  const { explanation, label, tone } = describeVerification({ ...unsupported, ...META });
  assert.equal(label, 'Unsupported evidence format');
  assert.equal(tone, 'neutral');
  assert.match(explanation, /unsupported evidence schema version 3/);
  assert.match(explanation, /not treated as tampering/);
  assert.doesNotMatch(explanation, /corrupt|broken|tampered/i);
});

test('a Core reason without terminal punctuation closes as one sentence', () => {
  const unsupportedView = describeVerification({
    valid: false,
    state: 'unsupported',
    reason: 'unsupported evidence schema version 3',
  });
  assert.match(unsupportedView.explanation, /schema version 3\. It is not treated as tampering\.$/);

  const incompleteView = describeVerification({
    valid: false,
    state: 'incomplete',
    known: true,
    events: 1,
    lastValidSeq: 1,
    reason: 'events exist but the hash head is missing',
  });
  assert.match(incompleteView.explanation, /The Core reports: events exist but the hash head is missing\.$/);

  const emptyView = describeVerification({
    valid: false,
    state: 'empty',
    known: true,
    events: 0,
    lastValidSeq: 0,
    reason: 'session is registered but has no evidence yet',
  });
  assert.match(emptyView.explanation, /The Core reports: session is registered but has no evidence yet\.$/);
});

test('unsupported never doubles the not-tampering sentence', () => {
  const { explanation } = describeVerification({
    valid: false,
    state: 'unsupported',
    reason: 'Unsupported evidence schema version 9; it is not treated as tampering.',
  });
  assert.equal((explanation.match(/not treated as tampering/gi) || []).length, 1);
});

test('unavailable reports the reason and draws no conclusion', () => {
  const { explanation, label, tone, valid } = describeVerification({ ...unavailable, ...META });
  assert.equal(label, 'Verification unavailable');
  assert.equal(tone, 'neutral');
  assert.equal(valid, false);
  assert.match(explanation, /SQLITE_BUSY: database is locked/);
  assert.doesNotMatch(explanation, /matched|corrupt|broken/i);
});

test('unavailable without a reason says verification could not run', () => {
  const { explanation } = describeVerification({ valid: false, state: 'unavailable' });
  assert.match(explanation, /Verification could not run/);
  assert.match(explanation, /No conclusion has been drawn/);
});

test('a missing or malformed result is unavailable, never verified', () => {
  for (const raw of [null, undefined, 0, 'verified', [], {}, { valid: true }]) {
    const result = normalizeVerification(raw);
    assert.equal(result.state, 'unavailable', `raw=${JSON.stringify(raw)}`);
    assert.equal(result.valid, false);
    assert.equal(result.known, false);
    assert.match(result.reason, /no result|recognised state/);
  }
});

test('the old verified-looking shape is rejected', () => {
  // What the pre-fix verifyChain returned for a missing head / empty event set.
  const legacy = normalizeVerification({ valid: true, lastValidSeq: 0, events: 0 });
  assert.equal(legacy.state, 'unavailable');
  assert.equal(legacy.valid, false);
  const described = describeVerification({ valid: true, lastValidSeq: 0, events: 0 });
  assert.notEqual(described.tone, 'pass');
  assert.notEqual(described.statusMark, 'PASS');
});

test('an unrecognised state string is rejected rather than passed through', () => {
  for (const state of ['verified-ish', 'ok', 'tan', 'ERROR', '']) {
    const result = normalizeVerification({ valid: true, state, events: 5 });
    assert.equal(result.state, 'unavailable');
    assert.equal(result.valid, false);
  }
});

test('verified must declare valid=true and a populated event set', () => {
  const withoutValid = normalizeVerification({ state: 'verified', events: 3 });
  assert.equal(withoutValid.state, 'unavailable');
  assert.match(withoutValid.reason, /without valid=true/);

  const contradictory = normalizeVerification({ valid: false, state: 'verified', events: 3 });
  assert.equal(contradictory.state, 'unavailable');
  assert.match(contradictory.reason, /contradicted itself/);

  const noEvents = normalizeVerification({ valid: true, state: 'verified', events: 0 });
  assert.equal(noEvents.state, 'unavailable');
  assert.match(noEvents.reason, /without a populated event set/);
});

test('valid=true on a non-verified state is not trusted', () => {
  for (const state of ['empty', 'incomplete', 'corrupted', 'unsupported', 'unavailable']) {
    const result = normalizeVerification({ ...empty, state, valid: true, events: 2 });
    assert.equal(result.state, state);
    assert.equal(result.valid, false, `${state} must never be valid`);
  }
});

test('normalisation is idempotent', () => {
  for (const { raw } of CASES) {
    const once = normalizeVerification({ ...raw, ...META });
    const twice = normalizeVerification(once);
    assert.deepEqual(twice, once);
  }
});

test('provenance meta is validated: bad via becomes none, durations round, warnings pass', () => {
  const badVia = normalizeVerification({ ...empty }, { via: 'browser', durationMs: -4, warning: '' });
  assert.equal(badVia.via, 'none');
  assert.equal(badVia.durationMs, 0);
  assert.equal(badVia.warning, null);
  assert.match(describeVerification({ ...empty, via: 'browser' }).provenance, /no verification channel/);

  const cli = describeVerification({
    ...empty, via: 'cli', durationMs: 42, warning: 'No Core was answering, so this ran in a short-lived CLI Core.',
  });
  assert.equal(cli.via, 'cli');
  assert.equal(cli.durationMs, 42);
  assert.match(cli.provenance, /short-lived CLI Core · 42 ms/);
  assert.match(cli.provenance, /No Core was answering/);
});

test('unknown fields and bad option values are dropped, not rendered', () => {
  const result = normalizeVerification(
    { ...verified, schemaVersions: [2, '1', 2, 'x', -1, 1.9], headSeq: '3', corruptedSeq: 'nope', extra: '<b>' },
    { via: 'core', durationMs: 12.6 },
  );
  assert.equal(result.headSeq, 3);
  assert.equal(result.corruptedSeq, null);
  assert.deepEqual(result.schemaVersions, [1, 2]);
  assert.equal(result.durationMs, 13);
  assert.equal(result.extra, undefined);
});

test('detail lists the head and schema only when known', () => {
  const verifiedView = describeVerification(verified);
  assert.match(verifiedView.detail, /head abcdef012345…/);
  assert.match(verifiedView.detail, /schema v1/);
  assert.doesNotMatch(verifiedView.detail, /head #/);

  const emptyView = describeVerification(empty);
  assert.equal(emptyView.detail, '');

  const corruptView = describeVerification(corrupted);
  assert.match(corruptView.detail, /head #3/);
  assert.match(corruptView.detail, /head ffff01234567…/);
  assert.match(corruptView.detail, /schema v2/);
});

test('known is true only when the Core said so or the chain verified', () => {
  assert.equal(normalizeVerification({ ...empty, known: true }).known, true);
  assert.equal(normalizeVerification({ ...empty, known: false }).known, false);
  assert.equal(normalizeVerification({ state: 'verified', valid: true, events: 1 }).known, true);
  assert.equal(normalizeVerification({ ...empty, known: 'yes' }).known, false);
});

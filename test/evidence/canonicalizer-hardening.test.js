'use strict';

// P3 hardening tests for the v1 flight-recorder canonicalizer: bounded
// serialization, unsafe-integer rejection, single-read property handling, the
// recorder payload-root contract and the explicit Unicode policy.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';

import {
  FlightRecorder,
  canonicalize,
  hashEvent,
  CanonicalizationError,
  CANONICAL_LIMITS,
} from '../../src/core/flight-recorder.js';

function withRecorder(fn) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-canonicalizer-')));
  const recorder = new FlightRecorder(path.join(dir, 'events.db'), { busyTimeout: 1000, busyRetries: 100 });
  recorder.open();
  return Promise.resolve(fn(recorder, dir)).finally(() => {
    try { recorder.close(); } catch (_) {}
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
  });
}

function evidenceEvent(eventId, payload) {
  return {
    eventId,
    eventType: 'fs.read.result',
    timestampNs: 1000,
    actorType: 'agent',
    actorId: 'agent:canonicalizer',
    payload,
  };
}

function canonicalizationError(pattern, expectedPath) {
  return (error) => {
    assert.ok(error instanceof CanonicalizationError, `expected CanonicalizationError, got ${error}`);
    assert.equal(error.code, 'EVIDENCE_CANONICALIZATION');
    assert.match(error.message, pattern);
    if (expectedPath !== undefined) assert.equal(error.path, expectedPath);
    return true;
  };
}

describe('bounded canonicalization', () => {
  test('accepts a chain at the depth limit and rejects one level deeper', () => {
    function chain(count) {
      let value = { leaf: true };
      for (let index = 1; index < count; index += 1) value = { next: value };
      return value;
    }
    assert.doesNotThrow(() => canonicalize(chain(CANONICAL_LIMITS.depth)));
    assert.throws(
      () => canonicalize(chain(CANONICAL_LIMITS.depth + 1)),
      canonicalizationError(/maximum nesting depth of 64 exceeded/),
    );
  });

  test('bounds array width before enumerating element descriptors', () => {
    assert.doesNotThrow(() => canonicalize(new Array(CANONICAL_LIMITS.arrayLength).fill(0)));

    let touched = 0;
    const wide = new Proxy([], {
      get(target, property, receiver) {
        if (property === 'length') return CANONICAL_LIMITS.arrayLength + 1;
        return Reflect.get(target, property, receiver);
      },
      ownKeys(target) {
        touched += 1;
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, property) {
        touched += 1;
        return Reflect.getOwnPropertyDescriptor(target, property);
      },
    });
    assert.throws(
      () => canonicalize({ list: wide }),
      canonicalizationError(/array length 10001 exceeds the 10000-element limit/, '$.list'),
    );
    assert.equal(touched, 0, 'the over-wide array must not be enumerated');
  });

  test('rejects strings over the per-string code-unit limit', () => {
    const atLimit = 'a'.repeat(CANONICAL_LIMITS.stringLength);
    assert.doesNotThrow(() => canonicalize({ text: atLimit }));
    assert.throws(
      () => canonicalize({ text: 'a'.repeat(CANONICAL_LIMITS.stringLength + 1) }),
      canonicalizationError(
        /string length 1048577 exceeds the 1048576-character limit/,
        '$.text',
      ),
    );
  });

  test('rejects payloads over the total serialized-size budget', () => {
    // Each chunk is below the per-string limit, so only the total budget can
    // reject the three-chunk payload (and only after the first two fit).
    const chunk = 'x'.repeat(Math.ceil(CANONICAL_LIMITS.bytes / 3));
    const within = { a: chunk, b: chunk };
    assert.ok(Buffer.byteLength(canonicalize(within), 'utf8') < CANONICAL_LIMITS.bytes);

    const over = { a: chunk, b: chunk, c: chunk };
    assert.throws(
      () => canonicalize(over),
      canonicalizationError(/serialized size exceeds the 2097152-byte limit/, '$.c'),
    );
  });

  test('rejects payloads over the total serialized-node budget', () => {
    const innerLength = Math.floor(CANONICAL_LIMITS.nodes / CANONICAL_LIMITS.arrayLength) + 1;
    const nested = Array.from(
      { length: CANONICAL_LIMITS.arrayLength },
      () => new Array(innerLength).fill(0),
    );
    assert.throws(
      () => canonicalize(nested),
      canonicalizationError(/serialized node count exceeds the 100000-node limit/),
    );
  });

  test('bounds repeated shared-reference expansion', () => {
    let node = { leaf: 0 };
    for (let level = 0; level < 24; level += 1) node = { left: node, right: node };
    assert.throws(
      () => canonicalize(node),
      canonicalizationError(/serialized node count exceeds|serialized size exceeds/),
    );
  });

  test('rejects an over-budget payload before writing a row', () => withRecorder(async (recorder) => {
    const first = await recorder.appendEvent('budget', evidenceEvent('ok', {}));
    assert.equal(first.status, 'inserted');

    const tooWide = new Array(CANONICAL_LIMITS.arrayLength + 1).fill(0);
    await assert.rejects(
      recorder.appendEvent('budget', evidenceEvent('wide', { list: tooWide })),
      canonicalizationError(/array length 10001 exceeds the 10000-element limit/, '$.list'),
    );
    assert.equal(recorder.countEvents('budget'), 1);
    assert.equal(recorder.verifyChain('budget').state, 'verified');
  }));
});

describe('single-read property handling', () => {
  test('reads a property descriptor once and serializes the captured value', () => {
    let reads = 0;
    const swapped = new Proxy({}, {
      ownKeys: () => ['a'],
      getOwnPropertyDescriptor: () => {
        reads += 1;
        return {
          value: reads === 1 ? 'validated' : 'swapped',
          writable: true,
          enumerable: true,
          configurable: true,
        };
      },
    });
    assert.equal(canonicalize(swapped), '{"a":"validated"}');
    assert.equal(reads, 1);
  });

  test('validates and serializes a resource from the same descriptor reads', () => {
    const reads = { type: 0, value: 0 };
    const resource = new Proxy({}, {
      ownKeys: () => ['type', 'value'],
      getOwnPropertyDescriptor: (_target, key) => {
        reads[key] += 1;
        return {
          value: key === 'type'
            ? (reads.type === 1 ? 'path' : 'network')
            : (reads.value === 1 ? '/validated' : '/swapped'),
          writable: true,
          enumerable: true,
          configurable: true,
        };
      },
    });
    assert.equal(
      canonicalize({ resource }),
      '{"resource":{"type":"path","value":"/validated"}}',
    );
    assert.deepEqual(reads, { type: 1, value: 1 });
  });
});

describe('unsafe integer rejection', () => {
  test('rejects finite integers outside the safe range while keeping other numbers', () => {
    assert.equal(
      canonicalize({ max: Number.MAX_SAFE_INTEGER, min: Number.MIN_SAFE_INTEGER }),
      '{"max":9007199254740991,"min":-9007199254740991}',
    );
    assert.equal(
      canonicalize({ f: 1.5, i: 42, m: -1, s: 1e-7 }),
      '{"f":1.5,"i":42,"m":-1,"s":1e-7}',
    );

    for (const unsafe of [
      Number.MAX_SAFE_INTEGER + 1,
      Number.MIN_SAFE_INTEGER - 1,
      2 ** 53,
      -(2 ** 53),
      1e21,
    ]) {
      assert.throws(
        () => canonicalize({ n: unsafe }),
        canonicalizationError(/safe integer range/, '$.n'),
      );
    }
    assert.throws(
      () => canonicalize({ nested: [{ n: 2 ** 53 }] }),
      canonicalizationError(/safe integer range/, '$.nested.0.n'),
    );

    // Existing number rules stay in force and keep their precedence.
    assert.throws(() => canonicalize({ n: NaN }), canonicalizationError(/non-finite numbers/, '$.n'));
    assert.throws(() => canonicalize({ n: -0 }), canonicalizationError(/negative zero/, '$.n'));
  });

  test('appendEvent rejects an unsafe integer payload without writing', () => withRecorder(async (recorder) => {
    const first = await recorder.appendEvent(
      'unsafe',
      evidenceEvent('safe', { n: Number.MAX_SAFE_INTEGER }),
    );
    assert.equal(first.status, 'inserted');

    await assert.rejects(
      recorder.appendEvent(
        'unsafe',
        evidenceEvent('unsafe', { nested: { n: Number.MAX_SAFE_INTEGER + 1 } }),
      ),
      canonicalizationError(/safe integer range/, '$.nested.n'),
    );
    assert.equal(recorder.countEvents('unsafe'), 1);
    assert.equal(recorder.verifyChain('unsafe').state, 'verified');
  }));
});

describe('Unicode policy', () => {
  test('preserves composed, decomposed and lone-surrogate forms without normalization', () => {
    const previous = '0'.repeat(64);
    const composedText = '\u00e9';
    const decomposedText = 'e\u0301';

    const composed = canonicalize({ text: composedText });
    const decomposed = canonicalize({ text: decomposedText });
    assert.equal(composed, '{"text":"\u00e9"}');
    assert.equal(decomposed, '{"text":"e\u0301"}');
    assert.notEqual(composed, decomposed);
    assert.equal(Buffer.from(composed, 'utf8').equals(Buffer.from(decomposed, 'utf8')), false);
    assert.equal(canonicalize({ text: composedText }), composed);

    // The hash is SHA-256 over the UTF-8 bytes of prevHash + canonical JSON.
    const expected = createHash('sha256').update(previous + composed, 'utf8').digest('hex');
    assert.equal(hashEvent(previous, composed), expected);
    assert.notEqual(hashEvent(previous, composed), hashEvent(previous, decomposed));

    const lone = canonicalize({ text: '\ud800' });
    assert.equal(lone, '{"text":"\\ud800"}');
    assert.notEqual(lone, canonicalize({ text: '\ufffd' }));
    assert.equal(lone, canonicalize({ text: '\ud800' }));
    assert.equal(
      hashEvent(previous, lone),
      createHash('sha256').update(previous + lone, 'utf8').digest('hex'),
    );

    // A root path resource uses the same byte-preserving string policy.
    assert.notEqual(
      canonicalize({ resource: { type: 'path', value: '/tmp/\u00e9' } }),
      canonicalize({ resource: { type: 'path', value: '/tmp/e\u0301' } }),
    );
  });
});

describe('recorder payload-root contract', () => {
  test('canonicalize itself stays usable for standalone values', () => {
    assert.equal(canonicalize(null), 'null');
    assert.equal(canonicalize([1, 2]), '[1,2]');
    assert.equal(canonicalize('text'), '"text"');
  });

  test('accepts only a plain object payload at appendEvent', () => withRecorder(async (recorder) => {
    const badPayloads = [null, undefined, [], ['x'], 'text', 7, true, 1.5];
    for (const [index, payload] of badPayloads.entries()) {
      await assert.rejects(
        recorder.appendEvent('shape', evidenceEvent(`bad-${index}`, payload)),
        canonicalizationError(/evidence payload must be a plain object/, '$'),
      );
    }

    class NotPlain {
      constructor() {
        this.ok = true;
      }
    }
    await assert.rejects(
      recorder.appendEvent('shape', evidenceEvent('class', new NotPlain())),
      canonicalizationError(/only plain objects are supported/, '$'),
    );

    assert.equal(recorder.countEvents('shape'), 0);
    const ok = await recorder.appendEvent(
      'shape',
      evidenceEvent('ok', Object.assign(Object.create(null), { nested: { ok: true } })),
    );
    assert.equal(ok.status, 'inserted');
    assert.deepEqual(JSON.parse(recorder.getEvents('shape')[0].payload_json), { nested: { ok: true } });
    assert.equal(recorder.verifyChain('shape').state, 'verified');
  }));
});

'use strict';

// SR-2 Stage 2C.1: installing a policy is a recoverable local transaction. The
// intent and its digest are durable before the replace; a crash can only leave a
// state that the next install/status reconciles without claiming a false failure.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  installPolicyFile,
  loadPolicyState,
  reconcilePolicyInstall,
  POLICY_INSTALL_JOURNAL_FILENAME,
} from '../src/core/policy-config.js';

function temp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-2c1-'));
}

function document(id, effect = 'ALLOW') {
  return {
    schema: 'kavach.policy/v1',
    version: 1,
    rules: [{
      id,
      effect,
      capabilities: ['fs.read'],
      resources: [{ type: 'path', pattern: '/allowed/**' }],
    }],
  };
}

function source(dir, id, effect) {
  const file = path.join(dir, id + '.json');
  fs.writeFileSync(file, JSON.stringify(document(id, effect)));
  return file;
}

function auditEntries(auditPath) {
  if (!fs.existsSync(auditPath)) return [];
  return fs.readFileSync(auditPath, 'utf8').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

describe('SR-2 Stage 2C.1 recoverable policy install', () => {
  test('a completed install has one intent-bound durable audit record', () => {
    const dir = temp();
    const destination = path.join(dir, 'state', 'policy.json');
    const src = source(dir, 'allow');
    const installed = installPolicyFile(src, destination);
    const state = loadPolicyState(destination);

    assert.equal(installed.status, 'installed');
    assert.equal(installed.state, 'completed');
    assert.equal(state.status, 'configured');
    assert.equal(installed.digest, state.digest);
    const journal = path.join(dir, 'state', POLICY_INSTALL_JOURNAL_FILENAME);
    assert.equal(fs.existsSync(journal), false);
    const entries = auditEntries(path.join(dir, 'state', 'policy-audit.jsonl'));
    assert.equal(entries.length, 1);
    assert.equal(entries[0].action, 'policy.install');
    assert.equal(entries[0].state, 'completed');
    assert.equal(entries[0].intentId, installed.intentId);
    assert.equal(entries[0].digest, installed.digest);
    assert.equal(entries[0].schema, 'kavach.policy/v1');
    assert.equal(entries[0].version, 1);
    assert.equal(entries[0].reconciled, false);
  });

  test('a crash after replace is reconciled by status, not reported as no install', () => {
    const dir = temp();
    const destination = path.join(dir, 'state', 'policy.json');
    const src = source(dir, 'allow');
    const badAudit = path.join(dir, 'not-a-file');
    fs.mkdirSync(badAudit);
    let pending;
    try {
      installPolicyFile(src, destination, { auditPath: badAudit });
      assert.fail('expected the completion audit to fail');
    } catch (err) {
      pending = err;
    }
    assert.equal(pending.code, 'POLICY_INSTALL_AUDIT_PENDING');
    assert.equal(pending.installed, true);
    assert.equal(loadPolicyState(destination).status, 'configured');
    const journalPath = path.join(dir, 'state', POLICY_INSTALL_JOURNAL_FILENAME);
    const journal = JSON.parse(fs.readFileSync(journalPath, 'utf8'));
    assert.equal(journal.state, 'replace-complete');
    assert.equal(journal.digest, pending.digest);
    assert.equal(fs.existsSync(path.join(dir, 'state', 'policy-audit.jsonl')), false);

    const auditPath = path.join(dir, 'state', 'policy-audit.jsonl');
    const reconciled = reconcilePolicyInstall(destination, { auditPath });
    assert.equal(reconciled.state, 'completed');
    assert.equal(reconciled.reconciled, true);
    assert.equal(fs.existsSync(journalPath), false);
    const entries = auditEntries(auditPath);
    assert.equal(entries.length, 1);
    assert.equal(entries[0].intentId, journal.intentId);
    assert.equal(entries[0].reconciled, true);
    assert.equal(reconcilePolicyInstall(destination, { auditPath }).state, 'none');
    assert.equal(auditEntries(auditPath).length, 1);
  });

  test('a crash after the audit but before journal removal does not duplicate it', () => {
    const dir = temp();
    const destination = path.join(dir, 'state', 'policy.json');
    const src = source(dir, 'allow');
    const installed = installPolicyFile(src, destination);
    const auditPath = path.join(dir, 'state', 'policy-audit.jsonl');
    const state = loadPolicyState(destination);
    const journalPath = path.join(dir, 'state', POLICY_INSTALL_JOURNAL_FILENAME);
    fs.writeFileSync(journalPath, JSON.stringify({
      schema: 'kavach.policy.install/v1', state: 'replace-complete',
      intentId: installed.intentId, timestamp: new Date().toISOString(),
      digest: installed.digest, policySchema: state.schema, policyVersion: state.version,
      ruleCount: state.ruleCount, source: src, destination,
      pid: process.pid, uid: null,
    }) + '\n');

    const reconciled = reconcilePolicyInstall(destination, { auditPath });
    assert.equal(reconciled.state, 'completed');
    assert.equal(reconciled.reconciled, false);
    assert.equal(fs.existsSync(journalPath), false);
    assert.equal(auditEntries(auditPath).length, 1);
  });

  test('an intent whose bytes were not installed stays visibly unresolved', () => {
    const dir = temp();
    const destination = path.join(dir, 'state', 'policy.json');
    const first = source(dir, 'first');
    const second = source(dir, 'second', 'DENY');
    installPolicyFile(first, destination);
    const current = loadPolicyState(destination);
    const journalPath = path.join(dir, 'state', POLICY_INSTALL_JOURNAL_FILENAME);
    fs.writeFileSync(journalPath, JSON.stringify({
      schema: 'kavach.policy.install/v1', state: 'intent',
      intentId: 'intent-not-replaced', timestamp: new Date().toISOString(),
      digest: 'f'.repeat(64), policySchema: 'kavach.policy/v1', policyVersion: 1,
      ruleCount: 1, source: second, destination, pid: process.pid, uid: null,
    }) + '\n');
    const status = reconcilePolicyInstall(destination);
    assert.equal(status.state, 'stale');
    assert.equal(status.installedDigest, current.digest);
    const auditPath = path.join(dir, 'state', 'policy-audit.jsonl');
    assert.equal(fs.existsSync(auditPath), true);
    assert.equal(auditEntries(auditPath).length, 1);
    assert.equal(fs.existsSync(journalPath), true);
  });

  test('a failed atomic replace leaves the old policy and an intent, never a gap', () => {
    const dir = temp();
    const destination = path.join(dir, 'state', 'policy.json');
    const first = source(dir, 'first');
    const second = source(dir, 'second', 'DENY');
    installPolicyFile(first, destination);
    const before = loadPolicyState(destination);
    const originalRename = fs.renameSync;
    let calls = 0;
    fs.renameSync = (...args) => {
      calls += 1;
      if (calls === 2) throw new Error('simulated crash before replace');
      return originalRename(...args);
    };
    try {
      assert.throws(() => installPolicyFile(second, destination), /simulated crash/);
    } finally {
      fs.renameSync = originalRename;
    }
    assert.equal(loadPolicyState(destination).digest, before.digest);
    const journalPath = path.join(dir, 'state', POLICY_INSTALL_JOURNAL_FILENAME);
    const journal = JSON.parse(fs.readFileSync(journalPath, 'utf8'));
    assert.equal(journal.state, 'intent');
    const status = reconcilePolicyInstall(destination);
    assert.equal(status.state, 'stale');
    assert.equal(fs.existsSync(journalPath), true);
    assert.equal(auditEntries(path.join(dir, 'state', 'policy-audit.jsonl')).length, 1);
  });
});

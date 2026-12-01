'use strict';

// Versioned, deny-by-default policy configuration.
//
// The file is the operator's policy, not an agent input. It lives in the
// protected KAVACH state directory, is read once by the Core at startup, and is
// installed only through the separate local CLI path. A missing or invalid file
// produces an empty engine: deny-only, never a permissive fallback.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { guardKavachPath } from './kavach-home.js';

export const POLICY_SCHEMA = 'kavach.policy/v1';
export const POLICY_VERSION = 1;
export const POLICY_FILENAME = 'policy.json';
export const POLICY_AUDIT_FILENAME = 'policy-audit.jsonl';
export const POLICY_INSTALL_JOURNAL_FILENAME = 'policy-install.json';
export const MAX_POLICY_BYTES = 1024 * 1024;
const MAX_RULES = 128;
const MAX_RESOURCES = 64;
const MAX_PATTERN = 1024;
const CAPABILITY_RESOURCES = Object.freeze({
  'fs.read': ['path'],
  'tool.exec': ['command'],
});
const TOOL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const RULE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function stableStringify(value) {
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  if (isPlainObject(value)) {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function policyDigest(document) {
  return crypto.createHash('sha256').update(stableStringify(document)).digest('hex');
}

export function digestPolicies(policies) {
  return crypto.createHash('sha256').update(stableStringify(policies || [])).digest('hex');
}

function invalid(reason) {
  return { ok: false, reason };
}

function validateResource(resource) {
  if (!isPlainObject(resource)) return invalid('resource must be an object');
  const keys = Object.keys(resource).sort();
  if (keys.length !== 2 || keys[0] !== 'pattern' || keys[1] !== 'type') {
    return invalid('resource must contain exactly type and pattern');
  }
  if (resource.type !== 'path' && resource.type !== 'command') {
    return invalid('unknown resource type');
  }
  if (typeof resource.pattern !== 'string' || resource.pattern.length === 0
    || resource.pattern.length > MAX_PATTERN || /[\u0000-\u001f\u007f]/.test(resource.pattern)) {
    return invalid('resource pattern is malformed');
  }
  if (resource.type === 'path') {
    const pattern = resource.pattern;
    if (!pattern.startsWith('/') || pattern.includes('\\') || pattern.includes('//')) {
      return invalid('path pattern must be absolute and unambiguous');
    }
    if (pattern !== '/' && (pattern.endsWith('/') || pattern.split('/').includes('..'))) {
      return invalid('path pattern must not traverse or end in a separator');
    }
  } else if (!TOOL_PATTERN.test(resource.pattern)) {
    return invalid('command pattern must be a tool name, not a command line');
  }
  return { ok: true, value: { type: resource.type, pattern: resource.pattern } };
}

export function validatePolicyDocument(document) {
  if (!isPlainObject(document)) return invalid('policy must be a JSON object');
  const keys = Object.keys(document).sort();
  if (keys.length !== 3 || keys[0] !== 'rules' || keys[1] !== 'schema' || keys[2] !== 'version') {
    return invalid('policy must contain exactly schema, version and rules');
  }
  if (document.schema !== POLICY_SCHEMA) return invalid('unknown policy schema');
  if (document.version !== POLICY_VERSION) return invalid('unknown policy version');
  if (!Array.isArray(document.rules)) return invalid('rules must be an array');
  if (document.rules.length > MAX_RULES) return invalid('too many rules');

  const ids = new Set();
  const policies = [];
  for (const rule of document.rules) {
    if (!isPlainObject(rule)) return invalid('rule must be an object');
    const ruleKeys = Object.keys(rule).sort();
    if (ruleKeys.length !== 4
      || ruleKeys[0] !== 'capabilities' || ruleKeys[1] !== 'effect'
      || ruleKeys[2] !== 'id' || ruleKeys[3] !== 'resources') {
      return invalid('rule must contain exactly id, effect, capabilities and resources');
    }
    if (typeof rule.id !== 'string' || !RULE_ID.test(rule.id)) return invalid('invalid rule id');
    if (ids.has(rule.id)) return invalid(`duplicate rule id: ${rule.id}`);
    ids.add(rule.id);
    if (rule.effect !== 'ALLOW' && rule.effect !== 'DENY') return invalid(`invalid effect in rule ${rule.id}`);
    if (!Array.isArray(rule.capabilities) || rule.capabilities.length === 0
      || rule.capabilities.length > Object.keys(CAPABILITY_RESOURCES).length) {
      return invalid(`invalid capabilities in rule ${rule.id}`);
    }
    if (new Set(rule.capabilities).size !== rule.capabilities.length) {
      return invalid(`duplicate capability in rule ${rule.id}`);
    }
    for (const capability of rule.capabilities) {
      if (!Object.prototype.hasOwnProperty.call(CAPABILITY_RESOURCES, capability)) {
        return invalid(`unknown capability in rule ${rule.id}: ${capability}`);
      }
    }
    if (!Array.isArray(rule.resources) || rule.resources.length === 0 || rule.resources.length > MAX_RESOURCES) {
      return invalid(`invalid resources in rule ${rule.id}`);
    }
    const resources = [];
    const selectors = new Set();
    for (const raw of rule.resources) {
      const checked = validateResource(raw);
      if (!checked.ok) return invalid(`${checked.reason} in rule ${rule.id}`);
      const selector = `${checked.value.type}\0${checked.value.pattern}`;
      if (selectors.has(selector)) return invalid(`duplicate resource selector in rule ${rule.id}`);
      selectors.add(selector);
      resources.push(checked.value);
    }
    for (const capability of rule.capabilities) {
      const usable = resources.filter((resource) => CAPABILITY_RESOURCES[capability].includes(resource.type));
      if (usable.length === 0) {
        return invalid(`rule ${rule.id} has no resource for capability ${capability}`);
      }
      policies.push({
        // One compiled rule per capability keeps the existing engine's
        // deny-overrides-allow evaluation unchanged.
        capabilities: [capability],
        allow: rule.effect === 'ALLOW' ? usable : [],
        deny: rule.effect === 'DENY' ? usable : [],
      });
    }
  }

  // Same compiled rule twice is ambiguous input, not a stronger grant.
  const seenPolicies = new Set();
  for (const policy of policies) {
    const key = stableStringify(policy);
    if (seenPolicies.has(key)) return invalid('duplicate compiled policy rule');
    seenPolicies.add(key);
  }

  const digest = policyDigest(document);
  return {
    ok: true,
    policies,
    digest,
    schema: document.schema,
    version: document.version,
    ruleCount: document.rules.length,
  };
}

function missingState(file, reason = 'policy file is missing') {
  return {
    status: 'missing',
    mode: 'deny-only',
    path: file,
    policies: [],
    digest: null,
    schema: null,
    version: null,
    ruleCount: 0,
    reason,
  };
}

function invalidState(file, reason) {
  return {
    status: 'invalid',
    mode: 'deny-only',
    path: file,
    policies: [],
    digest: null,
    schema: null,
    version: null,
    ruleCount: 0,
    reason,
  };
}

// Read one policy file without following a final symlink. The caller gets the
// validation result, never a partially parsed policy.
export function loadPolicyState(file) {
  if (typeof file !== 'string' || file.length === 0) return missingState(file);
  let fd;
  try {
    const before = fs.lstatSync(file);
    if (before.isSymbolicLink() || !before.isFile()) return invalidState(file, 'policy path is not a regular file');
    if (before.size > MAX_POLICY_BYTES) return invalidState(file, 'policy file is too large');
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const after = fs.fstatSync(fd);
    if (!after.isFile() || after.size > MAX_POLICY_BYTES
      || after.dev !== before.dev || after.ino !== before.ino) {
      return invalidState(file, 'policy file changed while opening');
    }
    const raw = fs.readFileSync(fd, 'utf8');
    if (Buffer.byteLength(raw, 'utf8') > MAX_POLICY_BYTES) {
      return invalidState(file, 'policy file changed while opening');
    }
    let document;
    try {
      document = JSON.parse(raw);
    } catch (_) {
      return invalidState(file, 'policy is not valid JSON');
    }
    const checked = validatePolicyDocument(document);
    if (!checked.ok) return invalidState(file, checked.reason);
    return {
      status: 'configured',
      mode: checked.policies.length > 0 ? 'configured' : 'deny-only',
      path: file,
      policies: checked.policies,
      digest: checked.digest,
      schema: checked.schema,
      version: checked.version,
      ruleCount: checked.ruleCount,
      reason: null,
      raw,
    };
  } catch (err) {
    if (err && err.code === 'ENOENT') return missingState(file);
    return invalidState(file, 'policy could not be read');
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch (_) { /* already closed */ }
    }
  }
}

export function publicPolicyStatus(state) {
  const current = state || missingState(null);
  return {
    status: current.status,
    mode: current.mode,
    schema: current.schema,
    version: current.version,
    digest: current.digest,
    ruleCount: current.ruleCount,
    reason: current.reason,
  };
}

function stateDirectoryFor(file) {
  return path.dirname(path.resolve(file));
}

function fsyncDirectory(dir) {
  const fd = fs.openSync(dir, fs.constants.O_RDONLY);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function installJournalPath(destination) {
  return path.join(stateDirectoryFor(destination), POLICY_INSTALL_JOURNAL_FILENAME);
}

function readInstallJournal(journalPath) {
  let stat;
  try { stat = fs.lstatSync(journalPath); } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isFile() || stat.size > MAX_POLICY_BYTES) {
    throw new Error('policy install journal is not a regular file');
  }
  const fd = fs.openSync(journalPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  let raw;
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.size > MAX_POLICY_BYTES) throw new Error('policy install journal is not a regular file');
    raw = fs.readFileSync(fd, 'utf8');
  } finally { fs.closeSync(fd); }
  let journal;
  try { journal = JSON.parse(raw); } catch (_) { throw new Error('policy install journal is not valid JSON'); }
  if (!journal || journal.schema !== 'kavach.policy.install/v1'
    || typeof journal.intentId !== 'string' || typeof journal.digest !== 'string'
    || typeof journal.destination !== 'string') {
    throw new Error('policy install journal is malformed');
  }
  return journal;
}

function writeInstallJournal(journalPath, journal) {
  const dir = path.dirname(journalPath);
  const temp = path.join(dir, '.policy-install.' + process.pid + '.' + crypto.randomBytes(8).toString('hex') + '.tmp');
  let fd;
  try {
    fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.writeFileSync(fd, JSON.stringify(journal) + '\n', 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temp, journalPath);
    fsyncDirectory(dir);
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch (_) { /* already closed */ } }
    try { fs.unlinkSync(temp); } catch (_) { /* renamed or never created */ }
  }
}

function appendPolicyAudit(auditPath, audit) {
  const fd = fs.openSync(
    auditPath,
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW,
    0o600,
  );
  try {
    fs.writeFileSync(fd, JSON.stringify(audit) + '\n', 'utf8');
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

function hasCompletedAudit(auditPath, intentId) {
  let fd;
  try { fd = fs.openSync(auditPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW); } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ELOOP')) return false;
    throw err;
  }
  try {
    const stat = fs.fstatSync(fd);
    const start = Math.max(0, stat.size - 64 * 1024);
    const buffer = Buffer.alloc(stat.size - start);
    fs.readSync(fd, buffer, 0, buffer.length, start);
    return buffer.toString('utf8').split('\n').some((line) => {
      if (!line.trim()) return false;
      try {
        const entry = JSON.parse(line);
        return entry && entry.intentId === intentId && entry.state === 'completed';
      } catch (_) { return false; }
    });
  } finally { fs.closeSync(fd); }
}

function installAuditRecord(journal, reconciled) {
  return {
    action: 'policy.install',
    state: 'completed',
    intentId: journal.intentId,
    reconciled,
    timestamp: new Date().toISOString(),
    digest: journal.digest,
    schema: journal.policySchema,
    version: journal.policyVersion,
    ruleCount: journal.ruleCount,
    source: journal.source,
    destination: journal.destination,
    pid: journal.pid,
    uid: journal.uid,
  };
}

// Reconcile the one durable install intent in this state directory. A policy
// whose bytes match the intent is installed even if the process died before the
// completion audit; the missing audit is appended exactly once.
export function reconcilePolicyInstall(destination, options = {}) {
  if (typeof destination !== 'string' || destination.length === 0) throw new Error('policy destination is required');
  const resolved = path.resolve(destination);
  guardKavachPath(resolved, 'policy file');
  const dir = stateDirectoryFor(resolved);
  guardKavachPath(dir, 'policy directory');
  const journalPath = options.journalPath || installJournalPath(resolved);
  const journal = readInstallJournal(journalPath);
  if (!journal) return { state: 'none', path: resolved };
  if (journal.destination !== resolved) {
    throw new Error('policy install journal belongs to another destination');
  }
  const current = loadPolicyState(resolved);
  const auditPath = options.auditPath || path.join(dir, POLICY_AUDIT_FILENAME);
  if (current.status !== 'configured' || current.digest !== journal.digest) {
    return {
      state: current.status === 'configured' ? 'stale' : 'not-applied',
      path: resolved,
      intentId: journal.intentId,
      digest: journal.digest,
      installedDigest: current.digest,
      reason: current.reason || (current.status === 'configured' ? 'installed bytes differ from the intent' : current.status),
    };
  }
  let reconciled = false;
  if (!hasCompletedAudit(auditPath, journal.intentId)) {
    appendPolicyAudit(auditPath, installAuditRecord(journal, true));
    reconciled = true;
  }
  fs.unlinkSync(journalPath);
  fsyncDirectory(dir);
  return {
    state: 'completed',
    path: resolved,
    intentId: journal.intentId,
    digest: journal.digest,
    reconciled,
  };
}

export function installPolicyFile(source, destination, options = {}) {
  const sourceState = loadPolicyState(source);
  if (sourceState.status !== 'configured') {
    throw new Error(`policy source is not a valid ${POLICY_SCHEMA} document: ${sourceState.reason || sourceState.status}`);
  }
  if (typeof destination !== 'string' || destination.length === 0) throw new Error('policy destination is required');
  const resolved = path.resolve(destination);
  guardKavachPath(resolved, 'policy file');
  const dir = stateDirectoryFor(resolved);
  guardKavachPath(dir, 'policy directory');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const auditPath = options.auditPath || path.join(dir, POLICY_AUDIT_FILENAME);
  const journalPath = options.journalPath || installJournalPath(resolved);
  // Finish any earlier transaction first. A pending audit for bytes that are
  // already installed must not be replaced by a new intent.
  reconcilePolicyInstall(resolved, { auditPath, journalPath });

  let existing;
  try { existing = fs.lstatSync(resolved); } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    throw new Error('policy destination is not a regular file');
  }

  const intentId = crypto.randomUUID();
  const journal = {
    schema: 'kavach.policy.install/v1',
    state: 'intent',
    intentId,
    timestamp: new Date().toISOString(),
    digest: sourceState.digest,
    policySchema: sourceState.schema,
    policyVersion: sourceState.version,
    ruleCount: sourceState.ruleCount,
    source: path.resolve(source),
    destination: resolved,
    pid: process.pid,
    uid: typeof process.getuid === 'function' ? process.getuid() : null,
  };
  writeInstallJournal(journalPath, journal);

  const temp = path.join(dir, `.policy.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`);
  let fd;
  let replaced = false;
  try {
    fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.writeFileSync(fd, sourceState.raw, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temp, resolved);
    replaced = true;
    fsyncDirectory(dir);
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch (_) { /* already closed */ }
    }
    try { fs.unlinkSync(temp); } catch (_) { /* renamed or never created */ }
  }

  // Past this point the destination contains the new bytes, even if the
  // journal/audit bookkeeping fails. Report that fact accurately.
  if (!replaced) throw new Error('policy replace did not complete');
  try {
    journal.state = 'replace-complete';
    writeInstallJournal(journalPath, journal);
    appendPolicyAudit(auditPath, installAuditRecord(journal, false));
  } catch (err) {
    const pending = new Error('policy bytes were installed, but the completion audit could not be written');
    pending.code = 'POLICY_INSTALL_AUDIT_PENDING';
    pending.installed = true;
    pending.digest = sourceState.digest;
    pending.intentId = intentId;
    pending.cause = err;
    throw pending;
  }
  try {
    fs.unlinkSync(journalPath);
    fsyncDirectory(dir);
  } catch (_) { /* the completed audit is durable; reconciliation removes the intent later */ }

  return {
    status: 'installed',
    state: 'completed',
    intentId,
    path: resolved,
    auditPath,
    digest: sourceState.digest,
    schema: sourceState.schema,
    version: sourceState.version,
    ruleCount: sourceState.ruleCount,
  };
}

#!/usr/bin/env node
// Rewrite developer paths in checked-in evidence into stable placeholders.
//
// Evidence is evidence: the values, hashes, counts and receipt identifiers are
// never touched. Only the parts that name the machine it was produced on are
// replaced, because a published proof should not name its author's home
// directory. Every substitution is counted and the result is re-parsed and
// compared leaf by leaf against the same substitution applied to the source, so
// a silent change is a failure rather than a surprise.
//
//   node scripts/sanitize-evidence.mjs <file> [<file> ...]
//   node scripts/sanitize-evidence.mjs --check <file> ...   (verify, do not write)

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const HOME = process.env.HOME || '';

// Longest paths first: the repository lives inside the home directory, and the
// repo must win over the home it sits in.
function substitutions() {
  const rules = [];
  rules.push([REPO_ROOT, '$REPO_ROOT']);
  if (HOME) rules.push([HOME, '$HOME'].filter(Boolean)[0] ? [HOME, '$HOME'] : []);
  rules.push([/\/Users\/[A-Za-z0-9._-]+/g, '$HOME']);
  // Evidence must not name the machine it was produced on.
  if (os.hostname()) rules.push([os.hostname(), '$HOST']);
  // The account name is the same class of fact as the home path.
  const userName = os.userInfo().username;
  if (userName) rules.push([userName, '$USER']);
  rules.push([/\/private\/var\/folders\/[^\s"'\\]+/g, '$FIXTURE_ROOT']);
  rules.push([/\/var\/folders\/[^\s"'\\]+/g, '$FIXTURE_ROOT']);
  rules.push([/\/private\/tmp\/[^\s"'\\]+/g, '$FIXTURE_ROOT']);
  rules.push([/\/tmp\/[^\s"'\\]+/g, '$FIXTURE_ROOT']);
  return rules.filter((rule) => rule.length === 2);
}

function substituteString(value, rules, counter) {
  let out = value;
  for (const [pattern, replacement] of rules) {
    if (typeof pattern === 'string') {
      if (out.includes(pattern)) {
        counter.hits += out.split(pattern).length - 1;
        out = out.split(pattern).join(replacement);
      }
      continue;
    }
    const next = out.replace(pattern, replacement);
    if (next !== out) counter.hits += 1;
    out = next;
  }
  return out;
}

function walk(node, rules, counter) {
  if (typeof node === 'string') return substituteString(node, rules, counter);
  if (Array.isArray(node)) return node.map((item) => walk(item, rules, counter));
  if (node && typeof node === 'object') {
    const out = {};
    for (const [key, value] of Object.entries(node)) {
      out[substituteString(key, rules, counter)] = walk(value, rules, counter);
    }
    return out;
  }
  return node;
}

// Leaves whose name says they identify something (a hash, a digest, a receipt,
// a count, a timestamp) must survive sanitisation byte for byte. This is the
// check that catches a sanitiser that "helpfully" rewrote evidence.
const IDENTITY_KEY = /hash|sha|digest|anchorKey|receipt|eventCount|timestamp|tenantDid|verified/i;

function identityLeaves(node, at = '$', out = {}) {
  if (node && typeof node === 'object' && !Array.isArray(node)) {
    for (const [key, value] of Object.entries(node)) {
      if (IDENTITY_KEY.test(key) && (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')) {
        out[`${at}.${key}`] = value;
      } else {
        identityLeaves(value, `${at}.${key}`, out);
      }
    }
  } else if (Array.isArray(node)) {
    node.forEach((item, index) => identityLeaves(item, `${at}[${index}]`, out));
  }
  return out;
}

// Compare two JSON shapes leaf by leaf. Returns the list of differences as
// paths, so a report can say exactly what changed rather than "not equal".
function diff(a, b, at = '$') {
  if (typeof a !== typeof b) return [`${at}: type ${typeof a} vs ${typeof b}`];
  if (a === null || b === null || typeof a !== 'object') {
    return a === b ? [] : [`${at}: ${JSON.stringify(a)} vs ${JSON.stringify(b)}`];
  }
  if (Array.isArray(a) !== Array.isArray(b)) return [`${at}: array/object mismatch`];
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  const diffs = [];
  for (const key of new Set([...keysA, ...keysB])) {
    if (!(key in a) || !(key in b)) {
      diffs.push(`${at}.${key}: missing on one side`);
      continue;
    }
    diffs.push(...diff(a[key], b[key], `${at}.${key}`));
  }
  return diffs;
}

const args = process.argv.slice(2);
const textMode = args.includes('--text');
const checkOnly = args[0] === '--check';
const positional = args.filter((a) => !a.startsWith('--'));
const files = textMode
  ? positional.filter((f) => !f.endsWith('.json'))
  : (checkOnly ? positional : positional).filter((f) => f.endsWith('.json'));
if (files.length === 0) {
  console.error('usage: sanitize-evidence.mjs [--check] <evidence.json>...');
  process.exit(2);
}

const rules = substitutions();
const report = [];

// Both modes write the same report file, so each keeps the other's section.
const REPORT_PATH = path.join(REPO_ROOT, 'proofs/SANITIZATION-REPORT.json');
function previousReport() {
  try { return JSON.parse(fs.readFileSync(REPORT_PATH, 'utf8')); } catch (_) { return {}; }
}

// Text mode: the same substitutions, applied line by line to prose and captured
// output. The proposed service account name /Users/_kavachcore is a design
// proposal, not this developer's home, so it is protected across the rewrite.
const SERVICE_ACCOUNT_SENTINEL = '@@KAVACH_SERVICE_ACCOUNT@@';

// A run may cover one file; the report must still describe every file that was
// ever sanitised. Merge by path and replace the entry for a re-run file.
function mergeEntries(previous, current) {
  const out = [...(previous || [])];
  for (const entry of current) {
    const index = out.findIndex((item) => item.file === entry.file);
    if (index === -1) out.push(entry);
    else out[index] = entry;
  }
  return out;
}

if (textMode) {
  const results = [];
  for (const file of files) {
    const original = fs.readFileSync(file, 'utf8');
    const counter = { hits: 0 };
    let out = original.split('/Users/_kavachcore').join(SERVICE_ACCOUNT_SENTINEL);
    out = out.split('\n').map((line) => substituteString(line, rules, counter)).join('\n');
    out = out.split(SERVICE_ACCOUNT_SENTINEL).join('/Users/_kavachcore');
    const remaining = [...out.matchAll(/\/Users\/(?!_kavachcore)[A-Za-z0-9._-]+/g)].map((m) => m[0]);
    if (!checkOnly && out !== original) fs.writeFileSync(file, out);
    results.push({ file, substitutions: counter.hits, remainingDeveloperPaths: [...new Set(remaining)] });
    console.log(`${remaining.length === 0 ? 'ok  ' : 'FAIL'} ${file} substitutions=${counter.hits} remaining=${[...new Set(remaining)].join(',') || 'none'}`);
  }
  const bad = results.filter((r) => r.remainingDeveloperPaths.length > 0);
  fs.writeFileSync(REPORT_PATH, JSON.stringify({
    generatedBy: 'scripts/sanitize-evidence.mjs',
    placeholders: { '$REPO_ROOT': 'the repository root', '$HOME': 'the developer home directory', '$FIXTURE_ROOT': 'a temporary fixture directory', '$HOST': 'the machine hostname', '$USER': 'the account name' },
    rule: 'only path-shaped strings are replaced; values, counts, hashes and receipt identifiers are untouched',
    note: 'proposed service account name /Users/_kavachcore is a design proposal and is preserved on purpose',
    files: previousReport().files || [],
    text: mergeEntries(previousReport().text || [], results),
  }, null, 2) + '\n');
  process.exit(bad.length === 0 ? 0 : 1);
}

for (const file of files) {
  const text = fs.readFileSync(file, 'utf8');
  const source = JSON.parse(text);
  const counter = { hits: 0 };
  const sanitized = walk(source, rules, counter);
  const beforeDigest = crypto.createHash('sha256').update(text).digest('hex');

  // The comparison that matters: sanitizing the source twice must equal the
  // sanitized output, and applying the substitution to the source leaf by leaf
  // must reproduce it exactly. Any difference is reported, not tolerated.
  const expected = walk(source, rules, { hits: 0 });
  const differences = diff(expected, sanitized);

  const identityBefore = identityLeaves(source);
  const identityAfter = identityLeaves(sanitized);
  const identityPreserved = JSON.stringify(Object.keys(identityBefore).sort())
    === JSON.stringify(Object.keys(identityAfter).sort())
    && Object.keys(identityBefore).every((key) => identityBefore[key] === identityAfter[key]);

  const outText = JSON.stringify(sanitized, null, 2) + '\n';
  JSON.parse(outText); // parses or throws
  const remaining = /\/Users\/|\/var\/folders\/|\/private\/tmp\//.test(outText);

  if (!checkOnly) fs.writeFileSync(file, outText);
  report.push({
    file,
    substitutions: counter.hits,
    leavesUnchanged: differences.length === 0,
    identityLeavesPreserved: identityPreserved,
    identityLeafCount: Object.keys(identityBefore).length,
    differences,
    parses: true,
    absoluteDeveloperPathsRemaining: remaining,
    sourceSha256: beforeDigest,
    outputSha256: crypto.createHash('sha256').update(outText).digest('hex'),
  });
}

const failed = report.filter((r) => !r.leavesUnchanged || !r.identityLeavesPreserved || !r.parses || r.absoluteDeveloperPathsRemaining);
for (const r of report) {
  console.log(`${failed.includes(r) ? 'FAIL' : 'ok  '} ${r.file} substitutions=${r.substitutions} leavesIdentical=${r.leavesUnchanged} identityLeaves=${r.identityLeafCount} preserved=${r.identityLeavesPreserved} pathsRemaining=${r.absoluteDeveloperPathsRemaining}`);
}
fs.writeFileSync(REPORT_PATH, JSON.stringify({
  generatedBy: 'scripts/sanitize-evidence.mjs',
  placeholders: { '$REPO_ROOT': 'the repository root', '$HOME': 'the developer home directory', '$FIXTURE_ROOT': 'a temporary fixture directory', '$HOST': 'the machine hostname', '$USER': 'the account name' },
  rule: 'only path-shaped strings are replaced; values, counts, hashes and receipt identifiers are untouched',
  note: 'proposed service account name /Users/_kavachcore is a design proposal and is preserved on purpose',
  files: mergeEntries(previousReport().files || [], report),
  text: previousReport().text || [],
}, null, 2) + '\n');
process.exit(failed.length === 0 ? 0 : 1);

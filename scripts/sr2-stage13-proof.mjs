#!/usr/bin/env node
'use strict';

// SR-2.2 Stage 1.3: what a Seatbelt subpath deny actually protects.
//
// The profile is built by the production builder, not written by hand here. Each
// case runs twice in a fresh tree: once without the profile (the control, to
// prove the operation was legal), once with it. Nothing under ~/.kavach is read
// or written.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { buildProfile, isAvailable } from '../src/native/kavach-sandbox.js';

const CHILD = String.raw`
const fs = require('node:fs');
const p = JSON.parse(process.argv[1]);
try {
  if (p.rename) fs.renameSync(p.rename, p.renameTo);
  if (p.rm) fs.rmSync(p.rm, { recursive: true, force: true });
  if (p.replace) fs.renameSync(p.replace, p.replaceTo);
  if (p.write) fs.writeFileSync(p.write, 'written');
  process.stdout.write(JSON.stringify({ ok: true }));
} catch (err) {
  process.stdout.write(JSON.stringify({ ok: false, code: err.code || String(err.message), message: err.message }));
}
`;

function fixture() {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-stage13-')));
}

function run(payload, profile) {
  const args = profile
    ? ['-p', profile, process.execPath, '-e', CHILD, JSON.stringify(payload)]
    : ['-e', CHILD, JSON.stringify(payload)];
  const command = profile ? '/usr/bin/sandbox-exec' : process.execPath;
  const r = spawnSync(command, args, { encoding: 'utf8', timeout: 20000 });
  try {
    return JSON.parse(r.stdout);
  } catch (_) {
    return { ok: false, code: r.status === 0 ? 'NO_OUTPUT' : `exit-${r.status}`, message: (r.stderr || '').trim() };
  }
}

function caseResult(name, build) {
  const controlFixture = build();
  const sandboxFixture = build();
  let result;
  try {
    const profile = buildProfile([sandboxFixture.protectedRoot]);
    result = {
      name,
      protectedRoot: sandboxFixture.protectedRoot,
      profile,
      control: run(controlFixture.payload, null),
      sandboxed: run(sandboxFixture.payload, profile),
      expected: name === 'protected-root-rename' || name === 'stage-directory-rename' || name === 'staging-parent-rename'
        ? 'denied'
        : 'allowed',
      pass: false,
    };
    result.pass = result.sandboxed.ok === (name === 'immediate-ancestor-rename'
      || name === 'higher-ancestor-rename'
      || name === 'replacement-through-new-path');
  } finally {
    fs.rmSync(controlFixture.root, { recursive: true, force: true });
    fs.rmSync(sandboxFixture.root, { recursive: true, force: true });
  }
  return result;
}

function main() {
  if (!isAvailable()) {
    console.log(JSON.stringify({ os: os.release(), sandbox: false, reason: 'sandbox-exec unavailable', cases: [] }, null, 2));
    return;
  }
  const results = [];

  // 1. The protected root itself.
  results.push(caseResult('protected-root-rename', () => {
    const root = fixture();
    const protectedRoot = path.join(root, 'protected');
    fs.mkdirSync(protectedRoot);
    fs.writeFileSync(path.join(protectedRoot, 'f'), 'x');
    return { root, protectedRoot, payload: { rename: protectedRoot, renameTo: protectedRoot + '-moved' } };
  }));

  // 2. Immediate ancestor rename, then write through the new pathname.
  results.push(caseResult('immediate-ancestor-rename', () => {
    const root = fixture();
    const parent = path.join(root, 'parent');
    const protectedRoot = path.join(parent, 'protected');
    fs.mkdirSync(protectedRoot, { recursive: true });
    fs.writeFileSync(path.join(protectedRoot, 'f'), 'x');
    return {
      root,
      protectedRoot,
      payload: {
        rename: parent,
        renameTo: parent + '-moved',
        write: path.join(parent + '-moved', 'protected', 'written'),
      },
    };
  }));

  // 3. Higher ancestor rename, then write through the new pathname.
  results.push(caseResult('higher-ancestor-rename', () => {
    const root = fixture();
    const top = path.join(root, 'a');
    const protectedRoot = path.join(top, 'parent', 'protected');
    fs.mkdirSync(protectedRoot, { recursive: true });
    fs.writeFileSync(path.join(protectedRoot, 'f'), 'x');
    return {
      root,
      protectedRoot,
      payload: {
        rename: top,
        renameTo: top + '-moved',
        write: path.join(top + '-moved', 'parent', 'protected', 'written'),
      },
    };
  }));

  // 4. A stage directory inside the protected root.
  results.push(caseResult('stage-directory-rename', () => {
    const root = fixture();
    const protectedRoot = path.join(root, 'protected');
    const stage = path.join(protectedRoot, '.stage');
    fs.mkdirSync(stage, { recursive: true });
    fs.writeFileSync(path.join(stage, 'f'), 'x');
    return { root, protectedRoot, payload: { rename: stage, renameTo: stage + '-moved' } };
  }));

  // 5. A dedicated staging parent that is itself the protected root.
  results.push(caseResult('staging-parent-rename', () => {
    const root = fixture();
    const stagingParent = path.join(root, 'staging-parent');
    fs.mkdirSync(path.join(stagingParent, 'stage'), { recursive: true });
    fs.writeFileSync(path.join(stagingParent, 'stage', 'f'), 'x');
    return {
      root,
      protectedRoot: stagingParent,
      payload: {
        rename: stagingParent,
        renameTo: stagingParent + '-moved',
        write: path.join(stagingParent + '-moved', 'stage', 'written'),
      },
    };
  }));

  // 6. Replace the protected entry through the renamed ancestor.
  results.push(caseResult('replacement-through-new-path', () => {
    const root = fixture();
    const parent = path.join(root, 'parent');
    const protectedRoot = path.join(parent, 'protected');
    const prepared = path.join(root, 'prepared');
    fs.mkdirSync(protectedRoot, { recursive: true });
    fs.mkdirSync(prepared);
    fs.writeFileSync(path.join(protectedRoot, 'f'), 'x');
    fs.writeFileSync(path.join(prepared, 'replacement'), 'y');
    const moved = parent + '-moved';
    return {
      root,
      protectedRoot,
      payload: {
        rename: parent,
        renameTo: moved,
        rm: path.join(moved, 'protected'),
        replace: prepared,
        replaceTo: path.join(moved, 'protected'),
        write: path.join(moved, 'protected', 'written'),
      },
    };
  }));

  console.log(JSON.stringify({
    os: os.release(),
    sandbox: true,
    rule: 'deny file-read-data file-read-metadata file-write* (subpath <protected root>)',
    cases: results,
  }, null, 2));
}

main();

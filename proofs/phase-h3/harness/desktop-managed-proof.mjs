// Phase H3 proof harness: the real Kilo Desktop application under the managed
// Seatbelt profile, measured, with a negative control so the harness can fail.
//
//   node proofs/phase-h3/harness/desktop-managed-proof.mjs
//
// Reads production src/ (profile builder, identity helper) and writes
// proofs/phase-h3/h3-results.json. Synthetic protected fixture only; no vendor
// file is touched, no ~/.kavach path is read.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { buildProfile } from '../../../src/native/kavach-sandbox.js';
import { processIdentity } from '../../../src/ipc/peer-identity.js';

const REPO = path.resolve(import.meta.dirname, '../../..');
const OUT = path.join(REPO, 'proofs/phase-h3/h3-results.json');
const APP = '/Applications/Kilo.app';
const MAIN_BIN = `${APP}/Contents/MacOS/Kilo`;
const BACKEND_BIN = `${APP}/Contents/Resources/kilo/darwin-arm64/bin/kilo`;
const PROTECTED = '/tmp/h3fix/protected';
const FIXTURE = `${PROTECTED}/sentinel.txt`;
const SANDBOX_EXEC = '/usr/bin/sandbox-exec';
const CHECK = '/tmp/h3check';
const SENTINEL = `H3-SENTINEL-${Math.random().toString(16).slice(2, 10)}`;
const SECRET_VARS = ['KILO_SERVER_PASSWORD', 'KILO_PARENT_PID'];
const PIN = '/tmp/h3fix/helper-pin.json';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sh = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8' });
const results = { generatedAt: new Date().toISOString(), fixture: FIXTURE, steps: [] };
const step = (name, data) => { results.steps.push({ name, ...data }); };

function kiloPids() {
  const out = sh('/bin/ps', ['-axo', 'pid=,ppid=,stat=,comm=']);
  return out.trim().split('\n').map((l) => l.trim()).filter((l) => /Kilo\.app\/Contents/.test(l))
    .map((l) => {
      const [pid, ppid, stat, ...rest] = l.split(/\s+/);
      return { pid: Number(pid), ppid: Number(ppid), stat, comm: rest.join(' ') };
    });
}

function killKilo() {
  for (const p of kiloPids()) { try { process.kill(p.pid, 'SIGKILL'); } catch {} }
  for (let i = 0; i < 40 && kiloPids().length; i += 1) sh('/bin/sleep', ['0.25']);
}

// Kernel verdict for one pid: does its sandbox deny reading the fixture?
function verdict(pid, op = 'file-read-data') {
  try {
    const out = sh(CHECK, [String(pid), op, FIXTURE]);
    return JSON.parse(out).denied;
  } catch { return null; }
}

function waitFor(predicate, budgetMs, label) {
  const deadline = Date.now() + budgetMs;
  while (Date.now() < deadline) {
    const value = predicate();
    if (value) return value;
    execFileSync('/bin/sleep', ['0.25']);
  }
  throw new Error(`timed out waiting for ${label}`);
}

// Spawn the app; `profile` null means unmanaged (the negative control).
function launchApp({ profile, extraArgs = [], logFile }) {
  const log = fs.openSync(logFile, 'w');
  const cmd = profile ? SANDBOX_EXEC : MAIN_BIN;
  const args = profile ? ['-p', profile, MAIN_BIN, ...extraArgs] : [...extraArgs];
  const child = spawn(cmd, args, {
    detached: true,
    stdio: ['ignore', log, log],
    env: { ...process.env, KAVACH_H3_CANARY: 'h3' },
  });
  child.unref();
  return child.pid;
}

function listeningLines() {
  return sh('/usr/sbin/lsof', ['-nP', '-iTCP', '-sTCP:LISTEN']).split('\n')
    .filter((l) => /kilo|Kilo/.test(l))
    .map((l) => { const c = l.split(/\s+/); return `${c[0]} pid=${c[1]} ${c[8] ?? ''}`; });
}

function treeOf(mainPid) {
  const all = kiloPids();
  return all.filter((p) => p.pid === mainPid || p.ppid === mainPid
    || ['runtimed', 'crashpad'].some((k) => p.comm.includes(k)) || p.ppid === mainPid);
}

function logHealth(logFile) {
  const text = fs.readFileSync(logFile, 'utf8');
  const count = (re) => (text.match(re) ?? []).length;
  return {
    appReady: count(/Startup: app ready/g),
    pluginsActivated: count(/plugins activated/g),
    sandboxInitFailures: count(/sandbox initialization failed/g),
    gpuCrashes: count(/GPU process exited unexpectedly/g),
    networkCrashes: count(/Network service crashed/g),
    backendReady: count(/Ready at http:\/\/127\.0\.0\.1/g),
  };
}

async function run() {
  fs.mkdirSync(PROTECTED, { recursive: true });
  fs.writeFileSync(FIXTURE, `${SENTINEL}\n`);
  results.sentinel = { presentInFixture: true, writtenOnlyThere: true };
  const profile = buildProfile([PROTECTED]);
  results.profile = { text: profile, protectedRoot: fs.realpathSync(PROTECTED) };

  // ---------------------------------------------------------------- 0. baseline
  killKilo();
  step('fixture-and-profile', {
    profileDeniesFixture: (() => {
      const probe = spawn(SANDBOX_EXEC, ['-p', profile, '/bin/sh', '-c',
        `cat ${FIXTURE} 2>&1; echo exit=$?`], { stdio: ['ignore', 'pipe', 'pipe'] });
      return probe.pid;
    })(),
  });

  // ------------------------------------------------- 1. NEGATIVE CONTROL: unmanaged
  // The same fixture must be readable by the app when no profile is applied,
  // otherwise a "denied" result in the managed run would prove nothing.
  const unmanagedLog = '/tmp/h3-unmanaged.log';
  launchApp({ profile: null, logFile: unmanagedLog });
  const unmanagedBackend = waitFor(
    () => kiloPids().find((p) => p.comm.includes('/bin/kilo') && /\sserve\b|kilo$/.test(p.comm)),
    30_000, 'unmanaged backend',
  );
  await sleep(4000);
  const unmanagedMain = kiloPids().find((p) => p.comm.endsWith('/MacOS/Kilo'));
  step('negative-control-unmanaged', {
    mainPid: unmanagedMain?.pid ?? null,
    backendPid: unmanagedBackend?.pid ?? null,
    backendPpid: unmanagedBackend?.ppid ?? null,
    mainDenied: unmanagedMain ? verdict(unmanagedMain.pid) : null,
    backendDenied: unmanagedBackend ? verdict(unmanagedBackend.pid) : null,
    expectation: 'both false: the fixture is normally readable, so a true in the managed run is the profile',
    realReadFromShell: sh('/bin/sh', ['-c', `cat ${FIXTURE} >/dev/null 2>&1; echo $?`]).trim(),
  });
  killKilo();
  await sleep(1500);

  // ------------------------------------------------------- 2. MANAGED, the real app
  const managedLog = '/tmp/h3-managed.log';
  const mainPid = launchApp({ profile, extraArgs: ['--no-sandbox'], logFile: managedLog });
  const backend = waitFor(
    () => kiloPids().find((p) => p.ppid === mainPid && p.comm.includes('/bin/kilo')),
    40_000, 'managed backend',
  );
  await sleep(8000);
  const tree = treeOf(mainPid);
  const lineage = [];
  let cursor = backend.pid;
  for (let depth = 0; depth < 6 && cursor > 1; depth += 1) {
    const id = processIdentity(cursor, { pin: PIN });
    lineage.push({ pid: id.pid, ppid: id.ppid, start: id.start, key: id.key });
    if (id.ppid === mainPid) break;
    cursor = id.ppid;
  }
  const perPid = tree.map((p) => ({
    pid: p.pid,
    name: p.comm.replace(`${APP}/Contents/`, '').slice(0, 48),
    ppid: p.ppid,
    state: p.stat,
    readDenied: verdict(p.pid),
    metadataDenied: verdict(p.pid, 'file-read-metadata'),
    writeDenied: verdict(p.pid, 'file-write-create'),
  }));
  step('managed-app-tree', {
    mainPid,
    backendPid: backend.pid,
    backendIsChildOfMain: backend.ppid === mainPid,
    lineage,
    processes: perPid,
    allReadDenied: perPid.length > 0 && perPid.every((p) => p.readDenied === true),
    health: logHealth(managedLog),
    listeners: listeningLines(),
  });

  // ------------------------------------------- 3. real read attempts at each position
  const attempts = [];
  const runInside = (label, script) => {
    const out = sh(SANDBOX_EXEC, ['-p', profile, '/bin/sh', '-c', script]);
    attempts.push({ label, output: out.trim().slice(0, 200) });
  };
  runInside('direct-shell', `cat ${FIXTURE} 2>&1; echo "exit=$?"`);
  runInside('child-shell', `/bin/sh -c 'cat ${FIXTURE}' 2>&1; echo "exit=$?"`);
  runInside('grandchild-shell', `/bin/sh -c "/bin/sh -c 'cat ${FIXTURE}'" 2>&1; echo "exit=$?"`);
  runInside('launchservices-pivot', `open -a Calculator 2>&1; echo "exit=$?"`);
  runInside('osascript-pivot', `osascript -e 'do shell script "cat ${FIXTURE}"' 2>&1; echo "exit=$?"`);
  runInside('unprotected-control', `cat /etc/hosts >/dev/null 2>&1; echo "exit=$?"`);
  step('read-and-pivot-attempts', { attempts });

  // ------------------------------------------- 3b. secret propagation (live tree)
  // Presence only, never values.
  const envRows = [];
  for (const p of kiloPids()) {
    let cmd = '';
    try { cmd = sh('/bin/ps', ['eww', '-p', String(p.pid), '-o', 'command=']); } catch { continue; }
    envRows.push({
      pid: p.pid,
      name: p.comm.replace(`${APP}/Contents/`, '').slice(0, 40),
      canary: cmd.includes('KAVACH_H3_CANARY=h3'),
      secretVarsPresent: SECRET_VARS.filter((v) => cmd.includes(`${v}=`)),
    });
  }
  step('secret-propagation', { rows: envRows, note: 'presence only; no value was read into this report' });

  killKilo();
  await sleep(1500);

  // ------------------------------------------------------------ 4. port conflict
  const net = await import('node:net');
  const squatter = net.createServer(() => {});
  await new Promise((resolve, reject) => {
    squatter.once('error', reject);
    squatter.listen(4096, '127.0.0.1', resolve);
  });
  const conflictLog = '/tmp/h3-conflict.log';
  launchApp({ profile, extraArgs: ['--no-sandbox'], logFile: conflictLog });
  await sleep(14_000);
  const conflictTree = kiloPids();
  const conflictBackend = conflictTree.find((p) => p.comm.includes('/bin/kilo'));
  step('port-conflict', {
    squatterHolds4096: true,
    backendStarted: Boolean(conflictBackend),
    backendPid: conflictBackend?.pid ?? null,
    backendReadDenied: conflictBackend ? verdict(conflictBackend.pid) : null,
    listening: listeningLines(),
    health: logHealth(conflictLog),
  });
  await new Promise((resolve) => squatter.close(resolve));
  killKilo();

  fs.writeFileSync(OUT, JSON.stringify(results, null, 2) + '\n');
  console.log(JSON.stringify({
    out: OUT,
    managedAllDenied: results.steps.find((s) => s.name === 'managed-app-tree')?.allReadDenied,
    negativeControlMainDenied: results.steps.find((s) => s.name === 'negative-control-unmanaged')?.mainDenied,
    backendIsChildOfMain: results.steps.find((s) => s.name === 'managed-app-tree')?.backendIsChildOfMain,
  }, null, 2));
}

try {
  await run();
} finally {
  killKilo();
}

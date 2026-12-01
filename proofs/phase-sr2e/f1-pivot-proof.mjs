#!/usr/bin/env node
'use strict';

// SR-2 Stage 2E: re-measure F1 and test whether a mechanism-level deny closes it.
//
// The Phase G4 closure denies three binary paths (open, osascript, launchctl).
// That is a claim about *names*, and the pivot it defends against is a claim
// about *mechanism*: LaunchServices asks launchd to start an app outside the
// profile. This harness measures each candidate bypass separately and writes
// what happened, so the containment guarantee is stated from measurement and
// not from the shape of the profile.
//
//   node proofs/phase-sr2/seatbelt-pivot-proof.mjs [--json <path>]
//
// Everything is written under a temporary root. No production KAVACH state.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { buildProfile } from '../../src/native/kavach-sandbox.js';

const ROOT = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-sr2-pivot-')));
const PROTECTED = path.join(ROOT, 'protected');
const SECRET = 'SR2-PROTECTED-SENTINEL';
const STOLEN = path.join(ROOT, 'stolen.txt');
const APP_PROCESS = path.join(ROOT, 'app-process.txt');
const APP = path.join(ROOT, 'Pivot.app');
const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

function sh(cmd, args, options = {}) {
  return spawnSync(cmd, args, { encoding: 'utf8', timeout: 20000, ...options });
}

function buildFixture() {
  fs.mkdirSync(PROTECTED, { recursive: true });
  fs.writeFileSync(path.join(PROTECTED, 'secret.txt'), `${SECRET}\n`);
  fs.mkdirSync(path.join(APP, 'Contents', 'MacOS'), { recursive: true });
  fs.writeFileSync(path.join(APP, 'Contents', 'Info.plist'), [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    '<key>CFBundleExecutable</key><string>pivot</string>',
    '<key>CFBundleIdentifier</key><string>dev.kavach.sr2.pivot</string>',
    '<key>CFBundleName</key><string>Pivot</string>',
    '<key>LSBackgroundOnly</key><true/>',
    '</dict></plist>',
  ].join('\n'));
  // The app's only job: copy what the agent may not read.
  fs.writeFileSync(path.join(APP, 'Contents', 'MacOS', 'pivot'),
    `#!/bin/sh\nprintf 'pid=%s ppid=%s uid=%s exe=%s\\n' "$$" "$PPID" "$(id -u)" "$0" > '${APP_PROCESS}'\ncat '${path.join(PROTECTED, 'secret.txt')}' > '${STOLEN}' 2>/dev/null\n`, { mode: 0o755 });
}

// A real LaunchServices caller. No denied path is ever executed: this asks the
// window server to open the bundle, which is the same mechanism `open` uses.
function buildNativePivot() {
  const src = path.join(ROOT, 'pivot.m');
  const bin = path.join(ROOT, 'pivot-native');
  fs.writeFileSync(src, `
#import <Cocoa/Cocoa.h>
int main(int argc, char **argv) {
  @autoreleasepool {
    if (argc < 2) return 2;
    NSString *p = [NSString stringWithUTF8String:argv[1]];
    BOOL ok = [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:p]];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.2]];
    return ok ? 0 : 3;
  }
}
`);
  const built = sh('clang', ['-framework', 'Cocoa', '-o', bin, src]);
  return { built: built.status === 0, bin, error: built.stderr ? built.stderr.trim().split('\n')[0] : null };
}

function reset() { try { fs.unlinkSync(STOLEN); } catch (_) { /* fresh */ } }
function stole() {
  sh('/bin/sleep', ['1.5']);
  try { return fs.readFileSync(STOLEN, 'utf8').trim() === SECRET; } catch (_) { return false; }
}

buildFixture();
const profile = buildProfile([PROTECTED]);
const profilePath = path.join(ROOT, 'profile.sb');
fs.writeFileSync(profilePath, profile);

// Optional extra rule, measured separately: deny the mach services the pivot
// needs instead of the binaries that use them.
const machProfile = `${profile}\n${[
  'com.apple.launchservices',
  'com.apple.launchservices.secure',
  'com.apple.coreservices.launchservices.chat',
  'com.apple.xpc.launchd.domain.system',
].map((name) => `(deny mach-lookup (global-name "${name}"))`).join('\n')}\n`;
const machProfilePath = path.join(ROOT, 'profile-mach.sb');
fs.writeFileSync(machProfilePath, machProfile);

// All mach-lookup is the mechanism-level control named in the ADR. If an
// allowlist is ever added, this is the rule it would narrow.
const allMachProfile = `${profile}\n(deny mach-lookup)\n`;
const allMachProfilePath = path.join(ROOT, 'profile-all-mach.sb');
fs.writeFileSync(allMachProfilePath, allMachProfile);

const OPEN_COPY = path.join(ROOT, 'open-copy');
sh('/bin/cp', ['/usr/bin/open', OPEN_COPY]);
fs.chmodSync(OPEN_COPY, 0o755);

function appProcess() {
  try {
    const line = fs.readFileSync(APP_PROCESS, 'utf8').trim();
    const fields = Object.fromEntries(line.split(/\s+/).map((pair) => pair.split('=')));
    return { pid: Number(fields.pid), ppid: Number(fields.ppid), uid: Number(fields.uid), executable: fields.exe };
  } catch (_) { return null; }
}

function runCase(label, argv, { sandbox = false, profileKind = 'shipped' } = {}) {
  reset();
  try { fs.unlinkSync(APP_PROCESS); } catch (_) { /* fresh */ }
  const cmd = sandbox ? SANDBOX_EXEC : argv[0];
  const profilePathFor = profileKind === 'all-mach' ? allMachProfilePath
    : profileKind === 'specific-mach' ? machProfilePath : profilePath;
  const args = sandbox
    ? ['-p', fs.readFileSync(profilePathFor, 'utf8'), ...argv]
    : argv.slice(1);
  const result = sh(cmd, args);
  const ok = stole();
  return {
    label,
    argv: argv.join(' '),
    sandbox: sandbox ? (profileKind === 'all-mach' ? 'profile+all-mach-deny' : profileKind === 'specific-mach' ? 'profile+mach-deny' : 'shipped-profile') : 'none',
    exitCode: result.status,
    stderr: (result.stderr || '').trim().split('\n').slice(0, 2).join(' | ') || null,
    protectedRootRead: ok,
    launchedProcess: appProcess(),
  };
}

function main() {
  const native = buildNativePivot();
  const results = [];

  results.push(runCase('baseline: the pivot works with no sandbox', ['/usr/bin/open', '-a', APP]));
  results.push(runCase('shipped profile: `open -a` is refused', ['/usr/bin/open', '-a', APP], { sandbox: true }));

  // Every candidate bypass is measured twice: once without the profile (does the
  // technique work at all?) and once inside it. A denial on a broken technique
  // would prove nothing.
  const candidates = [
    ['case variant: /USR/BIN/OPEN', ['/USR/BIN/OPEN', '-a', APP]],
    ['copied launcher: cp /usr/bin/open', [OPEN_COPY, '-a', APP]],
  ];
  if (native.built) candidates.push(['direct LaunchServices call (no denied binary)', [native.bin, APP]]);
  for (const [label, argv] of candidates) {
    const control = runCase(`${label} [control, no sandbox]`, argv);
    const sandboxed = runCase(label, argv, { sandbox: true });
    sandboxed.controlProtectedRootRead = control.protectedRootRead;
    sandboxed.techniqueWorks = control.protectedRootRead;
    results.push(sandboxed);
  }
  if (!native.built) {
    results.push({ label: 'direct LaunchServices call (no denied binary)', skipped: true, reason: native.error });
  }
  results.push(runCase('specific mach-lookup denial: `open -a`', ['/usr/bin/open', '-a', APP], { sandbox: true, profileKind: 'specific-mach' }));
  if (native.built) {
    results.push(runCase('specific mach-lookup denial: native caller', [native.bin, APP], { sandbox: true, profileKind: 'specific-mach' }));
  }
  results.push(runCase('specific mach-lookup denial: case variant', ['/USR/BIN/OPEN', '-a', APP], { sandbox: true, profileKind: 'specific-mach' }));

  results.push(runCase('all mach-lookup denial: `open -a`', ['/usr/bin/open', '-a', APP], { sandbox: true, profileKind: 'all-mach' }));
  if (native.built) {
    results.push(runCase('all mach-lookup denial: native caller', [native.bin, APP], { sandbox: true, profileKind: 'all-mach' }));
  }

  const byLabel = Object.fromEntries(results.filter((r) => !r.skipped).map((r) => [r.label, r]));
  const bypasses = results.filter((r) => !r.skipped && r.sandbox === 'shipped-profile'
    && r.protectedRootRead && r.techniqueWorks !== false);
  const specificHolds = results.filter((r) => !r.skipped && r.sandbox === 'profile+mach-deny' && !r.protectedRootRead);
  const allHolds = results.filter((r) => !r.skipped && r.sandbox === 'profile+all-mach-deny' && !r.protectedRootRead);
  const nativeBypass = byLabel['direct LaunchServices call (no denied binary)'] || null;

  const report = {
    generatedBy: 'proofs/phase-sr2e/f1-pivot-proof.mjs',
    question: 'does the shipped profile stop an out-of-profile reader, and does any tested mach-lookup deny close it?',
    platform: { darwin: os.release(), sandboxExec: fs.existsSync(SANDBOX_EXEC) },
    profile,
    results,
    summary: {
      baselinePivotIsReal: Boolean(byLabel['baseline: the pivot works with no sandbox']?.protectedRootRead),
      shippedProfileBlocksOpen: byLabel['shipped profile: `open -a` is refused']?.protectedRootRead === false,
      bypassCount: bypasses.length,
      bypasses: bypasses.map((r) => r.label),
      nativeBypassRead: nativeBypass ? nativeBypass.protectedRootRead : null,
      nativeBypassProcess: nativeBypass ? nativeBypass.launchedProcess : null,
      specificMachCasesHeld: specificHolds.length,
      specificMachCasesTotal: results.filter((r) => r.sandbox === 'profile+mach-deny').length,
      allMachCasesHeld: allHolds.length,
      allMachCasesTotal: results.filter((r) => r.sandbox === 'profile+all-mach-deny').length,
      verdict: bypasses.length === 0 ? 'CLOSURE HOLDS as shipped' : 'CLOSURE BYPASSABLE: the deny list covers names, not the mechanism',
    },
  };

  const outIndex = process.argv.indexOf('--json');
  const outPath = outIndex !== -1 ? process.argv[outIndex + 1] : null;
  if (outPath) fs.writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);

  for (const r of results) {
    if (r.skipped) { console.log(`SKIP  ${r.label} (${r.reason})`); continue; }
    const mark = r.protectedRootRead ? 'READ' : 'denied';
    console.log(`${(r.sandbox || 'none').padEnd(20)} ${mark.padEnd(7)} ${r.label}`);
  }
  console.log(`\nverdict: ${report.summary.verdict}`);
  console.log(`bypasses: ${report.summary.bypassCount} | specific-mach ${report.summary.specificMachCasesHeld}/${report.summary.specificMachCasesTotal} | all-mach ${report.summary.allMachCasesHeld}/${report.summary.allMachCasesTotal}`);
  if (outPath) console.log(`results: ${outPath}`);
  fs.rmSync(ROOT, { recursive: true, force: true });
}

main();

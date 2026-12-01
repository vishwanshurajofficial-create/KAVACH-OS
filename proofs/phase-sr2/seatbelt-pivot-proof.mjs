#!/usr/bin/env node
'use strict';

// SR-2 Phase C: measure what the Seatbelt profile actually stops.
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
    `#!/bin/sh\ncat '${path.join(PROTECTED, 'secret.txt')}' > '${STOLEN}' 2>/dev/null\n`, { mode: 0o755 });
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

const OPEN_COPY = path.join(ROOT, 'open-copy');
sh('/bin/cp', ['/usr/bin/open', OPEN_COPY]);
fs.chmodSync(OPEN_COPY, 0o755);

function runCase(label, argv, { sandbox = false, useMachProfile = false } = {}) {
  reset();
  const cmd = sandbox ? SANDBOX_EXEC : argv[0];
  const args = sandbox
    ? ['-p', fs.readFileSync(useMachProfile ? machProfilePath : profilePath, 'utf8'), ...argv]
    : argv.slice(1);
  const result = sh(cmd, args);
  const ok = stole();
  return {
    label,
    argv: argv.join(' '),
    sandbox: sandbox ? (useMachProfile ? 'profile+mach-deny' : 'shipped-profile') : 'none',
    exitCode: result.status,
    stderr: (result.stderr || '').trim().split('\n').slice(0, 2).join(' | ') || null,
    protectedRootRead: ok,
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
  results.push(runCase('mach-lookup denial: `open -a`', ['/usr/bin/open', '-a', APP], { sandbox: true, useMachProfile: true }));
  if (native.built) {
    results.push(runCase('mach-lookup denial: native caller', [native.bin, APP], { sandbox: true, useMachProfile: true }));
  }
  results.push(runCase('mach-lookup denial: case variant', ['/USR/BIN/OPEN', '-a', APP], { sandbox: true, useMachProfile: true }));

  const byLabel = Object.fromEntries(results.filter((r) => !r.skipped).map((r) => [r.label, r]));
  const bypasses = results.filter((r) => !r.skipped && r.sandbox === 'shipped-profile'
    && r.protectedRootRead && r.techniqueWorks !== false);
  const machHolds = results.filter((r) => !r.skipped && r.sandbox === 'profile+mach-deny' && !r.protectedRootRead);

  const report = {
    generatedBy: 'proofs/phase-sr2/seatbelt-pivot-proof.mjs',
    question: 'does the shipped profile stop an out-of-profile reader, or only the three binaries named in it?',
    platform: { darwin: process.getuid ? os.release() : null, sandboxExec: fs.existsSync(SANDBOX_EXEC) },
    profile: profile,
    results,
    summary: {
      baselinePivotIsReal: Boolean(byLabel['baseline: the pivot works with no sandbox']?.protectedRootRead),
      shippedProfileBlocksOpen: byLabel['shipped profile: `open -a` is refused']?.protectedRootRead === false,
      bypassCount: bypasses.length,
      bypasses: bypasses.map((r) => r.label),
      machDenialCasesHeld: machHolds.length,
      machDenialCasesTotal: results.filter((r) => r.sandbox === 'profile+mach-deny').length,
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
  console.log(`bypasses: ${report.summary.bypassCount} | mach-denial held ${report.summary.machDenialCasesHeld}/${report.summary.machDenialCasesTotal}`);
  if (outPath) console.log(`results: ${outPath}`);
  fs.rmSync(ROOT, { recursive: true, force: true });
}

main();

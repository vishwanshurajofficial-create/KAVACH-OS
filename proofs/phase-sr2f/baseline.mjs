#!/usr/bin/env node
'use strict';

// SR-2 Stage 2F: record the platform facts the architecture decision depends on.
// Read-only. No installation, no privileged operation, no vendor modification.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const run = (file, args = []) => {
  const r = spawnSync(file, args, { encoding: 'utf8', timeout: 15000 });
  return {
    file,
    args,
    status: r.status,
    stdout: String(r.stdout || '').trim(),
    stderr: String(r.stderr || '').trim(),
  };
};

const version = run('/usr/bin/sw_vers');
const sw = Object.fromEntries(version.stdout.split('\n').map((line) => {
  const [k, ...rest] = line.split(':');
  return [k.trim(), rest.join(':').trim()];
}));

const identities = /(\d+) valid identities found/.exec(run('/usr/bin/security', ['find-identity', '-v', '-p', 'codesigning']).stdout);
const node = run(process.execPath, ['-v']);
const uid = process.getuid();
const groups = run('/usr/bin/id', ['-Gn']).stdout.split(/\s+/).filter(Boolean);

// No password is supplied; this only records that non-interactive admin is not
// available, which is the gate for every separate-principal experiment.
const sudo = spawnSync('/usr/bin/sudo', ['-n', 'true'], { encoding: 'utf8', timeout: 5000 });

function entitlementKeys(target) {
  const r = spawnSync('/usr/bin/codesign', ['-d', '--entitlements', ':-', target], { encoding: 'utf8', timeout: 15000 });
  const text = String(r.stdout || '') + String(r.stderr || '');
  const keys = [...new Set((text.match(/com\.apple\.security\.[A-Za-z0-9._-]+/g) || []))].sort();
  return { status: r.status, keys, appSandbox: keys.includes('com.apple.security.app-sandbox') };
}

const claudeBin = spawnSync('/usr/bin/which', ['claude'], { encoding: 'utf8' }).stdout.trim();
const claudePath = claudeBin && fs.existsSync(claudeBin) ? fs.realpathSync(claudeBin) : null;
const kiloPath = '/Applications/Kilo.app';

const hypervisor = run('/usr/sbin/sysctl', ['-n', 'kern.hv_support']);
const vmm = run('/usr/sbin/sysctl', ['-n', 'kern.hv_vmm_present']);
const tools = {};
for (const tool of ['qemu-system-aarch64', 'VBoxManage', 'vmrun', 'prlctl', 'docker', 'podman']) {
  tools[tool] = Boolean(spawnSync('/usr/bin/which', [tool], { encoding: 'utf8' }).stdout.trim());
}
const virtualizationFramework = fs.existsSync('/System/Library/Frameworks/Virtualization.framework');
let guestImages = [];
try {
  guestImages = fs.readdirSync(path.join(os.homedir(), 'Downloads'))
    .filter((name) => /\.(ipsw|iso|qcow2|utm)$/i.test(name));
} catch (err) {
  guestImages = [`unreadable: ${err.code || err.message}`];
}

const report = {
  generatedBy: 'proofs/phase-sr2f/baseline.mjs',
  capturedAt: new Date().toISOString(),
  platform: {
    productName: sw.ProductName,
    productVersion: sw.ProductVersion,
    buildVersion: sw.BuildVersion,
    kernel: run('/usr/bin/uname', ['-a']).stdout,
    arch: process.arch,
    node: node.stdout,
    uid,
    user: run('/usr/bin/id', ['-un']).stdout,
    groups,
    nonInteractiveRoot: sudo.status === 0,
    sudoError: sudo.status === 0 ? null : String(sudo.stderr || '').trim(),
    codeSigningIdentities: identities ? Number(identities[1]) : null,
  },
  runtimes: {
    claude: {
      path: claudePath,
      present: Boolean(claudePath),
      entitlements: claudePath ? entitlementKeys(claudePath) : null,
      version: claudePath ? run(claudePath, ['--version']).stdout : null,
    },
    kilo: {
      path: kiloPath,
      present: fs.existsSync(kiloPath),
      entitlements: fs.existsSync(kiloPath) ? entitlementKeys(kiloPath) : null,
      version: fs.existsSync(path.join(kiloPath, 'Contents/Info.plist'))
        ? run('/usr/bin/defaults', ['read', path.join(kiloPath, 'Contents/Info'), 'CFBundleShortVersionString']).stdout
        : null,
    },
  },
  containment: {
    sandboxExec: fs.existsSync('/usr/bin/sandbox-exec'),
    seatbeltDeprecated: true,
    hypervisorSupport: hypervisor.stdout,
    runningUnderVmm: vmm.stdout,
    virtualizationFramework,
    vmTools: tools,
    guestImages,
  },
};

const out = process.argv.indexOf('--json');
if (out !== -1 && process.argv[out + 1]) fs.writeFileSync(process.argv[out + 1], JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));

// Tests for which CLI the bridge reports it is using.
//
// The CLI exposes no `version` command. The version shown in the interface must
// therefore come from the package manifest that owns the selected executable,
// and the source must say whether that executable is this checkout or an
// explicit override. A version must never be borrowed from the checkout when a
// different binary is selected.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { REPO_ROOT, cliSource, config, readCliPackage, readPackageVersion } from '../bridge/config.mjs';

function tempCli({ manifest } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-cli-source-'));
  const cliPath = path.join(dir, 'fake-cli.mjs');
  fs.writeFileSync(cliPath, '// fixture CLI\n');
  if (manifest) fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest));
  return { dir, cliPath };
}

test('the default selection is this checkout CLI and its own package version', () => {
  const checkoutCli = path.join(REPO_ROOT, 'src', 'cli.js');
  assert.equal(config.cliPath, checkoutCli);
  assert.equal(cliSource(config.cliPath), 'checkout');
  assert.deepEqual(readCliPackage(config.cliPath), {
    version: readPackageVersion(),
    manifestPath: path.join(REPO_ROOT, 'package.json'),
  });
});

test('an override reports the manifest that owns it, not the checkout version', () => {
  const { dir, cliPath } = tempCli({
    manifest: { name: 'kavach-cli-fixture', version: '9.8.7', bin: { kavach: './fake-cli.mjs' } },
  });
  assert.equal(cliSource(cliPath), 'override');
  assert.deepEqual(readCliPackage(cliPath), {
    version: '9.8.7',
    manifestPath: path.join(dir, 'package.json'),
  });
  assert.notEqual(readCliPackage(cliPath).version, readPackageVersion());
});

test('a bin entry in a string field also identifies the owning manifest', () => {
  const { dir, cliPath } = tempCli({
    manifest: { name: 'kavach-cli-fixture', version: '2.3.4', bin: 'fake-cli.mjs' },
  });
  assert.deepEqual(readCliPackage(cliPath), {
    version: '2.3.4',
    manifestPath: path.join(dir, 'package.json'),
  });
});

test('an override with no owning manifest reports an unknown version', () => {
  const { cliPath } = tempCli();
  assert.equal(cliSource(cliPath), 'override');
  assert.deepEqual(readCliPackage(cliPath), { version: null, manifestPath: null });
});

test('a manifest whose bin points elsewhere is not borrowed', () => {
  const { cliPath } = tempCli({
    manifest: { name: 'kavach-cli-fixture', version: '9.8.7', bin: { kavach: './other-cli.mjs' } },
  });
  assert.deepEqual(readCliPackage(cliPath), { version: null, manifestPath: null });
});

test('a manifest without a version reports version unknown rather than a guess', () => {
  const { dir, cliPath } = tempCli({
    manifest: { name: 'kavach-cli-fixture', bin: { kavach: './fake-cli.mjs' } },
  });
  assert.deepEqual(readCliPackage(cliPath), { version: null, manifestPath: path.join(dir, 'package.json') });
});

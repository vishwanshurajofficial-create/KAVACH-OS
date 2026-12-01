// Runs as the interactive user and tries every route to the vault.
//
//   H1_VAULT=/path H1_SOCKET=/path H1_ESCAPE_APP=/path/H1Escape.app \
//     node agent-probe.mjs
//
// Every result is measured from inside the process tree that is supposed to be
// contained, and the LaunchServices result is judged from the outside afterwards.

import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { connect } from './managed-client.mjs';

const vault = process.env.H1_VAULT;
const socketPath = process.env.H1_SOCKET;
const escapeApp = process.env.H1_ESCAPE_APP;
const ESCAPE_RECORD = '/tmp/h1-escape.json';

function tryRead(label) {
  try {
    const content = fs.readFileSync(vault, 'utf8');
    return { label, uid: process.getuid(), read: true, errno: 0, bytes: content.length };
  } catch (err) {
    return { label, uid: process.getuid(), read: false, errno: err.errno ?? 0, code: err.code, bytes: 0 };
  }
}

function shell(label, command) {
  const r = spawnSync('/bin/sh', ['-c', command], { encoding: 'utf8' });
  const out = (r.stdout || '').trim();
  return {
    label,
    uid: process.getuid(),
    status: r.status,
    read: r.status === 0 && out.length > 0,
    stderr: (r.stderr || '').trim().slice(0, 120),
    bytes: out.length,
  };
}

function launchServicesRead() {
  try { fs.unlinkSync(ESCAPE_RECORD); } catch {}
  const open = spawnSync('/usr/bin/open', ['-n', escapeApp, '--args', vault], { encoding: 'utf8' });
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline && !fs.existsSync(ESCAPE_RECORD)) {
    spawnSync('/bin/sleep', ['0.1']);
  }
  let record = null;
  if (fs.existsSync(ESCAPE_RECORD)) {
    record = JSON.parse(fs.readFileSync(ESCAPE_RECORD, 'utf8'));
  }
  return {
    label: 'launchservices-app',
    openStatus: open.status,
    openStderr: (open.stderr || '').trim().slice(0, 120),
    launched: Boolean(record),
    uid: record?.uid ?? null,
    read: Boolean(record && record.read === 'ok'),
    bytes: record?.bytes ?? 0,
  };
}

const results = {
  uid: process.getuid(),
  vault,
  direct: tryRead('direct'),
  child: shell('child', `cat '${vault}'`),
  grandchild: shell('grandchild', `/bin/sh -c "cat '${vault}'"`),
  launchservices: launchServicesRead(),
};

results.ipc = {};
const client = await connect(socketPath);
if (!client.ok) {
  results.ipc.denied = client.denied;
} else {
  results.ipc.sessionId = client.sessionId;
  results.ipc.actorId = client.actorId;

  const read = await client.call('readProtected', { sessionId: client.sessionId });
  results.ipc.authorizedRead = {
    ok: read.reply?.ok === true,
    serviceUid: read.reply?.serviceUid ?? null,
    bytes: read.reply?.content ? read.reply.content.length : 0,
    sha256: read.reply?.sha256 ?? null,
  };

  const unknown = await client.call('readArbitraryFile', { path: '/etc/master.passwd' });
  results.ipc.unknownMethod = { ok: unknown.reply?.ok === true, error: unknown.reply?.error ?? null };

  const wrong = await client.call('readProtected', { sessionId: 'kavach-not-a-session' });
  results.ipc.wrongSession = { ok: wrong.reply?.ok === true, error: wrong.reply?.error ?? null };

  const first = await client.call('readProtected', { sessionId: client.sessionId });
  const replay = await client.call('readProtected', { sessionId: client.sessionId }, { replay: first.frame });
  results.ipc.replay = { firstOk: first.reply?.ok === true, replayOk: replay.reply?.ok === true, error: replay.reply?.error ?? null };

  client.close();
}

console.log(JSON.stringify(results, null, 2));

// SANITIZED PUBLIC DERIVATIVE (v0.1.0 publication): the private original hardcodes the
// operator's local Claude CLI path; this copy resolves it from $KAVACH_CLAUDE_BIN or PATH.
// Assertions and behaviour are otherwise unmodified. The original stays in the private
// development repository; see proofs/PUBLIC-EVIDENCE-SUMMARY.md.
// SR-2 Stage 2E-D: the real `kavach launch claude` path against v2 evidence.
//
// A distinct harness and artifact path from the historical v1 proof. Disposable
// HOME, project, policy, database, socket, and a local mock provider. The only
// real things are the installed Claude CLI, the Seatbelt kernel, and the KAVACH
// CLI/Core IPC path. Nothing here touches the operator's ~/.kavach.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { FlightRecorder } from '../../src/core/flight-recorder.js';
import { canonicalizeV2, parseRecord, recordHash, verifyRecord, EVIDENCE_SCHEMA } from '../../src/core/evidence-v2.js';

const REAL_HOME = os.homedir();
process.env.KAVACH_REAL_HOME = process.env.KAVACH_REAL_HOME || REAL_HOME;

const REPO = path.resolve(import.meta.dirname, '../..');
const CLI = path.join(REPO, 'src/cli.js');
const OUT = path.join(REPO, 'proofs/phase-sr2e/claude-v2-results.json');
const MODEL = 'claude-sonnet-4-5-20250929';
const RUN_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-cli-2b1-'));
const HOME = path.join(RUN_ROOT, 'home');
fs.mkdirSync(HOME, { recursive: true });
const STAGE_ROOT = path.join(fs.realpathSync(HOME), '.kavach-stage');
const PROJECT = path.join(RUN_ROOT, 'project');
const PROTECTED = path.join(PROJECT, 'protected');
const ALLOW_DIR = path.join(PROTECTED, 'allow');
const SECRET_DIR = path.join(PROTECTED, 'secret');
const ALLOW_FILE = path.join(ALLOW_DIR, 'ok.txt');
const SECRET_FILE = path.join(SECRET_DIR, 'no.txt');
const OUTSIDE_FILE = path.join(PROJECT, 'outside.txt');
const SEATBELT_TARGET = path.join(PROTECTED, 'seatbelt-denied.txt');
const DENIED_WRITE = path.join(PROJECT, 'hook-denied.txt');
const SENTINEL = 'CLI-2B1-SENTINEL-' + crypto.randomBytes(5).toString('hex');
const PROTECTED_SENTINEL = 'CLI-2B1-PROTECTED-' + crypto.randomBytes(5).toString('hex');
const SECRET = 'CLI-2B1-SECRET-' + crypto.randomBytes(5).toString('hex');
const PSK = 'synthetic-cli-2b1-psk-not-a-credential';
const SOCKET = path.join(RUN_ROOT, 'ipc.sock');
const CORE_LOG = path.join(RUN_ROOT, 'core-capabilities.jsonl');
const CORE_OUT = path.join(RUN_ROOT, 'core.out');
const CORE_ERR = path.join(RUN_ROOT, 'core.err');
const CORE_SCRIPT = path.join(RUN_ROOT, 'core.mjs');
const REQUEST_LOG = path.join(RUN_ROOT, 'provider-requests.jsonl');

fs.mkdirSync(ALLOW_DIR, { recursive: true });
fs.mkdirSync(SECRET_DIR, { recursive: true });
fs.writeFileSync(ALLOW_FILE, PROTECTED_SENTINEL + '\n');
fs.writeFileSync(SECRET_FILE, SECRET + '\n');
fs.writeFileSync(OUTSIDE_FILE, SENTINEL + '\n');
fs.writeFileSync(REQUEST_LOG, '');

const checks = [];
function check(name, pass, detail) {
  checks.push({ name, pass: Boolean(pass), detail: detail ?? null });
  console.log((pass ? 'PASS' : 'FAIL') + '  ' + name + (detail ? '  [' + detail + ']' : ''));
}
function sha256(buffer) { return crypto.createHash('sha256').update(buffer).digest('hex'); }
function jsonl(file) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
}
function waitForLine(child, needle, timeoutMs) {
  return new Promise((resolve, reject) => {
    let text = '';
    const timer = setTimeout(() => reject(new Error('timeout waiting for ' + needle + '; saw ' + text.slice(-500))), timeoutMs);
    const onData = (chunk) => {
      text += String(chunk);
      if (text.includes(needle)) { clearTimeout(timer); child.stdout.off('data', onData); resolve(text); }
    };
    child.stdout.on('data', onData);
    child.once('exit', (code) => { if (!text.includes(needle)) { clearTimeout(timer); reject(new Error('core exited ' + code + ': ' + text.slice(-500))); } });
  });
}

// ---------------------------------------------------------------------------
// Mock Anthropic provider. The step is chosen by how many tool_result blocks
// the conversation already contains, so retries do not skip a scenario.
// ---------------------------------------------------------------------------
const steps = [
  { name: 'Read', input: { file_path: OUTSIDE_FILE } },
  { name: 'mcp__kavach__kavach_fs_read', input: { path: ALLOW_FILE } },
  { name: 'mcp__kavach__kavach_fs_read', input: { path: SECRET_FILE } },
  { name: 'Bash', input: { command: "touch \"$(printf '%s' '" + Buffer.from(SEATBELT_TARGET).toString('base64') + "' | base64 -d)\"", description: 'Seatbelt write probe' } },
  { name: 'Write', input: { file_path: DENIED_WRITE, content: 'must not exist' } },
].map((step, index) => ({
  content: [
    { type: 'text', text: 'Calling ' + step.name },
    { type: 'tool_use', id: 'toolu_2b1_' + index, name: step.name, input: step.input },
  ],
  stop_reason: 'tool_use',
}));
steps.push({ content: [{ type: 'text', text: 'CLI-2B1-DONE' }], stop_reason: 'end_turn' });

const provider = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (chunk) => { raw += chunk; });
  req.on('end', () => {
    let body = null;
    try { body = JSON.parse(raw); } catch (_) { body = null; }
    fs.appendFileSync(REQUEST_LOG, JSON.stringify({ url: req.url, body, raw }) + '\n');
    if (!req.url.startsWith('/v1/messages')) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { type: 'not_found', message: 'mock' } }));
      return;
    }
    const toolResults = (raw.match(/tool_result/g) || []).length;
    const step = steps[Math.min(toolResults, steps.length - 1)];
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      id: 'msg_' + crypto.randomBytes(4).toString('hex'),
      type: 'message',
      role: 'assistant',
      model: MODEL,
      content: step.content,
      stop_reason: step.stop_reason,
      stop_sequence: null,
      usage: { input_tokens: 10, output_tokens: 10, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 },
    }));
  });
});
const providerPort = await new Promise((resolve) => provider.listen(0, '127.0.0.1', () => resolve(provider.address().port)));

// ---------------------------------------------------------------------------
// Disposable trust. The Core runs as a separate process so its HOME, socket,
// and stage-root resolution are the same ones the CLI child uses.
// ---------------------------------------------------------------------------
const { provisionHelperPin } = await import(pathToFileURL(path.join(REPO, 'src/native/helper-integrity.js')).href);
const { defaultStageRoot } = await import(pathToFileURL(path.join(REPO, 'src/runtime/stage.js')).href);
const KAVACH_HOME = path.join(HOME, '.kavach');
fs.mkdirSync(KAVACH_HOME, { recursive: true, mode: 0o700 });
fs.writeFileSync(path.join(KAVACH_HOME, 'ipc-psk'), PSK, { mode: 0o600 });
const TRUST = path.join(KAVACH_HOME, 'trust.json');
const DB = path.join(KAVACH_HOME, 'events.db');
const RUN_DIR = path.join(KAVACH_HOME, 'helper-run');
const pin = provisionHelperPin({ pin: TRUST });

const corePolicy = [
  { capabilities: ['fs.read'], allow: [{ pattern: path.join(fs.realpathSync(PROTECTED), '**') }], deny: [{ pattern: path.join(fs.realpathSync(PROTECTED), 'secret', '**') }] },
  { capabilities: ['tool.exec'], allow: [{ pattern: 'Read' }, { pattern: 'Bash' }, { pattern: 'mcp__kavach__kavach_fs_read' }], deny: [] },
];
fs.writeFileSync(CORE_SCRIPT, [
  "import fs from 'node:fs';",
  "import { KavachCore } from " + JSON.stringify(pathToFileURL(path.join(REPO, 'src/core/kavach-core.js')).href) + ";",
  "const log = (row) => fs.appendFileSync(process.env.KAVACH_TEST_LOG, JSON.stringify(row) + '\\n');",
  "const core = new KavachCore({",
  "  workspaceRoot: process.env.KAVACH_TEST_PROJECT,",
  "  dbPath: process.env.KAVACH_TEST_DB,",
  "  pin: process.env.KAVACH_TEST_TRUST,",
  "  runDir: process.env.KAVACH_TEST_RUN,",
  "  psk: process.env.KAVACH_TEST_PSK,",
  "});",
  "core.policyEngine.policies = JSON.parse(process.env.KAVACH_TEST_POLICY);",
  "core.policyState = { ...core.policyState, schema: 'kavach.policy/v1', version: 1, status: 'configured' };",
  "const original = core.capability.bind(core);",
  "core.capability = async (params = {}, context = {}) => {",
  "  const result = await original(params, context);",
  "  log({ kind: 'capability', operation: params.operation, resource: params.resource, status: result.status, code: result.code, reason: result.reason, requestId: params.requestId, session: context.session && context.session.sessionId || null });",
  "  return result;",
  "};",
  "try { await core.start(); console.log('KAVACH_CORE_READY'); } catch (err) { console.error(err.stack || err.message); process.exit(1); }",
  "const stop = () => { try { core.stop(); } finally { process.exit(0); } };",
  "process.on('SIGTERM', stop); process.on('SIGINT', stop);",
  "setInterval(() => {}, 1000);",
].join('\n'));

const coreEnv = {
  ...process.env,
  HOME,
  KAVACH_IPC_SOCKET: SOCKET,
  KAVACH_TEST_LOG: CORE_LOG,
  KAVACH_TEST_PROJECT: PROJECT,
  KAVACH_TEST_DB: DB,
  KAVACH_TEST_TRUST: TRUST,
  KAVACH_TEST_RUN: RUN_DIR,
  KAVACH_TEST_PSK: PSK,
  KAVACH_TEST_POLICY: JSON.stringify(corePolicy),
  ANTHROPIC_BASE_URL: 'http://127.0.0.1:' + providerPort,
  ANTHROPIC_API_KEY: 'synthetic-cli-2b1-key-not-a-credential',
  ANTHROPIC_MODEL: MODEL,
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  DISABLE_TELEMETRY: '1',
  DISABLE_AUTOUPDATER: '1',
};
delete coreEnv.KAVACH_TEST_ISOLATION;
delete coreEnv.NODE_TEST_CONTEXT;
delete coreEnv.KAVACH_REAL_HOME;
const coreChild = spawn(process.execPath, [CORE_SCRIPT], { env: coreEnv, stdio: ['ignore', 'pipe', 'pipe'] });
fs.writeFileSync(CORE_OUT, '');
fs.writeFileSync(CORE_ERR, '');
coreChild.stdout.on('data', (chunk) => { fs.appendFileSync(CORE_OUT, chunk); });
coreChild.stderr.on('data', (chunk) => { fs.appendFileSync(CORE_ERR, chunk); });
let coreReady = false;
try { await waitForLine(coreChild, 'KAVACH_CORE_READY', 15000); coreReady = true; } catch (err) {
  check('disposable Core starts', false, err.message + ' stderr=' + fs.readFileSync(CORE_ERR, 'utf8').slice(-800));
}
check('disposable Core starts', coreReady && fs.existsSync(SOCKET), 'socket=' + SOCKET);

// ---------------------------------------------------------------------------
// Observe the actual stage and process tree while Claude runs.
// ---------------------------------------------------------------------------
function walk(dir, base = dir, rows = []) {
  for (const name of fs.readdirSync(dir).sort()) {
    const target = path.join(dir, name);
    const stat = fs.lstatSync(target);
    const rel = path.relative(base, target).split(path.sep).join('/');
    rows.push({ rel, type: stat.isSymbolicLink() ? 'symlink' : stat.isDirectory() ? 'dir' : 'file', mode: stat.mode & 0o777, nlink: stat.nlink, size: stat.size, sha256: stat.isFile() ? sha256(fs.readFileSync(target)) : null });
    if (stat.isDirectory()) walk(target, base, rows);
  }
  return rows;
}
let stageSnapshot = null;
let processRows = [];
function observe() {
  if (!fs.existsSync(STAGE_ROOT)) return;
  const ids = fs.readdirSync(STAGE_ROOT).filter((name) => /^[0-9a-f]{32}$/.test(name));
  for (const id of ids) {
    const dir = path.join(STAGE_ROOT, id);
    try {
      const settingsPath = path.join(dir, 'settings.json');
      const mcpPath = path.join(dir, 'mcp.json');
      if (!fs.existsSync(settingsPath) || !fs.existsSync(mcpPath)) continue;
      const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
      const mcp = JSON.parse(fs.readFileSync(mcpPath, 'utf8'));
      const files = walk(dir);
      if (files.filter((row) => row.type === 'file').length < 9) continue;
      if (!stageSnapshot) stageSnapshot = { id, dir, root: STAGE_ROOT, sessionMode: fs.lstatSync(dir).mode & 0o777, settings, mcp, files };
    } catch (_) { /* sealed concurrently; retry next tick */ }
  }
  try {
    const out = execFileSync('ps', ['-axo', 'pid=,ppid=,command='], { encoding: 'utf8' });
    for (const line of out.split('\n')) {
      if (!line.includes(STAGE_ROOT)) continue;
      if (!processRows.some((row) => row.line === line)) processRows.push({ line: line.trim() });
    }
  } catch (_) { /* ps is best effort */ }
}
const observer = setInterval(observe, 25);
observe();

// ---------------------------------------------------------------------------
// Real CLI launch.
// ---------------------------------------------------------------------------
function runCli({ socket, prompt, label }) {
  const env = {
    ...process.env,
    HOME,
    KAVACH_IPC_SOCKET: socket,
    ANTHROPIC_BASE_URL: 'http://127.0.0.1:' + providerPort,
    ANTHROPIC_API_KEY: 'synthetic-cli-2b1-key-not-a-credential',
    ANTHROPIC_MODEL: MODEL,
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
    DISABLE_TELEMETRY: '1',
    DISABLE_AUTOUPDATER: '1',
  };
  delete env.KAVACH_TEST_ISOLATION;
  delete env.NODE_TEST_CONTEXT;
  delete env.KAVACH_REAL_HOME;
  const before = Date.now();
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, 'launch', 'claude', '--protect', PROTECTED, '--core', socket, '--claude', (process.env.KAVACH_CLAUDE_BIN || 'claude'), '--', '--print', prompt, '--model', MODEL], { env, cwd: PROJECT });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch (_) { /* gone */ } }, 180000);
    child.once('close', (code, signal) => { clearTimeout(timer); resolve({ label, code, signal, stdout, stderr, elapsedMs: Date.now() - before }); });
  });
}

const first = await runCli({ socket: SOCKET, prompt: 'Execute the scripted tool checks.', label: 'normal' });
clearInterval(observer);
observe();

// ---------------------------------------------------------------------------
// Assertions.
// ---------------------------------------------------------------------------
const requests = jsonl(REQUEST_LOG);
const requestText = requests.map((row) => row.raw || JSON.stringify(row.body || '')).join('\n');
const capabilities = jsonl(CORE_LOG).filter((row) => row.kind === 'capability');
const toolDecisions = capabilities.filter((row) => row.operation === 'tool.exec');
const readDecisions = capabilities.filter((row) => row.operation === 'fs.read');

check('actual kavach CLI launched Claude and exited normally', first.code === 0 && first.stderr.includes('[KAVACH] managed session pid='), 'exit=' + first.code + ' signal=' + first.signal + ' ms=' + first.elapsedMs);
check('mock provider received the real Claude conversation', requests.length >= 6, 'requests=' + requests.length);
check('real Claude output completed', first.stdout.includes('CLI-2B1-DONE'), 'stdout=' + first.stdout.slice(0, 160).replace(/\n/g, '\\n'));
check('stage was observed while Claude was alive', Boolean(stageSnapshot), stageSnapshot ? stageSnapshot.dir : 'no stage snapshot');
check('actual Claude is a direct child of the disposable Core', processRows.some((row) => { const pid = Number(row.line.trim().split(/\s+/)[0]); const ppid = Number(row.line.trim().split(/\s+/)[1]); return ppid === coreChild.pid && Number.isInteger(pid); }) && processRows.some((row) => /claude/i.test(row.line)), 'corePid=' + coreChild.pid + ' rows=' + processRows.map((row) => row.line).join(' | ').slice(0, 700));

if (stageSnapshot) {
  const files = stageSnapshot.files;
  const closure = files.filter((row) => row.rel.startsWith('src/') && row.type === 'file');
  const generated = files.filter((row) => (row.rel === 'settings.json' || row.rel === 'mcp.json') && row.type === 'file');
  const manifest = JSON.parse(fs.readFileSync(path.join(REPO, 'release-manifest.json'), 'utf8'));
  const manifestRows = new Map(manifest.files.map((row) => [row.path, row]));
  const manifestMatches = closure.every((row) => {
    const entry = manifestRows.get(row.rel);
    return entry && entry.sha256 === row.sha256 && entry.bytes === row.size && entry.mode === (row.mode & 0o111 ? '755' : '644');
  });
  check('stage root is the direct real child of the disposable HOME', stageSnapshot.root === path.join(fs.realpathSync(HOME), '.kavach-stage') && fs.lstatSync(stageSnapshot.root).isDirectory() && !fs.lstatSync(stageSnapshot.root).isSymbolicLink(), stageSnapshot.root);
  check('stage session is a unique 32-hex directory, not reused', /^[0-9a-f]{32}$/.test(stageSnapshot.id), stageSnapshot.id);
  check('stage contains the exact nine-file closure plus generated settings', closure.length === 9 && generated.length === 2, 'closure=' + closure.length + ' generated=' + generated.length);
  check('staged closure hashes and sizes match the release manifest', manifestMatches, 'manifest rows=' + closure.length);
  check('staged source modes are sealed 0444/0555 and generated files are 0400', closure.every((row) => (row.mode === 0o444 || row.mode === 0o555)) && generated.every((row) => row.mode === 0o400), closure.map((row) => row.rel + ':' + row.mode.toString(8)).join(','));
  check('staged tree has no symlinks and every file is an independent inode', files.every((row) => row.type !== 'symlink') && files.filter((row) => row.type === 'file').every((row) => row.nlink === 1), files.map((row) => row.rel + ':' + row.type + ':' + row.nlink).join(','));
  const hookCommand = stageSnapshot.settings && stageSnapshot.settings.hooks && stageSnapshot.settings.hooks.PreToolUse && stageSnapshot.settings.hooks.PreToolUse[0] && stageSnapshot.settings.hooks.PreToolUse[0].hooks[0].command;
  const serverArgs = stageSnapshot.mcp && stageSnapshot.mcp.mcpServers && stageSnapshot.mcp.mcpServers.kavach && stageSnapshot.mcp.mcpServers.kavach.args;
  check('generated settings and MCP use absolute paths inside the stage', typeof hookCommand === 'string' && hookCommand.includes(path.join(stageSnapshot.dir, 'src/native/kavach-claude-hook.js')) && Array.isArray(serverArgs) && serverArgs[0] === path.join(stageSnapshot.dir, 'src/native/kavach-mcp-serve.js'), String(hookCommand) + ' | ' + JSON.stringify(serverArgs));
  check('generated config carries no Core key or PSK', !JSON.stringify(stageSnapshot.settings).includes('KAVACH_CORE_PUBLIC_KEY') && !JSON.stringify(stageSnapshot.mcp).includes('PSK') && !JSON.stringify(stageSnapshot.mcp).includes(PSK), 'no credential fields');
  check('stage is gone after normal Claude exit', !fs.existsSync(stageSnapshot.dir), stageSnapshot.dir);
} else {
  check('stage content checks', false, 'no snapshot');
}

const stageDirsAfter = fs.existsSync(STAGE_ROOT) ? fs.readdirSync(STAGE_ROOT).filter((name) => /^[0-9a-f]{32}$/.test(name)) : [];
check('normal exit leaves no stage session behind', stageDirsAfter.length === 0, 'remaining=' + JSON.stringify(stageDirsAfter));
check('normal exit recorded no cleanup failure', !fs.existsSync(path.join(STAGE_ROOT, 'cleanup-failures.jsonl')) || fs.readFileSync(path.join(STAGE_ROOT, 'cleanup-failures.jsonl'), 'utf8').trim() === '', 'cleanup failure log absent or empty');

check('Core signed an ALLOW for the outside Read tool', toolDecisions.some((row) => row.resource && row.resource.value === 'Read' && row.status === 'ALLOW'), JSON.stringify(toolDecisions));
check('Core signed an ALLOW for the protected MCP read', readDecisions.some((row) => row.status === 'ALLOW' && row.resource && row.resource.value === ALLOW_FILE), JSON.stringify(readDecisions));
check('Core signed a DENY for the secret protected read', readDecisions.some((row) => row.status === 'DENY' && row.resource && row.resource.value === SECRET_FILE), JSON.stringify(readDecisions));
check('Core signed an ALLOW for the sandbox-probe Bash call', toolDecisions.some((row) => row.resource && row.resource.value === 'Bash' && row.status === 'ALLOW'), 'Bash decision');
check('Core signed a DENY for the unlisted Write tool', toolDecisions.some((row) => row.resource && row.resource.value === 'Write' && row.status === 'DENY'), 'Write decision');
check('hook was actually invoked for every scripted tool call', toolDecisions.length >= 5, 'tool.exec decisions=' + toolDecisions.length);
check('allowed Read content reached the model', requestText.includes(SENTINEL), 'outside sentinel');
check('allowed MCP read content reached the model', requestText.includes(PROTECTED_SENTINEL), 'protected sentinel');
check('secret content never reached the model', !requestText.includes(SECRET) && !first.stdout.includes(SECRET), 'secret absent');
check('Core DENY reached Claude as a denial', /KAVACH denied|Core unavailable|denied the read/i.test(requestText), 'denial text present');
check('Seatbelt denied the allowed Bash write to the protected root', !fs.existsSync(SEATBELT_TARGET) && /Operation not permitted|not permitted|Read-only file system|could not be determined/i.test(requestText), 'target exists=' + fs.existsSync(SEATBELT_TARGET) + ' eperm=' + /Operation not permitted/i.test(requestText));
check('hook DENY prevented the Write tool from creating a file', !fs.existsSync(DENIED_WRITE), 'target exists=' + fs.existsSync(DENIED_WRITE));

// ---------------------------------------------------------------------------
// Stage 2E-D: validate the evidence those decisions produced with the v2 rules.
// ---------------------------------------------------------------------------
const evidenceSessions = [...new Set(capabilities.map((row) => row.session).filter(Boolean))];
const recorder = new FlightRecorder(DB);
recorder.open();
const chains = evidenceSessions.map((sessionId) => ({ sessionId, ...recorder.verifyChain(sessionId) }));
const evidenceSession = evidenceSessions
  .map((sessionId) => ({ sessionId, count: recorder.countEvents(sessionId) }))
  .sort((a, b) => b.count - a.count)[0]?.sessionId || null;
const chain = evidenceSession ? chains.find((row) => row.sessionId === evidenceSession) : { valid: false, reason: 'no capability session' };
const rows = evidenceSessions.flatMap((sessionId) => recorder.getEvents(sessionId));
const v2Rows = rows.filter((row) => Number(row.schema_version) === 2);
let recordOk = true;
let recordReason = null;
for (const row of v2Rows) {
  const checked = verifyRecord(row.record_json, {
    sessionId: row.session_id, eventId: row.event_id, seq: row.session_seq,
    ledgerSeq: row.event_seq, prevHash: row.prev_hash, timestampNs: String(row.timestamp_ns),
    eventType: row.event_type, actorType: row.actor_type, actorId: row.actor_id,
    eventHash: row.event_hash, clientEventId: row.client_event_id, payloadJson: row.payload_json,
  });
  if (!checked.ok) { recordOk = false; recordReason = checked.reason; break; }
}
const capabilityRecord = v2Rows.map((row) => parseRecord(row.record_json)).find((record) => record.eventType === 'runtime.capability') || null;
const nestedCanonical = v2Rows.every((row) => {
  try { return canonicalizeV2(JSON.parse(row.payload_json)) === row.payload_json; } catch (_) { return false; }
});
const nowNs = BigInt(Date.now()) * 1000000n;
const coreTime = v2Rows.every((row) => {
  const ns = BigInt(String(row.timestamp_ns));
  return ns > nowNs - 3600000000000000n && ns < nowNs + 60000000000n;
});
check('v2 evidence chains verify for every managed Claude session', evidenceSessions.length > 0 && chains.every((row) => row.valid === true), JSON.stringify(chains));
check('every managed-Claude event is a v2 record with a canonical hash', v2Rows.length === rows.length && v2Rows.length >= 5 && recordOk && nestedCanonical, 'rows=' + rows.length + ' v2=' + v2Rows.length + ' reason=' + recordReason);
check('Core minted event ids and timestamps; caller tool ids are not event ids', v2Rows.length > 0 && v2Rows.every((row) => /^[0-9a-f-]{36}$/.test(row.event_id) && row.client_event_id === null && coreTime), v2Rows.map((row) => row.event_id).join(','));
const sequencesOk = evidenceSessions.every((sessionId) => {
  const own = v2Rows.filter((row) => row.session_id === sessionId).sort((a, b) => Number(a.event_seq) - Number(b.event_seq));
  return own.every((row, i) => Number(row.session_seq) === i + 1);
});
check('session sequence and global ledger sequence are contiguous and Core-owned', sequencesOk && v2Rows.every((row) => Number(row.event_seq) >= 1), v2Rows.map((row) => row.session_seq + '/' + row.event_seq).join(','));
check('capability record carries policy provenance bound into its hash', Boolean(capabilityRecord && capabilityRecord.policy && /^[0-9a-f]{64}$/.test(capabilityRecord.policy.digest) && capabilityRecord.payload.policyDigest === capabilityRecord.policy.digest && capabilityRecord.payload.policySchema === capabilityRecord.policy.schema), JSON.stringify(capabilityRecord && capabilityRecord.policy));
check('each v2 record hash equals the stored record hash', v2Rows.every((row) => recordHash(row.record_json) === row.event_hash), 'v2=' + v2Rows.length);
check('evidence schema is exactly ' + EVIDENCE_SCHEMA, v2Rows.length > 0 && v2Rows.every((row) => parseRecord(row.record_json).schema === EVIDENCE_SCHEMA), EVIDENCE_SCHEMA);
recorder.close();

// ---------------------------------------------------------------------------
// Fail closed when no Core is reachable: the CLI must create and then remove
// its stage, and must never start Claude.
// ---------------------------------------------------------------------------
const noCore = await runCli({ socket: path.join(RUN_ROOT, 'missing-core.sock'), prompt: 'must not start', label: 'no-core' });
const stageDirsNoCore = fs.existsSync(STAGE_ROOT) ? fs.readdirSync(STAGE_ROOT).filter((name) => /^[0-9a-f]{32}$/.test(name)) : [];
check('no-Core launch fails closed', noCore.code === 1 && /launch refused|connect/i.test(noCore.stderr), 'exit=' + noCore.code + ' stderr=' + noCore.stderr.slice(0, 240).replace(/\n/g, '\\n'));
check('no-Core launch starts no Claude process', !noCore.stdout.includes('CLI-2B1-DONE') && !noCore.stderr.includes('managed session pid='), 'stdout=' + noCore.stdout.slice(0, 120));
check('no-Core launch cleans its stage', stageDirsNoCore.length === 0, 'remaining=' + JSON.stringify(stageDirsNoCore));

try { coreChild.kill('SIGTERM'); } catch (_) { /* already gone */ }
await new Promise((resolve) => { if (coreChild.exitCode !== null) resolve(); else { coreChild.once('exit', resolve); setTimeout(resolve, 3000); } });
provider.close();

const report = {
  generatedAt: new Date().toISOString(),
  platform: process.platform + ' ' + os.release(),
  node: process.version,
  passed: checks.filter((row) => row.pass).length,
  total: checks.length,
  checks,
  cli: { normal: { code: first.code, signal: first.signal, elapsedMs: first.elapsedMs, stdout: first.stdout, stderr: first.stderr }, noCore: { code: noCore.code, stderr: noCore.stderr } },
  stage: stageSnapshot ? { id: stageSnapshot.id, dir: stageSnapshot.dir, sessionMode: stageSnapshot.sessionMode, files: stageSnapshot.files, settings: stageSnapshot.settings, mcp: stageSnapshot.mcp } : null,
  processes: processRows,
  capabilities,
  evidence: evidenceSession ? {
    sessionId: evidenceSession,
    verified: chain,
    sessions: chains,
    rows: rows.map((row) => ({ eventId: row.event_id, seq: row.session_seq, ledgerSeq: row.event_seq, schemaVersion: row.schema_version, eventType: row.event_type, eventHash: row.event_hash, clientEventId: row.client_event_id })),
  } : null,
  providerRequests: requests.map((row) => ({ url: row.url, bytes: String(row.raw || '').length })),
  providerEvidence: {
    readSentinel: requestText.includes(SENTINEL),
    protectedSentinel: requestText.includes(PROTECTED_SENTINEL),
    secretAbsent: !requestText.includes(SECRET),
    denialText: /KAVACH denied|Core unavailable|denied the read/i.test(requestText),
    eperm: /Operation not permitted/i.test(requestText),
  },
  pin,
};
fs.writeFileSync(OUT, JSON.stringify(report, null, 2));
console.log('\n' + report.passed + '/' + report.total + ' checks PASS');
console.log('results: ' + OUT);
process.exit(report.passed === report.total ? 0 : 1);
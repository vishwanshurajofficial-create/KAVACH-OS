#!/usr/bin/env node
'use strict';

import { KavachCore } from './core/kavach-core.js';
import { CheckpointEngine } from './core/checkpoint-engine.js';
import { ReplayEngine } from './core/replay-engine.js';
import { FlightRecorder } from './core/flight-recorder.js';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { provisionPSK, readPSK, SOCKET_PATH, createIPCClient } from './ipc/ipc-server.js';
import { describeLaunchExit } from './native/kavach-launch.js';
import { provisionHelperPin, rotateCoreSigningKey } from './native/helper-integrity.js';
import { createKiloAdapter, describeInstalledKilo } from './runtime/adapters/kilo.js';
import {
  createClaudeCodeAdapter,
  assertManagedClaudeArgs,
  buildStagedClaudeConfig,
  describeInstalledClaude,
} from './runtime/adapters/claude-code.js';
import {
  createStageSession,
  sealStageSession,
  writeStageGeneratedFile,
  cleanupStageSession,
  cleanupStaleStageSessions,
  markStageActive,
} from './runtime/stage.js';
import { ManagedExecutionSupervisor } from './runtime/supervisor.js';
import { createSeatbeltBackend } from './runtime/isolation.js';
import { processIdentity } from './ipc/peer-identity.js';
import { productionKavachHome } from './core/kavach-home.js';
import {
  loadPolicyState,
  publicPolicyStatus,
  installPolicyFile,
  reconcilePolicyInstall,
  POLICY_FILENAME,
} from './core/policy-config.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const command = process.argv[2];

// The commands that genuinely need a Core (database, policy, recorder).
const CORE_COMMANDS = new Set([
  'health', 'start-session', 'verify-chain', 'count-events', 'get-events',
  'evaluate-policy', 'checkpoint', 'replay',
]);

function printUsage() {
  console.log('KAVACH OS - Local-First Agent Security Platform');
  console.log('');
  console.log('Usage: kavach <command>');
  console.log('');
  console.log('Commands:');
  console.log('  provision-psk                   Create the IPC shared key');
  console.log('  provision-helper-pin            Pin helper digests and bind the Core signing key (trust.json)');
  console.log('  rotate-core-signing-key --yes   Replace the Core signing key and update trust.json');
  console.log('  health                          Check core health');
  console.log('  start-session [sessionId]       Start a recording session');
  console.log('  verify-chain <sessionId>        Verify event hash chain integrity');
  console.log('  count-events <sessionId>        Count events in a session');
  console.log('  get-events <sessionId>          List events in a session');
  console.log('  evaluate-policy <cap> <type> <val> Evaluate a policy decision');
  console.log('  policy status                   Show protected policy status');
  console.log('  policy validate <file>          Validate a policy document');
  console.log('  policy install <file> --yes     Atomically install a validated policy');
  console.log('');
  console.log('Workspace evidence:');
  console.log('  sync-workspace --source deepai_observer_v1 [--dry-run] [--since <iso>]');
  console.log('                                  Record workspace mutations and anchor to T3');
  console.log('');
  console.log('Managed agent launch:');
  console.log('  launch kilo --protect <dir> [--protect <dir>...] [--kilo <path>] [--core <socket>] -- [kilo args]');
  console.log('  launch claude --protect <dir> [--protect <dir>...] [--claude <path>] -- [claude args]');
  console.log('                                  Run a managed agent inside the KAVACH sandbox');
  console.log('                                  (the KAVACH state directory is always protected)');
  console.log('');
  console.log('Checkpoint commands:');
  console.log('  checkpoint create [label]       Create a workspace checkpoint');
  console.log('  checkpoint list                 List all checkpoints');
  console.log('  checkpoint inspect <id>         Inspect a checkpoint');
  console.log('  checkpoint diff <id1> <id2>     Diff two checkpoints');
  console.log('  checkpoint restore <id> --to <path> Restore to isolated destination');
  console.log('');
  console.log('Replay commands:');
  console.log('  replay <session-id>             Replay session under alternative policy');
  console.log('  replay <session-id> --policy <name> Use specific alternative policy');
  process.exit(1);
}

// Policy administration is deliberately before the Core gate: it must not touch
// the database, open a socket, or be reachable through managed IPC. The path is
// fixed in protected state; there is no --path switch for the destination.
function policyCommand() {
  const args = process.argv.slice(3);
  const subcommand = args[0];
  const destination = path.join(productionKavachHome(), POLICY_FILENAME);

  if (subcommand === 'status') {
    const state = loadPolicyState(destination);
    let install;
    try {
      install = reconcilePolicyInstall(destination);
    } catch (err) {
      install = { state: 'reconciliation-error', reason: err.message };
      process.exitCode = 1;
    }
    console.log(JSON.stringify({ path: destination, ...publicPolicyStatus(state), install }, null, 2));
    return;
  }

  if (subcommand === 'validate') {
    const source = args[1];
    if (!source) {
      console.error('Usage: kavach policy validate <file>');
      process.exitCode = 1;
      return;
    }
    const state = loadPolicyState(source);
    const valid = state.status === 'configured';
    console.log(JSON.stringify({ path: path.resolve(source), valid, ...publicPolicyStatus(state) }, null, 2));
    if (!valid) process.exitCode = 1;
    return;
  }

  if (subcommand === 'install') {
    const source = args[1];
    if (!source || !args.includes('--yes')) {
      console.error('Usage: kavach policy install <file> --yes');
      process.exitCode = 1;
      return;
    }
    try {
      const installed = installPolicyFile(source, destination);
      console.log(JSON.stringify(installed, null, 2));
    } catch (err) {
      if (err && err.code === 'POLICY_INSTALL_AUDIT_PENDING') {
        console.error(`[KAVACH] policy bytes are installed (digest ${err.digest}), but the completion audit is pending; run policy status to reconcile: ${err.message}`);
      } else {
        console.error(`[KAVACH] policy install refused: ${err.message}`);
      }
      process.exitCode = 1;
    }
    return;
  }

  console.error('Usage: kavach policy <status|validate|install> ...');
  process.exitCode = 1;
}

async function main() {
  if (command === 'policy') {
    policyCommand();
    return;
  }

  if (command === 'provision-psk') {
    provisionPSK();
    console.log('PSK provisioned successfully.');
    return;
  }

  if (command === 'provision-helper-pin') {
    // Explicit, deliberate re-pinning after the helper has been rebuilt or
    // reviewed. Nothing in the connection path can reach this. First run also
    // creates and binds the Core response signing key.
    const record = provisionHelperPin();
    console.log(JSON.stringify({ pinned: record }, null, 2));
    return;
  }

  if (command === 'rotate-core-signing-key') {
    // Rotation is operator-only. Running clients fail closed until relaunched
    // with the new public key; there is no silent re-key on start-up.
    const record = rotateCoreSigningKey({ confirm: process.argv.includes('--yes') });
    console.log(JSON.stringify({ rotated: record }, null, 2));
    return;
  }

  // Runs before the Core is constructed: syncing must not depend on, or
  // disturb, the live IPC socket.
  if (command === 'sync-workspace') {
    const { syncWorkspace } = await import('../scripts/sync-deepai-t3.mjs');
    process.exitCode = await syncWorkspace(process.argv.slice(3));
    return;
  }

  // Managed launch runs before the Core is constructed: it must not depend on,
  // or disturb, the live IPC socket.
  if (command === 'launch') {
    process.exitCode = await launch();
    return;
  }

  // A command that needs no Core must not build one. `kavach help` used to fall
  // through to the switch default with a Core already constructed, and the Core's
  // constructor plus start() would open the default database and bind the default
  // socket - writing into the operator's real KAVACH state to print a usage text.
  // That is the Phase I-C incident; the gate is the fix.
  if (!CORE_COMMANDS.has(command)) {
    printUsage();
    return;
  }

  const core = new KavachCore({ workspaceRoot: process.cwd() });
  // Read-only commands open the store only: they must never bind the
  // production IPC socket. Helper trust is required to serve peers, not to
  // read evidence.
  try {
    core.openStore();
  } catch (err) {
    console.error(`[KAVACH] ${err.message}`);
    process.exitCode = 1;
    return;
  }
  try {
    switch (command) {
      case 'health': {
        const result = await core.ipcServer.handler('health', {});
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'start-session': {
        const sessionId = process.argv[3] || `session-${Date.now()}`;
        const result = await core.ipcServer.handler('startSession', {
          sessionId,
          actorType: 'agent',
          actorId: 'cli'
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'verify-chain': {
        const sessionId = process.argv[3];
        if (!sessionId) {
          console.error('Usage: kavach verify-chain <sessionId>');
          process.exit(1);
        }
        const result = await core.ipcServer.handler('verifyChain', { sessionId });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'count-events': {
        const sessionId = process.argv[3];
        if (!sessionId) {
          console.error('Usage: kavach count-events <sessionId>');
          process.exit(1);
        }
        const result = await core.ipcServer.handler('countEvents', { sessionId });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'get-events': {
        const sessionId = process.argv[3];
        if (!sessionId) {
          console.error('Usage: kavach get-events <sessionId>');
          process.exit(1);
        }
        const result = await core.ipcServer.handler('getEvents', { sessionId });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'evaluate-policy': {
        const capability = process.argv[3];
        const resourceType = process.argv[4];
        const resourceValue = process.argv[5];
        if (!capability || !resourceType || !resourceValue) {
          console.error('Usage: kavach evaluate-policy <capability> <path|command> <value>');
          process.exit(1);
        }
        const resource = resourceType === 'path'
          ? { type: 'path', value: resourceValue }
          : { type: 'command', name: resourceValue };
        const result = await core.ipcServer.handler('evaluatePolicy', { capability, resource });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      // ---------- Checkpoint commands ----------

      case 'checkpoint': {
        const subcommand = process.argv[3];
        const engine = new CheckpointEngine();
        engine.init();

        switch (subcommand) {
          case 'create': {
            const label = process.argv[4] || undefined;
            const result = engine.createCheckpoint({ label });
            console.log(JSON.stringify({
              id: result.id,
              label: result.label,
              commitHash: result.commitHash,
              treeHash: result.treeHash,
              timestamp: result.timestamp,
              includedCount: result.includedCount,
              excludedCount: result.excludedCount,
              secretFindings: result.secretFindings,
            }, null, 2));
            break;
          }

          case 'list': {
            const checkpoints = engine.listCheckpoints();
            console.log(JSON.stringify(checkpoints, null, 2));
            break;
          }

          case 'inspect': {
            const checkpointId = process.argv[4];
            if (!checkpointId) {
              console.error('Usage: kavach checkpoint inspect <id>');
              process.exit(1);
            }
            const result = engine.inspectCheckpoint(checkpointId);
            console.log(JSON.stringify(result, null, 2));
            break;
          }

          case 'diff': {
            const id1 = process.argv[4];
            const id2 = process.argv[5];
            if (!id1 || !id2) {
              console.error('Usage: kavach checkpoint diff <id1> <id2>');
              process.exit(1);
            }
            const result = engine.diffCheckpoints(id1, id2);
            console.log(JSON.stringify(result, null, 2));
            break;
          }

          case 'restore': {
            const checkpointId = process.argv[4];
            const destFlagIdx = process.argv.indexOf('--to');
            const destination = destFlagIdx !== -1 ? process.argv[destFlagIdx + 1] : undefined;
            if (!checkpointId || !destination) {
              console.error('Usage: kavach checkpoint restore <id> --to <destination>');
              process.exit(1);
            }
            const result = engine.restoreCheckpoint(checkpointId, destination);
            console.log(JSON.stringify({
              checkpointId: result.checkpointId,
              destination: result.destination,
              commitHash: result.commitHash,
              treeHash: result.treeHash,
              restoredTreeHash: result.restoredTreeHash,
              treeMatch: result.treeMatch,
              includedFiles: result.includedFiles,
              excludedFiles: result.excludedFiles,
              secretFindings: result.secretFindings,
            }, null, 2));
            break;
          }

          default:
            console.error('Usage: kavach checkpoint <create|list|inspect|diff|restore>');
            process.exit(1);
        }
        break;
      }

      // ---------- Replay commands ----------

      case 'replay': {
        const sessionId = process.argv[3];
        if (!sessionId) {
          console.error('Usage: kavach replay <session-id> [--policy <alternative-policy>]');
          process.exit(1);
        }

        let alternativePolicy = 'default';
        const policyFlagIdx = process.argv.indexOf('--policy');
        if (policyFlagIdx !== -1) {
          alternativePolicy = process.argv[policyFlagIdx + 1];
        }

        // Get recorded events from the session
        const eventsResult = await core.ipcServer.handler('getEvents', { sessionId });
        const events = eventsResult.events || [];

        if (events.length === 0) {
          console.log(JSON.stringify({
            summary: {
              sessionId,
              originalPolicyVersion: 'default',
              alternativePolicyVersion: alternativePolicy,
              totalActions: 0,
              changedCount: 0,
              unchangedCount: 0,
              newlyDenied: 0,
              newlyAllowed: 0,
              newlyRequiresApproval: 0,
              needsReviewCount: 0,
              timestampNs: Date.now(),
            },
            results: [],
          }, null, 2));
          break;
        }

        const replayEngine = new ReplayEngine({
          workspaceRoot: process.cwd(),
        });

        // Register original policy (default-deny for unknown)
        replayEngine.registerPolicy('default', {
          policies: [],
          requireApproval: [],
        });

        // Register alternative policy - same for now, user can extend
        replayEngine.registerPolicy(alternativePolicy, {
          policies: [],
          requireApproval: [],
        });

        const replayResult = replayEngine.replaySession(
          sessionId,
          events,
          alternativePolicy,
          'default'
        );

        console.log(JSON.stringify(replayResult, null, 2));
        break;
      }

      default:
        // Unreachable: unknown commands are refused before the Core is built.
        printUsage();
    }
  } finally {
    core.stop();
  }
}

main().catch(err => {
  console.error('Error:', err.message);
  process.exit(1);
});

// One channel for the launcher: agent output is relayed, exit is delivered once.
// Shared by every runtime so a launch behaves the same way regardless of target.
function connectAgentChannel(coreSocket) {
  const exits = [];
  let exitWaiter = null;
  const client = createIPCClient({
    socketPath: coreSocket,
    psk: readPSK(),
    onNotification: (event) => {
      if (event.kind === 'agent.output') {
        process[event.stream === 'stderr' ? 'stderr' : 'stdout'].write(event.chunk);
        return;
      }
      if (event.kind === 'agent.exit') {
        if (exitWaiter) exitWaiter(event);
        else exits.push(event);
      }
    },
  });
  const waitExit = () => (exits.length
    ? Promise.resolve(exits.shift())
    : new Promise((resolve) => { exitWaiter = resolve; }));
  return { client, waitExit };
}

// The whole managed chain, runtime-independent: the adapter declares, the
// supervisor sequences and verifies against the kernel, and the Core creates the
// process and binds the session. The supervisor never spawns anything itself.
async function driveManagedRun({ client, adapter, roots, readOnlyRoots = [], stage = null, args, cwd = process.cwd() }) {
  let launched = null;
  const supervisor = new ManagedExecutionSupervisor({
    launch: async (req) => {
      // One round trip. The supervisor awaits it before moving to LAUNCHED, so a
      // Core that refuses never becomes a launched session here either.
      const answer = await client.request('launchAgent', {
        kiloPath: req.executable,
        args: req.args,
        cwd: req.cwd || cwd,
        protectedRoots: req.protectedRoots,
        readOnlyRoots,
        stage,
        runtime: req.runtime,
      });
      launched = answer;
      return answer;
    },
    verify: (pid) => processIdentity(pid),
    isolation: createSeatbeltBackend(),
  });
  const run = await supervisor.start(adapter, {
    protectedRoots: roots,
    cwd,
    args,
    // The Core spawns the agent, so the parent the supervisor must see is the
    // Core's own pid - and it only exists once the Core has answered.
    expectParentPid: (answer) => answer?.corePid,
  });
  return { run, launched };
}

// kavach launch <runtime> --protect <dir>... -- <runtime args...>
// Everything after the first unknown token belongs to the runtime, so its own
// flags are passed through untouched.
async function launch() {
  const target = process.argv[3];
  if (target === 'claude') return launchClaude(process.argv.slice(4));
  if (target !== 'kilo') {
    console.error('Usage: kavach launch kilo   --protect <dir> [--protect <dir>...] [--kilo <path>] -- [kilo args]');
    console.error('       kavach launch claude --protect <dir> [--protect <dir>...] [--claude <path>] -- [claude args]');
    return 1;
  }

  const protectedRoots = [];
  let kiloPath;
  let coreSocket = process.env.KAVACH_IPC_SOCKET || SOCKET_PATH;
  const kiloArgs = [];
  const rest = process.argv.slice(4);

  const seen = new Set();
  for (let i = 0; i < rest.length; i += 1) {
    const value = (flag) => {
      const next = rest[++i];
      // A following option is not a directory: --protect --kilo would otherwise
      // protect a path literally named "--kilo" and silently drop the option.
      if (!next || next.startsWith('--')) throw new Error(`${flag} requires a value`);
      return next;
    };
    const arg = rest[i];
    if (arg === '--') {
      kiloArgs.push(...rest.slice(i + 1));
      break;
    }
    if (arg === '--protect') { protectedRoots.push(value('--protect')); continue; }
    if (arg === '--kilo') { if (seen.has(arg)) throw new Error(`${arg} may be given only once`); seen.add(arg); kiloPath = value('--kilo'); continue; }
    if (arg === '--core') { if (seen.has(arg)) throw new Error(`${arg} may be given only once`); seen.add(arg); coreSocket = value('--core'); continue; }
    // Removed: dropping ~/.kavach from the profile also exposes the helper pin,
    // which is what decides who the Core trusts. A managed launch always
    // protects it. Refused by name rather than ignored, so a script that still
    // passes it fails loudly instead of silently losing the guarantee.
    if (arg === '--no-protect-kavach') {
      throw new Error('--no-protect-kavach has been removed: a managed launch always protects the KAVACH state directory (evidence, PSK and helper pin)');
    }
    kiloArgs.push(...rest.slice(i));
    break;
  }

  try {
    // The agent no longer authenticates with the psK, so the key it used to be
    // able to read is denied to it. The Core socket cannot live under the root
    // we deny, or the agent could not reach the Core at all.
    const kavachHome = path.join(os.homedir(), '.kavach');
    // Unconditional: the state directory holds the evidence, the PSK and the
    // helper pin. There is no managed launch in which the agent should be able
    // to write any of them.
    const socketDir = path.resolve(path.dirname(coreSocket));
    if (socketDir === kavachHome || socketDir.startsWith(kavachHome + path.sep)) {
      throw new Error(`Core socket ${coreSocket} is inside ${kavachHome}; start the Core on a socket outside it so the agent can still reach the Core while the PSK stays unreadable`);
    }
    const roots = [...protectedRoots, kavachHome];

    // The Core owns the launch: it applies the profile and binds the session to
    // the process it creates, so this client never names a pid.
    const { client, waitExit } = connectAgentChannel(coreSocket);
    await client.connect();

    // Phase I-B: the same launch, driven through the universal supervisor.
    // Kilo is an adapter here, not a special case: it declares the executable,
    // validates the installed version, declares argv, and the Core still creates
    // the process and binds the session. The supervisor's verification is done
    // against the kernel, and the parent it expects is the Core that spawned the
    // agent (reported by that Core), not this client.
    const adapter = createKiloAdapter({ kiloPath });
    const { run, launched } = await driveManagedRun({ client, adapter, roots, args: kiloArgs });
    if (run.state !== 'READY') {
      client.close();
      console.error(`[KAVACH] launch refused: ${run.reason}`);
      return 1;
    }

    console.error(`[KAVACH] managed session pid=${launched.pid}`);
    console.error(`[KAVACH] session=${launched.sessionId} actor=${launched.actorId}`);
    console.error(`[KAVACH] agent=${launched.agentPath}`);
    console.error(`[KAVACH] protected roots=${launched.protectedRoots.join(', ')}`);
    console.error(`[KAVACH] core=${coreSocket} (session bound to the process the Core created)`);
    console.error('[KAVACH] the agent and every process it forks inherit the sandbox');

    const exit = await waitExit();
    client.close();
    const failure = describeLaunchExit(exit.code);
    if (failure) console.error(`[KAVACH] ${failure}`);
    return exit.code;
  } catch (err) {
    console.error(`[KAVACH] launch refused: ${err.message}`);
    return 1;
  }
}

// kavach launch claude --protect <dir>... [--claude <path>] -- <claude args...>
//
// Claude Code is launched the same way Kilo is, with one addition it needs: the
// runtime reads its hooks from a settings file, so KAVACH writes that file into a
// directory it owns, outside every protected root, and pins the runtime to it.
//
// The three flags are the mediation, and they are not optional:
//   --settings <file>          KAVACH's PreToolUse hook, the only tool gate
//   --mcp-config <file> --strict-mcp-config
//                              the KAVACH MCP server, the only protected read
//   --setting-sources ""       no user, project or local hooks: only KAVACH's
// The last one was measured on 2.1.330: a project hook placed in .claude/ did not
// fire with it, and did fire without it.
async function launchClaude(rest) {
  const protectedRoots = [];
  let claudePath;
  let coreSocket = process.env.KAVACH_IPC_SOCKET || SOCKET_PATH;
  let agentArgs = [];
  let sawSeparator = false;

  const seen = new Set();
  const once = (flag) => {
    if (seen.has(flag)) throw new Error(`${flag} may be given only once`);
    seen.add(flag);
  };
  for (let i = 0; i < rest.length; i += 1) {
    const value = (flag) => {
      const next = rest[++i];
      if (!next || next.startsWith('--')) throw new Error(`${flag} requires a value`);
      return next;
    };
    const arg = rest[i];
    if (arg === '--') {
      agentArgs = rest.slice(i + 1);
      sawSeparator = true;
      break;
    }
    if (arg === '--protect') { protectedRoots.push(value('--protect')); continue; }
    if (arg === '--claude') { once(arg); claudePath = value('--claude'); continue; }
    if (arg === '--core') { once(arg); coreSocket = value('--core'); continue; }
    if (arg === '--no-protect-kavach') {
      throw new Error('--no-protect-kavach has been removed: a managed launch always protects the KAVACH state directory (evidence, PSK and helper pin)');
    }
    if (arg === '--session-dir') {
      throw new Error('--session-dir is no longer used: managed settings are written to the protected stage');
    }
    agentArgs = rest.slice(i);
    sawSeparator = true;
    break;
  }
  if (!sawSeparator && agentArgs.length === 0) {
    agentArgs = [];
  }

  let stage = null;
  try {
    const kavachHome = path.join(os.homedir(), '.kavach');
    // Unconditional, for the same reason as `launch kilo`: the state directory
    // is Core trust state, not just key material.
    const socketDir = path.resolve(path.dirname(coreSocket));
    if (socketDir === kavachHome || socketDir.startsWith(kavachHome + path.sep)) {
      throw new Error(`Core socket ${coreSocket} is inside ${kavachHome}; start the Core on a socket outside it so the agent can still reach the Core while the PSK stays unreadable`);
    }
    const roots = [...protectedRoots, kavachHome];

    // Reclaim only sessions whose marker says the owner is gone. A live stage
    // is skipped even when it is old (see cleanupStaleStageSessions).
    try {
      const stale = cleanupStaleStageSessions();
      if (stale.failed.length > 0) {
        console.error(`[KAVACH] stale stage cleanup failed for ${stale.failed.length} session(s)`);
      }
    } catch (err) {
      console.error(`[KAVACH] stale stage scan skipped: ${err.message}`);
    }

    // Copy the exact Claude closure from the release manifest into a fresh
    // session under ~/.kavach-stage. The agent may read and execute it; the
    // Seatbelt profile denies writes to the whole stage root.
    stage = createStageSession();
    const nodePath = fs.realpathSync(process.execPath);
    const config = buildStagedClaudeConfig({ stageDir: stage.dir, nodePath });
    const settingsJson = JSON.stringify(config.settings, null, 2);
    const mcpJson = JSON.stringify(config.mcp, null, 2);
    const settingsHash = writeStageGeneratedFile(stage.dir, 'settings.json', settingsJson);
    const mcpHash = writeStageGeneratedFile(stage.dir, 'mcp.json', mcpJson);
    const sealed = sealStageSession(stage.dir, { 'settings.json': settingsHash, 'mcp.json': mcpHash });
    const stageFiles = sealed.expectedFiles;
    markStageActive(stage.dir);
    const stageRef = { root: stage.root, dir: stage.dir, files: stageFiles };

    const { client, waitExit } = connectAgentChannel(coreSocket);
    await client.connect();

    const adapter = createClaudeCodeAdapter({ claudePath });
    const argv = [
      '--settings', config.settingsPath,
      '--mcp-config', config.mcpPath,
      '--strict-mcp-config',
      '--setting-sources', '',
      ...agentArgs,
    ];
    // The only values that bind mediation. If a caller tries to add a second
    // settings file or MCP config, refuse instead of letting the last flag win.
    assertManagedClaudeArgs(argv);

    const { run, launched } = await driveManagedRun({
      client,
      adapter,
      roots,
      readOnlyRoots: [stage.root],
      stage: stageRef,
      args: argv,
    });
    if (run.state !== 'READY') {
      client.close();
      console.error(`[KAVACH] launch refused: ${run.reason}`);
      return 1;
    }

    console.error(`[KAVACH] managed session pid=${launched.pid}`);
    console.error(`[KAVACH] session=${launched.sessionId} actor=${launched.actorId}`);
    console.error(`[KAVACH] agent=${launched.agentPath}`);
    console.error(`[KAVACH] protected roots=${launched.protectedRoots.join(', ')}`);
    console.error(`[KAVACH] staged runtime=${stage.dir}`);
    console.error(`[KAVACH] mediation=settings:${config.settingsPath} mcp:${config.mcpPath}`);
    console.error(`[KAVACH] core=${coreSocket} (session bound to the process the Core created)`);

    const exit = await waitExit();
    client.close();
    const failure = describeLaunchExit(exit.code);
    if (failure) console.error(`[KAVACH] ${failure}`);
    return exit.code;
  } catch (err) {
    console.error(`[KAVACH] launch refused: ${err.message}`);
    return 1;
  } finally {
    // A stage is only useful while this managed session lives: its settings
    // point at the Core socket for this run. Remove it without following links.
    if (stage) {
      const cleanup = cleanupStageSession(stage.dir);
      if (!cleanup.removed) console.error(`[KAVACH] stage cleanup failed: ${cleanup.error}`);
    }
  }
}

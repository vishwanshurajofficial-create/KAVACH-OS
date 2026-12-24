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
import { createKiloAdapter, describeInstalledKilo } from './runtime/adapters/kilo.js';
import {
  createClaudeCodeAdapter,
  buildManagedSettings,
  buildManagedMcpConfig,
  describeInstalledClaude,
} from './runtime/adapters/claude-code.js';
import { ManagedExecutionSupervisor } from './runtime/supervisor.js';
import { createSeatbeltBackend } from './runtime/isolation.js';
import { processIdentity } from './ipc/peer-identity.js';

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
  console.log('  health                          Check core health');
  console.log('  start-session [sessionId]       Start a recording session');
  console.log('  verify-chain <sessionId>        Verify event hash chain integrity');
  console.log('  count-events <sessionId>        Count events in a session');
  console.log('  get-events <sessionId>          List events in a session');
  console.log('  evaluate-policy <cap> <type> <val> Evaluate a policy decision');
  console.log('');
  console.log('Workspace evidence:');
  console.log('  sync-workspace --source deepai_observer_v1 [--dry-run] [--since <iso>]');
  console.log('                                  Record workspace mutations and anchor to T3');
  console.log('  t3 <status|agent-status|describe|check|verify>');
  console.log('                                  Terminal 3 agent integration (testnet, read-only)');
  console.log('');
  console.log('Managed agent launch:');
  console.log('  launch kilo --protect <dir> [--protect <dir>...] [--kilo <path>] [--core <socket>] [--no-protect-kavach] -- [kilo args]');
  console.log('  launch claude --protect <dir> [--protect <dir>...] [--claude <path>] [--session-dir <dir>] -- [claude args]');
  console.log('                                  Run a managed agent inside the KAVACH sandbox');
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

async function main() {
  if (command === 'provision-psk') {
    provisionPSK();
    console.log('PSK provisioned successfully.');
    return;
  }

  // Runs before the Core is constructed: syncing must not depend on, or
  // disturb, the live IPC socket.
  if (command === 'sync-workspace') {
    const { syncWorkspace } = await import('../scripts/sync-deepai-t3.mjs');
    process.exitCode = await syncWorkspace(process.argv.slice(3));
    return;
  }

  // T3 agent commands are read-only and must not construct a Core or touch the
  // live IPC socket.
  if (command === 't3') {
    const { runT3AgentCommand } = await import('../scripts/t3-agent-cli.js');
    process.exitCode = await runT3AgentCommand(process.argv.slice(3));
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
  core.start();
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
    await core.stop();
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
async function driveManagedRun({ client, adapter, roots, args, cwd = process.cwd() }) {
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
    console.error('       kavach launch claude --protect <dir> [--protect <dir>...] [--claude <path>] [--session-dir <dir>] -- [claude args]');
    return 1;
  }

  const protectedRoots = [];
  let kiloPath;
  let coreSocket = process.env.KAVACH_IPC_SOCKET || SOCKET_PATH;
  let protectKavach = true;
  const kiloArgs = [];
  const rest = process.argv.slice(4);

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === '--') {
      kiloArgs.push(...rest.slice(i + 1));
      break;
    }
    if (arg === '--protect') { protectedRoots.push(rest[++i]); continue; }
    if (arg === '--kilo') { kiloPath = rest[++i]; continue; }
    if (arg === '--core') { coreSocket = rest[++i]; continue; }
    if (arg === '--no-protect-kavach') { protectKavach = false; continue; }
    kiloArgs.push(...rest.slice(i));
    break;
  }

  try {
    // The agent no longer authenticates with the psK, so the key it used to be
    // able to read is denied to it. The Core socket cannot live under the root
    // we deny, or the agent could not reach the Core at all.
    const kavachHome = path.join(os.homedir(), '.kavach');
    let roots = protectedRoots;
    if (protectKavach) {
      const socketDir = path.resolve(path.dirname(coreSocket));
      if (socketDir === kavachHome || socketDir.startsWith(kavachHome + path.sep)) {
        throw new Error(`Core socket ${coreSocket} is inside ${kavachHome}; start the Core on a socket outside it so the agent can still reach the Core while the PSK stays unreadable`);
      }
      roots = [...protectedRoots, kavachHome];
    }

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

// kavach launch claude --protect <dir>... [--claude <path>] [--session-dir <dir>] -- <claude args...>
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
  let protectKavach = true;
  let sessionDir;
  let agentArgs = [];
  let sawSeparator = false;

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === '--') {
      agentArgs = rest.slice(i + 1);
      sawSeparator = true;
      break;
    }
    if (arg === '--protect') { protectedRoots.push(rest[++i]); continue; }
    if (arg === '--claude') { claudePath = rest[++i]; continue; }
    if (arg === '--core') { coreSocket = rest[++i]; continue; }
    if (arg === '--no-protect-kavach') { protectKavach = false; continue; }
    if (arg === '--session-dir') { sessionDir = rest[++i]; continue; }
    agentArgs = rest.slice(i);
    sawSeparator = true;
    break;
  }
  if (!sawSeparator && agentArgs.length === 0) {
    agentArgs = [];
  }

  let createdDir = null;
  try {
    const kavachHome = path.join(os.homedir(), '.kavach');
    let roots = protectedRoots;
    if (protectKavach) {
      const socketDir = path.resolve(path.dirname(coreSocket));
      if (socketDir === kavachHome || socketDir.startsWith(kavachHome + path.sep)) {
        throw new Error(`Core socket ${coreSocket} is inside ${kavachHome}; start the Core on a socket outside it so the agent can still reach the Core while the PSK stays unreadable`);
      }
      roots = [...protectedRoots, kavachHome];
    }

    // Session state lives outside every protected root, or the runtime could not
    // read the settings that bind it. 0700: the hook path is not a public file.
    const dir = sessionDir
      ? (fs.mkdirSync(sessionDir, { recursive: true, mode: 0o700 }), path.resolve(sessionDir))
      : (createdDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-claude-')), createdDir);
    const settingsPath = path.join(dir, 'settings.json');
    const mcpPath = path.join(dir, 'mcp.json');
    // The bridges run where they are installed: they import the managed-channel
    // client, and a copy in a session directory would break that import. The
    // paths are absolute, so no project config can shadow them.
    const hookScript = path.join(__dirname, 'native', 'kavach-claude-hook.js');
    const serverScript = path.join(__dirname, 'native', 'kavach-mcp-serve.js');

    fs.writeFileSync(settingsPath, JSON.stringify(buildManagedSettings({ hookScript, nodePath: process.execPath }), null, 2), { mode: 0o600 });
    fs.writeFileSync(mcpPath, JSON.stringify(buildManagedMcpConfig({ serverScript, nodePath: process.execPath }), null, 2), { mode: 0o600 });

    const { client, waitExit } = connectAgentChannel(coreSocket);
    await client.connect();

    const adapter = createClaudeCodeAdapter({ claudePath });
    const argv = [
      '--settings', settingsPath,
      '--mcp-config', mcpPath,
      '--strict-mcp-config',
      '--setting-sources', '',
      ...agentArgs,
    ];
    const { run, launched } = await driveManagedRun({ client, adapter, roots, args: argv });
    if (run.state !== 'READY') {
      client.close();
      console.error(`[KAVACH] launch refused: ${run.reason}`);
      return 1;
    }

    console.error(`[KAVACH] managed session pid=${launched.pid}`);
    console.error(`[KAVACH] session=${launched.sessionId} actor=${launched.actorId}`);
    console.error(`[KAVACH] agent=${launched.agentPath}`);
    console.error(`[KAVACH] protected roots=${launched.protectedRoots.join(', ')}`);
    console.error(`[KAVACH] mediation=settings:${settingsPath} mcp:${mcpPath}`);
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
    // The settings and bridges are only useful while the session lives. Leaving
    // them behind would leave a hook path pointing at a dead Core.
    if (createdDir) {
      try { fs.rmSync(createdDir, { recursive: true, force: true }); } catch (_) { /* best effort */ }
    }
  }
}

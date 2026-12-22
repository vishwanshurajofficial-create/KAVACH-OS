// KAVACH Kilo Plugin Adapter
// Uses the ACTUAL @kilocode/plugin@7.8.17 hook contract.
// Plugin is a function: (input: PluginInput, options?: PluginOptions) => Promise<Hooks>
//
// Two classes of work are kept strictly separate:
//   - Telemetry / lifecycle ingestion: best effort, never throws. If the Core is
//     down we lose the record, not the user's session.
//   - Authoritative policy evaluation: fail closed. A decision we cannot obtain
//     is a denial, never an implicit allow.
import { createIPCClient, readPSK, SOCKET_PATH } from '../../ipc/ipc-server.js';
import { ReadBroker, CAPABILITY_FS_READ } from '../../core/read-broker.js';
// Declared dependency (package.json): resolved from the project's node_modules.
// The previous relative import reached into Kilo's .kilo/node_modules, which is
// not present in a clean clone and made the root test suite fail there.
import { tool } from '@kilocode/plugin/tool';
import crypto from 'node:crypto';

export default async function createKavachPlugin(input, options = {}) {
  const { project } = input;
  const ipcSocket = options.ipcSocket || undefined;
  // Managed mode is a launch decision, not a security claim: the Core still
  // decides identity from the kernel. A forged flag can only make this client
  // refuse to run without a session, never grant one.
  const useManaged = options.managed !== undefined
    ? options.managed
    : process.env.KAVACH_MANAGED === '1';

  let ipcClient = null;
  // Populated by the managed handshake: the Core decides which session this
  // process is, and the plugin records under that identity instead of one it
  // picked itself.
  let managedSession = null;
  let connected = false;
  let connectPromise = null;
  let pluginLoadedSent = false;
  let broker = null;

  // The psK authenticates a key, not a process, so it is only used on the
  // unmanaged channel, where it still authorises telemetry and policy
  // evaluation. Protected reads are managed-only (Phase G1). An explicit
  // options.psk wins so an embedding process can supply a key without writing
  // a key file; otherwise the provisioned key is read. Managed mode never
  // calls this: it authenticates from the kernel peer identity instead.
  function resolvePsk() {
    if (typeof options.psk === 'string' && options.psk.length > 0) return options.psk;
    return readPSK();
  }

  // Single in-flight connection attempt shared by concurrent callers. Never
  // throws: callers decide whether a missing Core is fatal.
  function connectOnce() {
    if (connected && ipcClient) return Promise.resolve(true);
    if (connectPromise) return connectPromise;

    connectPromise = (async () => {
      try {
        // Managed first: the kernel-verified peer identity authenticates this
        // connection, so the psK is never read. The unmanaged channel supplies
        // the key instead; if it cannot be read, the attempt fails closed.
        const client = createIPCClient({
          socketPath: ipcSocket || undefined,
          managed: useManaged,
          psk: useManaged ? undefined : resolvePsk(),
        });
        await client.connect();
        ipcClient = client;
        managedSession = client.session;
        connected = true;
        return true;
      } catch (_) {
        connected = false;
        ipcClient = null;
        return false;
      } finally {
        connectPromise = null;
      }
    })();

    return connectPromise;
  }

  // Telemetry: never throws, never blocks a workflow.
  async function ingest(eventType, payload) {
    if (!(await connectOnce())) return { status: 'skipped', reason: 'core unavailable' };
    try {
      return await ipcClient.request('ingestEvent', {
        sessionId: managedSession ? managedSession.sessionId : input.directory,
        eventType,
        actorType: 'agent',
        actorId: managedSession ? managedSession.actorId : (project.id || 'unknown'),
        payload,
        eventId: globalThis.crypto?.randomUUID?.() || crypto.randomUUID(),
        timestampNs: Date.now(),
      });
    } catch (err) {
      // Drop the dead connection so the next call retries from scratch.
      connected = false;
      ipcClient = null;
      return { status: 'skipped', reason: err.message };
    }
  }

  // Fired on first real hook invocation, never in the factory. At most one
  // attempt per plugin instance, whether or not the Core answers.
  async function announceLoaded() {
    if (pluginLoadedSent) return;
    pluginLoadedSent = true;
    await ingest('plugin.loaded', {
      project: project.name || 'unknown',
      directory: input.directory,
    });
  }

  // Authoritative decision for a protected operation. Throws unless the Core
  // returns a well-formed decision; callers treat anything but ALLOW as denial.
  async function authorize(capability, resource) {
    if (!(await connectOnce())) {
      throw new Error('KAVACH_POLICY_DENY: core unavailable');
    }
    let decision;
    try {
      decision = await ipcClient.request('evaluatePolicy', { capability, resource });
    } catch (_) {
      connected = false;
      ipcClient = null;
      throw new Error('KAVACH_POLICY_DENY: core unavailable');
    }
    if (!decision || typeof decision !== 'object' || typeof decision.decision !== 'string') {
      throw new Error('KAVACH_POLICY_DENY: malformed decision');
    }
    return decision;
  }

  const hooks = {
    // Applies the protected profile before any tool is offered to the agent.
    config: async (config) => {
      if (options.protectedMode !== false) await applyProtectedProfile(config);
    },

    // Observation only - returns void, cannot block.
    event: async ({ event }) => {
      // Skip high-frequency streaming events; they carry no lifecycle meaning.
      const eventName = event?.type || event?.name || 'unknown';
      if (['streaming', 'token', 'delta', 'chunk'].includes(eventName)) return;
      await announceLoaded();
      await ingest('session.event', { eventType: eventName, event });
    },

    // Enforces tool execution.
    'tool.execute.before': async (input) => {
      await announceLoaded();

      // Telemetry first: a failure here must not change the security outcome.
      await ingest('tool.start', {
        tool: input.tool,
        sessionId: input.sessionID,
        callId: input.callID,
      });

      const decision = await authorize('tool.exec', { type: 'command', name: input.tool });

      if (decision.decision === 'ALLOW') return;
      if (decision.decision === 'REQUIRE_APPROVAL') {
        const err = new Error('KAVACH_POLICY_DENY: ' + (decision.reason || 'approval required'));
        err.kavachRequiresApproval = true;
        throw err;
      }
      throw new Error('KAVACH_POLICY_DENY: ' + (decision.reason || 'access denied'));
    },

    // Observation only.
    'tool.execute.after': async (input, output) => {
      await ingest('tool.end', {
        tool: input.tool,
        sessionId: input.sessionID,
        callId: input.callID,
        outputSize: typeof output.output === 'string' ? output.output.length : 0,
        outputType: typeof output.output,
      });
    },

    // Enforces by mutating output.status. Never throws.
    'permission.ask': async (input, output) => {
      await announceLoaded();
      try {
        const decision = await authorize(
          input.capability || 'unknown',
          input.resource || { type: 'path', value: input.path || '' }
        );
        if (decision.decision === 'ALLOW') output.status = 'allow';
        else if (decision.decision === 'REQUIRE_APPROVAL') output.status = 'ask';
        else output.status = 'deny';
      } catch (_) {
        output.status = 'deny';
      }
    },

    // Enforces by mutating output.parts. Never throws.
    'command.execute.before': async (input, output) => {
      await announceLoaded();
      await ingest('command.start', {
        command: input.command,
        sessionId: input.sessionID,
        arguments: input.arguments,
      });
      try {
        const decision = await authorize('cmd.exec', { type: 'command', name: input.command });
        if (decision.decision !== 'ALLOW') output.parts = [];
      } catch (_) {
        output.parts = [];
      }
    },

    dispose: async () => {
      if (ipcClient) {
        ipcClient.close();
        ipcClient = null;
        managedSession = null;
      }
      connected = false;
      if (broker) {
        broker.close();
        broker = null;
      }
    },
  };

  // KAVACH-mediated read. The requested path is what gets authorized; content
  // is returned only after the broker obtains an authoritative ALLOW.
  hooks.tool = {
    'kavach_fs_read': tool({
      description:
        'Read a file inside the authorized project root. ' +
        'Every read is evaluated by the KAVACH policy engine; ' +
        'only an authoritative ALLOW returns content.',
      args: {
        path: tool.schema.string().describe('Path to read, relative to the project root'),
      },
      async execute(args, context) {
        try {
          if (!broker) {
            broker = new ReadBroker({
              // Named explicitly: the broker refuses to guess a socket, so the
              // plugin resolves the same default the IPC client would have used.
              socketPath: ipcSocket || SOCKET_PATH,
              // Managed: no psK is read or sent, and the read is expressed once
              // as a Runtime Contract v1 capability request. The Core then owns
              // containment, policy, the openat read and the evidence in one
              // call instead of two rounds that could disagree. Unmanaged: the
              // psK channel, where a protected read is refused by the Core
              // (Phase G1), so an unmanaged tool call fails closed rather than
              // reaching content. A missing key also fails closed here.
              managed: useManaged,
              psk: useManaged ? undefined : resolvePsk(),
              contract: useManaged,
              authorizedRoot: options.authorizedRoot || context.directory || input.directory,
              sessionId: context.sessionID || input.directory,
              actorId: project.id || 'unknown',
              connectionTimeout: 5000,
            });
          }
          const result = await broker.read({
            capability: CAPABILITY_FS_READ,
            resource: { type: 'path', value: args.path },
          });
          return { title: result.path, output: result.content };
        } catch (err) {
          // Denial, unavailable Core, a missing key, and malformed decisions all
          // land here and none of them carry content.
          throw new Error('KAVACH_FS_READ_DENIED: ' + (err && err.message ? err.message : 'denied'));
        }
      },
    }),
  };

  // Native tools that can read the filesystem, execute code, or reach the
  // network on the agent's behalf. Disabled in protected mode so the mediated
  // kavach_fs_read tool is the only read path.
  //
  // This list is the MEASURED baseline from scripts/kilo-capability-probe.js
  // against Kilo 7.8.27, not a guess from the bundle. background_process in
  // particular takes an arbitrary `command` and survived every other
  // configuration, so it must be named explicitly.
  const BLOCKED_TOOLS = [
    // filesystem read/write
    'read', 'edit', 'write', 'grep', 'glob', 'list',
    'codebase_search', 'semantic_search', 'apply_patch',
    // arbitrary execution
    'bash', 'background_process',
    // network
    'webfetch', 'webFetch', 'websearch', 'webSearch',
    // delegation and other capabilities that reach protected state
    'task', 'skill', 'kilo_local_recall', 'agent_manager_models',
    'board_post', 'board_read', 'cron_create', 'cron_delete', 'cron_list',
    'goal', 'goal_report', 'link_pr', 'schedule_wakeup', 'cancel_wakeup',
    'todowrite',
  ];

  // Applies the protected execution profile to Kilo's own config.
  //
  // Measured against Kilo 7.8.27 (scripts/kilo-capability-probe.js): a
  // config.tools block-list is NOT sufficient. Setting read/grep/glob to false
  // left all three in the tool array Kilo sent to the model, and
  // background_process (arbitrary command execution) survived every
  // configuration. Only an explicit allowlist naming every tool to disable
  // reduced the set - to exactly kavach_fs_read. So this denies by default.
  async function applyProtectedProfile(config) {
    config.tools = config.tools || {};
    for (const id of BLOCKED_TOOLS) config.tools[id] = false;
    config.tools.kavach_fs_read = true;

    config.permission = config.permission || {};
    config.permission.bash = 'deny';
    config.permission.edit = 'deny';
    config.permission.webfetch = 'deny';
  }

  return hooks;
}

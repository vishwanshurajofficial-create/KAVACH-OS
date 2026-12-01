'use strict';

// Claude Code, admitted as a second independent runtime.
//
// The point of this adapter is that nothing above it changed: the same contract,
// the same supervisor, the same Core, the same evidence. What differs is only
// how this runtime is started and how its tool calls reach the contract.
//
// Two measured facts shape the integration, and both were verified against the
// installed CLI (2.1.330) rather than taken from documentation:
//
//   * `--settings <file>` hooks run in addition to project hooks, and
//     `--setting-sources user` excludes project and local settings entirely. So a
//     project cannot remove or replace KAVACH's PreToolUse hook.
//   * `--mcp-config <file> --strict-mcp-config` makes the KAVACH MCP server the
//     only server, so protected reads have exactly one path.
//
// What this file may do: discover the executable, validate its version, declare
// argv, translate a Claude tool call into a capability request, describe the
// settings that pin mediation, report which features are proven, answer
// diagnostics.
//
// What it may never do: decide anything. No policy, no ALLOW, no session, no
// secret, no environment trust. `defineAdapter` refuses those members outright.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { defineAdapter } from './base.js';
import { CAPABILITY_OPERATIONS, COMPAT_LEVELS } from '../contract.js';

export const CLAUDE_ADAPTER_ID = 'claude-code';

// Measured on 2.1.330. An older major is refused rather than launched and hoped
// for: the hook schema and the setting-source flag are what this integration
// depends on, and neither is guaranteed across majors.
export const CLAUDE_MIN_MAJOR = 2;

// The KAVACH MCP tool that is the only path to protected content.
export const CLAUDE_READ_TOOL = 'mcp__kavach__kavach_fs_read';

// Claude's built-in tools, mapped to the permission question they actually are.
// A tool listed here gets a policy decision; a tool that is not listed is refused
// as unsupported rather than guessed at.
const BUILTIN_TOOLS = Object.freeze([
  'Read', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'Bash', 'BashOutput', 'KillShell',
  'Glob', 'Grep', 'WebFetch', 'WebSearch', 'Task', 'TodoWrite', 'ExitPlanMode',
]);

const TOOL_CAPABILITIES = Object.freeze({
  [CLAUDE_READ_TOOL]: CAPABILITY_OPERATIONS.FS_READ,
  ...Object.fromEntries(BUILTIN_TOOLS.map((name) => [name, CAPABILITY_OPERATIONS.TOOL_EXEC])),
});

const INTEGRATION_FEATURES = Object.freeze([
  {
    id: 'managed-ipc-v2',
    proven: true,
    evidence: 'hook and MCP bridge admitted as kernel-identified descendants; proofs/phase-i-c/claude-managed-proof.mjs',
  },
  {
    id: 'seatbelt-profile',
    proven: true,
    evidence: 'proofs/phase-i-c/claude-managed-proof.mjs (native and child reads denied inside the profile)',
  },
  {
    id: 'tool-mediation-hooks',
    proven: true,
    evidence: 'PreToolUse hook measured on 2.1.330: deny prevents execution; unknown tool denied',
  },
  {
    id: 'capability-mediation',
    proven: true,
    evidence: 'mcp__kavach__kavach_fs_read through the MCP bridge; ALLOW returns content, DENY returns none',
  },
  {
    id: 'settings-isolation',
    proven: true,
    evidence: '--setting-sources user excludes project hooks on 2.1.330 (measured: project hook 0 firings)',
  },
  {
    id: 'desktop-embedding',
    proven: false,
    reason: 'Claude Desktop is out of scope for Phase I-C and has no measured managed path',
  },
  {
    id: 'independent-process-isolation',
    proven: false,
    reason: 'Stage 2E: a native LaunchServices call starts an out-of-profile reader, and same-UID access to state remains',
  },
]);

function parseVersion(text) {
  const match = /(\d+)\.(\d+)\.(\d+)/.exec(String(text || ''));
  if (!match) return null;
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]), raw: match[0] };
}

// PATH lookup rather than a hard-coded install prefix: the runtime is a
// user-installed CLI and its location is not part of the contract.
function findOnPath(name) {
  const entries = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of entries) {
    const candidate = path.join(dir, name);
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile() || stat.isSymbolicLink()) return fs.realpathSync(candidate);
    } catch (_) {
      // Next entry.
    }
  }
  return null;
}

export function resolveClaudePath(claudePath) {
  const wanted = claudePath || process.env.KAVACH_CLAUDE_PATH || null;
  const found = wanted ? (() => {
    try {
      return fs.realpathSync(wanted);
    } catch (_) {
      return null;
    }
  })() : findOnPath('claude');
  if (!found) {
    throw new Error('claude executable not found (set KAVACH_CLAUDE_PATH or put claude on PATH)');
  }
  return found;
}

// The settings KAVACH hands to the runtime. Kept as a pure builder so the
// launcher and the tests describe the same thing instead of two similar things.
export function buildManagedSettings({ hookScript, nodePath }) {
  const hook = [nodePath ? `"${nodePath}"` : 'node', hookScript ? `"${hookScript}"` : '']
    .filter(Boolean)
    .join(' ');
  return {
    hooks: {
      PreToolUse: [
        {
          // Every tool is mediated. An unlisted matcher would be an unmediated
          // tool, which is the one thing this hook exists to prevent.
          matcher: '*',
          // The verification key is not embedded here. The Core puts it into
          // the environment of the agent process it launches; a settings file
          // can be written before the Core has spoken, so it is not a trust
          // anchor. The client refuses to run without the inherited key.
          hooks: [{ type: 'command', command: hook, timeout: 30 }],
        },
      ],
    },
  };
}

export function buildManagedMcpConfig({ serverScript, nodePath }) {
  return {
    mcpServers: {
      kavach: {
        type: 'stdio',
        command: nodePath || 'node',
        args: [serverScript],
        // Inherit the Core-provided verification key from the launched agent.
        // No credential belongs in a config file the agent can read.
        env: {},
      },
    },
  };
}

// The flags that bind the runtime to KAVACH's mediation. A duplicate is a
// bypass, not a preference: the last parser wins, and the user-supplied copy
// could point at a settings file that removes the hook.
export const CLAUDE_MANAGED_FLAGS = Object.freeze([
  '--settings', '--mcp-config', '--strict-mcp-config', '--setting-sources',
]);

export function assertManagedClaudeArgs(args) {
  if (!Array.isArray(args)) throw new Error('Claude launch arguments must be an array');
  const counts = new Map(CLAUDE_MANAGED_FLAGS.map((flag) => [flag, 0]));
  for (const raw of args) {
    const arg = String(raw);
    const flag = arg.includes('=') ? arg.slice(0, arg.indexOf('=')) : arg;
    if (!counts.has(flag)) continue;
    if (flag === '--strict-mcp-config' && arg.includes('=')) {
      throw new Error('--strict-mcp-config does not take a value');
    }
    counts.set(flag, counts.get(flag) + 1);
  }
  for (const flag of CLAUDE_MANAGED_FLAGS) {
    const count = counts.get(flag);
    if (count !== 1) throw new Error(`${flag} must be given exactly once (got ${count})`);
  }
  return args;
}

// The staged paths are absolute and resolved once, here, so the settings file
// and the argv cannot disagree about which hook the runtime will execute.
export function buildStagedClaudeConfig({ stageDir, nodePath }) {
  if (typeof stageDir !== 'string' || !path.isAbsolute(stageDir)) {
    throw new Error('buildStagedClaudeConfig requires an absolute stage directory');
  }
  const hookScript = path.join(stageDir, 'src', 'native', 'kavach-claude-hook.js');
  const serverScript = path.join(stageDir, 'src', 'native', 'kavach-mcp-serve.js');
  return {
    hookScript,
    serverScript,
    settingsPath: path.join(stageDir, 'settings.json'),
    mcpPath: path.join(stageDir, 'mcp.json'),
    settings: buildManagedSettings({ hookScript, nodePath }),
    mcp: buildManagedMcpConfig({ serverScript, nodePath }),
  };
}

export function createClaudeCodeAdapter({
  claudePath,
  minMajor = CLAUDE_MIN_MAJOR,
  versionRunner,
  pathFinder = findOnPath,
} = {}) {
  const runVersion = versionRunner || ((executable) => execFileSync(
    executable, ['--version'], { encoding: 'utf8', timeout: 8000 },
  ));

  const resolve = () => resolveClaudePath(claudePath || pathFinder('claude') || undefined);

  return defineAdapter({
    id: CLAUDE_ADAPTER_ID,
    version: '1.0.0',
    kind: 'coding-agent',
    capabilities: [CAPABILITY_OPERATIONS.FS_READ, CAPABILITY_OPERATIONS.TOOL_EXEC],
    declared: COMPAT_LEVELS.L1,
    resolveExecutable: () => resolve(),

    // Claude needs generated settings and MCP files whose paths the launcher
    // owns. The adapter states the argv shape it requires; it never invents a
    // path and never supplies its own hook.
    launchArgs: (args = []) => {
      if (!Array.isArray(args) || args.some((a) => typeof a !== 'string')) {
        throw new Error('launch args must be an array of strings');
      }
      for (const required of ['--settings', '--mcp-config', '--strict-mcp-config', '--setting-sources']) {
        if (!args.includes(required)) {
          throw new Error(`managed Claude launch is missing ${required}: mediation would be incomplete`);
        }
      }
      return [...args];
    },

    validateRuntime: () => {
      let executable;
      try {
        executable = resolve();
      } catch (err) {
        return { ok: false, code: 'CLAUDE_EXECUTABLE_NOT_FOUND', reason: err.message };
      }
      let output;
      try {
        output = runVersion(executable);
      } catch (err) {
        return { ok: false, code: 'CLAUDE_VERSION_UNREADABLE', reason: `could not run ${executable} --version: ${err.message}` };
      }
      const version = parseVersion(output);
      if (!version) {
        return { ok: false, code: 'CLAUDE_VERSION_UNREADABLE', reason: `unrecognised version output: ${String(output).trim().slice(0, 80)}` };
      }
      if (version.major < minMajor) {
        return {
          ok: false,
          code: 'CLAUDE_VERSION_UNSUPPORTED',
          reason: `Claude Code ${version.raw} is older than the supported major ${minMajor}`,
        };
      }
      return { ok: true, version: version.raw, executable };
    },

    // Translation, not authorization: the request still has to survive the
    // contract validator, and for a read the Core's containment and openat
    // checks. A tool grant carries no content and never will.
    translateToolRequest: ({ tool, args = {} } = {}) => {
      const operation = TOOL_CAPABILITIES[tool];
      if (!operation) {
        return { ok: false, code: 'UNSUPPORTED_CAPABILITY', reason: `tool "${String(tool)}" has no capability translation` };
      }
      if (operation === CAPABILITY_OPERATIONS.FS_READ) {
        if (typeof args.path !== 'string' || args.path.length === 0) {
          return { ok: false, code: 'MALFORMED_RESOURCE', reason: 'read tool call carries no path' };
        }
        return { ok: true, operation, resource: { type: 'path', value: args.path } };
      }
      return { ok: true, operation, resource: { type: 'command', value: tool } };
    },

    supportedCapabilities: () => [...new Set(Object.values(TOOL_CAPABILITIES))],
    integrationFeatures: () => INTEGRATION_FEATURES.map((f) => ({ ...f })),

    // Claude Desktop is not integrated and is not classified: claiming L0-none
    // for it would imply a measurement this phase did not make.
    desktop: {
      declared: COMPAT_LEVELS.UNSUPPORTED,
      status: 'NOT_CLASSIFIED',
      reason: 'Claude Desktop is out of scope for Phase I-C; no managed path was measured',
      evidence: 'PHASE-I-C-CLAUDE-CODE-ADAPTER.md',
    },

    diagnostics: () => {
      try {
        const executable = resolve();
        const version = parseVersion(runVersion(executable));
        return {
          executable,
          version: version ? version.raw : null,
          minMajor,
          capabilities: [...new Set(Object.values(TOOL_CAPABILITIES))],
          readTool: CLAUDE_READ_TOOL,
          tools: Object.keys(TOOL_CAPABILITIES),
          features: INTEGRATION_FEATURES.map((f) => ({ id: f.id, proven: f.proven })),
        };
      } catch (err) {
        return { error: err.message };
      }
    },
  });
}

export function describeInstalledClaude({ claudePath } = {}) {
  try {
    const executable = resolveClaudePath(claudePath);
    const stat = fs.statSync(executable);
    return { found: true, executable, size: stat.size, dir: path.dirname(executable) };
  } catch (err) {
    return { found: false, error: err.message };
  }
}

#!/usr/bin/env node
'use strict';

// `kavach t3 ...` — read-only Terminal 3 agent integration commands.
//
// These commands never create organisations or agents, never update delegation
// and never move credits. They verify identity, contract, delegation, a
// delegated `check` invocation, and the platform activity entry that proves it.
// Credentials stay in the environment and are never printed.

import fs from 'node:fs';
import {
  T3AgentClient,
  T3AgentError,
  T3_AGENT_ERROR_CODES,
  sanitizeText,
} from '../src/adapters/t3/t3-agent-client.js';

const USAGE = `KAVACH T3 agent integration (testnet, read-only)

Usage: kavach t3 <command> [options]

Commands:
  status          Owner-side discovery: tenant, organisations, agents, contracts, balance, grants
  agent-status    Agent-side identity (whoami) and delegation verdict for contract 1281
  describe        Describe the vault contract visible to the agent
  check --rules <file> | --rules-json <json> | --input <file>
                  Invoke the contract's check function as the agent, then verify the activity entry
  verify          Read the activity log for a prior agent check

Environment:
  T3N_API_KEY              Owner/tenant credential (read-only discovery and activity log)
  T3_AGENT_API_KEY         Agent credential (separate from T3N_API_KEY; required for agent calls)
  T3_TENANT_DID            Expected tenant DID (verified against the platform, never assumed)
  T3_ORGANISATION_DID      Organisation DID the agent must belong to
  T3_AGENT_DID             Expected agent DID
  T3_AGENT_CONTRACT_ID     Contract id (default: 1281)
  T3_AGENT_CONTRACT_NAME   Canonical z:<tid>:<tail> contract name, when discovery is ambiguous
  T3_AGENT_CONTRACT_VERSION Contract version, when not resolved through describe

Options:
  --contract-id <n>  --contract-name <name>  --contract-version <v>
  --tenant-did <did> --org-did <did> --agent-did <did>
  --expect-custom k=v (repeatable, verify/check activity custom labels)
  --since-seq <n> (verify: only entries after this seq_no; default 0)
  --limit <n> (verify: activity page size)
  --no-verify (check: skip activity verification; never reports verified)
`;

function parseArgs(args) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!arg.startsWith('--')) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    let key;
    let value;
    if (eq !== -1) {
      key = arg.slice(2, eq);
      value = arg.slice(eq + 1);
    } else {
      key = arg.slice(2);
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        value = next;
        i += 1;
      } else {
        value = true;
      }
    }
    if (key === 'expect-custom') {
      if (!flags.expectCustom) flags.expectCustom = [];
      flags.expectCustom.push(value);
    } else {
      flags[key] = value;
    }
  }
  return { positional, flags };
}

function parseCustomFlags(list) {
  if (!Array.isArray(list) || list.length === 0) return null;
  const out = {};
  for (const item of list) {
    const idx = String(item).indexOf('=');
    if (idx <= 0) {
      throw new T3AgentError(T3_AGENT_ERROR_CODES.INVALID_INPUT, '--expect-custom must be key=value');
    }
    out[item.slice(0, idx)] = item.slice(idx + 1);
  }
  return out;
}

function buildConfig(env, flags) {
  return {
    environment: flags.environment || env.T3_AGENT_ENVIRONMENT || 'testnet',
    contractId: flags['contract-id'] || env.T3_AGENT_CONTRACT_ID || '1281',
    contractName: flags['contract-name'] || env.T3_AGENT_CONTRACT_NAME || null,
    contractVersion: flags['contract-version'] || env.T3_AGENT_CONTRACT_VERSION || null,
    expectedTenantDid: flags['tenant-did'] || env.T3_TENANT_DID || null,
    expectedAgentDid: flags['agent-did'] || env.T3_AGENT_DID || null,
    organisationDid: flags['org-did'] || env.T3_ORGANISATION_DID || null,
  };
}

function readJsonInput(src) {
  if (typeof src !== 'string' || src.length === 0) {
    throw new T3AgentError(T3_AGENT_ERROR_CODES.INVALID_INPUT, 'Provide --rules <file>, --rules-json <json> or --input <file>');
  }
  let text = src;
  if (!src.trim().startsWith('{') && fs.existsSync(src)) {
    text = fs.readFileSync(src, 'utf8');
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new T3AgentError(T3_AGENT_ERROR_CODES.INVALID_INPUT, 'Input is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new T3AgentError(T3_AGENT_ERROR_CODES.INVALID_INPUT, 'Input must be a JSON object');
  }
  return parsed;
}

function writeJson(write, value) {
  write(JSON.stringify(value, null, 2));
}

export async function runT3AgentCommand(args = [], deps = {}) {
  const env = deps.env || process.env;
  const write = deps.write || ((line) => { process.stdout.write(`${line}\n`); });
  const { positional, flags } = parseArgs(args);
  const command = positional[0];
  const secrets = [env.T3N_API_KEY, env.T3_AGENT_API_KEY].filter((v) => typeof v === 'string' && v.length > 0);

  const fail = (code, message) => {
    writeJson(write, {
      ok: false,
      command: command || null,
      error: { code, message: sanitizeText(message, secrets) },
    });
    return 1;
  };

  if (!command || command === 'help' || flags.help) {
    write(USAGE);
    return command === 'help' || flags.help ? 0 : 1;
  }

  let client;
  try {
    const config = buildConfig(env, flags);
    client = deps.client || new T3AgentClient(config, { env, sdk: deps.sdk || undefined });
  } catch (error) {
    return fail(error && error.code ? error.code : 'CLIENT_INIT_FAILED', error && error.message ? error.message : error);
  }

  try {
    switch (command) {
      case 'status': {
        const status = await client.ownerStatus();
        const ok = status.errors.length === 0;
        writeJson(write, { ok, command, ...status });
        return ok ? 0 : 1;
      }

      case 'agent-status': {
        const whoami = await client.whoami();
        const result = {
          ok: true,
          command,
          environment: configEnvironmentOf(client),
          whoami,
          contract: null,
          delegation: null,
          errors: [],
        };
        try {
          const contract = await client.describeContract({ contractName: flags['contract-name'] });
          result.contract = contract;
          try {
            const delegation = await client.checkDelegation({
              contractName: contract.contract,
              functions: ['check'],
              piiDid: flags['tenant-did'] || env.T3_TENANT_DID || undefined,
              whoami,
            });
            result.delegation = delegation;
            if (!delegation.authorised) result.ok = false;
          } catch (error) {
            result.errors.push({
              step: 'checkDelegation',
              code: error && error.code ? error.code : 'DELEGATION_CHECK_FAILED',
              message: sanitizeText(error && error.message ? error.message : error, secrets),
            });
            result.ok = false;
          }
        } catch (error) {
          result.errors.push({
            step: 'describeContract',
            code: error && error.code ? error.code : 'CONTRACT_DESCRIBE_FAILED',
            message: sanitizeText(error && error.message ? error.message : error, secrets),
            details: error && error.details ? error.details : null,
          });
          result.ok = false;
        }
        writeJson(write, result);
        return result.ok ? 0 : 1;
      }

      case 'describe': {
        const contract = await client.describeContract({
          contractName: flags['contract-name'],
          version: flags['contract-version'],
        });
        writeJson(write, { ok: true, command, environment: configEnvironmentOf(client), contract });
        return 0;
      }

      case 'check': {
        const source = flags.input || flags.rules || flags['rules-json'];
        const input = readJsonInput(source);
        const expectedCustom = parseCustomFlags(flags.expectCustom);
        const invocation = await client.invokeCheck({
          input,
          contractName: flags['contract-name'],
          contractVersion: flags['contract-version'],
          piiDid: flags['tenant-did'] || env.T3_TENANT_DID || undefined,
          expectedCustom,
        });

        if (flags['no-verify'] === true) {
          writeJson(write, {
            ok: true,
            command,
            invocation,
            verification: { verified: false, reason: 'VERIFICATION_SKIPPED_BY_FLAG' },
          });
          return 0;
        }

        if (invocation.baselineSeq === null) {
          const message = 'T3N_API_KEY is required to verify the activity entry for a check invocation';
          writeJson(write, {
            ok: false,
            command,
            invocation,
            verification: { verified: false, reason: T3_AGENT_ERROR_CODES.TENANT_CREDENTIAL_MISSING, message },
            error: { code: T3_AGENT_ERROR_CODES.TENANT_CREDENTIAL_MISSING, message },
          });
          return 1;
        }

        const verification = await client.verifyActivity({
          sinceSeq: invocation.baselineSeq,
          agentDid: invocation.agentDid,
          contractName: invocation.contractName,
          functionName: invocation.functionName,
          piiDid: invocation.piiDid,
          expectedCustom,
        });
        writeJson(write, {
          ok: verification.verified === true,
          command,
          invocation: {
            agentDid: invocation.agentDid,
            contractName: invocation.contractName,
            contractId: invocation.contractId,
            contractVersion: invocation.contractVersion,
            functionName: invocation.functionName,
            piiDid: invocation.piiDid,
            answers: invocation.answers,
            custom: invocation.custom,
            baselineSeq: invocation.baselineSeq,
          },
          verification,
        });
        return verification.verified === true ? 0 : 1;
      }

      case 'verify': {
        const whoami = await client.whoami();
        const sinceSeq = flags['since-seq'] !== undefined ? Number(flags['since-seq']) : 0;
        if (!Number.isInteger(sinceSeq) || sinceSeq < 0) {
          return fail(T3_AGENT_ERROR_CODES.INVALID_INPUT, '--since-seq must be a non-negative integer');
        }
        const limit = flags.limit !== undefined ? Number(flags.limit) : 50;
        if (!Number.isInteger(limit) || limit <= 0) {
          return fail(T3_AGENT_ERROR_CODES.INVALID_INPUT, '--limit must be a positive integer');
        }
        const expectedCustom = parseCustomFlags(flags.expectCustom);
        const contractName = (flags['contract-name'] || (client.config && client.config.contractName))
          ? await client.resolveContractName({ whoami })
          : null;
        const verification = await client.verifyActivity({
          sinceSeq,
          agentDid: whoami.did,
          contractName,
          functionName: flags.function || 'check',
          piiDid: flags['tenant-did'] || env.T3_TENANT_DID || undefined,
          expectedCustom,
          limit,
        });
        writeJson(write, {
          ok: verification.verified === true,
          command,
          agentDid: whoami.did,
          verification,
        });
        return verification.verified === true ? 0 : 1;
      }

      default:
        write(USAGE);
        return fail('UNKNOWN_COMMAND', `Unknown kavach t3 command: ${command}`);
    }
  } catch (error) {
    const code = error instanceof T3AgentError || (error && error.code) ? error.code : 'T3_AGENT_COMMAND_FAILED';
    const message = error && error.message ? error.message : String(error);
    if (code === T3_AGENT_ERROR_CODES.CONTRACT_NAME_UNRESOLVED && error.details) {
      writeJson(write, {
        ok: false,
        command,
        error: { code, message: sanitizeText(message, secrets), details: error.details },
      });
      return 1;
    }
    return fail(code, message);
  }
}

function configEnvironmentOf(client) {
  return client && client.config ? client.config.environment : 'testnet';
}

if (process.argv[1] && process.argv[1].endsWith('t3-agent-cli.js')) {
  runT3AgentCommand(process.argv.slice(2))
    .then((code) => { process.exitCode = code; })
    .catch((error) => {
      console.error(sanitizeText(error && error.message ? error.message : error));
      process.exitCode = 1;
    });
}

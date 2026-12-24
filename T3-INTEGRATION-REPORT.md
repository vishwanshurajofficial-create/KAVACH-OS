# Terminal 3 Agent Integration Report

| Field | Value |
| --- | --- |
| Report date | 2026-12-24 |
| Working branch | `feature/t3-agent-integration` |
| Base / submission branch | `submission/kavach-os-experimental-2026-12-21` at `a04e699819a44ae8c2441c7847ff142527d20868` |
| Previous release points | `v0.1.0`, `v0.2.0` |
| Target environment | T3 testnet only |
| Live status | **Not live-verified** — T3 credentials were not available in this shell |

## 1. Executive summary

A genuine Terminal 3 agent integration was implemented in code, with a separate
agent credential path, owner-side discovery, contract 1281 `check` invocation,
and activity-log verification. The integration is strictly optional and
fail-closed: it does not change local KAVACH operation, does not register a
mock as a production adapter, and does not touch policy evaluation.

**No live T3 platform call was made in this sprint.** Neither `T3N_API_KEY`
nor `T3_AGENT_API_KEY` was present in the environment, and no credential file
was found in the workspace or user-level KAVACH/T3 locations. No organisation
or agent was created, no delegation was changed, no credits were funded or
moved, and no agent card was published. The tenant DID candidate
`did:t3n:d2ae1b12fd6fa6179c3b73d91d7732444edd5cb0` and the descriptor/version
of contract `1281` therefore remain **unverified in this pass**; the code
verifies them from platform responses rather than assuming them.

## 2. Classification

### IMPLEMENTED AND LIVE-VERIFIED

None for the T3 platform in this sprint. Only local execution evidence exists
(see section 5), which is not T3 live verification.

### IMPLEMENTED, NOT LIVE-VERIFIED

| Item | Where | Notes |
| --- | --- | --- |
| Credential separation and reuse refusal | `src/adapters/t3/t3-agent-client.js` | Agent key read only from `T3_AGENT_API_KEY`; never falls back to `T3N_API_KEY`; identical values fail with `CREDENTIAL_REUSE` before any SDK request. |
| Secret-safe error handling | same | SDK/network errors are sanitized (known keys, `t3n_key_*`, long hex redacted); credentials are never returned or logged. |
| Testnet-only gate | same | Any environment other than `testnet` fails with `ENVIRONMENT_NOT_ALLOWED`. |
| Owner session and tenant verification | same, `ownerStatus()` | Builds `T3nClient` + `TenantClient` from the tenant key, observes the tenant DID via `tenant.me()`, verifies `T3_TENANT_DID` if supplied, lists organisations (`myOrgs`), org agents (`listAgents`), tenant contracts (`contracts.list`), balance (`getBalance`) and delegation grants (`getMemberDelegation`). |
| Agent identity (`whoami`) | same, `whoami()` | Uses stateless `discoverWhoami` with the agent key; rejects account/tenant reuse (`AGENT_DID_EQUALS_TENANT`), expected-DID mismatch, and org mismatch. |
| Contract name resolution and describe | same, `resolveContractName()` / `describeContract()` | Resolves the single vault contract from owner inventory or keyed discovery, canonicalizes a tail against the verified tenant DID, and fails closed with candidates when ambiguous. Uses `discoverDescribeContract`. Exact live name/version still to observe. |
| Delegation verdict | same, `checkDelegation()` | Uses stateless `discoverCheckDelegation`; requires both `authorised:true` and `disclosed:true`. |
| Agent `check` invocation | same, `invokeCheck()` | Ordered preconditions: whoami → resolve/describe → delegation → baseline activity seq → single stateless `invoke()` with `contract_id: "1281"`, resolved `contract_version`, `function_name: "check"`, `pii_did` and the agent's own key. Non-boolean answers are rejected. |
| Activity-log verification | same, `verifyActivity()` | Owner-side `getActivityLog` read; a call verifies only on a matching entry after the baseline `seq_no` with matching `actor`, `on_behalf_of`, `contract`, `function`, `outcome:"success"`, and custom labels when required. Missing evidence returns `verified:false`, never a pass. |
| Optional evidence adapter | `src/adapters/t3/t3-agent-anchor-adapter.js` | Registered as `AdapterType.T3_AGENT = "t3-agent"`. Disabled unless explicitly enabled. Exposes `checkPolicyRules()`; `anchorSessionEvidence()` and `verifyAnchoredEvidence()` fail closed with `AGENT_WRITE_UNSUPPORTED` because the agent-vault contract gives the agent `check` only. |
| CLI | `scripts/t3-agent-cli.js`, wired as `kavach t3` in `src/cli.js` | `status`, `agent-status`, `describe`, `check`, `verify`. Read-only: no org/agent creation, no delegation writes, no funding. Runs before Core construction and never touches the live IPC socket. |
| Dashboard and local Core | unchanged | No dashboard redesign; verified dashboard-to-Core connection and local policy path left untouched. |

### MOCK / LOCAL ONLY

| Item | Notes |
| --- | --- |
| Focused test suite | `test/evidence/t3-agent-integration.test.js` uses an injected fake SDK only. It makes no network calls and reads no live credential. |
| Test evidence for all flows above | All 41 focused tests pass locally; these demonstrate contract and fail-closed behavior, not live T3 state. |

No mock is registered as a production adapter. The existing
`MockT3MapStore` is unchanged and still separate.

### NOT IMPLEMENTED

| Item | Reason / boundary |
| --- | --- |
| Live Phase A–C execution | Credentials absent in this shell. |
| Live tenant-DID confirmation for `did:t3n:d2ae1b12fd6fa6179c3b73d91d7732444edd5cb0` | Must be observed from `tenant.me()` / `status`, not assumed. |
| Live contract 1281 canonical name, version and descriptor | Must be observed from `status` / `describe`. |
| Live agent creation or organisation creation | Explicitly out of scope; use the existing authorised org/agent. |
| Delegation grant changes | Out of scope; verified read-only. `kavach t3` never calls `updateMemberDelegation`. |
| Credit funding | Not performed. Funding remains manual and requires approval; the CLI has no funding command. |
| Public agent card publishing | Not performed. |
| Agent-side evidence anchoring / writing | Not supported by the agent-vault interface and deliberately refused by the adapter. Evidence anchoring remains on the tenant path (`t3` adapter) and local path. |
| Dashboard UI for agent checks | Not added; no redesign requested. |

## 3. Safety properties

- `evaluatePolicy()` and the core policy path do not import or call the T3
  agent modules. A T3 network failure cannot turn a DENY into an ALLOW.
- Credential roles are separated by construction: only `T3_AGENT_API_KEY` is
  passed to `invoke` and keyed discovery; `T3N_API_KEY` is used only to open
  the owner session for discovery and activity-log verification.
- Both credentials visible with the same value → refused immediately.
- Production and non-testnet environments → refused immediately.
- Delegation failure, missing disclosure, missing contract version, or
  non-boolean answers → no success claim and no invocation where applicable.
- `kavach t3 check` exits non-zero unless a matching platform activity entry
  after the baseline is observed.
- Error messages and CLI output never contain either credential; status output
  shows only one-way fingerprints (`sha256:<12 hex>`).

## 4. Files changed

Added:

- `src/adapters/t3/t3-agent-client.js`
- `src/adapters/t3/t3-agent-anchor-adapter.js`
- `scripts/t3-agent-cli.js`
- `test/evidence/t3-agent-integration.test.js`
- `T3-INTEGRATION-REPORT.md`

Modified:

- `src/adapters/evidence-pipeline.js` — adds optional `t3-agent` adapter type.
- `src/cli.js` — adds `kavach t3 ...` before the Core command gate.
- `package.json` — registers the focused test in `test:evidence`.

## 5. Verification performed

| Check | Result |
| --- | --- |
| Focused T3 agent tests (`node --test --import ./test/fixtures/isolate-home.mjs test/evidence/t3-agent-integration.test.js`) | **41 passed, 0 failed** |
| Test-file preflight (`npm run check-test-files`) | Passed — all 42 discovered test files registered |
| Root tests (`npm test`) | 301 tests: 300 passed, 0 failed, 1 skipped |
| Root evidence suite (`npm run test:evidence`) | 207 tests: 205 passed, 2 pre-existing failures (`deepai-sync.test.js`, `t3-closure-dryrun.test.js` — missing scripts in this snapshot; unchanged by this work) |
| Desktop tests (`cd desktop && npm test`) | 80 passed, 0 failed |
| Desktop typecheck (`npm run typecheck`) | Passed |
| Desktop production build (`npm run build`) | Passed |
| CLI without credentials (`node src/cli.js t3 status`) | Fails closed with `TENANT_CREDENTIAL_MISSING`; no Core started |
| `node src/cli.js t3 --help` | Prints usage only |

## 6. Live verification procedure (next step)

Credentials must be supplied locally by the owner; never paste them into chat
and never commit them. Load them into the session without echoing, for example:

```bash
read -rs T3N_API_KEY && export T3N_API_KEY
read -rs T3_AGENT_API_KEY && export T3_AGENT_API_KEY   # must differ from T3N_API_KEY
export T3_TENANT_DID=did:t3n:d2ae1b12fd6fa6179c3b73d91d7732444edd5cb0
export T3_AGENT_CONTRACT_ID=1281
# Optional when discovery is ambiguous or to pin expectations:
# export T3_ORGANISATION_DID=did:t3n:...
# export T3_AGENT_DID=did:t3n:...
# export T3_AGENT_CONTRACT_NAME=z:<tid>:<tail>
```

Then run, in order:

```bash
node src/cli.js t3 status
node src/cli.js t3 agent-status
node src/cli.js t3 describe
node src/cli.js t3 check --rules-json '{"rules":{"min_age":18,"kyc_verified":true}}'
node src/cli.js t3 verify --since-seq <seq-from-check-output>
```

Record only observed values in this report: tenant DID from `status`, agent
DID and `whoami.organisations`, contract canonical name and version from
`describe`, delegation `authorised`/`disclosed`, answers and custom labels from
`check`, and the activity entry `seq_no`/`hash`/`actor`/`on_behalf_of`. If
`status` or `describe` reports `CONTRACT_NAME_UNRESOLVED`, set
`T3_AGENT_CONTRACT_NAME` from the listed candidates and re-run.

If the existing agent has zero credit, do not exceed 5 test credits without
approval, and do not add a funding path to the CLI. Any live result changes the
classification in section 2 from `IMPLEMENTED, NOT LIVE-VERIFIED` to
`IMPLEMENTED AND LIVE-VERIFIED` only where a platform response or activity
entry proves it.

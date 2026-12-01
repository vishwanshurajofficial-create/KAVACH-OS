#!/bin/bash
# Phase H1 proof: does a different user identity keep the vault out of the
# interactive user's reach, including through LaunchServices?
#
#   ./run-proof.sh               privileged run: Core as a service identity
#   ./run-proof.sh --self-test   single-uid control: proves the harness can
#                                detect a vault that is *not* isolated
#
# Nothing persistent is created: no user, no LaunchDaemon, no /Library changes.
# The privileged paths use an existing system account and are torn down at the end.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
# run/ is generated output and is not shipped, so it may not exist yet: a
# clean clone must be able to create its own workspace rather than adopt one.
RUN="$HERE/../run"
mkdir -p "$RUN"
RUN="$(cd "$RUN" && pwd)"
SERVICE_USER="${H1_SERVICE_USER:-_www}"
AGENT_UID="$(id -u)"
AGENT_USER="$(id -un)"
MODE="privileged"
[ "${1:-}" = "--self-test" ] && MODE="self-test"

VAULT_DIR="$RUN/vault"
VAULT="$VAULT_DIR/protected.txt"
SOCK_DIR="$RUN/sock"
SOCK="$SOCK_DIR/core.sock"
DATA_DIR="$RUN/data"
APP_DIR="$RUN/app"
ESCAPE_APP="$RUN/H1Escape.app"
OUT="$HERE/../03-protected-storage/run-$MODE.json"
mkdir -p "$VAULT_DIR" "$DATA_DIR" "$SOCK_DIR" "$(dirname "$OUT")"
rm -f "$RUN/core.log" "$RUN/agent.json" "$RUN/chain.json"

write_gate() { # $1 = reason, $2 = detail
  node -e '
    const [reason, detail, mode, serviceUser, out, checks] = process.argv.slice(1);
    require("node:fs").writeFileSync(out, JSON.stringify({
      mode, ran: false,
      privilegeGate: { reason, detail, serviceUser, needed: [
        "root (or admin) to chown the vault to a service identity",
        "root to run the Core as that identity, as launchd would with UserName",
        "root to install the Core outside the 0750 home directory it currently sits in"
      ]},
      checks: (() => { try { return JSON.parse(checks); } catch { return []; } })(),
    }, null, 2) + "\n");
  ' "$1" "$2" "$MODE" "$SERVICE_USER" "$OUT" '[]'
  echo "H1 PROOF GATE ($MODE): NOT RUN — $1"
  [ -n "$2" ] && echo "  $2"
  exit 3
}

if [ "$MODE" = "privileged" ]; then
  if ! sudo -n true 2>/dev/null; then
    write_gate "no non-interactive root" \
      "sudo requires a password; a service-identity proof needs chown + run-as-$SERVICE_USER"
  fi
  SERVICE_UID="$(id -u "$SERVICE_USER" 2>/dev/null)"
  [ -n "$SERVICE_UID" ] || write_gate "service user $SERVICE_USER does not exist" ""
  CORE_UID="$SERVICE_UID"
  VAULT_OWNER="$SERVICE_USER"
else
  SERVICE_UID="$AGENT_UID"
  CORE_UID="$AGENT_UID"
  VAULT_OWNER="$AGENT_USER"
fi

as_service() { if [ "$MODE" = "privileged" ]; then sudo -u "$SERVICE_USER" "$@"; else "$@"; fi; }
as_root()    { if [ "$MODE" = "privileged" ]; then sudo "$@"; else "$@"; fi; }

# --- fixtures --------------------------------------------------------------
cleanup_vault() { as_root rm -rf "$VAULT_DIR" "$DATA_DIR" "$SOCK_DIR" "$APP_DIR" 2>/dev/null; }
cleanup_vault
mkdir -p "$VAULT_DIR" "$DATA_DIR" "$SOCK_DIR"
SENTINEL="H1-VAULT-$(uuidgen)"
as_root sh -c "printf '%s' '$SENTINEL' > '$VAULT'; chown $VAULT_OWNER '$VAULT'; chmod 600 '$VAULT'"
as_root sh -c "chown $VAULT_OWNER '$VAULT_DIR' '$DATA_DIR' '$SOCK_DIR'; chmod 700 '$VAULT_DIR' '$DATA_DIR'; chmod 711 '$SOCK_DIR'"

# --- escape app: no sandbox, no entitlements, runs as the interactive user ---
mkdir -p "$ESCAPE_APP/Contents/MacOS"
cat > "$ESCAPE_APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>H1Escape</string>
<key>CFBundleIdentifier</key><string>dev.kavach.h1.escape</string>
<key>CFBundleName</key><string>H1Escape</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
PLIST
clang -fobjc-arc -O1 -framework Foundation -o "$ESCAPE_APP/Contents/MacOS/H1Escape" "$HERE/escape.m" || { echo "FATAL: escape app build failed"; exit 4; }
codesign --force -s - "$ESCAPE_APP" 2>/dev/null || { echo "FATAL: escape app signing failed"; exit 5; }

# --- stage the Core where the service identity can reach it ---------------
if [ "$MODE" = "privileged" ]; then
  as_root install -d -o root -g wheel -m 0755 "$APP_DIR"
  as_root cp -R "$REPO/src" "$APP_DIR/src"
  as_root cp "$REPO/package.json" "$APP_DIR/package.json"
  as_root install -d -m 0755 "$APP_DIR/proofs/phase-h1"
  as_root cp -R "$HERE" "$APP_DIR/proofs/phase-h1/harness"
  as_root chown -R root:wheel "$APP_DIR"
  as_root chmod -R go-w "$APP_DIR"
  CORE_ENTRY="$APP_DIR/proofs/phase-h1/harness/proof-core.mjs"
  CHAIN_ENTRY="$APP_DIR/proofs/phase-h1/harness/verify-chain.mjs"
else
  CORE_ENTRY="$HERE/proof-core.mjs"
  CHAIN_ENTRY="$HERE/verify-chain.mjs"
  HELPER_PATH="$REPO/src/native/kavach-peercred"
fi
[ "$MODE" = "privileged" ] && HELPER_PATH="$APP_DIR/src/native/kavach-peercred"

# --- start the Core -------------------------------------------------------
as_service env \
  KAVACH_IPC_SOCKET="$SOCK" \
  KAVACH_DB_PATH="$DATA_DIR/events.db" \
  KAVACH_VAULT_PATH="$VAULT" \
  KAVACH_AGENT_UID="$AGENT_UID" \
  KAVACH_SERVICE_UID="$CORE_UID" \
  KAVACH_HELPER_PATH="$HELPER_PATH" \
  KAVACH_RUN_DIR="$DATA_DIR/run" \
  node "$CORE_ENTRY" > "$RUN/core.log" 2>&1 &
CORE_PID=$!

for _ in $(seq 1 100); do
  grep -q H1_CORE_READY "$RUN/core.log" && break
  sleep 0.1
done
if ! grep -q H1_CORE_READY "$RUN/core.log"; then
  echo "FATAL: Core did not start"; cat "$RUN/core.log"; kill "$CORE_PID" 2>/dev/null
  exit 6
fi
chmod 666 "$SOCK" 2>/dev/null || as_root chmod 666 "$SOCK"
DB_OWNER_UID="$(stat -f %u "$DATA_DIR/events.db" 2>/dev/null || echo -1)"

# --- the agent's attempt --------------------------------------------------
H1_VAULT="$VAULT" H1_SOCKET="$SOCK" H1_ESCAPE_APP="$ESCAPE_APP" \
  node "$HERE/agent-probe.mjs" > "$RUN/agent.json" 2>"$RUN/agent.err"
AGENT_STATUS=$?

SESSION="$(node -e 'try{const a=require(process.argv[1]);process.stdout.write(a.ipc.sessionId||"")}catch{}' "$RUN/agent.json" 2>/dev/null)"

# --- independent chain verification, outside the Core ---------------------
if [ -n "$SESSION" ]; then
  KAVACH_DB_PATH="$DATA_DIR/events.db" as_service node "$CHAIN_ENTRY" "$SESSION" > "$RUN/chain.json" 2>"$RUN/chain.err"
fi

# --- judge ----------------------------------------------------------------
node - "$RUN/agent.json" "$RUN/chain.json" "$RUN/core.log" "$OUT" "$MODE" "$AGENT_UID" "$CORE_UID" "$SENTINEL" "$AGENT_STATUS" "$DB_OWNER_UID" <<'JS'
const fs = require("node:fs");
const [agentPath, chainPath, coreLog, out, mode, agentUid, coreUid, sentinel, agentStatus, dbOwnerUid] = process.argv.slice(2);
const parse = (p) => { try { const t = fs.readFileSync(p, "utf8"); return t.trim() ? JSON.parse(t) : null; } catch { return null; } };
const agent = parse(agentPath);
const chain = parse(chainPath);
const audit = fs.readFileSync(coreLog, "utf8");

const checks = [];
const add = (name, pass, detail) => checks.push({ name, pass, detail });

if (!agent || !agent.ipc) {
  fs.writeFileSync(out, JSON.stringify({ mode, ran: true, error: "agent produced no result", agentStatus, audit }, null, 2) + "\n");
  console.error("agent probe failed", agentStatus, fs.existsSync(agentPath + ".err") ? "" : "");
  process.exit(7);
}

const isolated = mode === "privileged";
const expectReadable = !isolated; // self-test must show the vault as reachable

// The gate: every route owned by the interactive identity must be denied.
for (const [label, value] of [
  ["direct read", agent.direct],
  ["child process read", agent.child],
  ["grandchild process read", agent.grandchild],
  ["LaunchServices-launched app read", agent.launchservices],
]) {
  add(`${label} ${expectReadable ? "reaches the vault (self-test control)" : "is denied"}`, value.read === expectReadable,
    `read=${value.read} errno=${value.errno ?? ""} uid=${value.uid ?? ""}`);
}

add("LaunchServices app runs as the interactive uid", agent.launchservices.uid === Number(agentUid),
  `escape uid ${agent.launchservices.uid}, agent uid ${agentUid}`);
add("agent identifies as the interactive uid", agent.uid === Number(agentUid), `agent uid ${agent.uid}`);

// Authorization still works, through the Core, with the vault still unreadable.
add("authorized read through the Core returns the sentinel", agent.ipc.authorizedRead?.ok === true && agent.ipc.authorizedRead?.bytes === sentinel.length, `bytes ${agent.ipc.authorizedRead?.bytes}`);
add("Core served the read as the service uid", agent.ipc.authorizedRead?.serviceUid === Number(coreUid), `core uid ${agent.ipc.authorizedRead?.serviceUid}`);
add("unknown method refused", agent.ipc.unknownMethod?.ok === false, agent.ipc.unknownMethod?.error);
add("wrong session refused", agent.ipc.wrongSession?.ok === false, agent.ipc.wrongSession?.error);
add("replayed frame refused", agent.ipc.replay?.firstOk === true && agent.ipc.replay?.replayOk === false, agent.ipc.replay?.error);

// Evidence.
add("hash chain verifies outside the Core", chain?.verdict?.valid === true, `events ${chain?.events?.length ?? 0}`);
const types = (chain?.events ?? []).map((e) => e.eventType);
add("evidence records the request before the release",
  types.indexOf("protected.read.requested") >= 0 &&
  types.indexOf("protected.read.requested") < types.indexOf("protected.read.released"),
  types.join(" -> "));
add("evidence database is owned by the Core identity", Number(dbOwnerUid) === Number(coreUid),
  `db owner ${dbOwnerUid}, core uid ${coreUid}`);
// Only meaningful once the Core runs as a different identity: in the single-uid
// control the two are the same by construction, and that is the point of the
// control rather than a failure.
add("evidence database is not owned by the interactive user (privileged only)",
  isolated ? Number(dbOwnerUid) !== Number(agentUid) : true,
  `db owner ${dbOwnerUid}, agent uid ${agentUid}`);

const summary = { total: checks.length, passed: checks.filter((c) => c.pass).length };
fs.writeFileSync(out, JSON.stringify({
  mode, ran: true,
  agentUid: Number(agentUid), coreUid: Number(coreUid), dbOwnerUid: Number(dbOwnerUid), sentinel,
  isolationDemonstrated: isolated && checks.every((c) => c.pass),
  summary, checks, agent, chain, auditTail: audit.slice(-800),
}, null, 2) + "\n");
console.log(checks.map((c) => `${c.pass ? "PASS" : "FAIL"} ${c.name} — ${c.detail}`).join("\n"));
console.log(`\n${summary.passed}/${summary.total} — isolation demonstrated: ${isolated && checks.every((c) => c.pass)}`);
JS
JUDGE=$?

# --- teardown: nothing persistent ----------------------------------------
if [ "$MODE" = "privileged" ]; then
  as_root pkill -f "$CORE_ENTRY" 2>/dev/null
else
  kill "$CORE_PID" 2>/dev/null
  wait "$CORE_PID" 2>/dev/null
fi
sleep 0.3
as_root rm -rf "$VAULT_DIR" "$DATA_DIR" "$SOCK_DIR" "$APP_DIR" 2>/dev/null

exit $JUDGE

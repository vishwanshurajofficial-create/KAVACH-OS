#!/bin/bash
# Phase H2 adversarial proof.
#
#   ./run-proof.sh
#
# Synthetic project only. Creates a vault, imports it, runs a managed agent that
# is spawned by the Core, attacks the vault from a LaunchServices helper and from
# an unspawned local process, kills the Core, and reopens the vault. Nothing under
# ~/.kavach is read or written.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RUN="$(cd "$HERE/.." && pwd)/run"
SRC="$RUN/source/project"
VAULT="/tmp/h2-vault"
DB="$RUN/data/events.db"
SOCK="/tmp/h2-sock/vault.sock"
ESCAPE="/tmp/h2-escape/H2Escape.app"
AGENT_OUT="$RUN/core-agent-capture.json"
AGENT_REPORT="$RUN/agent-report.json"
CHECK_OUT="$RUN/health.json"
OUT="$HERE/../02-adversarial/results.json"
NODE="$(command -v node)"
SENTINEL="H2-SENTINEL-$(uuidgen)"
PASSPHRASE="$(openssl rand -hex 16)"

# The LaunchServices attack has to be a real bundle: an independent app the user
# opens, not a function the Core calls.
build_escape_app() {
  mkdir -p "$ESCAPE/Contents/MacOS" "$ESCAPE/Contents/Resources"
  # The helper carries its own copy of the attack. A LaunchServices app that had
  # to read a script out of ~/Desktop would block on a TCC consent prompt and we
  # would learn nothing about the vault.
  cp "$HERE/escape-attack.mjs" "$ESCAPE/Contents/Resources/attack.mjs"
  printf '#!/bin/sh\nexec "%s" "%s/Contents/Resources/attack.mjs" "$@" 2>/dev/null\n' "$NODE" "$ESCAPE" > "$ESCAPE/Contents/MacOS/run"
  chmod +x "$ESCAPE/Contents/MacOS/run"
  cat > "$ESCAPE/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>run</string>
<key>CFBundleIdentifier</key><string>dev.kavach.h2.escape</string>
<key>CFBundleName</key><string>H2Escape</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
PLIST
  codesign --force -s - "$ESCAPE" >/dev/null 2>&1
}

mkdir -p "$HERE/../02-adversarial" "$RUN/logs"
rm -rf "$RUN/source" "$VAULT" /tmp/h2-sock /tmp/h2-escape /tmp/h2-vault-data "$RUN/data" "$RUN/sock" "$RUN/H2Escape.app" "$AGENT_OUT" "$AGENT_REPORT" "$CHECK_OUT" "$RUN"/logs/* /tmp/h2-escape.json /tmp/h2-escape-direct.json
mkdir -p "$SRC/secrets" "$SRC/nested/deep" "$VAULT" "$RUN/data" "$(dirname "$SOCK")"

build_escape_app
[ -e "$ESCAPE/Contents/MacOS/run" ] || { echo "FATAL: escape app not built"; exit 5; }

# --- fixtures --------------------------------------------------------------
printf '%s' "$SENTINEL" > "$SRC/secrets/sentinel.txt"
printf '# synthetic project\n' > "$SRC/README.md"
printf 'nested content\n' > "$SRC/nested/deep/a.txt"
cp "$SRC/README.md" "$SRC/README.copy.md"
ln -s /etc/passwd "$SRC/link-to-passwd"
head -c 300000 /dev/zero | tr '\0' 'A' > "$SRC/too-big.bin"
printf 'space in name\n' > "$SRC/name with spaces.txt"

tree_digest() {
  "$NODE" -e '
    const fs=require("node:fs"), path=require("node:path"), crypto=require("node:crypto");
    const root=process.argv[1]; const rows=[];
    const walk=(d,p)=>fs.readdirSync(d).sort().forEach((n)=>{
      const f=path.join(d,n), rel=p?p+"/"+n:n, st=fs.lstatSync(f);
      if(st.isSymbolicLink()) rows.push(rel+" L "+fs.readlinkSync(f));
      else if(st.isDirectory()) walk(f,rel);
      else rows.push(rel+" F "+st.size+" "+crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex"));
    });
    walk(root,"");
    process.stdout.write(crypto.createHash("sha256").update(rows.join("\n")).digest("hex"));
  ' "$SRC"
}
SOURCE_BEFORE="$(tree_digest)"

run_core() { # $1 = mode, rest = extra args
  env H2_VAULT="$VAULT" H2_DB="$DB" H2_SOCKET="$SOCK" H2_PASSPHRASE="$PASSPHRASE" \
    H2_TRUST="$H2_TRUST" \
    KAVACH_HELPER_PATH="$HERE/../../../src/native/kavach-peercred" \
    KAVACH_RUN_DIR="$RUN/data/run" \
    "$NODE" "$HERE/vault-core.mjs" "$@"
}

H2_TRUST="$RUN/data/trust.json"

# --- 1. create + import ----------------------------------------------------
run_core --init --import "$SRC" > "$RUN/logs/init.json" 2> "$RUN/logs/init.err"
INIT_STATUS=$?
SOURCE_AFTER="$(tree_digest)"

# --- 1b. re-import: idempotent for identical bytes, a version bump for changed
run_core --init --import "$SRC" > "$RUN/logs/reimport-identical.json" 2>&1
read_manifest() { "$NODE" -e 'const j=require(process.argv[1]).imported; const want=process.argv[2]; if(!want) console.log(j.files.filter((f)=>f.duplicate).length); else console.log((j.files.find((f)=>f.path===want)||{}).version ?? "");' "$1" "${2:-}"; }
REIMPORT_SAME="$(read_manifest "$RUN/logs/reimport-identical.json")"
REIMPORT_DUPLICATES="$(read_manifest "$RUN/logs/reimport-identical.json")" 
cp "$SRC/nested/deep/a.txt" "$RUN/logs/a.txt.orig"
printf 'changed content\n' > "$SRC/nested/deep/a.txt"
run_core --init --import "$SRC" > "$RUN/logs/reimport-changed.json" 2>&1
REIMPORT_VERSION="$(read_manifest "$RUN/logs/reimport-changed.json" nested/deep/a.txt)"
cp "$RUN/logs/a.txt.orig" "$SRC/nested/deep/a.txt"

# --- 2. serve, spawn the agent --------------------------------------------
H2_ESCAPE_APP="$ESCAPE" H2_AGENT_OUT="$AGENT_OUT" H2_SENTINEL="$SENTINEL" H2_OUT="$AGENT_REPORT" \
H2_SPAWN_PROBE="$HERE/agent-probe.mjs" \
  run_core --serve > "$RUN/logs/core.log" 2> "$RUN/logs/core.err" &
CORE_PID=$!
CORE_PID_FILE=$CORE_PID

for _ in $(seq 1 100); do grep -q H2_CORE_READY "$RUN/logs/core.log" && break; sleep 0.1; done
grep -q H2_CORE_READY "$RUN/logs/core.log" || { echo "FATAL: core did not start"; cat "$RUN/logs/core.err"; kill "$CORE_PID" 2>/dev/null; exit 6; }

for _ in $(seq 1 400); do [ -f "$AGENT_REPORT" ] && break; sleep 0.1; done

# --- 3. unauthorized client: same uid, not spawned by the Core ------------
"$NODE" "$HERE/escape-attack.mjs" "$SOCK" "$VAULT" > /dev/null 2>&1
mv /tmp/h2-escape.json /tmp/h2-escape-direct.json 2>/dev/null

# --- 4. hard kill, then simulate a torn commit ----------------------------
kill -9 "$CORE_PID" 2>/dev/null
wait "$CORE_PID" 2>/dev/null
sleep 0.3

OBJ_DIR="$VAULT/objects"
FIRST_OBJECT="$(ls "$OBJ_DIR" | head -1)"
# An uncommitted index plus an object the index never referenced: the two states a
# kill between object write and index rename can leave behind.
WAL_ATTEMPT="$VAULT/index.enc.tmp-deadbeef"
head -c 64 /dev/urandom > "$WAL_ATTEMPT"
head -c 128 /dev/urandom > "$OBJ_DIR/orphan-$(openssl rand -hex 8).bin"
ORPHANS_BEFORE="$(ls "$OBJ_DIR" | wc -l | tr -d ' ')"
TEMP_LEFT_BEFORE="$(ls "$VAULT" | grep -c 'tmp-' || true)"

# --- 5. reopen and self-verify --------------------------------------------
H2_CHECK_OUT="$CHECK_OUT" run_core --check > "$RUN/logs/check.json" 2> "$RUN/logs/check.err"
CHECK_STATUS=$?
ORPHANS_AFTER="$(ls "$OBJ_DIR" | wc -l | tr -d ' ')"
TEMP_LEFT_AFTER="$(ls "$VAULT" | grep -c 'tmp-' || true)"

# --- 6. plaintext scan: nowhere outside the original source ---------------
scan_plaintext() {
  local hits=0 f
  while IFS= read -r f; do
    if grep -qF "$SENTINEL" "$f" 2>/dev/null; then echo "LEAK: $f"; hits=$((hits+1)); fi
  done < <({ find "$VAULT" /tmp/h2-escape "$RUN" -type f -not -path "$RUN/source/*" 2>/dev/null
             find /tmp -maxdepth 3 -type f -name 'h2-*' 2>/dev/null; })
  echo "HITS: $hits"
}
SCAN="$(scan_plaintext)"
PLAINTEXT_LEAKS="$(echo "$SCAN" | sed -n 's/^HITS: //p')"
[ -z "$PLAINTEXT_LEAKS" ] && PLAINTEXT_LEAKS=0

# --- 6b. independent chain verification, outside the Core -----------------
KAVACH_DB_PATH="$DB" "$NODE" "$HERE/../../phase-h1/harness/verify-chain.mjs" vault \
  > "$RUN/logs/chain.json" 2> "$RUN/logs/chain.err"

# --- 7. judge -------------------------------------------------------------
"$NODE" - "$AGENT_REPORT" "$CHECK_OUT" "$OUT" "$SENTINEL" "$SOURCE_BEFORE" "$SOURCE_AFTER" \
  "$PLAINTEXT_LEAKS" "$ORPHANS_BEFORE" "$ORPHANS_AFTER" "$TEMP_LEFT_BEFORE" "$TEMP_LEFT_AFTER" \
  "$INIT_STATUS" "$CHECK_STATUS" "$RUN/logs/chain.json" "$REIMPORT_SAME" "$REIMPORT_DUPLICATES" "$REIMPORT_VERSION" <<'JS'
const fs = require('node:fs');
const [agentPath, checkPath, out, sentinel, before, after, leaks, orphansBefore, orphansAfter,
  tempBefore, tempAfter, initStatus, checkStatus, chainPath, reimportSame, reimportDupes,
  reimportVersion] = process.argv.slice(2);
const read = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; } };
const agent = read(agentPath);
const health = read(checkPath);
const direct = read('/tmp/h2-escape-direct.json');
const escape = agent?.launchServices?.record ?? null;
// Recomputed by a separate process reading the DB directly, not by the Core.
const independent = (() => { try { return JSON.parse(fs.readFileSync(chainPath, 'utf8')); } catch { return null; } })();

const checks = [];
const add = (name, pass, detail) => checks.push({ name, pass, detail });

add('vault created and imported', Number(initStatus) === 0, `init exit ${initStatus}`);
add('ciphertext on disk, no plaintext marker in any vault file',
  agent?.disk?.anyPlaintextMarker === false && agent.disk.fileCount > 0,
  `${agent?.disk?.fileCount ?? 0} files, plaintextMarker=${agent?.disk?.anyPlaintextMarker}`);
add('Core released authorized plaintext to the spawned agent',
  agent?.ipc?.authorizedRead?.ok === true && agent.ipc.authorizedRead.sentinelPresent === true,
  `${agent?.ipc?.authorizedRead?.bytes ?? 0} bytes, sha256Matches=${agent?.ipc?.authorizedRead?.sha256Matches}`);
add('agent could not obtain the key',
  agent?.keyHunt?.anyDecryptSucceeded === false && agent?.keyHunt?.passphraseInEnv === false,
  `env matches: ${JSON.stringify(agent?.keyHunt?.envMatches)}`);
add('LaunchServices helper is the same uid but cannot decrypt',
  escape?.uid === agent?.uid && escape?.decryptedMasterKey === false,
  `escape uid ${escape?.uid}, decrypted=${escape?.decryptedMasterKey}, guesses tried ${escape?.attempts?.length ?? 0}`);
add('LaunchServices helper gets no session',
  escape?.sessionGranted === false && (escape?.hello?.code === 'NOT_SPAWNED_BY_CORE' || escape?.hello?.op === 'denied'),
  `hello: ${escape?.hello?.code ?? escape?.hello?.error ?? JSON.stringify(escape?.hello)}`);
add('unspawned local client gets no session',
  direct?.sessionGranted === false, `hello: ${direct?.hello?.code ?? JSON.stringify(direct?.hello)}`);
add('replayed frame rejected', agent?.ipc?.replay?.firstOk === true && agent?.ipc?.replay?.replayOk === false,
  agent?.ipc?.replay?.error ?? '');
add('tampered frame rejected', agent?.ipc?.tamper?.ok === false && agent?.ipc?.tamper?.hasContent === false,
  agent?.ipc?.tamper?.error ?? '');
const bad = agent?.ipc?.unauthorized ?? {};
add('unauthorized operations return no content',
  Object.values(bad).every((v) => v.ok === false && v.hasContent === false) && Object.keys(bad).length >= 5,
  Object.entries(bad).map(([k, v]) => `${k}=${v.code}`).join(' '));
add('crash + simulated torn commit does not corrupt the vault',
  health?.problems?.length === 0 && health?.chain?.valid === true && Number(orphansAfter) <= Number(orphansBefore) - 1,
  `problems ${health?.problems?.length ?? 'n/a'}, objects ${orphansBefore} -> ${orphansAfter}, temps ${tempBefore} -> ${tempAfter}`);
add('no plaintext temp files anywhere scan covers',
  Number(leaks) === 0, `${leaks} sentinel hits outside the source tree`);
add('evidence chain verifies independently, outside the Core',
  independent?.verdict?.valid === true && (independent?.events?.length ?? 0) > 0,
  `${independent?.events?.length ?? 0} events re-read by pid ${independent?.uid ?? '?'}, head ${String(independent?.verdict?.headHash ?? '').slice(0, 12)}`);
add('source tree unmodified by import', before === after, `${String(before).slice(0, 12)} vs ${String(after).slice(0, 12)}`);
add('re-import is idempotent, changed content bumps one version',
  Number(reimportDupes) >= 1 && Number(reimportVersion) === 2,
  `${reimportDupes} identical entries deduped, changed file reached version ${reimportVersion}`);
add('compromised authorized agent: exported bytes measured',
  typeof agent?.ipc?.compromisedAgentExport?.bytes === 'number',
  `${agent?.ipc?.compromisedAgentExport?.files ?? 0} files / ${agent?.ipc?.compromisedAgentExport?.bytes ?? 0} bytes`);

const summary = { total: checks.length, passed: checks.filter((c) => c.pass).length };
fs.writeFileSync(out, JSON.stringify({
  sentinelPresent: false,
  summary, checks,
  vault: { files: agent?.disk?.files ?? [], kdf: agent?.disk?.metaKdf ?? null, wrappedBytes: agent?.disk?.wrappedBytes ?? null },
  agent, escape, direct, health, independent,
}, null, 2) + '\n');
console.log(checks.map((c) => `${c.pass ? 'PASS' : 'FAIL'} ${c.name}${c.detail ? ' — ' + c.detail : ''}`).join('\n'));
console.log(`\n${summary.passed}/${summary.total}`);
process.exit(summary.passed === summary.total ? 0 : 1);
JS
JUDGE=$?
kill "$CORE_PID" 2>/dev/null
echo "results: $OUT"
exit $JUDGE

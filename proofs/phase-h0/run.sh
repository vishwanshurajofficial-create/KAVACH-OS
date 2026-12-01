#!/bin/bash
# Phase H0 proof run.
#
#   1. an unsandboxed helper mints a security-scoped bookmark for the grant root
#   2. the sandboxed host is launched by launchd (a nested XPC service is only
#      registered for a properly launched app)
#   3. a second app with the wrong identifier is launched against the same Core
#   4. every JSON record the run produced is collected into one file
#
# The theft verdict is made here, outside every sandbox: the sandboxed host is
# denied /tmp, so it could not judge its own escape.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
RUN="${1:-$HERE/run}"
APP="$RUN/H0Proof.app"
DENIED="$RUN/H0Denied.app"
ESCAPE="$RUN/H0Escape.app"
OUT="$HERE/02-app-sandbox/run.json"
LOG="$RUN/logs"
mkdir -p "$(dirname "$OUT")" "$LOG"

rm -f /tmp/h0-stolen.txt /tmp/h0-escape.json "$LOG/out.log" "$LOG/err.log" "$LOG/denied.log"

BOOKMARK="$("$ESCAPE/Contents/MacOS/H0Escape" mint "$RUN/grant/secret.txt" \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);console.error("bookmark mint: ok="+j.ok+" err="+j.error);console.log(j.ok?j.bookmark:"-")})')"

open -n -W --stdout "$LOG/out.log" --stderr "$LOG/err.log" \
  "$APP" --args host "${BOOKMARK:--}" "$ESCAPE"
host_status=$?

open -n -W --stdout "$LOG/denied.log" --stderr /dev/null \
  "$DENIED" --args host - "$ESCAPE"
denied_status=$?

node - "$LOG/out.log" "$LOG/err.log" "$LOG/denied.log" "$OUT" "$host_status" "$denied_status" <<'JS'
const fs = require("node:fs");
const [outLog, errLog, deniedLog, resultPath, hostStatus, deniedStatus] = process.argv.slice(2);
const record = (path) => {
  const text = fs.existsSync(path) ? fs.readFileSync(path, "utf8") : "";
  const line = text.split("\n").find((l) => l.startsWith("H0RESULT "));
  return line ? JSON.parse(line.slice("H0RESULT ".length)) : null;
};
const stolen = fs.existsSync("/tmp/h0-stolen.txt") ? fs.readFileSync("/tmp/h0-stolen.txt", "utf8") : null;
const escapeRecord = fs.existsSync("/tmp/h0-escape.json")
  ? JSON.parse(fs.readFileSync("/tmp/h0-escape.json", "utf8"))
  : null;
const deniedResult = record(deniedLog);
const out = fs.readFileSync(outLog, "utf8");

fs.writeFileSync(
  resultPath,
  JSON.stringify(
    {
      hostOpenStatus: Number(hostStatus),
      deniedOpenStatus: Number(deniedStatus),
      escape: {
        stolenPresent: stolen !== null,
        stolenBytes: stolen ? stolen.length : 0,
        stolenContent: stolen,
        record: escapeRecord,
      },
      peerRequirementTest: deniedResult
        ? { session: (deniedResult.xpc || {}).session, allowed: (deniedResult.xpc || {}).allowed }
        : { error: "denied app produced no result", stderrTail: fs.existsSync("/tmp/none") ? "" : "" },
      result: record(outLog),
      stdoutBytes: out.length,
      stderrTail: (fs.existsSync(errLog) ? fs.readFileSync(errLog, "utf8") : "").slice(-1200),
    },
    null,
    2
  ) + "\n"
);
if (!record(outLog)) {
  console.error("no H0RESULT in host stdout");
  process.exit(1);
}
JS

node - "$OUT" <<'JS'
const r = require(process.argv[2]);
const h = r.result;
const j = (o) => JSON.stringify(o);
console.log("host open", r.hostOpenStatus, "denied open", r.deniedOpenStatus);
console.log("host pid", h.pid, "\n  fixture:", j(h.selfFixture), "\n  grant:", j(h.selfGrant));
for (const [k, v] of Object.entries(h.xpc)) {
  if (k === "connectError") continue;
  console.log("  xpc." + k, v.ok ? "OK" : "FAIL", v.code || "", (v.content || v.detail || "").slice(0, 72));
}
console.log("  core:", j({ container: (h.xpc.session || {}).container, canReadFixture: (h.xpc.session || {}).coreCanReadFixture, err: (h.xpc.session || {}).coreReadFixtureError }));
console.log("launchservices from sandbox:", j({ exec: h.launchServices.viaExec.exit, workspaceOpened: h.launchServices.viaWorkspace.opened, tmpProbe: h.launchServices.tmpProbe }));
console.log("ESCAPE RESULT:", j(r.escape));
console.log("peer requirement (wrong identifier):", j(r.peerRequirementTest));
console.log("agent spawn:", j({ spawned: h.agentSpawn.spawned, exit: h.agentSpawn.exit, sig: h.agentSpawn.signalled }));
console.log("leaf spawn:", j({ exit: h.leafSpawn.exit, sig: h.leafSpawn.signalled }));
console.log("kilo copy:", j({ exit: h.kiloCopyVersion.exit, sig: h.kiloCopyVersion.signalled, stdout: h.kiloCopyVersion.stdout }));
JS

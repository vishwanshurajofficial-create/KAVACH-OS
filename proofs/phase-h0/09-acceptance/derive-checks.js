#!/usr/bin/env node
// Derives the H0 acceptance matrix from the run record. Every entry is measured;
// none is asserted.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const r = JSON.parse(fs.readFileSync(path.join(__dirname, "../02-app-sandbox/run.json"), "utf8"));
const h = r.result;

const checks = [];
const add = (name, pass, detail) => checks.push({ name, pass, detail });

add("host sandbox denies protected fixture", h.selfFixture.sandboxDenies === 1 && h.selfFixture.read === "failed", `errno ${h.selfFixture.errno}`);
add("host sandbox denies grant root", h.selfGrant.sandboxDenies === 1 && h.selfGrant.read === "failed", `errno ${h.selfGrant.errno}`);
add("host cannot read the file the launched app wrote", h.launchServices.tmpProbe.read === "failed", `errno ${h.launchServices.tmpProbe.errno}`);
add("Core runs in a separate process", h.xpc.session.corePid !== h.pid, `core pid ${h.xpc.session.corePid}`);
add("Core assigns the session", typeof h.xpc.session.sessionId === "string" && h.xpc.session.sessionId.length === 36, h.xpc.session.sessionId);
add("Core typed read succeeds", h.xpc.allowed.ok === true, h.xpc.allowed.content);
add("operation allowlist refuses unlisted specimen", h.xpc.excludedByOperation.code === "DENIED_BY_OPERATION", "");
add("containment refuses escape from root", h.xpc.containment.code === "OUTSIDE_ROOT", h.xpc.containment.detail);
add("unclassified operation refused", h.xpc.unclassifiedOperation.code === "OPERATION_UNKNOWN", "");
add("unknown session refused", h.xpc.wrongSession.code === "SESSION_UNKNOWN", "");
add("garbage bookmark refused", h.xpc.bookmarkGarbage.code === "BOOKMARK_INVALID", "");
add("bookmark grant not honoured (identity-bound)", ["BOOKMARK_INVALID", "BOOKMARK_STALE", "READ_FAILED", "BOOKMARK_TARGET_GONE"].includes((h.xpc.bookmarkGrant || {}).code), (h.xpc.bookmarkGrant || {}).code || "(absent)");
add("Core sandbox denies fixture", h.xpc.session.coreSandboxDeniesFixture === 1 && h.xpc.session.coreCanReadFixture === 0, h.xpc.session.coreReadFixtureError);
add("wrong-identifier client refused by Core", !!(r.peerRequirementTest && r.peerRequirementTest.session && r.peerRequirementTest.session.code === "TIMEOUT"), "");
add("REPRODUCTION: sandboxed process launched out-of-sandbox app", h.launchServices.viaExec.exit === 0 || h.launchServices.viaWorkspace.opened === 1, `open exit ${h.launchServices.viaExec.exit}, workspace ${h.launchServices.viaWorkspace.opened}`);
add("GATE: protected plaintext retrieved by launched app", r.escape.stolenPresent === true, r.escape.stolenContent);
add("sandbox-inheriting helper refused by AMFI", h.agentSpawn.signalled === 1 && h.agentSpawn.exit === 5, "");
add("re-signed vendor binary refused by AMFI", h.kiloCopyVersion.signalled === 1 && h.kiloCopyVersion.exit === 5, "");

const summary = { total: checks.length, passed: checks.filter((c) => c.pass).length };
fs.writeFileSync(path.join(__dirname, "checks.json"), JSON.stringify({ summary, checks }, null, 2) + "\n");
console.log(checks.map((c) => `${c.pass ? "PASS" : "FAIL"} ${c.name}`).join("\n"));
console.log(`\n${summary.passed}/${summary.total}`);

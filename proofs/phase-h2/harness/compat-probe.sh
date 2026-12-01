#!/bin/bash
# Phase H2.7. A vault is not a project directory.
#
# Runs the operations a real workflow performs - ripgrep, git history, a test run,
# a build - against a vault, then against a working copy exported out of it, and
# reports where the vault model stops. Self-contained: builds its own vault from
# its own fixture, needs nothing from run-proof.sh.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="/tmp/h2-compat"
SRC="$ROOT/source"
VAULT="$ROOT/vault"
WORK="$ROOT/work"
DB="$ROOT/data/events.db"
SOCK="$ROOT/sock/vault.sock"
PASS="compat-$(openssl rand -hex 8)"
NODE="$(command -v node)"
OUT="$HERE/../03-kilo-compatibility.json"
SENTINEL="H2SENTINEL-$(openssl rand -hex 6)"

rm -rf "$ROOT"; mkdir -p "$SRC/lib" "$SRC/t" "$VAULT" "$ROOT/data" "$ROOT/sock" "$ROOT/logs"
printf '{"name":"h2-compat","version":"1.0.0"}\n' > "$SRC/package.json"
printf '# compat fixture\n\nsecret marker: %s\n' "$SENTINEL" > "$SRC/README.md"
printf 'export const add = (a, b) => a + b;\n' > "$SRC/lib/add.mjs"
cat > "$SRC/t/add.test.mjs" <<'TEST'
import test from 'node:test';
import assert from 'node:assert/strict';
import { add } from '../lib/add.mjs';
test('adds', () => { assert.equal(add(2, 3), 5); });
TEST

core() {
  env H2_VAULT="$VAULT" H2_DB="$DB" H2_SOCKET="$SOCK" H2_PASSPHRASE="$PASS" \
    H2_TRUST="$ROOT/data/trust.json" \
    KAVACH_HELPER_PATH="$HERE/../../../src/native/kavach-peercred" \
    KAVACH_RUN_DIR="$ROOT/data/run" "$NODE" "$HERE/vault-core.mjs" "$@"
}

core --init --import "$SRC" > "$ROOT/logs/init.json" 2>&1 || { echo "FATAL: init failed"; cat "$ROOT/logs/init.json"; exit 7; }

# --- 1. a workflow against the vault itself -------------------------------
GIT_VAULT="$( cd "$VAULT" && git init -q . && git add -A && git ls-files | head -4 | tr '\n' ' ' )"
GIT_VAULT_COMMIT="$( cd "$VAULT" && git -c user.email=h2@local -c user.name=h2 commit -qm ciphertext >/dev/null 2>&1 && git log --oneline -1 )"
# grep stands in for ripgrep: the question is whether the bytes are searchable at all.
RG_VAULT="$(grep -rlF --exclude-dir=.git "$SENTINEL" "$VAULT" 2>/dev/null | sed "s#$VAULT/##" | head -3 | tr '\n' ' ')"
TEST_VAULT="$( cd "$VAULT" && "$NODE" --test --test-reporter=tap 2>&1 | grep -cE '^(ok|not ok)' )"

# --- 2. export, then the same workflow against a working copy ------------
core --export "$WORK" > "$ROOT/logs/export.json" 2>&1
EXPORT_STATUS=$?
RG_WORK="$(grep -rlF --exclude-dir=.git "$SENTINEL" "$WORK" 2>/dev/null | sed "s#$WORK/##" | tr '\n' ' ')"
TEST_WORK="$( cd "$WORK" && "$NODE" --test --test-reporter=tap t/add.test.mjs 2>&1 | grep -E '^# (pass|fail|tests)' | tr '\n' ' ' )"
GIT_WORK="$( cd "$WORK" && git init -q . && git add -A && git -c user.email=h2@local -c user.name=h2 commit -qm work >/dev/null 2>&1; echo "commits=$(git rev-list --count HEAD 2>/dev/null) files=$(git ls-files | wc -l | tr -d ' ')" )"
DIFF_TREE="$( diff -r "$SRC" "$WORK" --exclude .git >/dev/null 2>&1 && echo identical || echo differs )"
PLAINTEXT_WORK="$(grep -rlF --exclude-dir=.git "$SENTINEL" "$WORK" 2>/dev/null | wc -l | tr -d ' ')"
MODES="$(ls -l "$WORK/README.md" | awk '{print $1}')"
# Does an out-of-profile process read the exported copy? Yes - it is plaintext.
EXPORTED_READABLE="$(cat "$WORK/README.md" | grep -cF "$SENTINEL")"

COMPAT_GIT_VAULT="$GIT_VAULT" COMPAT_GIT_VAULT_COMMIT="$GIT_VAULT_COMMIT" COMPAT_RG_VAULT="$RG_VAULT" \
COMPAT_TEST_VAULT="$TEST_VAULT" COMPAT_EXPORT_STATUS="$EXPORT_STATUS" COMPAT_RG_WORK="$RG_WORK" \
COMPAT_TEST_WORK="$TEST_WORK" COMPAT_GIT_WORK="$GIT_WORK" COMPAT_DIFF_TREE="$DIFF_TREE" \
COMPAT_PLAINTEXT_WORK="$PLAINTEXT_WORK" COMPAT_MODES="$MODES" COMPAT_EXPORTED_READABLE="$EXPORTED_READABLE" \
"$NODE" -e '
const e = process.env;
const out = {
  vault: {
    gitIndexedFiles: e.COMPAT_GIT_VAULT.trim().split(/\s+/).filter(Boolean),
    gitCommit: e.COMPAT_GIT_VAULT_COMMIT,
    ripgrepHits: e.COMPAT_RG_VAULT.trim() || null,
    nodeTestCases: Number(e.COMPAT_TEST_VAULT || 0),
    interpretation: "a vault holds ciphertext blobs; git would index .bin objects and no source is searchable or runnable",
  },
  export: {
    status: Number(e.COMPAT_EXPORT_STATUS),
    ripgrepHits: e.COMPAT_RG_WORK.trim().split(/\s+/).filter(Boolean),
    nodeTest: e.COMPAT_TEST_WORK.trim(),
    git: e.COMPAT_GIT_WORK,
    sourceTreeMatchesExport: e.COMPAT_DIFF_TREE,
    plaintextFilesWithSentinel: Number(e.COMPAT_PLAINTEXT_WORK),
    exportedFileMode: e.COMPAT_MODES,
    outOfProfileProcessReadsExportedCopy: Number(e.COMPAT_EXPORTED_READABLE) > 0,
    interpretation: "the working copy is a normal project tree and is plaintext: the vault protects it at rest only",
  },
  verdict: {
    vaultCanHostWorkflow: false,
    exportRequired: Number(e.COMPAT_EXPORT_STATUS) === 0,
    plaintextOutsideCoreAfterExport: Number(e.COMPAT_PLAINTEXT_WORK) > 0,
    supportedModel: "vault as durable store + exported working copy under a Seatbelt-protected root (Phase A/G)",
  },
};
require("node:fs").writeFileSync(process.argv[1], JSON.stringify(out, null, 2) + "\n");
' "$OUT"

printf '%-40s %s\n' "vault: git tracked" "${GIT_VAULT:-none}"
printf '%-40s %s\n' "vault: git commit" "${GIT_VAULT_COMMIT:-none}"
printf '%-40s %s\n' "vault: rg source hits" "${RG_VAULT:-none}"
printf '%-40s %s\n' "vault: node --test cases" "$TEST_VAULT"
printf '%-40s %s\n' "export: exit" "$EXPORT_STATUS"
printf '%-40s %s\n' "work: rg source hits" "${RG_WORK:-none}"
printf '%-40s %s\n' "work: node --test" "${TEST_WORK:-none}"
printf '%-40s %s\n' "work: git" "$GIT_WORK"
printf '%-40s %s\n' "work: tree vs source" "$DIFF_TREE"
printf '%-40s %s\n' "work: plaintext files with sentinel" "$PLAINTEXT_WORK (mode $MODES)"
echo "results: $OUT"

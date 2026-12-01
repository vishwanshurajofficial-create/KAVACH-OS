#!/bin/bash
# SR-2 Stage 2G unprivileged test runner.
#
#   ./proofs/phase-sr2g/run-tests.sh
#
# This runs the mocked broker/trust prototype tests and the full existing suite.
# It performs no privileged action and is not OS-principal evidence. The
# privileged experiment is separately approval-gated and NOT RUN.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
cd "$REPO"

echo "== Stage 2G mocked protocol tests"
node --test --import ./test/fixtures/isolate-home.mjs test/sr2-stage2g.test.js

echo "== full suite (native pretest included)"
npm test

echo "== release manifest"
node scripts/release-manifest.mjs --check

echo
echo "all unprivileged Stage 2G checks passed"
echo "OS-principal experiment: NOT RUN (approval-gated)"

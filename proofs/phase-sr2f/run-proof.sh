#!/bin/bash
# SR-2 Stage 2F proof of record.
#
#   ./proofs/phase-sr2f/run-proof.sh
#
# Runs outside a harness sandbox: the F1 LaunchServices measurement is invalid if
# an outer sandbox blocks the mechanism it is measuring. Disposable state only;
# no production path is read or written and no vendor binary is modified.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
cd "$REPO"

echo "== baseline"
node proofs/phase-sr2f/baseline.mjs --json "$HERE/baseline.json" >/dev/null

echo "== A1/A2/A3"
node proofs/phase-sr2e/a2-a3-same-uid-proof.mjs --json "$HERE/a2-a3-results.json"

echo "== F1 LaunchServices pivot"
node proofs/phase-sr2e/f1-pivot-proof.mjs --json "$HERE/f1-results.json"

echo "== trust-authority placement"
node proofs/phase-sr2f/trust-authority-proof.mjs --json "$HERE/trust-authority-results.json"

echo
echo "artifacts:"
for f in baseline.json a2-a3-results.json f1-results.json trust-authority-results.json; do
  printf '  %s\n' "$HERE/$f"
done

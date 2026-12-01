#!/bin/sh
# P1A user-space proof. No sudo, no account, no LaunchDaemon.
set -eu
cd "$(dirname "$0")/../.."
node --test test/sr2-stage2g-p1a.test.js 2>&1 | tee proofs/phase-sr2g-p1a/p1a-test-results.txt

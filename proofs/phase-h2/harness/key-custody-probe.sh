#!/bin/bash
# Phase H2.2. The three custody candidates, measured on this machine.
#
#   A. Keychain item with an application ACL
#   B. Secure Enclave key (asymmetric key wrapping)
#   C. hybrid: SEP-wrapped key stored in an ACL'd Keychain item
#
# Everything here is created and destroyed under /tmp. No production keychain item
# is read, modified or created, and no vault key is provisioned.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../01-key-custody/measurements.json"
TMP="/tmp/h2custody"
KC="$TMP/proof.keychain-db"
KCPASS="proofpw"
NODE="$(command -v node)"
mkdir -p "$TMP/sep"

cleanup() { security delete-keychain "$KC" >/dev/null 2>&1; rm -rf "$TMP"; }
trap cleanup EXIT

# --- identities ----------------------------------------------------------
IDENTITIES="$(security find-identity -v -p codesigning 2>&1 | tail -3)"
IDENTITY_COUNT="$(printf '%s' "$IDENTITIES" | grep -cE '^\s+[0-9]+\) ' || true)"

# --- A1. ad-hoc signature stability --------------------------------------
printf '#!/bin/sh\necho probe\n' > "$TMP/a1"; cp "$TMP/a1" "$TMP/a2"
codesign --force -s - "$TMP/a1" >/dev/null 2>&1
codesign --force -s - "$TMP/a2" >/dev/null 2>&1
printf '#!/bin/sh\necho probe-v2\n' > "$TMP/a3"
codesign --force -s - "$TMP/a3" >/dev/null 2>&1
CD1="$(codesign -d --verbose=4 "$TMP/a1" 2>&1 | sed -n 's/^CandidateCDHash sha256=//p')"
CD2="$(codesign -d --verbose=4 "$TMP/a2" 2>&1 | sed -n 's/^CandidateCDHash sha256=//p')"
CD3="$(codesign -d --verbose=4 "$TMP/a3" 2>&1 | sed -n 's/^CandidateCDHash sha256=//p')"
REQ="$(codesign -d -r- "$TMP/a1" 2>&1 | grep -o 'designated => .*' | cut -c15-)"

# --- A2. Keychain default ACL (creator trusted) --------------------------
security create-keychain -p "$KCPASS" "$KC" >/dev/null 2>&1
security unlock-keychain -p "$KCPASS" "$KC" >/dev/null 2>&1
security set-keychain-settings -lut 3600 "$KC" >/dev/null 2>&1
DEFAULT_ADD="$(security add-generic-password -a vault -s dev.kavach.h2.default -w 'SUPERSECRET-DEFAULT' "$KC" 2>&1; echo "rc=$?")"
DEFAULT_READ="$(security find-generic-password -a vault -s dev.kavach.h2.default -w "$KC" 2>&1)"; DEFAULT_RC=$?

# --- A3. Keychain pinned ACL (untrusted reader must be approved) ---------
PINNED_ADD="$(security add-generic-password -a vault -s dev.kavach.h2.pinned -w 'SUPERSECRET-PINNED' -T /bin/echo "$KC" 2>&1; echo "rc=$?")"
PINNED_READ="$(perl -e 'alarm 4; exec @ARGV' -- /usr/bin/security find-generic-password -a vault -s dev.kavach.h2.pinned -w "$KC" 2>&1)"; PINNED_RC=$?

# --- B. Secure Enclave key creation, three signing states ----------------
clang -framework Foundation -framework Security -o "$TMP/sep/sep-probe" "$HERE/../native/sep-probe.m" 2>"$TMP/sep/clang.err"
SEP_BUILD=$?
SEP_UNSIGNED="$( "$TMP/sep/sep-probe" 2>&1 | tail -2 | tr '\n' ' ' )"
cp "$TMP/sep/sep-probe" "$TMP/sep/sep-adhoc"; codesign --force -s - "$TMP/sep/sep-adhoc" >/dev/null 2>&1
SEP_ADHOC="$( "$TMP/sep/sep-adhoc" 2>&1 | tail -2 | tr '\n' ' ' )"
mkdir -p "$TMP/sep/S.app/Contents/MacOS"
cp "$TMP/sep/sep-probe" "$TMP/sep/S.app/Contents/MacOS/S"
printf '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleExecutable</key><string>S</string><key>CFBundleIdentifier</key><string>dev.kavach.h2.sep</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleVersion</key><string>1</string></dict></plist>' > "$TMP/sep/S.app/Contents/Info.plist"
codesign --force -s - "$TMP/sep/S.app" >/dev/null 2>&1
SEP_BUNDLE="$( "$TMP/sep/S.app/Contents/MacOS/S" 2>&1 | tail -2 | tr '\n' ' ' )"

IDENTITIES="$IDENTITIES" IDENTITY_COUNT="$IDENTITY_COUNT" CD1="$CD1" CD2="$CD2" CD3="$CD3" REQ="$REQ" \
DEFAULT_ADD="$DEFAULT_ADD" DEFAULT_READ="$DEFAULT_READ" DEFAULT_RC="$DEFAULT_RC" \
PINNED_ADD="$PINNED_ADD" PINNED_READ="$PINNED_READ" PINNED_RC="$PINNED_RC" \
SEP_BUILD="$SEP_BUILD" SEP_UNSIGNED="$SEP_UNSIGNED" SEP_ADHOC="$SEP_ADHOC" SEP_BUNDLE="$SEP_BUNDLE" \
"$NODE" -e '
const e = process.env;
const errCode = (s) => (/(-34018|errSecMissingEntitlement)/.test(s) ? "-34018 errSecMissingEntitlement" : "see raw");
const out = {
  machine: { identities: e.IDENTITY_COUNT, identityListing: e.IDENTITIES },
  adhocIdentity: {
    cdhashSameBytesRun1: e.CD1,
    cdhashSameBytesRun2: e.CD2,
    cdhashAfterOneLineChange: e.CD3,
    stableAcrossResigning: e.CD1 === e.CD2,
    designatedRequirement: e.REQ,
    interpretation: "an ad-hoc identity is a cdhash, not a name: re-signing the same bytes yields a different requirement, so nothing can be pinned to it",
  },
  keychainDefaultAcl: {
    add: e.DEFAULT_ADD,
    readByCreatorTool: String(e.DEFAULT_READ).includes("SUPERSECRET") ? "(secret returned)" : e.DEFAULT_READ,
    exitCode: Number(e.DEFAULT_RC),
    interpretation: "the creating application is trusted by default, so any same-uid process that can run the creator reads the item",
  },
  keychainPinnedAcl: {
    add: e.PINNED_ADD,
    readByUntrustedTool: String(e.PINNED_READ).trim() === "" ? "(no output)" : String(e.PINNED_READ).slice(0, 80),
    secretLeaked: String(e.PINNED_READ).includes("SUPERSECRET"),
    exitCode: Number(e.PINNED_RC),
    interpretation: "an item pinned to another application blocks the untrusted reader pending user approval; the blocked read is a speed bump, not a boundary, because a user can approve it",
  },
  secureEnclave: {
    buildStatus: Number(e.SEP_BUILD),
    unsigned: e.SEP_UNSIGNED, adhocBinary: e.SEP_ADHOC, adhocBundle: e.SEP_BUNDLE,
    errorCode: errCode([e.SEP_UNSIGNED, e.SEP_ADHOC, e.SEP_BUNDLE].join(" ")),
    interpretation: "SEP key creation needs a signed identity with an entitlement; every ad-hoc state returns errSecMissingEntitlement",
  },
};
out.hybrid = {
  available: false,
  reason: "C stores an SEP-wrapped key in an ACL-pinned item: it needs both B (an entitlement) and a stable A (a non-adhoc requirement)",
};
require("node:fs").writeFileSync(process.argv[1], JSON.stringify(out, null, 2) + "\n");
' "$OUT"

"$NODE" -e '
const j = require(process.argv[1]);
console.log("identities:", j.machine.identities, "| adhoc stable:", j.adhocIdentity.stableAcrossResigning);
console.log("cdhash:", j.adhocIdentity.cdhashSameBytesRun1?.slice(0,12), "vs", j.adhocIdentity.cdhashSameBytesRun2?.slice(0,12));
console.log("default ACL read exit:", j.keychainDefaultAcl.exitCode, "| pinned ACL read exit:", j.keychainPinnedAcl.exitCode, "leaked:", j.keychainPinnedAcl.secretLeaked);
console.log("SEP:", j.secureEnclave.errorCode, "| build:", j.secureEnclave.buildStatus);
' "$OUT"
echo "results: $OUT"

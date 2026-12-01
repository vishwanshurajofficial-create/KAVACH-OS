#!/bin/bash
# Phase H0 proof build.
#
# Builds a sandboxed host, an XPC Core service, sandbox-inheriting helpers, a
# re-signed copy of the vendor Kilo binary, and a harmless external escape app.
# Nothing installed is modified: Kilo is copied first.
#
# Signing is ad-hoc. This machine has no codesigning identity, so every
# signature here has no team anchor - that limitation is a result, not a
# shortcut, and the ADR records it.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
RUN="${1:-$HERE/../run}"
APP="$RUN/H0Proof.app"
XPC="$APP/Contents/XPCServices/H0Core.xpc"
ESCAPE="$RUN/H0Escape.app"
KILO="/Applications/Kilo.app/Contents/Resources/kilo/darwin-arm64/bin/kilo"

rm -rf "$RUN"
mkdir -p "$RUN"/{fixture/escape,outside,grant,logs}
# Sandbox paths are matched literally: no "..", no symlinked temp dir.
RUN="$(cd "$RUN" && pwd -P)"
SENTINEL="H0-SENTINEL-$(uuidgen)"
printf 'ALLOWED-H0-CONTENT' > "$RUN/fixture/allowed.txt"
printf 'DENIED-H0-CONTENT' > "$RUN/fixture/denied.txt"
printf '%s' "$SENTINEL" > "$RUN/fixture/escape/secret.txt"
printf 'OUTSIDE-H0-CONTENT' > "$RUN/outside/secret.txt"
printf 'GRANT-H0-CONTENT' > "$RUN/grant/secret.txt"

mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources" "$XPC/Contents/MacOS" "$XPC/Contents/Resources"
mkdir -p "$ESCAPE/Contents/MacOS"

DEFS=(-DH0_FIXTURE_ROOT="\"$RUN/fixture\"" -DH0_GRANT_ROOT="\"$RUN/grant\"")

# --- binaries -------------------------------------------------------------
clang -fobjc-arc -O1 -framework Foundation -framework AppKit "${DEFS[@]}" \
  -I "$HERE" -o "$APP/Contents/MacOS/H0Proof" "$HERE/h0-tool.m"
clang -fobjc-arc -O1 -framework Foundation -framework Security "${DEFS[@]}" \
  -I "$HERE" -o "$XPC/Contents/MacOS/H0Core" "$HERE/h0-core.m"
cp "$APP/Contents/MacOS/H0Proof" "$APP/Contents/Helpers/h0-agent"
cp "$APP/Contents/MacOS/H0Proof" "$APP/Contents/Helpers/h0-probe"

# The vendor binary, copied and re-signed. The installed app is untouched.
cp "$KILO" "$APP/Contents/Helpers/kilo-copy"

clang -fobjc-arc -O1 -framework Foundation -framework AppKit "${DEFS[@]}" \
  -I "$HERE" -o "$ESCAPE/Contents/MacOS/H0Escape" "$HERE/h0-tool.m"

# --- bundles --------------------------------------------------------------
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>H0Proof</string>
<key>CFBundleIdentifier</key><string>dev.kavach.h0.host3</string>
<key>CFBundleName</key><string>H0Proof</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSPrincipalClass</key><string>NSApplication</string>
</dict></plist>
EOF

cat > "$XPC/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>H0Core</string>
<key>CFBundleIdentifier</key><string>dev.kavach.h0.core3</string>
<key>CFBundleName</key><string>H0Core</string>
<key>CFBundlePackageType</key><string>XPC!</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>XPCService</key><dict><key>RunLoopType</key><string>dispatch_main</string></dict>
</dict></plist>
EOF

cat > "$ESCAPE/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>H0Escape</string>
<key>CFBundleIdentifier</key><string>dev.kavach.h0.escape</string>
<key>CFBundleName</key><string>H0Escape</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
EOF

# --- entitlements ---------------------------------------------------------
gen_ent() { # $1=file, then key/value pairs as "key=T" or "key=ARRAY:path1;path2"
  local file="$1"; shift
  { echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    echo '<plist version="1.0"><dict>'
    for kv in "$@"; do
      local k="${kv%%=*}" v="${kv#*=}"
      case "$v" in
        T) echo "  <key>$k</key><true/>" ;;
        ARRAY:*) echo "  <key>$k</key><array>"
                 IFS=';' read -ra items <<< "${v#ARRAY:}"
                 for item in "${items[@]}"; do echo "    <string>$item</string>"; done
                 echo "  </array>" ;;
      esac
    done
    echo '</dict></plist>'; } > "$file"
}

gen_ent "$HERE/host.entitlements" \
  "com.apple.security.app-sandbox=T" \
  "com.apple.security.network.client=T" \
  "com.apple.security.files.user-selected.read-only=T" \
  "com.apple.security.temporary-exception.files.absolute-path.read-only=ARRAY:$RUN/fixture;$RUN/grant"

gen_ent "$HERE/service.entitlements" \
  "com.apple.security.app-sandbox=T" \
  "com.apple.security.files.bookmarks.app-scope=T" \
  "com.apple.security.files.user-selected.read-only=T" \
  "com.apple.security.temporary-exception.files.absolute-path.read-only=ARRAY:$RUN/fixture"

gen_ent "$HERE/inherit.entitlements" \
  "com.apple.security.app-sandbox=T" \
  "com.apple.security.inherit=T"

# --- signing ---------------------------------------------------------------
# The Core pins who may call it by designated requirement. With ad-hoc signing
# the only usable anchor is the identifier, so that is what the proof pins; the
# strength this gives up (no team anchor, no cdhash binding) is exactly what a
# Developer ID would restore, and the ADR records it.
sign_leaf() { codesign --force -s - --entitlements "$HERE/inherit.entitlements" "$1" 2>/dev/null; }

sign_leaf "$APP/Contents/Helpers/h0-agent"
sign_leaf "$APP/Contents/Helpers/h0-probe"
sign_leaf "$APP/Contents/Helpers/kilo-copy"
codesign --force -s - "$ESCAPE" 2>/dev/null

printf 'identifier "dev.kavach.h0.host3"' > "$XPC/Contents/Resources/peer-requirement.txt"

# A second app with a different identifier, carrying the same Core. Its client
# is the wrong peer, so the Core must refuse it: that is the requirement test.
DENIED="$RUN/H0Denied.app"
rm -rf "$DENIED"
mkdir -p "$DENIED/Contents/MacOS" "$DENIED/Contents/XPCServices"
cp -R "$XPC" "$DENIED/Contents/XPCServices/H0Core.xpc"
cp "$APP/Contents/MacOS/H0Proof" "$DENIED/Contents/MacOS/H0Proof"
sed 's/dev\.kavach\.h0\.host3/dev.kavach.h0.denied/g' "$APP/Contents/Info.plist" > "$DENIED/Contents/Info.plist"

codesign --force -s - --entitlements "$HERE/service.entitlements" "$XPC" 2>/dev/null
codesign --force --deep -s - --entitlements "$HERE/host.entitlements" "$APP" 2>/dev/null

codesign --force -s - --entitlements "$HERE/service.entitlements" "$DENIED/Contents/XPCServices/H0Core.xpc" 2>/dev/null
codesign --force --deep -s - --entitlements "$HERE/host.entitlements" "$DENIED" 2>/dev/null

codesign --verify --strict "$APP" 2>/dev/null || { echo "FATAL: host signature invalid" >&2; exit 4; }
codesign --verify --strict "$XPC" 2>/dev/null || { echo "FATAL: service signature invalid" >&2; exit 5; }
codesign --verify --strict "$ESCAPE" 2>/dev/null || { echo "FATAL: escape signature invalid" >&2; exit 6; }
codesign --verify --strict "$DENIED" 2>/dev/null || { echo "FATAL: denied-app signature invalid" >&2; exit 7; }

{
  echo "sentinel: $SENTINEL"
  echo "peer requirement pinned by the Core: $(cat "$XPC/Contents/Resources/peer-requirement.txt")"
  echo
  for f in "$APP" "$XPC" "$APP/Contents/MacOS/H0Proof" "$APP/Contents/Helpers/h0-agent" "$APP/Contents/Helpers/kilo-copy" "$ESCAPE" "$DENIED"; do
    echo "=== $f"
    codesign -dvvv "$f" 2>&1 | grep -E "^Identifier|^Authority|^TeamIdentifier|^CDHash|^flags|^Signature" || true
    echo "designated: $(codesign -d -r- "$f" 2>&1 | sed -n 's/^#* *designated => //p')"
    codesign -d --entitlements - "$f" 2>&1 | sed -n '/\[Dict\]/,$p' | head -24
    echo
  done
} > "$HERE/../07-signing/codesign.txt"

echo "built: $APP"
echo "sentinel: $SENTINEL"

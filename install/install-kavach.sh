#!/bin/bash
# KAVACH user-space installer — macOS Apple Silicon. No sudo, ever.
#
#   env -i HOME="$HOME" KAVACH_PREFIX="$HOME/.local" /bin/bash install-kavach.sh \
#        --version <X.Y.Z> [--artifact <file>] [--base-url <url>] [--node <path>] [--force]
#
# R3 bootstrap: the documented invocation starts a CLEAN interpreter with an
# allowlisted environment (env -i), so BASH_ENV/CDPATH/DYLD_*/SHELLOPTS and a
# hostile PATH cannot influence any security decision. The script re-execs
# itself under that environment if invoked directly. Residual: if the caller
# runs `bash install-kavach.sh` from a poisoned shell, that shell's BASH_ENV may
# run ONCE before the re-exec below; no security decision happens there, and
# the documented bootstrap (env -i) closes even that window.
#
# Trust model (unchanged from F-01): the release installer carries
# PINNED_SHA256 + PINNED_VERSION, filled at packaging time for exactly one
# release artifact; the pin is exclusive (no env/arg override). Authenticity
# caveat (F-06, still true): this chain is same-origin + TLS; there is NO
# independent publisher authentication. Toolchain integrity below does NOT
# establish publisher identity — it establishes that the verification tools
# are the system's, not the caller's PATH's.
#
# R3 rollback policy: NO authenticated rollback exists. A failed activation
# restores only the symlink state that existed one step earlier and never
# executes old version code. KAVACH does not authenticate previous version
# directories (a self-generated manifest proves consistency, not identity).
#
# Installs only into user-owned locations: <prefix>/share/kavach/versions/<v>/
# plus an atomic <prefix>/share/kavach/current symlink and a <prefix>/bin/kavach
# shim. Never touches /Library/Application Support/KAVACH, ~/.kavach, LaunchDaemons
# or any system security setting.

# --- clean-environment bootstrap (R3-1) ------------------------------------
if [ -z "${KAVACH_BOOTSTRAPPED:-}" ]; then
  exec /usr/bin/env -i \
    KAVACH_BOOTSTRAPPED=1 \
    HOME="${HOME:-/var/empty}" \
    TMPDIR="${TMPDIR:-/tmp}" \
    KAVACH_PREFIX="${KAVACH_PREFIX:-}" \
    KAVACH_BASE_URL="${KAVACH_BASE_URL:-}" \
    KAVACH_NODE="${KAVACH_NODE:-}" \
    LC_ALL=C \
    /bin/bash "$0" "$@"
fi

set -euo pipefail
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

PINNED_SHA256=""    # packaging fills: 64-hex digest of this release's artifact
PINNED_VERSION=""   # packaging fills: the only version this installer may install

VERSION=""
SHA256_ARG=""
ARTIFACT=""
BASE_URL="${KAVACH_BASE_URL:-https://github.com/vishwanshurajofficial-create/KAVACH-OS/releases/download}"
PREFIX="${KAVACH_PREFIX:-$HOME/.local}"
NODE_ARG="${KAVACH_NODE:-}"
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --sha256) SHA256_ARG="${2:-}"; shift 2 ;;
    --artifact) ARTIFACT="${2:-}"; shift 2 ;;
    --base-url) BASE_URL="${2:-}"; shift 2 ;;
    --prefix) PREFIX="${2:-}"; shift 2 ;;
    --node) NODE_ARG="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    *) echo "install-kavach.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done

fail() { echo "install-kavach.sh: $*" >&2; exit "${2:-1}"; }

# --- trusted bootstrap toolchain (R3-1) ------------------------------------
# Every security-critical tool runs from a validated fixed system path.
# Validation: canonical file, root-owned, not group/other-writable, and no
# writable ancestor directory. Fail closed — never fall back to PATH lookup.

canonicalize() {
  local p="$1" t n=0
  while [ -L "$p" ] && [ "$n" -lt 40 ]; do
    t="$(/usr/bin/readlink "$p")"
    case "$t" in /*) p="$t";; *) p="$(/usr/bin/dirname "$p")/$t";; esac
    n=$((n + 1))
  done
  printf '%s' "$p"
}

perms_of() { local m; m="$(/usr/bin/stat -f %p "$1" 2>/dev/null)"; printf '%s' "${m: -4}"; }   # low 4 octal digits: 0644/0755/04755…
owner_of() { /usr/bin/stat -f %u "$1" 2>/dev/null; }

trust_tool() {   # $1=var name  $2=fixed path — root-owned system tool
  local name="$1" p="$2" canon perms
  [ -e "$p" ] || fail "trusted tool missing: $p — refusing to run unverified substitutes" 3
  canon="$(canonicalize "$p")"
  [ -f "$canon" ] && [ -x "$canon" ] || fail "trusted tool is not an executable file: $p" 3
  [ "$(owner_of "$canon")" = "0" ] || fail "trusted tool is not root-owned: $p" 3
  perms="$(perms_of "$canon")"
  [ $((8#$perms & 022)) -eq 0 ] || fail "trusted tool is group/other-writable: $p" 3
  # no writable ancestor directory
  local d="$canon"
  while [ "$d" != "/" ] && [ -n "$d" ]; do
    d="$(/usr/bin/dirname "$d")"
    [ "$(owner_of "$d")" = "0" ] || fail "tool path has non-root ancestor: $d" 3
    [ $((8#$(perms_of "$d") & 022)) -eq 0 ] || fail "tool path has writable ancestor: $d" 3
  done
  printf -v "$name" '%s' "$canon"
}

trust_tool T_SHASUM   /usr/bin/shasum
trust_tool T_TAR      /usr/bin/tar
trust_tool T_CURL     /usr/bin/curl
trust_tool T_UNAME    /usr/bin/uname
trust_tool T_STAT     /usr/bin/stat
trust_tool T_MKTEMP   /usr/bin/mktemp
trust_tool T_CMP      /usr/bin/cmp
trust_tool T_FIND     /usr/bin/find
trust_tool T_XATTR    /usr/bin/xattr
trust_tool T_ID       /usr/bin/id
trust_tool T_READLINK /usr/bin/readlink
trust_tool T_GREP     /usr/bin/grep
trust_tool T_CUT      /usr/bin/cut
trust_tool T_HEAD     /usr/bin/head
trust_tool T_CHMOD    /bin/chmod
trust_tool T_MKDIR    /bin/mkdir
trust_tool T_MV       /bin/mv
trust_tool T_RM       /bin/rm
trust_tool T_CP       /bin/cp
trust_tool T_LN       /bin/ln
trust_tool T_CAT      /bin/cat
trust_tool T_LS       /bin/ls
trust_tool T_DIRNAME  /usr/bin/dirname

# --- Node runtime policy (R3-4) --------------------------------------------
# Candidates in order: explicit --node/KAVACH_NODE, then the SANITIZED system
# PATH only, then well-known install roots. A hostile caller PATH is never
# consulted. Each candidate is canonicalized and inspected; the canonical path
# is pinned into the shim with no PATH fallback at launch.
# System-owned (root) runtimes are preferred; user-owned (Homebrew) runtimes
# are accepted only when nothing in the chain is group/other-writable. This
# validates the RUNTIME FILE, not the Node publisher's identity.

resolve_node() {
  local cand canon owner perms d uid n=0
  uid="$("$T_ID" -u)"
  chain_ok() {  # no group/other-writable component from $1 up to /
    local p="$1"
    while [ "$p" != "/" ] && [ -n "$p" ]; do
      [ $((8#$(perms_of "$p") & 022)) -eq 0 ] || return 1
      p="$(/usr/bin/dirname "$p")"
    done
    return 0
  }
  accept() {
    canon="$(canonicalize "$1")"
    [ -f "$canon" ] && [ -x "$canon" ] || return 1
    owner="$(owner_of "$canon")"
    { [ "$owner" = "0" ] || [ "$owner" = "$uid" ]; } || return 1
    perms="$(perms_of "$canon")"
    [ $((8#$perms & 022)) -eq 0 ] || return 1
    chain_ok "$1" || return 1     # the ORIGINAL path (symlink chain) too
    chain_ok "$canon" || return 1
    printf '%s' "$canon"
    return 0
  }
  # An explicit runtime is authoritative: if it fails validation the install
  # refuses — there is no silent fallback to another candidate.
  if [ -n "$NODE_ARG" ]; then
    accept "$NODE_ARG" || return 1
    return 0
  fi
  for cand in $(PATH=/usr/bin:/bin:/usr/sbin:/sbin command -v node 2>/dev/null || true) \
              /usr/local/bin/node /opt/homebrew/bin/node; do
    [ -n "$cand" ] && [ -e "$cand" ] || continue
    n=$((n + 1))
    accept "$cand" || continue
    return 0
  done
  return 1
}

# --- versions are identifiers, never paths (F-03, tightened R3-5) ----------
is_version() {
  case "$1" in
    ''|-*|.*|*..*|*--*|*-.|*[!0-9A-Za-z.-]*) return 1 ;;
  esac
  printf '%s' "$1" | "$T_GREP" -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.]+)?$'
}

# rename(2) replaces a symlink atomically; `mv` descends into a symlink-to-dir
# (verified) and is never used for swaps (F-09). rename runs via the validated
# runtime, not a PATH lookup.
atomic_link() {
  "$T_NODE" -e 'require("node:fs").renameSync(process.argv[1], process.argv[2])' "$1" "$2"
}

# F-02: every existing component must be a real directory. Symlinks are
# refused unless root-owned (system indirections like /tmp -> /private/tmp).
# Re-checked before each write phase, not once.
assert_real_dir_chain() {
  local comp cur="" rest="${1#/}"
  while [ -n "$rest" ]; do
    comp="${rest%%/*}"
    if [ "$comp" = "$rest" ]; then rest=""; else rest="${rest#*/}"; fi
    cur="$cur/$comp"
    [ -e "$cur" ] || continue
    if [ -L "$cur" ]; then
      [ "$(owner_of "$cur")" = "0" ] || fail "$cur is a symlink; refusing to use this path" 3
    else
      [ -d "$cur" ] || fail "$cur is not a directory; refusing" 3
    fi
  done
}

assert_owned_dir() {
  [ -d "$1" ] || fail "$1 is not a directory; refusing" 3
  [ ! -L "$1" ] || fail "$1 is a symlink; refusing" 3
  [ "$(owner_of "$1")" = "$("$T_ID" -u)" ] || fail "$1 is not owned by the current user" 3
}

assert_target() {
  case "$1" in
    "$VERSIONS"/*) : ;;
    *) fail "internal: refusing to operate on $1 (outside $VERSIONS)" 1 ;;
  esac
  is_version "${1##*/}" || fail "internal: refusing to operate on bad version name ${1##*/}" 1
}

# --- platform checks -------------------------------------------------------
[ "$("$T_UNAME" -s)" = "Darwin" ] || fail "this installer supports macOS only" 3
ARCH="$("$T_UNAME" -m)"
[ "$ARCH" = "arm64" ] || fail "this build supports Apple Silicon (arm64) only; detected $ARCH. Intel Macs are untested and unsupported." 3
is_version "$VERSION" || fail "--version must be a release identifier like 0.2.0 (letters, digits, dot, dash only; no leading zeros)" 2
if [ -n "$PINNED_VERSION" ] && [ "$VERSION" != "$PINNED_VERSION" ]; then
  fail "this installer is pinned to version $PINNED_VERSION; it cannot install $VERSION" 4
fi

T_NODE="$(resolve_node)" || fail "no acceptable Node.js runtime found. Pass --node <path> (or set KAVACH_NODE). Candidate files must be executable, not group/other-writable, and free of writable path components. This installer never installs developer tools." 3
NODE_OK="$("$T_NODE" -e 'const [M,m]=process.versions.node.split(".").map(Number); process.stdout.write(M>22||(M===22&&m>=5)?"ok":"old")' 2>/dev/null || echo old)"
[ "$NODE_OK" = "ok" ] || fail "Node.js >= 22.5 is required (found $("$T_NODE" -v)). Update Node.js and re-run." 3

NAME="kavach-$VERSION-darwin-$ARCH"
TARBALL="$NAME.tar.gz"
SHARE="$PREFIX/share/kavach"
VERSIONS="$SHARE/versions"
TARGET="$VERSIONS/$VERSION"
SHIM="$PREFIX/bin/kavach"

# --- resolve the expected digest (F-01: pin is exclusive) ------------------
if [ -n "$PINNED_SHA256" ]; then
  printf '%s' "$PINNED_SHA256" | "$T_GREP" -Eq '^[0-9a-f]{64}$' || fail "internal: malformed pinned digest" 4
  if [ -n "$SHA256_ARG" ] && [ "$SHA256_ARG" != "$PINNED_SHA256" ]; then
    fail "--sha256 does not match this release's pinned digest; the pin cannot be overridden" 4
  fi
  EXPECTED="$PINNED_SHA256"
else
  # Unpinned SOURCE variant — the only place a caller-supplied digest is
  # allowed (tests, manual mirrors). Not present in a packaged release.
  [ -n "$SHA256_ARG" ] || fail "no pinned digest: this unpinned installer requires --sha256 <artifact digest>; the release installer ships with a pin and refuses unverified bytes" 4
  EXPECTED="$SHA256_ARG"
fi
printf '%s' "$EXPECTED" | "$T_GREP" -Eq '^[0-9a-f]{64}$' || fail "digest must be 64 lowercase hex characters" 4

# --- user-owned destination only (F-02) ------------------------------------
case "$PREFIX" in
  /Library/*|/System/*|/usr/*|/bin/*|/sbin/*|/opt/*) fail "refusing a non-user prefix: $PREFIX" 3 ;;
esac
assert_real_dir_chain "$PREFIX"
assert_real_dir_chain "$SHARE"
"$T_MKDIR" -p "$VERSIONS" "$PREFIX/bin"
assert_real_dir_chain "$PREFIX"
assert_owned_dir "$SHARE"
assert_owned_dir "$VERSIONS"
assert_owned_dir "$PREFIX/bin"

# --- mutation lock (R3-6) --------------------------------------------------
LOCK="$SHARE/.install.lock"
"$T_MKDIR" "$LOCK" 2>/dev/null || {
  fail "another install/update/uninstall is in progress (lock: $LOCK, owner pid $("$T_CAT" "$LOCK/pid" 2>/dev/null || echo unknown)). Refusing to delete a possibly live lock; if no operation is running, remove that directory and retry." 1
}
echo "$$" > "$LOCK/pid"

WORK="$("$T_MKTEMP" -d "${TMPDIR:-/tmp}/kavach-install.XXXXXX")"
STAGE=""
cleanup() {
  "$T_CHMOD" -R u+w "$WORK" 2>/dev/null || true
  "$T_RM" -rf "$WORK"
  if [ -n "$STAGE" ] && [ -d "$STAGE" ]; then
    "$T_CHMOD" -R u+w "$STAGE" 2>/dev/null || true
    "$T_RM" -rf "$STAGE"
  fi
  # only release OUR lock (never a replaced/foreign one)
  if [ -d "$LOCK" ] && [ "$("$T_CAT" "$LOCK/pid" 2>/dev/null)" = "$$" ]; then
    "$T_RM" -rf "$LOCK"
  fi
}
trap cleanup EXIT

# --- acquire the artifact --------------------------------------------------
if [ -n "$ARTIFACT" ]; then
  [ -f "$ARTIFACT" ] || fail "artifact not found: $ARTIFACT" 1
  [ "${ARTIFACT##*/}" = "$TARBALL" ] || fail "artifact name does not match this platform/version (expected $TARBALL) — wrong architecture or version" 3
  "$T_CP" "$ARTIFACT" "$WORK/$TARBALL"
else
  echo "downloading $TARBALL ..."
  case "$BASE_URL" in
    https://*)
      "$T_CURL" -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
           --connect-timeout 30 --max-time 900 --max-filesize 268435456 \
           -o "$WORK/$TARBALL" "$BASE_URL/v$VERSION/$TARBALL" \
        || fail "download failed: $BASE_URL/v$VERSION/$TARBALL" 1
      ;;
    file://*)
      # Explicit local-mirror transport (tests, air-gapped media). The digest
      # check below is identical, so a local copy is no more trusted than https.
      SRC="${BASE_URL#file://}/v$VERSION/$TARBALL"
      "$T_CP" "$SRC" "$WORK/$TARBALL" || fail "download failed: $SRC" 1
      ;;
    *) fail "unsupported base URL scheme (use https://, or file:// for a local mirror)" 2 ;;
  esac
fi

# Artifact authenticity is established HERE, by the validated system tool —
# never by the Node runtime that will later execute the package.
ACTUAL="$("$T_SHASUM" -a 256 "$WORK/$TARBALL" | "$T_CUT" -d' ' -f1)"
[ "$ACTUAL" = "$EXPECTED" ] || fail "SHA-256 mismatch (expected $EXPECTED, got $ACTUAL) — refusing to install" 4
echo "sha256 ok: $ACTUAL"

# --- archive safety scan (before any extraction) ---------------------------
LIST="$WORK/entries.txt"
"$T_TAR" -tzf "$WORK/$TARBALL" > "$LIST" 2>/dev/null || fail "malformed archive: tar cannot list it" 4
while IFS= read -r entry; do
  case "$entry" in
    /*) fail "archive contains an absolute path: $entry" 4 ;;
    *..*) fail "archive contains a path traversal component: $entry" 4 ;;
  esac
done < "$LIST"
# Reject symlinks, hardlinks, special entries, and setuid/setgid/sticky mode
# bits — read from the ARCHIVE metadata because bsdtar drops such bits for
# unprivileged users at extraction (F-12).
"$T_TAR" -tvzf "$WORK/$TARBALL" 2>/dev/null | while IFS= read -r meta; do
  mode="$(printf '%s' "$meta" | "$T_CUT" -c1-10)"
  case "$mode" in
    *s*|*S*|*t*|*T*) echo "install-kavach.sh: archive entry has setuid/setgid/sticky mode bits: $meta" >&2; exit 4 ;;
  esac
  case "$meta" in
    l*|h*) echo "install-kavach.sh: archive contains a link entry: $meta" >&2; exit 4 ;;
    -*) : ;;
    d*) : ;;
    *) echo "install-kavach.sh: archive contains a special entry: $meta" >&2; exit 4 ;;
  esac
done || exit 4

# --- extract to staging under the metadata policy (R3-2) -------------------
STAGE="$VERSIONS/.tmp-$VERSION-$$"
"$T_RM" -rf "$STAGE"
"$T_MKDIR" -p "$STAGE"          # umask 077: staging is private
"$T_TAR" --no-xattrs --no-acls -xzf "$WORK/$TARBALL" -C "$STAGE" || { cleanup; trap - EXIT; fail "extraction failed" 4; }

# 1) special bits from any source: refuse
SUIDHIT="$("$T_FIND" "$STAGE" \( -perm -4000 -o -perm -2000 -o -perm -1000 \) -print 2>/dev/null | "$T_HEAD" -1)"
[ -z "$SUIDHIT" ] || { cleanup; trap - EXIT; fail "archive contains a setuid/setgid/sticky file: $SUIDHIT" 4; }
# 2) ACLs: strip independently of xattrs (bsdtar --no-acls is not effective),
#    then verify none remain (R3-2)
"$T_CHMOD" -RN "$STAGE" 2>/dev/null || true
# 3) extended attributes: strip all, then verify only the OS-added allowlist
"$T_XATTR" -cr "$STAGE" 2>/dev/null || true
# 4) explicit final-mode allowlist: dirs 0555, files 0444 (nothing executes
#    from the tree; the runtime reads it)
"$T_FIND" "$STAGE" -type d -exec "$T_CHMOD" 555 {} +
"$T_FIND" "$STAGE" -type f -exec "$T_CHMOD" 444 {} +

# 5) post-sanitize verification: refuse activation unless the tree is exactly
#    in the intended state (ACL-free, allowlisted xattrs, allowlisted modes,
#    user-owned)
META_FAIL=""
while IFS= read -r -d '' f; do
  ls_out="$("$T_LS" -lde "$f" 2>/dev/null || true)"
  acl_lines="$(printf '%s\n' "$ls_out" | "$T_GREP" -cE '^[ ]*[0-9]+: ' || true)"
  [ "$acl_lines" = "0" ] || { META_FAIL="ACL present: $f"; break; }
  xa="$("$T_XATTR" "$f" 2>/dev/null || true)"
  case "$xa" in
    ''|com.apple.provenance) : ;;
    *) META_FAIL="unexpected extended attribute on $f: $xa"; break ;;
  esac
  [ "$(owner_of "$f")" = "$("$T_ID" -u)" ] || { META_FAIL="unexpected owner: $f"; break; }
done < <("$T_FIND" "$STAGE" -print0)
if [ -n "$META_FAIL" ]; then
  cleanup; trap - EXIT
  fail "archive metadata policy violated ($META_FAIL) — refusing to activate" 4
fi

"$T_NODE" "$STAGE/install/verify-tree.mjs" "$STAGE" || { cleanup; trap - EXIT; fail "release manifest verification failed" 4; }

# --- install the version directory (F-04/R3-09: no blind overwrite, and the
# colliding tree is NEVER executed — not even its verify-tree.mjs) -----------
if [ -d "$TARGET" ]; then
  assert_target "$TARGET"
  if [ "$FORCE" = "1" ]; then
    "$T_CHMOD" -R u+w "$TARGET" 2>/dev/null || true
    "$T_RM" -rf "$TARGET"
  else
    # Compare WITHOUT executing anything from $TARGET: the tree must carry the
    # artifact's exact manifest, and only the AUTHENTIC verifier (from the
    # digest-verified artifact in $STAGE) may then check its file hashes.
    SAME=no
    if "$T_CMP" -s "$TARGET/release-manifest.json" "$STAGE/release-manifest.json"; then
      if "$T_NODE" "$STAGE/install/verify-tree.mjs" "$TARGET" >/dev/null 2>&1; then
        SAME=yes
      fi
    fi
    if [ "$SAME" = "yes" ]; then
      "$T_CHMOD" -R u+w "$STAGE" 2>/dev/null || true
      "$T_RM" -rf "$STAGE"; STAGE=""
      echo "kavach $VERSION is already installed at $TARGET (verified identical to the release artifact)"
    else
      "$T_CHMOD" -R u+w "$STAGE" 2>/dev/null || true
      "$T_RM" -rf "$STAGE"; STAGE=""
      fail "a different tree for $VERSION already exists at $TARGET; refusing to overwrite unverified content. Remove it manually (or pass --force to replace it)." 1
    fi
  fi
fi
if [ ! -d "$TARGET" ]; then
  # shortcut: TOCTOU between this check and mv(1) rename — contained by the
  # mutation lock; upgrade to renamex_np(RENAME_EXCL) if a hostile same-UID
  # racer must be excluded
  "$T_MV" "$STAGE" "$TARGET"; STAGE=""
fi
assert_target "$TARGET"
"$T_CHMOD" -R a-w "$TARGET"   # installed versions are read-only (convenience)

# --- smoke-test the VERIFIED new version (only verified code ever runs) ----
SMOKE="$("$T_NODE" "$TARGET/bin/kavach.js" --version 2>&1)" || { "$T_CHMOD" -R u+w "$TARGET" 2>/dev/null || true; assert_target "$TARGET"; "$T_RM" -rf "$TARGET"; fail "installed copy failed its smoke test: $SMOKE" 1; }
case "$SMOKE" in
  *"kavach $VERSION"*) : ;;
  *) "$T_CHMOD" -R u+w "$TARGET" 2>/dev/null || true; assert_target "$TARGET"; "$T_RM" -rf "$TARGET"; fail "smoke test printed an unexpected version: $SMOKE" 1 ;;
esac

# --- activation (R3-3: no authenticated rollback exists) -------------------
# All checks are complete. The switch below is the final mutation. On failure
# we restore the symlink state that existed one step earlier — NOT a selected
# or verified release — and we never execute code from it.
PREVIOUS=""
[ -L "$SHARE/current" ] && PREVIOUS="$("$T_READLINK" "$SHARE/current")"
TMP_LINK="$SHARE/.current.$$"
"$T_LN" -sfn "$TARGET" "$TMP_LINK"
atomic_link "$TMP_LINK" "$SHARE/current"

NODE_BIN="$T_NODE"
SHIM_TMP="$PREFIX/bin/kavach.tmp.$$"
cat > "$SHIM_TMP" <<EOF
#!/bin/sh
# KAVACH launcher (generated by install-kavach.sh). Version selection happens
# through the 'current' symlink. The runtime path is pinned at install time;
# there is NO PATH fallback (R3-4).
if [ ! -x "$NODE_BIN" ]; then
  echo "kavach: pinned runtime missing or not executable: $NODE_BIN" >&2
  echo "kavach: (replacement at the pinned path is not detectable — same-UID trust; see docs/INSTALLATION.md)" >&2
  echo "kavach: reinstall with --node <path> (or KAVACH_NODE) to reconfigure." >&2
  exit 3
fi
# Canonical install root (<prefix>/share/kavach); see layoutFromRoot() in the CLI.
export KAVACH_ROOT="$SHARE"
exec "$NODE_BIN" "$SHARE/current/bin/kavach.js" "\$@"
EOF
"$T_CHMOD" 755 "$SHIM_TMP"
if [ -L "$SHIM" ]; then
  "$T_RM" -f "$SHIM_TMP"; fail "$SHIM is a symlink; refusing to replace it (remove it manually and re-run)" 3
fi
if [ -e "$SHIM" ] && [ ! -f "$SHIM" ]; then
  "$T_RM" -f "$SHIM_TMP"; fail "$SHIM exists and is not a regular file; refusing" 3
fi
atomic_link "$SHIM_TMP" "$SHIM"

# Structural post-check only — no execution of any version here.
if [ ! -x "$SHIM" ] || [ "$("$T_READLINK" "$SHARE/current")" != "$TARGET" ]; then
  if [ -n "$PREVIOUS" ]; then
    "$T_LN" -sfn "$PREVIOUS" "$TMP_LINK"; atomic_link "$TMP_LINK" "$SHARE/current"
    fail "activation failed structurally; restored the previously active symlink as-is ($PREVIOUS). KAVACH does not authenticate previous version directories." 1
  else
    "$T_RM" -f "$SHARE/current" "$SHIM"
    fail "activation failed structurally; no previous state to restore" 1
  fi
fi

echo ""
echo "kavach $VERSION installed."
echo "  binary : $SHIM"
echo "  runtime: $NODE_BIN (pinned at install time; not publisher-authenticated)"
echo "  active : $SHARE/current -> $TARGET"
[ -n "$PREVIOUS" ] && echo "  kept   : $PREVIOUS (previous version directory; not authenticated — see docs/INSTALLATION.md)"
case ":$PATH:" in
  *":$PREFIX/bin:"*) : ;;
  *) echo "  note   : $PREFIX/bin is not on your PATH; add it:  export PATH=\"$PREFIX/bin:\$PATH\"" ;;
esac
echo ""
echo "Next steps: kavach doctor   # read-only diagnostics"
echo "            kavach demo     # disposable-fixture demonstration"
echo "This is experimental security research software (production containment: NO-GO)."

#!/bin/sh
# Build the two small native helpers from source.
#
# They are not checked in as binaries: a compiled Mach-O in a source tree is
# architecture-specific output, and a clean clone must be able to produce it.
# Both are plain C against system headers, no third-party dependency.
#
# P1A5-10: the build hardens the helpers (stack protector, FORTIFY, PIE) and
# records reproducible build metadata next to each binary (no timestamp), so
# the exact inputs of a binary are recoverable. There is no codesign step:
# no Developer ID is available, and this script must not pretend otherwise.
#
#   ./scripts/build-native.sh
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
cc=${CC:-cc}
flags="-O2 -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -mmacosx-version-min=12.0"

for helper in kavach-peercred kavach-openat; do
  src="$here/src/native/$helper.c"
  out="$here/src/native/$helper"
  [ -f "$src" ] || { echo "missing $src" >&2; exit 1; }
  # shellcheck disable=SC2086  # flags is a fixed list, intentionally word-split
  "$cc" $flags -o "$out" "$src"
  chmod 0755 "$out"
  node -e '
    const fs = require("node:fs");
    const crypto = require("node:crypto");
    const [name, src, out, cc, ...flags] = process.argv.slice(1);
    const sha = (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
    fs.writeFileSync(`${out}.build.json`, JSON.stringify({
      schema: "kavach.build-info/v1",
      name, cc, flags, arch: process.arch, platform: process.platform,
      sourceSha256: sha(src), binarySha256: sha(out),
      codesign: "unavailable (no Developer ID)",
    }, null, 2) + "\n");
  ' "$helper" "$src" "$out" "$cc" $flags
  echo "built $out"
done

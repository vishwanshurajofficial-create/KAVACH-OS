# Installing KAVACH (v0.2.0, macOS Apple Silicon)

Experimental security research software. The user-space CLI is deliberately
separate from the proposed privileged Core deployment: this installer never uses
sudo, never touches `/Library/Application Support/KAVACH`, never creates
accounts, never installs LaunchDaemons and never changes system security
settings.

## Requirements

- macOS 14+ on Apple Silicon (arm64). The verified target of this build. Intel
  Macs are **untested and unsupported**; Windows/Linux are unsupported.
- Node.js ≥ 22.5 (the evidence store uses `node:sqlite`). The installer checks
  and refuses otherwise — it never installs Node, Homebrew or Xcode for you.
- Optional: Claude CLI (for `kavach launch claude`), Xcode Command Line Tools
  (only to build the native helper; nothing in the user-space CLI requires it).

## One-line installation (version-pinned, clean-bootstrap; trust model below)

```sh
curl -fsSL -o /tmp/kavach-installer.sh https://github.com/vishwanshurajofficial-create/KAVACH-OS/releases/download/v0.2.0/install-kavach-0.2.0.sh && \
curl -fsSL -o /tmp/kavach-installer.sh.sha256 https://github.com/vishwanshurajofficial-create/KAVACH-OS/releases/download/v0.2.0/install-kavach-0.2.0.sh.sha256 && \
shasum -a 256 -c /tmp/kavach-installer.sh.sha256 && \
less /tmp/kavach-installer.sh && \
env -i HOME="$HOME" KAVACH_PREFIX="$HOME/.local" /bin/bash /tmp/kavach-installer.sh --version 0.2.0
```

The last line matters: `env -i` starts a **clean interpreter** with an
allowlisted environment, so `BASH_ENV`, a hostile `PATH`, `CDPATH`, `DYLD_*`,
`SHELLOPTS` and similar cannot influence any security decision.

**Direct `bash install-kavach.sh` is NOT equivalent to the command above.** If
you run bash on the installer directly while `BASH_ENV` is set, bash executes
that file **once before the installer body runs** (this is bash's documented
startup behavior for any script). That pre-start code can abort or hijack your
shell session; it is *not* an installer trust-boundary bypass — after the
installer's clean-environment re-exec no security decision can be influenced,
and tampered artifacts are still refused (independently re-verified; see
`proofs/`). The recommended command above avoids this exposure entirely.

### Trusted toolchain (what this does and does not establish)

Every security-critical step — SHA-256 calculation, archive scanning and
extraction, file/permission/ACL/xattr operations, atomic activation — runs a
**validated fixed system tool** (`/usr/bin/shasum`, `/usr/bin/tar`, `/bin/chmod`,
…), each checked at startup: canonical file, root-owned, not group/other-
writable, no writable path ancestor. Nothing is resolved through caller PATH.
The Node runtime is resolved from an explicit `--node`/`KAVACH_NODE`, the
sanitized system PATH, or `/usr/local/bin` / `/opt/homebrew/bin`, then
canonicalized, permission-checked and **pinned into the launcher with no PATH
fallback**; the launcher's runtime check detects exactly two things: the pinned
executable is **missing**, or it is **not executable** (it then refuses with exit
3 and asks for reconfiguration). It does **not** and cannot detect: retargeting
the *original* symlink chain (the canonical pin bypasses it — no effect), or
**replacement at the pinned canonical path** (a same-UID writer can swap the
file there and the launcher will run it; a user-owned runtime is user-trusted,
and a root-owned system node is not user-replaceable). This establishes
**toolchain integrity**, NOT Node's publisher identity and NOT publisher
authentication of the release (below).

Download to a temp file, compare the installer's published digest, read it,
then run it. The installer itself carries the **pinned SHA-256 of its release
artifact** and refuses to install without a matching digest — that pin is
exclusive: no environment variable or argument can replace it. The installer
validates the archive (no absolute paths, no `..`, no link entries, no
setuid/setgid/sticky bits), strips ACLs and extended attributes, applies an
allowlisted file-mode policy (dirs 0555, files 0444), verifies the tree against
its `release-manifest.json` before anything runs, and only then activates.

### Trust chain and its limits (read this)

| Step | Mechanism | What it authenticates |
| --- | --- | --- |
| Install command → installer | You type it; it comes from this repository | Nothing by itself |
| Installer download | HTTPS (TLS) | Transport to GitHub, nothing more |
| `.sha256` sidecar | SHA-256, downloaded from the **same origin** | Only that the bytes match a digest from that origin — it does **not** authenticate the origin |
| Artifact | SHA-256 pinned inside the installer at packaging time | The exact release artifact bytes |
| Tree | `release-manifest.json` digests | Internal consistency before execution |

Plainly: **the chain is same-origin plus TLS.** There is **no independent
publisher authentication** in this release — no detached signature, no key
distributed out of band. **Compromise of the GitHub account or release origin
may allow replacement of the installer and its sidecar together**, and the
artifact pin with them. A digest fetched from the same server it protects is
TLS transport, not publisher authentication.

Investigated and deliberately not shipped: a detached release signature
(minisign/cosign). A signature is only useful when the verification key is
trusted independently of what is downloaded; distributing that key safely is
part of the same problem and is out of scope for this release. **This
limitation is an explicit release risk.** If you need a stronger anchor,
verify the git tag `v0.2.0` and the artifact digest out of band before
installing, or install from a local mirror of the pinned release artifacts
(`install-kavach-<v>.sh`, `install-kavach-<v>.sh.sha256`,
`kavach-<v>-darwin-arm64.tar.gz`, `SHA256SUMS`).

Manual/air-gapped use — same clean-environment bootstrap, with a local artifact:

```sh
env -i HOME="$HOME" KAVACH_PREFIX="$HOME/.local" /bin/bash install-kavach-0.2.0.sh --version 0.2.0 --artifact ./kavach-0.2.0-darwin-arm64.tar.gz
```

Do not run `bash install-kavach-0.2.0.sh` directly as an equivalent: see the
`BASH_ENV` pre-start note above. (`file://` base URLs are supported as explicit
local mirrors for `kavach update`; the digest check is identical). The released
`install-kavach-<v>.sh` accepts a `--sha256` only when it equals its embedded
pin; the unpinned development script is for tests and manual mirrors and
refuses without `--sha256`.

### Release tree filename contract

Ship **ASCII filenames** (printable ASCII, no leading `-`) in release trees.
Non-ASCII names are rejected at verification and the install **fails closed**:
macOS archive extraction returns names in NFD while the manifest records the
NFC form, so the verified tree cannot match. Nothing is ever silently
normalized — normalization could map two distinct names onto one path
(collision). The verifier compares raw names and refuses any file not in the
manifest.

## What gets installed

```
~/.local/bin/kavach                        launcher shim (atomic rewrite)
~/.local/share/kavach/current -> versions/0.2.0
~/.local/share/kavach/versions/0.2.0/      read-only (a-w) application files — a convenience barrier, not an integrity guarantee
```

- The `current` switch is an atomic `rename(2)`; every check (digest, archive
  scan, metadata policy, manifest, smoke test) completes **before** the switch.
  A failed activation leaves the previously active symlink as it was (no
  authenticated rollback exists — previous version directories are never
  verified or executed), and a broken artifact is rejected before activation.
- Re-running the installer is safe (idempotent; `--force` reinstalls).
- If `~/.local/bin` is not on your `PATH`, the installer prints the exact
  `export` line.

## Native helper: build locally, never trust prebuilts

Route chosen: **A — local build** (`bash scripts/build-native.sh`, clang from
Xcode Command Line Tools, macOS 12+, arm64). A prebuilt helper would require
downloading native code whose only authentication is a SHA-256 from the same
server — that is transport, not publisher authentication, so this project does
not distribute prebuilt binaries. Helper integrity after build: the binary
digest is recorded in `src/native/kavach-peercred.build.json` and verified by
`kavach doctor` and the service runtime before any trust is granted. The helper
is only needed for service-principal mode (unverified); A1 mode does not use it.

Build reproducibility: the build records compiler version, flags and source
digest in `*.build.json`; byte-identical rebuilds are not guaranteed across
toolchains, which is why the runtime pins the digest of the binary it was
installed with.

## Update / rollback / uninstall

- `kavach update --version 0.2.1` — installs the new version by running **that
  release's own pinned installer** (the pin that authenticates 0.2.1 ships
  inside 0.2.1's installer), keeps the current version active until all
  pre-switch checks pass, then switches atomically. **There is no authenticated
  rollback**: if activation fails, the previously active symlink is left as it
  was — KAVACH never re-activates, verifies, or executes a previous version
  directory, because a directory's own manifest proves consistency, not
  identity. Downgrades are refused unless `--allow-downgrade` is passed
  explicitly, and are announced on stdout. Trust root as above: GitHub + TLS
  plus the release-embedded pin — not independent publisher authentication.
- `kavach uninstall` — removes only the two installer-owned paths above; the
  root is derived from the running executable's real location (environment
  cannot redirect deletion) and the operation is serialized with install/update
  via the shared mutation lock. `~/.kavach` state and evidence are preserved.
  Nothing privileged is ever run.

## Platform compatibility

| Platform | Status |
| --- | --- |
| macOS Apple Silicon (arm64) | Supported target; all tests run here |
| macOS Intel (x86_64) | **Unsupported** (refused by the installer; untested) |
| Windows | Not supported — see `docs/WINDOWS-FUTURE.md` for the researched future design |
| Linux | Not supported |

## Security expectations

The installer gives you the experimental research prototype, not a production
boundary: A1 tested in the documented configuration; A2 (independent-process
escape), A3 (same-UID trust/evidence compromise — demonstrated) and F1
(LaunchServices) unresolved; cross-UID service-principal protection NOT RUN;
production containment NO-GO. Installing this CLI does **not** install the
privileged separate-principal architecture.

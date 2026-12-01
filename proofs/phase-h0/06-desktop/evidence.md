# H0.6 — Kilo Desktop (Electron) feasibility, static analysis

Read-only inspection of `/Applications/Kilo.app`. Nothing was modified, launched
with modified arguments, or re-signed. Raw data: `desktop-analysis.json`,
`serve-spawn.txt`, `07-signing/codesign.txt`.

## Signatures

| bundle | identifier | team | hardened runtime | notarized | sandbox |
|---|---|---|---|---|---|
| `Kilo.app` | `ai.kilo.desktop` | `Z5788K4JT7` (Anaconda, Inc) | yes | ticket stapled | **no** |
| `Kilo Helper.app` | `ai.kilo.desktop.helper` | same | yes | yes | **no** |
| `Kilo Helper (GPU)` | `ai.kilo.desktop.helper` | same | yes | yes | **no** |
| `Kilo Helper (Renderer)` | `ai.kilo.desktop.helper` | same | yes | yes | **no** |
| `Kilo Helper (Plugin)` | `ai.kilo.desktop.helper` | same | yes | yes | **no** |
| `Resources/kilo/darwin-arm64/bin/kilo` | `kilo` | same | yes | yes | **no** |

Designated requirement carried by every one of them:

```
identifier "<id>" and anchor apple generic
  and certificate 1[field.1.2.840.113635.100.6.2.6] exists
  and certificate leaf[field.1.2.840.113635.100.6.1.13] exists
  and certificate leaf[subject.OU] = Z5788K4JT7
```

That is precisely the requirement shape an XPC Core would want to pin — and it is
available to the vendor only because they hold a Developer ID. We hold none.

Entitlements: `allow-jit` (main, helpers), plus device entitlements on the main
app (camera, microphone, bluetooth, usb, print, location, photos) and, on
`Kilo Helper (Plugin)`, `allow-unsigned-executable-memory` **and**
`disable-library-validation`. The plugin helper can load unsigned dylibs — a real
weakness of the shipped app, unrelated to this milestone but relevant to any
future claim that the Desktop process is trustworthy.

No process anywhere in the bundle carries `com.apple.security.app-sandbox`, so
today the Desktop app is unsandboxed and every child is unsandboxed.

## Backend

From `Resources/app.asar` (362 MB):

```js
// createKiloServer
options = { hostname: "127.0.0.1", port: 4096, timeout: 5000, ... };
const args = [`serve`, `--hostname=${options.hostname}`, `--port=${options.port}`];
...
this.#e.spawn(this.#e.installation.executablePath, args, {
  cwd: this.#e.runtimeDirectory,
  detached: this.#e.platform !== "win32",
  env: o                     // includes, from the caller:
});
```

and the environment the server is given:

```js
{ ...this.#e.environment, ...r,
  KILO_SERVER_PASSWORD: e,
  KILO_PARENT_PID: String(process.pid),
  KILO_APP_NAME: "kilo-desktop",
  KILO_PLATFORM: "desktop",
  KILO_TELEMETRY_LEVEL: ... }
```

So: `kilo serve` is a **direct child of the Electron main process**, listening on
**TCP 127.0.0.1:4096**, authenticated by a **password passed in its environment**,
and `detached` on macOS.

## Consequences for an App Sandbox design

1. **Backend inheritance**: the server child would need `inherit` plus
   `network.server`; both are entitlement-governed and both are refused for
   ad-hoc code (measured: `amfid -423` for the analogous `kilo-copy`). With a
   Developer ID it would work, but then the server's filesystem access becomes
   sandbox-governed, which is exactly the traffic KAVACH wants to mediate.
2. **Renderer / GPU / utility / crashpad**: separate Chromium child processes,
   further exec targets, each needing a decision. Nothing today inherits a
   sandbox because no sandbox exists.
3. **`KILO_SERVER_PASSWORD`** is a literal in the app bundle and is handed to the
   child in its environment. It cannot be removed or constrained without
   modifying the vendor app: it is how the renderer authenticates to the backend.
   Replacing it with Core-issued identity is not possible from outside that
   code path — the closest available control is to stop the backend from being
   reachable at all, which breaks the UI.
4. **UI ↔ Core comms**: a KAVACH Core next to the Desktop would have to accept
   the Electron renderer as a peer. That is a browser-engine client, not a
   signed helper, so peer identity would have to be something else entirely
   (a per-launch secret, i.e. the thing Phase F removed).

## Verdict

`PARTIAL — static only, no sandbox integration is reachable`. Embedding the
Desktop App in the trusted boundary is a larger job than the CLI: it needs the
vendor's signing identity, a decision about `kilo serve`'s network listener and
its env-carried password, and coverage of three Chromium helper classes. It also
cannot be validated on this machine, since even the CLI copy cannot be made to
inherit a sandbox.

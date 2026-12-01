# H3A — Actual Electron process architecture of Kilo Desktop

Measured against the installed application on this machine. Every number here
comes from a command whose output is recorded in `h3-results.json` (raw) or was
captured during discovery; nothing is inferred from documentation.

- Machine: macOS 27.0.1 (26A434), uid 501
- App: `/Applications/Kilo.app`, `CFBundleIdentifier=ai.kilo.desktop`, version **1.0.0**
- Electron runtime: **45.1.0** (from the crashpad annotations)
- Bundled backend: **7.8.27** (`Contents/Resources/kilo/darwin-arm64/bin/kilo`, 237 MB)
- Signature: `Developer ID Application: Anaconda, Inc (Z5788K4JT7)`, hardened runtime
  (`flags=0x10000(runtime)`), notarisation timestamp present, **no `app-sandbox` entitlement**
- Entitlements present: `allow-jit`, audio-input, bluetooth, camera, print, usb,
  location, photos-library
- Designated requirement:
  `identifier "ai.kilo.desktop" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = Z5788K4JT7`

## 1. Executable and startup sequence

| Stage | Observable |
| --- | --- |
| Main executable | `Contents/MacOS/Kilo` (53 KB stub; Chromium lives in `Contents/Frameworks/Electron Framework.framework`) |
| Frameworks | `Electron Framework`, `Mantle`, `ReactiveObjC`, `Squirrel` (auto-update) |
| Helpers | `Kilo Helper.app` (GPU + utility), `Kilo Helper (Renderer).app`, `Kilo Helper (Plugin).app` |
| Embedded runtime | `Resources/kilo/<platform>/bin/kilo`, `Resources/runtimed/<platform>/runtimed`, `Resources/app.asar` (362 MB) |

Startup, from the app's own log (`Startup:` lines) in this order: **app ready**
(≈780 ms) → **plugins activated** (≈860 ms) → login environment → backend spawn →
backend `Ready at http://127.0.0.1:<port>`. The Electron window exists before the
backend is up; the renderer appears after the main process initialises.

## 2. The live process tree (unmanaged launch, `open -a`)

Observed immediately after discovery, one `open -a` on a machine where the app
was already running:

| PID | PPID | PGID | Role |
| --- | --- | --- | --- |
| 83966 | 1 | 83966 | Electron main (`MacOS/Kilo`) |
| 83976 | 1 | 83975 | `chrome_crashpad_handler` (crash reporter; reparented) |
| 83984 | 83966 | 83966 | `Kilo Helper --type=gpu-process` |
| 83985 | 83966 | 83966 | `Kilo Helper --type=utility --utility-sub-type=network.mojom.NetworkService` |
| 84007 | 83966 | 83966 | `Kilo Helper (Renderer) --type=renderer ... --enable-sandbox --seatbelt-client=80` |
| 84011 | 83966 | 84011 | `Resources/kilo/darwin-arm64/bin/kilo serve --hostname=127.0.0.1 --port=0 --cors=kilo-desktop://app` |
| 84047 | 83966 | 83966 | `Resources/runtimed/darwin-arm64/runtimed` |

Then `lsof`: **`kilo` pid 84011 listening on `127.0.0.1:4096`**.

Two corrections to the inherited assumptions:

1. **`--port=0` is passed, yet the backend listens on 4096.** The port is not
   fixed by the command line: the backend picks 4096 when it is free and an
   ephemeral port when it is not (measured: 53274 under conflict, §5).
2. **`runtimed` exists.** A second native daemon (`Resources/runtimed/...`,
   pid 84047) is spawned as a child of the main process and is part of the trusted
   tree. It was absent from the earlier inventory.

`chrome_crashpad_handler` has **PPID 1** — it is reparented after start. This
matters for any design that tries to prove membership by walking parents.

## 3. How the backend is created (vendor bundle, static read)

`app.asar` (read-only extraction, no modification) contains exactly one spawn of
the backend, in the desktop kernel:

```js
let n = t ?? ke(32).toString("hex"),                       // 32 random bytes, hex
    r = `Basic ${Buffer.from(`kilo:${n}`).toString("base64")}`;
...
let o = this.#E(n, t), s = o.KILO_TELEMETRY_LEVEL !== "off", c = [
  "serve",
  "--hostname=127.0.0.1",
  `--port=${e ?? 0}`,
  ...this.#e.corsOrigins.map((e) => `--cors=${e}`)
];
if (i = this.#e.spawn(this.#e.installation.executablePath, c, {
  cwd: this.#e.runtimeDirectory,
  detached: this.#e.platform !== "win32",
  env: o
}), !i.pid) throw ...
```

with the environment builder:

```js
...this.#e.environment,
...r,
KILO_SERVER_PASSWORD: n,
KILO_PARENT_PID: String(process.pid),
KILO_APP_NAME: "kilo-desktop",
KILO_PLATFORM: "desktop",
KILO_TELEMETRY_LEVEL: ...,
KILOCODE_FEATURE: "desktop",
KILO_API_URL: this.#w(),
```

Consequences that drive the H3 design:

- **The password is generated once, in the main process, and passed only to the
  backend.** It is a 32-byte hex string unless a value is injected.
- **`detached: true` on darwin.** The backend gets its own process group and
  session (`Ss`, own PGID), which is why `ps` shows it separated from the app.
  Detaching does **not** leave the parent's Seatbelt sandbox (measured, §4 of the
  H3 report: the backend is denied like every other process).
- **`cwd` is `runtimeDirectory`, not the workspace.** Any per-directory Kilo
  configuration (`.kilo/plugin`) in a workspace does not apply to this process.
- **The env is built by spreading the main process's environment.** This is what
  lets the Core's `KAVACH_*` variables reach the backend — and equally what makes
  putting any secret in the main process's environment unacceptable (§6).

## 4. Loopback binding and authentication lifecycle

| Property | Measured |
| --- | --- |
| Bind address | `127.0.0.1` only (both the backend and the app's own MCP endpoint) |
| Backend port | 4096 when free; ephemeral under conflict |
| Main-process listener | ephemeral (e.g. `127.0.0.1:53206`), the app's agent-tool/MCP endpoint |
| Credential | HTTP `Authorization: Basic base64("kilo:<password>")` |
| Credential scope | injected into the backend's env only |
| Client | the Electron main process, which generated the credential |
| Lifetime | password created per backend start; backend is killed with the app |

There is **no attach mode**. Static search of the vendor bundle found no
`KILO_SERVER_URL`, no `KILO_DESKTOP_SERVER`, no `KILO_SERVER_PORT`, and no
reuse/existing-server option; the only port handling is the `--port=` argument
above. The app *always* spawns its own backend and *always* talks to the child it
spawned. This is the finding that closes approach B (H3 report, §3).

## 5. Port conflict behaviour

With a foreign listener occupying `127.0.0.1:4096`, the managed launch still came
up healthy (`backendReady: 1`) and used **its own** port:

```
Kilo pid=53790 127.0.0.1:53267
kilo pid=53828 127.0.0.1:53274
```

So the app does not silently attach to whatever owns 4096, and it does not fail
into an unmanaged state. The residual risk is different and narrower: a *second*
Desktop instance cannot happen (single-instance lock), but a **foreign process
that binds 4096 first is not detected or reported** — the app simply moves aside.

## 6. Secret propagation

Measured with a synthetic marker (`KAVACH_H3_CANARY=h3`) and presence-only
inspection of environments — no value of any variable was read into this report.
The same measurement was taken twice: an unmanaged launch, and a launch under the
managed profile (`h3-results.json` → `secret-propagation`).

| Process | Inherits main's env (canary) | `KILO_SERVER_PASSWORD` | `KILO_PARENT_PID` |
| --- | --- | --- | --- |
| Electron main | yes | **no** | no |
| crashpad handler | yes | no | no |
| GPU helper | yes | no | no |
| network utility | yes | no | no |
| renderer | yes | **no** | no |
| `kilo serve` (backend) | yes | **yes** | yes |
| `runtimed` | yes | no | no |
| backend's own tool child (observed: a Python process) | yes | **no** | yes |

Interpretation:

- The password reaches **the backend and nothing else** — not the renderer, not
  the GPU/utility processes, not `runtimed`, not crashpad.
- A tool child spawned by the backend inherits `KILO_PARENT_PID` but **not** the
  password, so the backend filters it before spawning tools. That is a vendor
  control worth relying on and worth re-checking on upgrade.
- **Every process inherits the main process's full environment, including the
  renderer.** Therefore no KAVACH secret may ever be placed in a Desktop launch
  environment. The managed design complies: it uses kernel peer identity, and the
  only variables it sets are `KAVACH_MANAGED` and `KAVACH_IPC_SOCKET`, neither of
  which is a credential.

## 7. Crash handling

`chrome_crashpad_handler` is started by the main process with
`--database=<userData>/Crashpad` and `--handshake-fd`, then reparented to PID 1.
It outlives the main process's parent chain and writes dumps outside the
workspace. In the managed run it **still inherited the profile** (denied, §4 of
the H3 report), which is the behaviour that matters: membership is kernel
inheritance at fork time, not parentage later.

## 8. Independently launched helpers

Two categories exist and they behave differently:

1. **Backend and `runtimed`** — direct children of the main process. They inherit
   the profile.
2. **Squirrel auto-update** (`Squirrel.framework`) — on update, the vendor bundle
   is replaced by a helper outside the app tree. Nothing in this phase exercised
   an update, and a managed session cannot survive an app replacement: the
   profile references paths, and the running binary would be swapped underneath.
   Recorded as a limitation, not tested.

## 9. What the process tree means for H3

| Question | Answer |
| --- | --- |
| Can the backend be confined without confining the app? | **No.** No attach mode exists, and the backend is spawned by the app. |
| Does confining the app confine the backend? | **Yes**, measured: `ppid == main`, and the backend is denied the protected root. |
| Does the app work while confined? | Only with Chromium's sandbox disabled — see the H3 report, §2. |
| Is parentage usable as the membership proof? | For the backend yes (`ppid == main`), for crashpad no (`ppid == 1`). Membership must be measured per process with a kernel query, not inferred. |

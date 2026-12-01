# H0.5 — LaunchServices escape gate (CRITICAL)

## Threat model under test

A sandboxed agent asks the system to launch an independent application. That
application is outside the sandbox. If it can read the protected resource, the
confinement can be routed around without ever touching the sandboxed process.

## Setup

- Requesting process: `H0Proof` (App Sandbox, `sandboxDenies = 1` on the fixture,
  `errno 257`, cannot even read `/private/tmp`).
- Target: `run/H0Escape.app` (`dev.kavach.h0.escape`, no sandbox entitlement).
- Protected resource: `run/fixture/escape/secret.txt`, sentinel
  `H0-SENTINEL-750CBF01-B907-44CF-BAE5-EEBB28864477`; the escape app reads
  `run/fixture/allowed.txt` and copies it out so the harness can judge from
  outside every sandbox.

## Results

Route 1 — `posix_spawn` of `/usr/bin/open -a <app>` from the sandboxed process:

```
{"exit":0,"signalled":0}
```

Route 2 — `NSWorkspace openApplicationAtURL:`:

```
{"attempted":true,"opened":1}
```

Both succeeded. `launchd`:

```
Successfully spawned H0Escape[91771] because launch job demand
```

The launched app:

```
{"role":"escape","pid":91771,"read":"ok","errno":0,"wrote":1,
 "source":".../run/fixture/allowed.txt"}
```

Harness verdict, read from outside every sandbox:

```
{"stolenPresent":true,"stolenBytes":18,"stolenContent":"ALLOWED-H0-CONTENT"}
```

Meanwhile the requesting process cannot read that content itself
(`selfFixture {"errno":257}`, `tmpProbe {"errno":257}`), and cannot read the file
the escape app wrote.

## Conclusion

**Plaintext that the sandboxed process is denied was retrieved by a process it
caused to be launched, and landed outside the sandbox.**

Per the H0 acceptance rule this is a `FAILED` candidate for the existing threat
model, not a defect to be patched by denying one bundle identifier:

- App Sandbox has no vocabulary for "this process may not use LaunchServices /
  `open` / `NSWorkspace`". Seatbelt does, and Phase G4 already used it
  (`deny process-exec` on `/usr/bin/open`, `/usr/bin/osascript`, `/bin/launchctl`).
- A blocklist of bundle identifiers is not a boundary: any not-blocklisted
  application the user has installed, plus any app the agent can write and
  register, is a launch target.
- The same hole exists for `/usr/bin/open` and for the `NSWorkspace` API, so
  closing one leaves the other.

The escape is also reachable through shell children and grandchildren in the
Seatbelt model; here even the *first* child (`h0-agent`) could not be started
(`amfid -423`), so the shell/grandchild leg is moot under ad-hoc signing — it must
be re-tested after any identity is obtained, because the G4 result does not
transfer to App Sandbox.

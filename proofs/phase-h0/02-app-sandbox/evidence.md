# H0.2 — App Sandbox feasibility (measured)

## Finding 1: an ad-hoc sandboxed executable must live in a bundle

| Configuration | Result |
|---|---|
| unsigned binary, no entitlement | `{"sandbox_denies":0,"open_ok":1,"bytes":"PROTECTED-H0"}` |
| ad-hoc + `com.apple.security.app-sandbox`, **bare file** | `Trace/BPT trap: 5` (exit 133), no output — `sandbox_init` aborts |
| same entitlement, **inside a signed `.app`**, launched by launchd | `{"sandbox_denies":1,"open_ok":0,"errno":1,"bytes":""}` exit 0 |

Reproduced with `native/build.sh` + `/tmp/h0-bare` in this session; the app-sandbox
boolean is honoured for ad-hoc signatures, so confinement itself does not need a
Developer ID.

## Finding 2: every *granting* entitlement is dropped for ad-hoc code

The host and the Core were both signed with
`com.apple.security.temporary-exception.files.absolute-path.read-only` =
`[.../run/fixture, .../run/grant]`. `codesign -d --entitlements -` shows the
entitlement on both binaries (see `07-signing/codesign.txt`). The kernel still
denies:

```
Sandbox: H0Proof(85747) deny(1) file-read-data .../run/fixture/allowed.txt
Sandbox: H0Proof(85747) deny(1) file-read-data .../run/grant/secret.txt
```

In-process confirmation from the host and from the Core:

```
host.selfFixture   {"sandboxDenies":1,"read":"failed","errno":257}   # 257 = EPERM
host.selfGrant     {"sandboxDenies":1,"read":"failed","errno":257}
core.canReadFixture 0   "The file “allowed.txt” couldn’t be opened because you don’t have permission to view it. (257)"
```

`secinitd` records the container owner as `dev.kavach.h0.host3; signer:none`,
which is consistent with `amfid` refusing to validate anything ad-hoc:

```
amfid: .../H0Proof not valid: Code=-423 "The file is adhoc signed or signed by an unknown certificate chain"
amfid: .../h0-agent  not valid: Code=-423 ...
amfid: .../kilo-copy not valid: Code=-423 ...
```

A fresh bundle identifier (`host3`) was used to rule out a cached container
profile; the result is identical, so this is not a stale-container artifact.

## Finding 3: a sandbox-inheriting helper cannot be spawned at all

The host *did* spawn `h0-agent`, `h0-probe` and `kilo-copy`; all three died with
`SIGTRAP` (NSTask `terminationReason = UncaughtSignal`, status 5) and produced no
output. `amfid` reports `-423 ... adhoc signed` for each. The child never reaches
its own `main`, so this is not a sandbox-profile decision — it is code-signing
validation refusing the exec.

Consequences:

- "Does real Kilo inherit the sandbox?" **cannot be answered on this machine.**
  The vendor binary cannot be re-signed into a sandboxed helper without an
  identity. What *was* measured is that the re-signed copy is refused before it
  runs.
- The `com.apple.security.inherit` design (host spawns agent, agent spawns tools)
  is therefore unproven end to end, not merely unconfigured.

## What the sandbox does give (and the Seatbelt backend already gives)

- Reads outside the container are denied with `EPERM` and a kernel `deny(1)`
  line naming the process and the path.
- The denial applies to `file-read-data` on `/private/tmp` as well
  (`tmpProbe {"sandboxDenies":1,"errno":257}`), i.e. it is not just the fixture
  that is out of reach.
- Every operation the app needs and does not declare fails closed, with no
  fallback path.

## Verdict

`PARTIAL — blocked by signing identity`. Confinement works ad-hoc; every
capability-granting entitlement, every nested/helper exec, and therefore the
whole "protected resource + inheriting tool tree" shape does not.

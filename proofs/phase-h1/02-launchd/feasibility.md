# H1.2 — launchd feasibility

Inspected, not installed. No LaunchDaemon was created, no user was created, no
machine-wide configuration changed.

## The decisive fact

`man 5 launchd.plist`:

```
UserName <string>
     This optional key specifies the user to run the job as. This key is only
     applicable for services that are loaded into the privileged system
     domain.
...
     UserName key is not set. Note that for agents, the UserName key is
     ignored.
```

So a per-user **agent** cannot be given a different uid: the key is ignored. A
separate-identity Core is therefore **inherently a system LaunchDaemon**, which
means a root install, a root-owned plist in `/Library/LaunchDaemons`, and an admin
approval path. There is no user-space variant of this design.

(`ServiceManagement.framework` is present in SDK 27 with `SMAppService`
`daemonServiceWithPlistName:` / `register` / `unregister` (`API_AVAILABLE(macos(13.0))`),
which changes *who clicks approve*, not *whether root is required*: the plist still
lands in `/Library/LaunchDaemons` and the binary must be in `/Applications`.)

## Service files and permissions

| item | required | measured on this machine |
|---|---|---|
| Core code | root:wheel, 0755, not group/world writable | repo lives under `~/Desktop` — **`$HOME` is 0750, `~/Desktop` is 0700**, so a service uid cannot traverse to it; staging into a root-owned 0755 directory is mandatory |
| vault | service-uid:service-gid, `0700` dir, `0600` file | `chown _www <file>` as uid 501 → `Operation not permitted` (root required) |
| evidence DB | service-uid, `0700` dir | same |
| socket | service-uid, connectable by the interactive uid | needs `0666` (or a shared group), so identity is enforced by peer credentials, not by socket mode |
| plist | root:wheel `0644` | root required |

The 0750/0700 home finding is not cosmetic: it is why the proof harness stages the
Core into a root-owned directory before switching uid, and why a real install must
live outside the user's home.

## Lifecycle

| concern | mechanism | note |
|---|---|---|
| start | `RunAtLoad` + `KeepAlive` | the Core must tolerate being started before any user session exists |
| restart | `KeepAlive`+`ThrottleInterval` | crashed Core respawns; the agent's IPC fails closed until it is back |
| graceful stop | `SIGTERM` + `ExitTimeOut` | the proof Core flushes and closes SQLite on `SIGTERM` |
| on-demand | `Sockets` key | launchd owns the socket and passes it in, which removes stale-socket handling and the `chmod 0666` dance; the socket's ownership becomes a launchd property |
| crash recovery | SQLite WAL replay + chain head | the chain is append-only, so a crash mid-write leaves at worst an uncommitted transaction, never a half-written event |
| upgrade | stop, replace code, start | the vault and DB are untouched by code replacement |

The proof Core deliberately uses the simpler filesystem socket (unlink stale, then
listen) because `Sockets` activation cannot be exercised without a real plist.

## Privileged installation and removal

Exact requirements, none of which were executed:

```sh
# service identity (non-login, hidden, no home, no shell)
sudo dscl . -create /Users/_kavachcore
sudo dscl . -create /Users/_kavachcore UniqueID 310
sudo dscl . -create /Users/_kavachcore PrimaryGroupID 310
sudo dscl . -create /Users/_kavachcore UserShell /usr/bin/false
sudo dscl . -create /Users/_kavachcore NFSHomeDirectory /var/empty
sudo dscl . -create /Users/_kavachcore IsHidden 1
sudo dscl . -create /Groups/_kavachcore
sudo dscl . -create /Groups/_kavachcore PrimaryGroupID 310

# code, outside the user's home
sudo install -d -o root -g wheel -m 0755 "/Library/Application Support/KAVACH"
sudo install -d -o _kavachcore -g _kavachcore -m 0700 "/Library/Application Support/KAVACH/vault"

# daemon
sudo cp dev.kavach.core.plist /Library/LaunchDaemons/
sudo chown root:wheel /Library/LaunchDaemons/dev.kavach.core.plist
sudo chmod 0644 /Library/LaunchDaemons/dev.kavach.core.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.kavach.core.plist
```

Removal reverses it: `launchctl bootout system/dev.kavach.core`, delete the plist,
delete `/Library/Application Support/KAVACH`, then `dscl . -delete`. Note that
`vault` deletion destroys the only copy of protected data unless an export exists
first — the rollback plan in `07-acceptance/` makes that explicit.

## IPC authentication across identities

The production peer-credential helper already reports what is needed:
`LOCAL_PEERCRED` → `xucred.cr_uid` plus `LOCAL_PEERPID` plus the process start
time, printed as `uid=<u> pid=<p> start=<usec> ppid=<pp>` and parsed into
`peerIdentity().uid`. No protocol change is required to attribute a request to a
uid; `04-ipc-evidence/` covers what *is* required and what breaks.

## Verdict

`FEASIBLE` as a root-installed system LaunchDaemon with a dedicated non-login
account, and `NOT AVAILABLE` as a user agent. Whether it is *worth* that is the
decision in the ADR.

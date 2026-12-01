# H1.5 — Product compatibility

The question is not only "does it protect" but "can it still be used". Each row
assumes the recommended shape: a service-owned vault, Seatbelt still containing the
process tree, Core mediating reads.

| area | with a service-owned vault | cost |
|---|---|---|
| existing workspace files | untouched, unprotected, owned by 501 | the agent can read them directly; nothing changes from today |
| project editing | normal, as long as the project is **not** in the vault | vault contents cannot be edited in place by the user |
| file imports | copy into the vault through the Core (`import` op: read from an authorized source, write into the vault) | a new operation, and it must write evidence before accepting bytes |
| file exports | Core reads, writes to a user-owned destination, records the release | export is the only way protected bytes reach the workspace |
| Kilo config (`~/.kilo`) | stays user-owned | agent can read its own config; secrets must not live there |
| Kilo child processes | unchanged (Seatbelt), same uid | still cannot read the vault |
| git repositories | **cannot** live in the vault without breaking `git`, editors and watchers for the user | if a repo must be protected, the Core has to own the git operations, which is a much larger product change |
| evidence persistence | Core-owned DB: tamper-resistant, unreadable by the user without root or an export op | independent verification needs a Core op or root |
| recovery after Core crash | launchd `KeepAlive` respawns; WAL replays; chain head is intact; the agent's IPC fails closed until the Core is back | a hard crash plus a lost vault means data loss unless an export exists |
| TCC | a root/service daemon reading `~/Desktop`, `~/Documents`, `~/Downloads` is **outside the user's TCC session** and is denied without Full Disk Access, which is machine-wide and usually MDM-granted | this is a second, independent reason in-place protection of user folders cannot work |

## Imported vault vs. protecting existing folders

**Imported vault is the only viable model**, for four independent reasons:

1. **Ownership**: protecting a user folder means taking ownership from 501, which
   breaks editing and git.
2. **ACLs do not help**: granting 501 read (so the user can work) grants I3 read too,
   because I3 is 501.
3. **TCC**: a service-identity daemon cannot read the user's protected folders
   without a machine-wide FDA grant.
4. **Blast radius**: a vault is a bounded, explicit set of bytes with a clear
   boundary; "protect these folders" is an open-ended claim that the Core would have
   to defend against every path alias, symlink and hard link in the user's home.

## What this means for the product

- The vault is a **feature with a boundary**, not a blanket protection of the user's
  data. Anything the agent needs to edit is *not* protected, and saying otherwise
  would be false.
- The honest value proposition is: "secrets and sensitive fixtures stay readable only
  through the Core; the project you are working on does not".
- Every Core operation that crosses the boundary (import, export, read) needs the
  same evidence-before-release discipline that Phase F established for reads.

## Recovery and rollback (product view)

- Core crash: no data loss (append-only evidence, WAL, vault files are plain);
  the agent's requests fail closed until the daemon returns.
- Core uninstall: the vault must be exported first, or its contents are unreachable
  forever — the removal path must refuse to delete a non-empty vault without an
  explicit export confirmation.
- Reinstall/upgrade: code is replaced under `root:wheel`; vault and DB are not
  touched, so the chain continues across upgrades.

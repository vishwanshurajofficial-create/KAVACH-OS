# H0.4 — Protected-resource delegation (measured)

## Intended flow

trusted app → `NSOpenPanel`-style grant → security-scoped bookmark → XPC Core →
`startAccessingSecurityScopedResource` → read → stop.

## What was measured

| step | result |
|---|---|
| mint a `.withSecurityScope` bookmark, **outside** every sandbox (`h0-tool mint`, unsandboxed) | `ok=1` |
| resolve it in the Core (`bookmarks.app-scope` entitlement present on the service) | `BOOKMARK_INVALID` — "The file couldn’t be opened because it isn’t in the correct format" |
| garbage bookmark | `BOOKMARK_INVALID` |
| bookmark whose target is deleted after minting | not reachable: minting requires access the sandboxed host does not have |

The minter succeeded, so this is not "no bookmark to test". The Core refused the
grant.

## Why

App-scoped security-scoped bookmarks are bound to the creating application's
signing identity. This machine has **zero codesigning identities**
(`security find-identity -v -p codesigning` → `0 valid identities found`), so the
host, the service and the minter are three different ad-hoc cdhashes with no
shared team. The bookmark cannot cross that boundary — and the entitlement that
would let the Core open a scope (`com.apple.security.files.bookmarks.app-scope`) is
in the same class of granting entitlements that
(`02-app-sandbox/evidence.md`) shows the kernel ignores for ad-hoc code.

Consequently the Core cannot read the protected fixture at all:

```
core.canReadFixture 0   EPERM (257)
core.sandboxDeniesFixture 1
```

## Adversarial results that did not need a grant

- A path escaping the Core's root is refused by the Core itself (`OUTSIDE_ROOT`),
  before any kernel verdict matters.
- A specimen excluded by the operation allowlist is refused even though the file
  is readable by the Core (`DENIED_BY_OPERATION`).
- An unclassified operation and an unknown session are both refused.

## Verdict

`BLOCKED — identity required`, and fail-closed where measurable. The delegation
mechanism cannot be demonstrated here; "only the Core can read" currently holds
because *no* sandboxed process can read, which is not the property the design
needs. Proving it needs a Developer ID so that host, Core and minter share one
identity and the grant entitlements survive signature validation.

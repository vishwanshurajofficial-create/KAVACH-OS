# H0.7 — Signing and integrity

Raw dump: `codesign.txt` (every bundle, designated requirement, entitlement list).

## What exists on this machine

```
security find-identity -v -p codesigning
  0 valid identities found
```

No Developer ID, no Apple Development certificate, no team. No Xcode: the active
developer directory is `/Library/Developer/CommandLineTools`, SDK 27.0. So
`xcodebuild`, notarization submission and provisioning are all unavailable. Ad-hoc
(`codesign -s -`) is the only option, and the results above show what it costs.

## Ad-hoc consequences, measured

| property | ad-hoc | with a Developer ID |
|---|---|---|
| `app-sandbox` boolean honoured | yes | yes |
| grant entitlements honoured (temporary exception, user-selected, bookmarks) | **no** — kernel denies anyway | yes |
| `inherit` helper exec | **no** — `amfid -423` SIGTRAP | yes |
| designated requirement | `identifier "…"` or `cdhash H"…"` only | `anchor apple generic and … leaf[subject.OU] = TEAMID` |
| requirement forgery resistance | none (identifier is copyable; cdhash is not forgeable but not stable) | team-anchored |
| notarization / staple | no | yes |
| reproducibility of the pin | cdhash changes per build | stable |

## Helper replacement resistance

The Phase G2 design resists helper replacement with a digest pin: hash the helper,
copy the verified bytes into a `0700` slot as `0500`, re-hash the copy, execute the
copy; the source path may be replaced after the read. That protects against a
same-uid attacker who can write the original path but not the private slot.

It cannot protect against an attacker who can replace **both** the helper and its
pin — which is exactly what same-uid access allows. A signature-based peer
requirement with a team anchor closes that gap, because a replacement binary
cannot carry the vendor's signature. So the App Sandbox architecture *would*
strictly improve this property, but only with an identity; ad-hoc gives nothing
here (`identifier` is trivially spoofable), which means an ad-hoc XPC Core would be
**weaker** than the current pinned-digest helper.

## Nested code verification

`codesign --verify --strict` passes for every bundle built by `build.sh`
(host, service, escape, denied app). `--deep` is used only for signing, which is
its documented use; it is not used as a verification claim, because `--deep`
verification does not apply each nested code's own designated requirement.

## Reproducibility

`native/build.sh` is deterministic in its inputs (no network, fixed sources,
fixtures generated locally) but the ad-hoc signature blob is not byte-reproducible
across passes — observed while building: the host executable's cdhash changed
between signing passes until the pinning scheme stopped depending on it. This is
recorded because a cdhash-pinned peer requirement would inherit that instability.

## Verdict

`BLOCKED`. Nothing about the signing half of the design can be demonstrated
without an identity, and the substitute available here (`identifier`-only) is too
weak to be a security claim.

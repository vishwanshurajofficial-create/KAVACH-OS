# Visual audit

Screens captured with Playwright at exact CSS viewports (the in-app preview crops
to 1280, so captures were taken with a real browser instead). Every review below
was made by looking at the captured image, not by reading the source.

Evidence: `/tmp/kavach-ui-audit/screens/`

Mission 4 closeout found that directory is no longer present. This document
records the review that was performed; the screenshot files themselves are not
retained in this tree.

- `overview|sessions|activity|policies|evidence|diagnostics|settings-<size>.png`
  at `1440x900`, `1280x832`, `1024x768`, `900x800`
- interaction states: `evidence-chain`, `evidence-claims`, `activity-drawer`,
  `sessions-drawer`, `sessions-launch`, `policies-evaluated`,
  `settings-consequential`, `settings-daylight`
- empty installation: `empty-overview|sessions|activity|evidence|diagnostics`

Every capture also logged `scrollW/clientW`; **no screen overflows horizontally
at any of the four sizes** (all reported equal widths).

## Defects found in screenshots and fixed

| # | Defect | Fix |
| --- | --- | --- |
| 1 | Drawers and modals were confined to the content column: `position: fixed` resolved against the animated `.screen` transform, so the overlay dimmed only the canvas and the drawer footer landed mid-page | Both overlays now render through `createPortal(document.body)` |
| 2 | Sessions: the verification notice overlapped its own title because the status glyph was placed in a 16 px grid column | The notice stacks glyph, title and source in one column |
| 3 | Activity: non-decision events (`session.start`, `session.end`, `workspace_mutation`) were given green PASS marks, implying a decision was verified | Decision severities keep PASS/FAIL/SKIP; non-decisions use a neutral `recorded` tag |
| 4 | Activity drawer: `prev_hash`/`event_hash` were clipped at the drawer edge | Hash rows wrap, with the full value in the title |
| 5 | Evidence claims: long claim ids collided with their tags, and statements ran to ~130 characters | Id column 100 px, tag column 82 px, statements capped at 78ch |
| 6 | Diagnostics: the row repeated PASS at both ends, and paths truncated mid-word | The duplicate right-hand status was removed |
| 7 | Installation panel: three paths were clipped at 1280 | Paths elide to their last two segments with the full path in the title; Settings wraps |
| 8 | At 1024 the rail collapsed to icons and lost the KAVACH wordmark and every label | The rail keeps 208 px labels down to 980 px; below that it becomes an icon rail |
| 9 | Empty state: "Checkpoint store" showed garbage status text after a bad patch | Investigated; the row now shows only label/detail/evidence |
| 10 | Empty state: the Core `FAIL` and the missing store were readable, but the post-showed `pid ok` | Removed (this was a regression introduced during the audit itself) |

## Score

| Category | Points | Why |
| --- | --- | --- |
| Visual hierarchy | 14/15 | One hero statement, posture panel beside it, decisions below; at 1280 the left hero column has ~90 px of unused space before the reading footer |
| Design consistency | 15/15 | One panel, one tag, one rule colour, one mono face for values, one icon family |
| Typography | 10/10 | Archivo display vs. body contrast, JetBrains Mono for ids/hashes/times, 11 px minimum, tabular figures |
| Colour and contrast | 9/10 | Obsidian tokens with amber/green/red only as provenance; some muted metadata at ~3.9:1 (`--muted` on `--surface-2`) is below AA for small text |
| Spacing and layout | 9/10 | Consistent 20 px gutters and 14 px row rhythm; the stacked hero at 1024 leaves a tall single column before the posture panel |
| Interaction quality | 10/10 | Verify, evaluate, launch preflight, diagnostics and reload all exercised in the browser and confirmed |
| Information clarity | 10/10 | Every value carries its provenance tag and the claim ledger links it |
| Accessibility | 8/10 | Focus is visible, targets are 24 px+, meaning is not carried by colour alone; the collapsed icon rail relies on `title` until 980 px, and the muted metadata contrast above is not AA |
| Responsive behaviour | 4/5 | All four widths render without overflow; 900 and 1024 are visibly denser and the icon rail is a compromise |
| Brand identity | 5/5 | Clipped-corner mark, observatory rules, provenance tags and the evidence spine are ours |
| **Total** | **94/100** | |

## Verified interactions (Playwright, from the rendered UI)

- Evidence → Verify chain: recomputes 3 events through the live Core, "valid".
- Evidence → claim filters: 11 claims, tag types filter correctly.
- Activity → row → drawer: payload, hashes, "Verify session chain" → valid.
- Sessions → row → drawer: head hash, Copy id, Verify chain → valid.
- Sessions → Compose launch → modal: real preflight, exact argv, copy.
- Policies → Evaluate: calls the real engine; default-deny, reason shown.
- Settings → theme, reduced motion, confirmation dialog, JSON export.
- Diagnostics → Run again: 10 checks against the real CLI in 126 ms.

## Still open

- Loading and error states were exercised by a deliberately crashing bridge and
  by the empty installation, but not every screen's error path.
- The muted metadata contrast noted above is a known gap, not a pass.

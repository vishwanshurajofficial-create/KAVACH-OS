# Accessibility

## Implemented and verified in the rendered interface

- **Keyboard navigation.** The sidebar is a list of links; tab order follows the
  visual order (brand → navigation → strip → main). Drawers and modals trap Tab
  and Shift+Tab inside the panel, focus the panel on open, close on Escape, and
  restore focus to the control that opened them.
- **Visible focus.** Every interactive element uses `:focus-visible` with a 2 px
  signal-coloured outline at 2 px offset; it is never removed without a
  replacement.
- **Labels.** Icon-only controls carry `aria-label` (refresh, close drawer,
  copy id); toggles use `role="switch"` with `aria-checked`; the search input
  has a label; status text is not icon-only.
- **Meaning is not carried by colour alone.** Every decision shows a word
  (ALLOW / DENY / RECORDED / FAIL) next to its colour; the posture rows show a
  value plus a provenance tag word; the evidence spine encodes sequence and
  decision independently of hue.
- **Targets.** Buttons and nav rows are 30–38 px tall, above the 24 px minimum.
- **Reduced motion.** `prefers-reduced-motion: reduce` collapses the entrance
  animations to 1 ms; the Settings screen also offers a manual "Reduce motion"
  switch that applies the same rule.
- **Contrast.** Primary text `#EAF0EB` on `#090D0C` is ~16:1; accent `#A3FF6B`
  on the button's dark text is ~13:1; the amber and red provenance tags are
  > 6:1 on their surfaces.

## Verified by inspection, not by an audit tool

- The interaction pass was run with the Playwright capture scripts, which check
  focus order and clicked every primary control; there is no automated axe/Lighthouse
  run in this deliverable.

## Known gaps

- **Muted metadata contrast.** `--muted` on `--surface-2` measures ~3.9:1 at
  9.5–11 px (form labels, table ids, sub-lines). WCAG 2.2 AA requires 4.5:1 for
  small text; this is the largest remaining accessibility defect.
- **Collapsed rail.** Below 980 px the sidebar is an icon rail whose items rely on
  `title` + `aria-label`; the active item is also indicated by an accent bar, so
  it is not colour-only, but the labels are not visible at 900 px.
- **Screen reader announcement.** The status region for diagnostics results uses
  a plain heading; a live region announcement after "Run again" would be better.
- **Focus order in the drawer.** The footer's "Verify session chain" is reached
  after the body, which is the visual order but not the most useful order.
- **Not tested with VoiceOver or a screen reader on this machine.** Nothing in
  this document claims a screen-reader pass.

# VunScan design rules

Every visual decision in VunScan, the guideline it comes from, and how conflicts between guidelines are settled. The values live in one place: the token block at the top of [`vunscan/static/app.css`](../vunscan/static/app.css). Templates use classes only. The Content-Security-Policy forbids inline styles and scripts, so a stray `style=""` breaks visibly instead of drifting.

**Sources**
- **HIG:** Apple Human Interface Guidelines. Mainly [Accessibility](https://developer.apple.com/design/human-interface-guidelines/accessibility), [Color](https://developer.apple.com/design/human-interface-guidelines/color), [Materials](https://developer.apple.com/design/human-interface-guidelines/materials), [Typography](https://developer.apple.com/design/human-interface-guidelines/typography), [Layout](https://developer.apple.com/design/human-interface-guidelines/layout) and [Dark Mode](https://developer.apple.com/design/human-interface-guidelines/dark-mode).
- **WCAG:** WCAG 2.2 level AA. The HIG Accessibility page uses the same contrast numbers.

## Precedence (how conflicts are settled)

1. **Readability and accessibility first** (HIG Accessibility, WCAG AA). A colour or effect that fails these is changed, even if it is a stock Apple value.
2. **HIG structure and behaviour** next: navigation, materials, controls, layout.
3. **Look** last: VunScan's own touches, such as monospace identifiers and the ambient background. They may never weaken 1 or 2.

## Decisions

| # | Decision | Guideline | Notes / conflict resolved |
|---|---|---|---|
| 1 | Text contrast ≥ 4.5:1, large text (≥ 24 px, or ≥ 18.66 px bold) ≥ 3:1, measured on the rendered page | HIG Accessibility (minimum contrast table), WCAG 1.4.3 | Uses WCAG's large-text cut-off, which is stricter than HIG's 18 pt, so both are met. |
| 2 | Secondary and tertiary labels keep Apple's hue (`#3C3C43` / `#EBEBF5`) at higher opacity: .86 / .80 light, .80 / .66 dark | HIG Color (system label colours) vs HIG Accessibility | **Conflict.** Apple's stock opacities (.6 / .3) measure about 2.6:1 on grey fills. Rule 1 wins. Hierarchy comes from size and weight as well as colour. |
| 3 | Text colours ("inks") are a shade deeper than Apple's accessible variants in light mode; chips and callouts use one tint strength, `--tint: 12%` | HIG Color vs HIG Accessibility | **Conflict.** `#D70015` on a red tint over a selected row is about 3.5:1. Deeper inks pass 4.5:1 everywhere. Hues are unchanged. |
| 4 | Vivid system colours only for dots, bars and icons; white text sits on deeper fills (`--accent-fill`, `--red-fill`) | HIG Color vs WCAG 1.4.3 | White on `#007AFF` is 4.0:1, and on `#0A84FF` it is 3.6:1. Filled buttons and badges use `#0066CC` / `#0071E3`, which reach at least 4.7:1. |
| 5 | Hover darkens a filled button; it never brightens it | Rule 1 | Brightening on hover dropped white text to 4.1:1. |
| 6 | Severity and status are never shown by colour alone: always a label, and a dot where it helps | HIG Accessibility (don't rely on colour), WCAG 1.4.1 | |
| 7 | Fields and checkboxes have a visible edge, at least 3:1 (`--field-border`); text fields are white in light mode | WCAG 1.4.11, HIG text fields (macOS fields have a border) | Replaces the fill-only iOS look, which measured about 1.2:1 and made fields hard to find. |
| 8 | **Glass only on the navigation and control layer:** sidebar, floating bulk bar, sheets and dialogs, sign-in card. Content (cards, tiles, tables, banners, the finding page) is solid. | HIG Materials (keep glass out of the content layer) | An earlier version made the cards glassy. That conflicted with HIG and cost contrast, so it was reverted. |
| 9 | No glass on glass: the selected sidebar item is a plain fill, and what sits on a sheet is solid | HIG Materials | |
| 10 | Reduce transparency or Increase contrast: every glass surface turns solid and the ambient light switches off | HIG Accessibility, HIG Materials | `@media (prefers-reduced-transparency: reduce), (prefers-contrast: more)` |
| 11 | Ambient background: three faint glows (blue, purple, teal) behind everything, never behind text directly (content sits on solid cards) | Look (3); HIG Materials (glass needs something behind it to read as glass) | Off with Reduce transparency. Page titles over it are still measured by rule 1. |
| 12 | **No side panels.** A finding opens as its own page: explanation on the left, decision (status, history) on the right; one column below 1240 px. "Back" returns to the same filtered list. | HIG Layout / navigation (drill down to a detail view) | Replaced the slide-in inspector at the user's request. Old `#f123` links forward to the page. |
| 13 | Light and dark appearance, following the OS by default; Auto / Light / Dark switch in the sidebar | HIG Dark Mode | Every colour token is a `light-dark()` pair. |
| 14 | Shadows are a fixed shape plus a colour token | Implementation | `light-dark()` accepts colours only. Whole shadows inside it were silently dropped by browsers. |
| 15 | Type: SF Pro / Inter for text, SF Mono / JetBrains Mono for versions, CVE IDs, CPEs and commands; scale from 11 px (caption 2) to 34 px (large title) | HIG Typography (system text styles; minimum about 11 pt) | Monospace is VunScan's look (3): identifiers read like command output and line up. |
| 16 | Spacing on a 4 px grid (`--sp-1`…`--sp-9`); radii 5 / 8 / 12 / 16 px | HIG Layout | |
| 17 | Hit targets: buttons and fields at least 28 px on desktop, 44 px on phones, sidebar links included; checkboxes 22 px on phones | HIG Layout / Accessibility (44 × 44 pt touch, 28 × 28 pt macOS) | |
| 18 | Focus is always visible: a 3 px accent ring, and fields get an accent edge | HIG Accessibility, WCAG 2.4.7 | |
| 19 | Motion is minimal: 100 ms colour changes on hover, sheets and the bulk bar fade in over 150 ms with a 4 px rise, no page transitions and no button bounce. Reduce Motion removes the rise and leaves only the fade | HIG Motion ("brief", "don't make people wait"), HIG Accessibility (Reduce Motion) | Kept short at the user's request: fast and easy to look at |
| 20 | No decoration without meaning: no glow on buttons or dots, no lifting tiles | HIG (clarity, deference) | Removed in this pass. |
| 21 | Tables drop secondary columns as the window narrows (`.p1`/`.p2`/`.p3`); on phones they become list rows | HIG Layout (adapt to size) | The full record is always on the detail page. |

## Checking it

```bash
python scripts/demo.py && python -m vunscan --config demo.toml serve   # demo on http://127.0.0.1:8080
node scripts/ui-check.js http://127.0.0.1:8080
```

`scripts/ui-check.js` signs in and visits every page, a finding page, the bulk bar and the Add sheet. It does that in light and dark, at desktop (1440), laptop (1180) and phone (390) widths, and checks:

- **Contrast (rules 1–5):** every visible text run, including placeholders and field values, measured on the actual pixels beneath it. That includes glass, tints and the ambient light.
- **Control edges (rule 7):** every field, dropdown and checkbox.
- **Layout:** nothing may be wider than the window.
- **Console errors.**

It exits non-zero on any failure. Run it after any change to `app.css` or a template.

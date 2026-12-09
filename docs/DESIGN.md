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
| 3 | Text colours ("inks") are a shade deeper than Apple's accessible variants in light mode; in dark mode red and pink are lifted one step (`#FF7B73`, `#FF7A93`); chips and callouts use one tint strength, `--tint: 12%` | HIG Color vs HIG Accessibility | **Conflict.** `#D70015` on a red tint over a selected row is about 3.5:1, and Apple's dark `#FF6961` on a tinted chip in a hovered row is 4.4:1. The adjusted inks pass 4.5:1 everywhere. Hues are unchanged. |
| 4 | Vivid system colours only for dots, bars and icons; white text sits on a deeper fill (`--accent-fill`) | HIG Color vs WCAG 1.4.3 | White on `#007AFF` is 4.0:1, and on `#0A84FF` it is 3.6:1. Filled buttons and badges use `#0066CC` / `#0071E3`, which reach at least 4.7:1. |
| 5 | Hover darkens a filled button; it never brightens it | Rule 1 | Brightening on hover dropped white text to 4.1:1. |
| 6 | Severity and status are never shown by colour alone: always a label, and a dot where it helps | HIG Accessibility (don't rely on colour), WCAG 1.4.1 | |
| 7 | Fields and checkboxes have a visible edge, at least 3:1 (`--field-border`); text fields are white in light mode | WCAG 1.4.11, HIG text fields (macOS fields have a border) | Replaces the fill-only iOS look, which measured about 1.2:1 and made fields hard to find. |
| 8 | **Glass only on the navigation and control layer:** sidebar, floating bulk bar, sheets and dialogs, sign-in card. Content (cards, tiles, tables, banners, the finding page) is solid. | HIG Materials (keep glass out of the content layer) | An earlier version made the cards glassy. That conflicted with HIG and cost contrast, so it was reverted. |
| 9 | No glass on glass: the selected sidebar item is a plain fill, and what sits on a sheet is solid | HIG Materials | |
| 10 | Reduce transparency or Increase contrast: every glass surface turns solid and the ambient light switches off | HIG Accessibility, HIG Materials | `@media (prefers-reduced-transparency: reduce), (prefers-contrast: more)` |
| 11 | Ambient background: three faint glows (blue, purple, teal) behind everything, never behind text directly (content sits on solid cards) | Look (3); HIG Materials (glass needs something behind it to read as glass) | Off with Reduce transparency. Page titles over it are still measured by rule 1. |
| 12 | **No side panels.** A finding opens as its own page: explanation on the left, decision (status, history) on the right; one column below 1240 px. "Back" returns to the same filtered list. | HIG Layout / navigation (drill down to a detail view) | Replaced the slide-in inspector at the user's request. Old `#f123` links forward to the page. |
| 13 | Light and dark appearance, **following the OS only**, with no in-app switch | HIG Dark Mode ("avoid offering an app-specific appearance setting") | Every colour token is a `light-dark()` pair. An earlier Auto / Light / Dark switch was removed for this reason. |
| 14 | Shadows are a fixed shape plus a colour token | Implementation | `light-dark()` accepts colours only. Whole shadows inside it were silently dropped by browsers. |
| 15 | Type: SF Pro / Inter for text, SF Mono / JetBrains Mono for versions, CVE IDs, CPEs and commands; scale from 11 px (caption 2) to 34 px (large title) | HIG Typography (system text styles; minimum about 11 pt) | Monospace is VunScan's look (3): identifiers read like command output and line up. |
| 16 | Spacing from one scale, 4 to 56 px (`--sp-1` … `--sp-9`, with half steps `--sp-1h`/`2h`/`3h`/`4h` = 6/10/14/18 px); radii 6 / 8 / 10 / 12 / 16 px (`--r-xs` … `--r-lg`) | HIG Layout | `tests/test_css.py` fails the build if a component uses a raw padding, margin, gap, radius, font size, duration or colour instead of a token. |
| 17 | Hit targets: buttons and fields at least 28 px on desktop, 44 px on phones, sidebar links included; checkboxes 22 px on phones | HIG Layout / Accessibility (44 × 44 pt touch, 28 × 28 pt macOS) | |
| 18 | Focus is always visible: a thin 2 px ring with a 2 px gap, and fields get a 2 px accent edge | HIG Accessibility, WCAG 2.4.7 and 1.4.11 (3:1) | Thinned from 3 px at the user's request ("too much"); still measured at 3:1 against every surface. |
| 19 | Motion is minimal: 100 ms colour changes on hover, sheets and the bulk bar fade in over 150 ms with a 4 px rise, no page transitions and no button bounce. Reduce Motion removes the rise and leaves only the fade | HIG Motion ("brief", "don't make people wait"), HIG Accessibility (Reduce Motion) | Kept short at the user's request: fast and easy to look at |
| 20 | No decoration without meaning: no glow on buttons or dots, no lifting tiles | HIG (clarity, deference) | Removed in this pass. |
| 21 | Tables drop secondary columns as the *content* narrows (container queries on `main`, `.p1`/`.p2`/`.p3`), so hiding the sidebar brings them back; on phones they become list rows | HIG Layout (adapt to size) | The full record is always on the detail page. A table never scrolls sideways at 1200 px or wider (checked). |
| 22 | Status messages are part of the page, not floating: a softly tinted box with an icon and text, no coloured side stripe | HIG has no banner component; HIG Feedback ("integrate status feedback into your interface") | Replaced a left-stripe banner. Only real problems (scan failed, email failing, scan stuck) get one; information is plain secondary text. |
| 23 | Key numbers sit in one grouped box with hairline dividers, not a row of separate cards | HIG Boxes (group related content in one box); HIG has no "KPI tile" | Fewer outlines, easier to scan. The import preview uses the same box, with no empty slot at any width. |
| 24 | Cards are flat: a hairline edge, no drop shadow | HIG Materials / Layout (content layer stays quiet; depth is for floating things) | Shadows are kept for sheets, dialogs and the bulk bar, which do float. |
| 25 | Tables: title-case column headings, alternating row backgrounds instead of separator lines | HIG Tables / Lists and tables (macOS alternating rows) | Zebra rows follow the *visible* rows (`:nth-child(even of :not([hidden]))`), so an open scan log does not break the pattern. |
| 26 | Buttons: title case; a trailing "…" when the button opens a dialog ("Add…", "Import…"); one prominent (filled) button per view, Cancel before the default button | HIG Buttons, HIG Writing | |
| 27 | Sidebar: accent-coloured icons, the selected item is an accent tint; it can be hidden (button and Ctrl+Alt+S / ⌃⌘S), and the choice is remembered | HIG Sidebars | Counts are plain secondary text, not badges. Shortcut hints read Ctrl on Windows and ⌘ on a Mac. |
| 28 | First run: the Overview shows a short "Get started" checklist (inventory, versions, first scan, email) with one action each, until the steps are done | HIG Writing (blank screens give a clear next step); HIG Onboarding (teach in context) | |
| 29 | Long values never break the layout: table cells wrap anywhere, one-line cells truncate with an ellipsis and get the full value as a tooltip | Rule 1; HIG Layout | Checked on stress data: 100-character unbroken names, empty fields, Unicode, 30,000 findings. |

## Checking it

```bash
python scripts/demo.py --stress && python -m vunscan --config demo.toml serve   # demo with extreme data on http://127.0.0.1:8080
node scripts/ui-check.js http://127.0.0.1:8080 --shots shots/   # --shots saves a screenshot of every state
```

`scripts/ui-check.js` signs in and visits every page, plus a finding page, an asset edit page, the import dialog and its preview, an open scan log, the bulk bar and the three tabs of the Add sheet, and the main pages again with the sidebar hidden. It does that in light and dark, at 1280×720 and 1366×768 (13" Windows laptops), 1440×900 (13" MacBook Air), 1920×1080 and phone (390) sizes, and checks:

- **Contrast (rules 1–5):** every visible text run, including placeholders and field values, measured on the actual pixels beneath it. That includes glass, tints and the ambient light.
- **Control edges (rule 7):** every field, dropdown and checkbox.
- **Non-text contrast:** icons and the keyboard focus ring reach 3:1.
- **Layout:** nothing wider than the window; no text spilling out of its box, overlapping, wrapping where it should be one line, or cut off without a tooltip.
- **Console errors.**

`python -m pytest tests/test_css.py` checks the stylesheet itself: no raw colours outside the token block, spacing / radius / type / durations only from tokens, every `var()` defined, every token and every class used.

It exits non-zero on any failure. Run it after any change to `app.css` or a template.

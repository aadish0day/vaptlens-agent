---
name: VAPTLens
description: A dense, quiet console for turning scanner findings into an owned, SLA-tracked remediation queue.
colors:
  canvas: "#0a0b0d"
  surface-100: "#111317"
  surface-200: "#171a1f"
  surface-300: "#1f232a"
  border: "#23272e"
  border-strong: "#5d6470"
  ink: "#e8eaed"
  ink-muted: "#9aa0a8"
  ink-subtle: "#8a9099"
  lens: "#e8eaed"
  signal: "#ffb020"
  signal-soft: "#2a1f08"
  on-signal: "#1a1000"
  sev-critical: "#ff4d6a"
  sev-high: "#ff8a3d"
  sev-medium: "#e9cf4a"
  sev-low: "#4cc3e0"
  sev-info: "#9aa0a8"
  status-ok: "#3ecf8e"
  status-warn: "#e9cf4a"
  threat-zeroday: "#d98bf2"
  chart-1: "#6ea2ff"
  chart-2: "#3ecfbf"
  chart-3: "#f5c542"
  chart-4: "#f28cb8"
  chart-5: "#a3d977"
  light-canvas: "#f3f4f6"
  light-surface-100: "#ffffff"
  light-ink: "#0d0f12"
  light-signal: "#a15f00"
  light-sev-critical: "#c8173a"
  paper-bg: "#ffffff"
  paper-ink: "#0f1a24"
  landing-bg: "#0c0b09"
  landing-bg-2: "#15130f"
  landing-bg-3: "#1d1a15"
  landing-ink: "#f2ede4"
  landing-muted: "#a69d8e"
  landing-label: "#8c8477"
  landing-amber: "#ffb020"
  landing-amber-ink: "#ffc65a"
  landing-red: "#ff7a5c"
typography:
  kpi:
    fontFamily: "IBM Plex Sans Condensed, IBM Plex Sans, Arial Narrow, sans-serif"
    fontSize: "36px"
    fontWeight: 600
    lineHeight: "40px"
    fontFeature: "tnum"
  page-title:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 600
    lineHeight: "32px"
    letterSpacing: "-0.015em"
  title:
    fontFamily: "IBM Plex Sans Condensed, IBM Plex Sans, sans-serif"
    fontSize: "18px"
    fontWeight: 600
    lineHeight: "24px"
  body:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: "20px"
  body-reading:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: "22px"
  caption:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 500
    lineHeight: "16px"
  card-title:
    fontFamily: "IBM Plex Mono, ui-monospace, monospace"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: "16px"
    letterSpacing: "0.1em"
  label:
    fontFamily: "IBM Plex Mono, ui-monospace, monospace"
    fontSize: "10.5px"
    fontWeight: 500
    lineHeight: "14px"
    letterSpacing: "0.1em"
  mono:
    fontFamily: "IBM Plex Mono, ui-monospace, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: "20px"
  landing-display:
    fontFamily: "Bodoni Moda, Didot, Bodoni 72, Georgia, serif"
    fontSize: "clamp(56px, min(11cqw, 24cqh), 210px)"
    fontWeight: 400
    lineHeight: 1
  landing-cover-word:
    fontFamily: "Bodoni Moda, Didot, Bodoni 72, Georgia, serif"
    fontSize: "clamp(60px, min(15.2cqw, 30cqh), 260px)"
    fontWeight: 400
    lineHeight: 1
  landing-cover-word-narrow:
    fontFamily: "Bodoni Moda, Didot, Bodoni 72, Georgia, serif"
    fontSize: "clamp(44px, 15cqw, 120px)"
    fontWeight: 400
    lineHeight: 1
  landing-word-narrow:
    fontFamily: "Bodoni Moda, Didot, Bodoni 72, Georgia, serif"
    fontSize: "clamp(44px, 13.5cqw, 110px)"
    fontWeight: 400
    lineHeight: 1
  landing-plate-heading:
    fontFamily: "Bodoni Moda, Didot, Bodoni 72, Georgia, serif"
    fontSize: "clamp(36px, min(6.6cqw, 9.4cqh), 94px)"
    fontWeight: 400
    lineHeight: 1
  landing-plate-heading-ranking:
    fontFamily: "Bodoni Moda, Didot, Bodoni 72, Georgia, serif"
    fontSize: "clamp(30px, min(4.6cqw, 7cqh), 64px)"
    fontWeight: 400
    lineHeight: 1
  landing-body:
    fontFamily: "Geist, Helvetica Neue, Helvetica, Arial, sans-serif"
    fontSize: "clamp(15px, min(1.35cqw, 2.2cqh), 18px)"
    fontWeight: 400
  landing-mono:
    fontFamily: "Geist Mono, ui-monospace, monospace"
    fontSize: "11px"
    fontWeight: 500
    letterSpacing: "0.12em"
rounded:
  xs: "2px"
  sm: "4px"
  md: "6px"
  lg: "10px"
  xl: "14px"
  2xl: "20px"
  full: "9999px"
  landing-tag: "3px"
spacing:
  "1": "4px"
  "2": "8px"
  "3": "12px"
  "4": "16px"
  "5": "20px"
  "6": "24px"
  "8": "32px"
  "10": "40px"
  "12": "48px"
components:
  button-primary:
    backgroundColor: "{colors.signal}"
    textColor: "{colors.on-signal}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-secondary:
    backgroundColor: "{colors.surface-200}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-secondary-hover:
    backgroundColor: "{colors.surface-300}"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.ink-muted}"
    rounded: "{rounded.md}"
    height: "32px"
  button-danger:
    backgroundColor: "{colors.sev-critical}"
    textColor: "{colors.canvas}"
    rounded: "{rounded.md}"
    height: "32px"
  input:
    backgroundColor: "{colors.surface-200}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  card:
    backgroundColor: "{colors.surface-100}"
    rounded: "{rounded.lg}"
    padding: "20px"
  chip:
    backgroundColor: "{colors.surface-200}"
    textColor: "{colors.ink-muted}"
    rounded: "{rounded.sm}"
    height: "22px"
  severity-badge-critical:
    backgroundColor: "{colors.sev-critical}"
    textColor: "{colors.canvas}"
    rounded: "{rounded.sm}"
    height: "22px"
  table-row:
    height: "36px"
    padding: "0 16px"
---

# Design System: VAPTLens

## Overview

**Creative North Star: "The Night-Shift Instrument Panel"**

VAPTLens is read for hours by people who triage scanner output for a living. The interface behaves like a well-lit instrument panel in a dark room: near-black surfaces in three close steps, light grey ink, one amber signal for "act here", and severity hues that mean exactly one thing. Numbers, CVE IDs and `host:port` strings are the content, so they get the mono face, tabular figures and room to breathe; chrome stays quiet so the data can be loud.

Density is a feature, not a compromise. The base text is 13 px, rows are 36 px, and a 1440 px screen shows a full findings queue with its filters, counts and actions without scrolling sideways. Every decorative choice has to earn its place by making scanning faster: the uppercase mono eyebrows that title each card, the coloured dot in front of a severity, the amber bar that marks the current view. Light mode and 15 other themes exist and are first-class, but dark is the home theme.

Motion is short and functional. Surfaces arrive in 180 ms, menus in 120 ms, and nothing loops, bounces or waits in front of a click. Under `prefers-reduced-motion` every move becomes instant while the state change still shows.

The marketing page at `/` (`src/landing/`) is a separate Persuade surface with its own world, kept as the owner likes it: warm near-black (`--bg` #0c0b09), parchment ink (#f2ede4), the same amber (#ffb020), Bodoni Moda display type with optical sizes, Geist for body and Geist Mono for labels, fluid container-query type, a WebGL lens scene with a 2D fallback, and blurred glass plates over the scene. Everything below describes the app at `/app/`; the landing follows `src/landing/landing.css` and is changed only to fix clear faults.

**Key Characteristics:**
- Three-step dark tonal layering (`#0a0b0d` → `#111317` → `#171a1f` → `#1f232a`) with hairline borders.
- One amber accent (`--signal`) for the primary action, the current view, focus rings and selection.
- Five severity hues reserved for severity, always paired with a text label.
- IBM Plex in three cuts: Sans for reading, Condensed for big numbers and titles, Mono for IDs, labels and code.
- 13 px base, 36 px rows, 32 px controls; 44 px targets on coarse pointers.
- Short, eased, transform/opacity motion presets shared between CSS and JS.

## Colors

A near-monochrome graphite palette that hands all colour meaning to two systems: the amber signal (action and focus) and the severity scale (risk).

### Primary
- **Night-Shift Amber** (`--signal`, #ffb020 dark / #a15f00 light): the primary button (one per page: Upload scan, Save, Approve, Download), the active rail item's bar, focus rings (`--focus-ring`), text selection, the save-state LED and the drop placeholder on the dashboard grid. `--signal-soft` (#2a1f08) is its tint for selected rows and quiet highlights; `--on-signal` (#1a1000) is text on it.

### Neutral
- **Canvas Black** (`--canvas`, #0a0b0d): the page behind everything.
- **Panel** (`--surface-100`, #111317): cards, drawers, modals, table bodies.
- **Raised Panel** (`--surface-200`, #171a1f): inputs, secondary buttons, card heads, hover rows.
- **Lit Panel** (`--surface-300`, #1f232a): tooltips, pressed and hover states on raised items.
- **Hairline** (`--border`, #23272e) and **Strong Hairline** (`--border-strong`, #5d6470): dividers and card edges; the strong one for control outlines that must meet 3:1.
- **Ink** (`--ink`, #e8eaed), **Muted Ink** (`--ink-muted`, #9aa0a8), **Subtle Ink** (`--ink-subtle`, #8a9099): primary text, secondary text, and placeholder or disabled text. All hold at least 4.5:1 on every surface.
- **Lens** (`--lens`, #e8eaed): the brand mark and the selected state in charts (`--chart-selected`).

### Severity (reserved)
- **Critical** (`--sev-critical`, #ff4d6a), **High** (#ff8a3d), **Medium** (#e9cf4a), **Low** (#4cc3e0), **Info** (#9aa0a8), each with a `-soft` tint for badge and row backgrounds. Light mode uses darker cuts (#c8173a, #b54a06, #806000, #0e7490, #4b525c) to keep 4.5:1.
- **Threat tags** reuse them on purpose: CISA KEV = critical, Ransomware = high; Zero-day has its own violet (`--threat-zeroday`, #d98bf2).
- **Status** (`--status-ok` #3ecf8e, `--status-warn` = medium, `--status-danger` = critical) marks verified fixes, warnings and destructive actions.

### Data
- **Chart series** (`--chart-1` … `--chart-6`: blue #6ea2ff, teal #3ecfbf, gold #f5c542, pink #f28cb8, green #a3d977, grey): for categories that are not severity (scanners, teams, owners). Grid lines `--chart-grid`, axes `--chart-axis`.
- **Heat ramp** (`--heat-0` … `--heat-5`): neutral graphite to white, for matrices and calendar heatmaps, so heat never reads as severity.

### Report paper
- The Executive Report always renders on white (`--paper-bg` #ffffff, `--paper-ink` #0f1a24, `--paper-muted`, `--paper-border`) inside a `.paper` scope that switches every token to its light value, whatever theme the app uses. Accent bands use `--report-navy`, `--report-crimson`, `--report-slate`, with `--report-rule` amber rules.

### Themes
Seventeen themes ship in `src/lib/themes.ts` and override the colour tokens only (never spacing, type or radius): **Dark** (default), **Light**, **Colour-blind safe** (`cvd`), **High contrast** (`hc`, 7:1 text), and Midnight, Matrix, Neon, Teal, Dramatic, Graphite, Arcade (dark group), Paper, Enterprise, Terracotta, Stitch, Material, Vintage (light group). With no saved choice the app follows `prefers-color-scheme`.

### Named Rules
**The Severity Owns Colour Rule.** The five severity hues appear only where a severity, a threat tag or a danger state is meant. Charts, owners, scanners and teams use the chart series; heat uses the graphite ramp. Severity is never shown by colour alone: a badge always has its word, a marker its label.

**The One Amber Rule.** Amber marks the single most important action on a screen, the current place, and focus. Two filled amber buttons in one view is a bug.

## Typography

**Display Font:** IBM Plex Sans Condensed (with IBM Plex Sans, Arial Narrow)
**Body Font:** IBM Plex Sans (with system-ui, Segoe UI)
**Label/Mono Font:** IBM Plex Mono (with ui-monospace, SFMono-Regular, Menlo)

All three are self-hosted (`src/styles/fonts.css`); nothing loads from a font CDN.

**Character:** One family in three cuts reads as one voice: Sans is the plain operator talking, Condensed packs big numbers into KPI tiles, Mono makes CVE IDs, ports and labels line up like instrument read-outs.

### Hierarchy
- **KPI** (600, 36 px / 40 px, Condensed, tabular figures): the number in a KPI card. `--type-kpi`.
- **Page title** (600, 24 px / 32 px, Sans, −0.015em, balanced wrap): the one `h1` per view.
- **Title** (600, 18–28 px, Condensed): drawer and modal titles, section heads in reports. `--type-title`, `--type-title-lg`.
- **Body** (400, 13 px / 20 px): the console default, table cells, form text. `--type-body-sm`. Reading text (Help, descriptions) uses 14 px / 22 px (`--type-body`) and stops at `--measure` (68ch).
- **Caption** (500, 12 px / 16 px): helper text, sub-lines under titles, chips.
- **Card title** (600, 11 px mono, uppercase, 0.1em): the eyebrow that names each card ("HIGHEST-RISK OPEN FINDINGS"). `--type-card-title`.
- **Label** (500, 10.5 px mono, uppercase, 0.1em): status-strip labels and kickers ("01 / DASHBOARD"). Form labels use 11 px Sans, uppercase, 0.06em (`.vl-label`).
- **Mono** (400, 13 px; 12.5 px in code blocks): CVE IDs, `host:port`, hashes, scanner output.

### Named Rules
**The Read-Out Rule.** Anything a person compares across rows (scores, counts, dates, IDs, ports) is mono or uses tabular figures, so columns line up without a grid.

**The Thirteen Rule.** 13 px is the floor for anything a person reads as content; 10–11 px is for uppercase labels only.

## Layout

The app is a fixed frame with a scrolling view: a 48 px status strip on top (save state, scan, active, critical, SLA-breached counts, threat index, search, inbox, help, Upload scan), a navigation surface, and the view.

- **1440 (≥ 1024 px):** a 240 px left sidebar lists the 11 views, the first ones numbered as keyboard shortcuts, with the account menu at its foot. Views pad `--page-pad-x` 32 px (40 px from 1600 px) and stop at `--content-max` 1600 px. Dashboards use a 12-column draggable widget grid; list views put the filter bar directly above the table.
- **768 (768–1023 px):** the sidebar becomes a horizontal nav strip under the status strip that scrolls sideways with edge shadows. Page padding drops to 16 px. Status-strip labels hide; the numbers stay; Upload scan never leaves the screen.
- **390 (< 768 px):** a bottom bar holds Dashboard, Asset Inventory, Remediation Board and More (a bottom sheet with every other view, account and theme), padded for the safe area. Tables turn into compact cards; the remediation board shows one column at a time behind a segmented control; drawers go full screen. Nothing scrolls sideways except data tables inside their own scroller.

**Spacing rhythm.** A 4 px base (`--space-1` … `--space-20`) used through roles, never raw: `--gap-inline` 8 px between controls, `--gap-stack`/`--gap-grid`/`--gap-section` 16 px between blocks and cards, `--inset-card` 20 px inside cards (title and body share it so text aligns), `--inset-overlay` 20 px inside modals and drawers, `--inset-cell` 16 px for table cell sides.

**Density.** Tables offer compact (28 px), default (36 px) and comfortable (44 px) rows via `data-density`; the role tokens change, the component rules do not.

## Elevation & Depth

Depth is mostly tonal: each layer is one surface step lighter, edged by a hairline. Shadows add a second cue that grows with distance from the page, and in dark mode each shadow carries a faint top inner highlight so raised panels read as lit from above.

### Shadow Vocabulary
- **Card** (`--shadow-card` = `--shadow-sm`: `inset 0 1px 0 rgba(255,255,255,.04), 0 1px 1px rgba(0,0,0,.4), 0 2px 6px -1px rgba(0,0,0,.3)`): every card at rest.
- **Raised** (`--shadow-raised` = `--shadow-md`): hovered or dragged cards, sticky bars.
- **Popover** (`--shadow-popover` = `--shadow-lg`): menus, popovers, the command palette, tooltips.
- **Overlay** (`--shadow-overlay` = `--shadow-xl`): modals and drawers above the scrim (`--scrim`, rgba(3,6,9,.64)).
- **Focus** (`--shadow-focus`: 3 px amber at 45%): the soft focus halo where an outline cannot sit.
- Light mode swaps these for cool, low-alpha shadows (`rgba(16,24,40,…)`) with no inner highlight.

Layering order is fixed by the `--z-*` scale: sticky 100, header 200, dropdown 300, drawer 400, modal 500, popover 600, toast 700, tooltip 800, skip link 900.

### Named Rules
**The No Frosted Glass Rule.** Overlays sit on a plain scrim; no `backdrop-filter` blur anywhere in the app (it cost a frame budget on every open). The landing page's glass plates are its own world and the one exception.

## Shapes

Gently squared: corners are small and get larger only as a surface gets bigger.

- **Badges and chips** 4 px (`--radius-badge`), 22 px tall.
- **Controls** 6 px (`--radius-control`): buttons, inputs, selects, segmented controls.
- **Cards** 10 px (`--radius-card`).
- **Overlays** 14 px (`--radius-overlay`): modals, drawers' outer corner, bottom sheets.
- **Pills and avatars** full round, only for counts, status dots and avatars.

Borders are 1 px hairlines; control outlines use `--border-strong` so they meet 3:1. Focus is a 2 px amber outline with a 2 px offset, never removed.

## Components

The library lives in `src/ui/` (one component per file, re-exported from `src/ui/index.ts`, imported in the app as `V`). Reach for these before writing anything new.

### Buttons
- **Shape:** 6 px corners, 32 px tall (28 px `sm`, 40 px `lg`), 12 px side padding, 500 weight 13 px label, icon at 14 px with 8 px gap.
- **Primary:** amber fill (`--signal`) with `--on-signal` text, 600 weight, a top inner sheen and `--shadow-xs`. One per view, rightmost in the page head or dialog footer.
- **Secondary:** raised panel (`--surface-200`) with a hairline border that strengthens on hover. The default for every other page action.
- **Ghost:** transparent, muted ink, gains a raised background on hover. For Clear, Cancel in toolbars, Show more.
- **Danger:** critical fill with dark text, used inside a `ConfirmDialog`; in toolbars a destructive action is a secondary button.
- **Press:** scales to 0.97 in 80 ms. **Busy:** keeps its width, fades the label under a spinner and ignores clicks until the work settles. **Restricted** (`is-restricted`): grey, `not-allowed` cursor, still focusable, and a tooltip says why (role, separation of duties).
- **IconButton:** square, always with `aria-label` and a tooltip; 44 px hit area on coarse pointers. **SplitButton**, **ButtonGroup**, **ToggleButtonGroup** for grouped actions.

### Chips, badges and tags
- **SeverityBadge / SeverityMarker:** soft severity tint with the severity word, or a dot plus word in dense tables.
- **ThreatTag:** CISA KEV, Zero-day, Ransomware, EOL in their threat colours.
- **SlaPill / SlaCountdown:** SLA state in words and days ("SLA BREACHED", "−12d"); breached uses an outline and clock icon, not a fill.
- **FilterChip:** removable filter with its own × button. **CountBadge** for counts in tabs and the rail. **TierBadge**, **ScannerBadge**, **DiffBadge** for asset tier, scanner and change.

### Cards / Containers
- **WidgetCard** (`.vl-card`): 10 px corners, `--surface-100`, hairline border, card shadow, `overflow: hidden`. Head is 44 px with the mono uppercase title at `--inset-card`; actions sit at `--inset-card-end`. No cards inside cards.
- **KpiCard:** label, Condensed number (`ValueRoll` rolls digits when the value changes) and an optional sub-line; clickable ones filter the view.
- **StateView:** the one empty, loading, error, not-found and no-permission block (icon or illustration, one factual line, an action). As a page it renders the `h1`.

### Inputs / Fields
- **Style:** 32 px tall, raised panel fill, strong hairline, 6 px corners; label above (`.vl-label`), helper text below.
- **Focus:** 2 px amber outline, 1 px offset on the field wrapper.
- **Error:** the message replaces the helper text in the danger colour with an icon; on submit, focus moves to the first bad field. Submit buttons stay enabled and explain what is missing.
- **Set:** Input, SearchInput, Textarea, Select, Combobox, MultiSelect, NumberInput, PasswordInput (with strength meter), DatePicker, DateRangePicker, TagInput, RadioGroup, Checkbox, Toggle, Slider, InlineEdit, FileDropzone/FileUploadList, QueryBuilder.

### Tables
- **VulnTable:** the findings table. 36 px rows, sticky header whose whole cell is the sort button (`aria-sort`; severity first by default, Criticals on top, then risk; the Highest-risk card ranks by risk alone), fixed column widths with the spare width going to Finding, row checkboxes for bulk actions; a row click (or its ▸ toggle, Enter/Space) opens the finding's detail inline, directly under the row, and a second click closes it. The large-data table (past 50,000 findings) behaves the same way. Below 768 px rows render as compact cards (severity, SLA, title, `host:port`, status, owner).
- Long lists render only what is visible (`VirtualList`, or server pages with `Pagination`); rows never animate one by one.
- An empty filter result says so in one line with a Clear filters button.

### Overlays
- **Modal** (420 / 640 / 880 px): blocking decisions. Title, body, right-aligned footer `[Cancel] [Primary]`; Escape cancels; focus is trapped and returns to the opener.
- **ConfirmDialog:** the only confirm pattern. Names the thing, says what happens and whether it can be undone; high-risk actions ask to type the name. Focus starts on Cancel.
- **Drawer** (`--drawer-width` 480 px, `--drawer-width-wide` 820 px; full screen below 768 px): the detail of one thing when there is no row to open it under: a finding reached from the palette, the Inbox or a shared `#f-` link, a host, the Data panel. Sticky header and footer; the finding drawer's footer carries Copy link, Show similar and ‹ N of M › stepping.
- **BottomSheet:** phone menus and the More sheet. **Popover**, **DropdownMenu**, **ContextMenu**, **Tooltip** for small choices and hints. **Toast** bottom-right above the safe area; plain toasts leave after 6 s, toasts with an action (Undo) after 15 s, errors stay until closed, and hovering pauses them.
- A click on the backdrop within 400 ms of a layer opening or closing is ignored, so a double click never closes what it just opened.

### Navigation
- **Sidebar rail:** 11 views with icons and number keys; the current one gets a 3 px amber bar on its leading edge, an amber tint (`--signal-soft`) and 600 weight. Account menu at the foot.
- **Status strip:** mono labels over tabular numbers; the save chip (SAVING → SAVED, or SERVER UNREACHABLE · RETRYING) on the left, Upload scan (primary) on the right.
- **Page head:** a mono kicker (`01 / DASHBOARD`), the page title, a one-line sub, and actions aligned right.
- **NavTabs / Tabs / SegmentedControl:** an indicator glides between options (`GLIDE` spring). **Breadcrumbs**, **Pagination**, the Ctrl+K **command palette** and the `?` shortcuts overlay complete the set.

### Charts
BarChart, StackedBarChart, LineChart, DonutChart, Heatmap, CalendarHeatmap, Treemap, ScatterChart, RadarChart, FunnelChart, BulletChart, Gauge, Sparkline, plus security-specific ExposureBars, RiskMeter, EpssMeter, CvssVector, SeverityBar, TopologyMap. Labels shorten in the middle with the full text in a tooltip; each chart is titled with what it counts; clicking a mark filters the view.

### Motion presets (`src/ui/motion.ts`)
Mirror the CSS tokens so CSS and JS move alike:
- **SURFACE** (180 ms, `--ease-out` cubic-bezier(0.16, 1, 0.3, 1)): modals, drawers (opacity + scale 0.98→1, or translate from the edge).
- **QUICK** (120 ms, ease-out): menus, popovers, toasts (opacity + 4–8 px translate).
- **LEAVE** (120 ms, `--ease-in`): anything leaving.
- **GLIDE** (spring 520/40): sliding tab and segment indicators. **POP** (spring 640/22): small confirmations such as a copy check. **HEIGHT** (spring 380/40): accordion and show-more reveals.
- **NONE** / `useReduced()`: under reduced motion the state arrives without the trip.

### Signature: the finding detail
The core screen of the job, shown inline under its table row (and in the drawer when reached from the palette, Inbox or a link). Header with severity badge, threat tags, title and `host:port`; then why it matters (risk, KEV, EPSS, SSVC with its reasoning), scanner evidence in a code box (first lines, Show more), CVEs (first few, then "+N"), ownership (team picker, RACI), the decision area (work status, request exception, false positive, raise ticket, pause SLA), notes and the audit timeline. Restricted actions stay visible with their reason.

## Do's and Don'ts

### Do:
- **Do** style only through the tokens in `src/styles/tokens.css` (`var(--space-4)`, `--radius-card`, `--shadow-card`, `--z-modal`, `--duration-fast`); themes then work for free.
- **Do** keep one amber primary per view and put it rightmost.
- **Do** pair every severity colour with its word, and every icon-only control with an `aria-label` and tooltip.
- **Do** use mono or tabular figures for IDs, ports, scores, counts and dates.
- **Do** animate only `transform`, `opacity` and `clip-path` (progress fills), with the presets above (two kept exceptions: an accordion opening to its content height, and a dashboard widget settling to its grid size after a resize), and make every move instant under `prefers-reduced-motion`.
- **Do** reuse `StateView` for empty, loading, error and permission states, with one factual line and one action.
- **Do** check every screen at 390, 768 and 1440 px in light and dark: no sideways page scroll, 44 px targets on touch.
- **Do** render the report on white through the `.paper` scope, whatever the app theme.

### Don't:
- **Don't** use a severity hue for anything that is not a severity, a threat tag or a danger state.
- **Don't** add a second confirm pattern, a second toast system or a second notification centre; extend the ones in `src/ui`.
- **Don't** use `backdrop-filter`, looping animations in the app, or motion that delays a click.
- **Don't** load fonts, scripts or styles from a CDN or any third party; everything is self-hosted.
- **Don't** nest cards, or put a filter bar inside a widget card.
- **Don't** go below 13 px for content text, or remove a focus outline.
- **Don't** hide a control a role cannot use; show it restricted with the reason.
- **Don't** write copy that implies upload or cloud processing: scans are parsed "in your browser".

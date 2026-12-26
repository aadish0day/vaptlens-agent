# P09: Professional UI/UX audit (T1). Light AND dark; screenshot every finding
Load: `core.md`, `ref/sweep.md` (cards), `ref/screens.md`. **Cases:** `cases/auth-sessions.md` (C-SES-14…16), `cases/prod-readiness.md` (C-DEP-08), `cases/spec-and-changes.md` (C-SPEC-09…11 copy and principles, C-CHG-11…15), `cases/views.md`: judge every quoted toast and error text for clarity (what happened, why, what to do next); `cases/scenarios.md` V7 (presentation) rows
**Browser:** BrowserOS neo (`core.md`, Browser model). In Playwright: `page.pdf()`. The 390 px screenshots and forced colours run in neo through CDP (`core.md`, Browser model).

## 9.1 Visual states
- For every distinct component, check: default, hover, focus-visible, active, disabled, loading, error, selected.
- Flag the same component styled differently across views.

## 9.2 Five-state grid
- Reuse P01's state matrix. Score each view on: ideal, empty, loading, error, read-only, overflow.
- Overflow content: a 128-character workspace name, a 256-character evidence name, a 1 MB cell, 100 tags.
- `TruncatedText` must show a tooltip, and the layout must not break.

## 9.3 Consistency (`consistency.md`)
- **Labels:** one action, one label and icon ("Export CSV" vs "CSV" vs "Download CSV").
- **Buttons:** consistent order and primary placement; one primary action per view.
- **Text:** sentence case everywhere.
- **Dates and numbers:**
  - one date format and timezone (N-28)
  - thousands separators
  - CVSS to one decimal
- **Severity:** always colour **plus** a label.
- **Terminology:** finding / vulnerability / issue · remediated / fixed / resolved · exception / risk acceptance. List every conflict.

## 9.4 Copy & errors
- Collect every toast, banner and inline error, from real errors and from `__qaFault` with each of: 400, 401, 403, 404, 409, 413, 415, 421, 423, 429, 500, 502, 503 and network failures.
- Each message must say what happened, why, and what to do next. No raw JSON, error codes or stack traces, and no blaming the user.
- **Privacy claims must be true.** Scans are parsed in the browser but **stored on the server**. Flag any copy saying data "never leaves your browser" or "stays on this machine" where that isn't true.
- Operator voice; no emojis (PRODUCT.md); flag jargon a non-technical user can't act on.

## 9.5 Heuristic evaluation
- Nielsen's 10 heuristics × 11 views + Findings + DataDrawer. Rate each issue 0–4 (Nielsen severity).
- Score each view 1–5 on: first-run clarity, error recovery, hierarchy/density, empty-state guidance, micro-feedback.

## 9.6 Task-based usability
- For each task, record clicks, time, errors, backtracks and dead ends.
- Flag any dead end, any task needing more than 2 backtracks, and any step that needs knowledge the UI doesn't give.

| # | Persona | Task |
|---|---|---|
| T1 | first-time admin | set up, create a Lead, create a workspace, import 7 files |
| T2 | Lead | find all critical KEV findings on internet-facing hosts and export a CSV |
| T3 | Lead | triage one finding: treatment, note, team, move to In Progress |
| T4 | Lead → Admin | request a risk exception and get it approved |
| T5 | Lead | find this week's SLA breaches and export the `.ics` |
| T6 | Lead | compare two scans and export the diff |
| T7 | Lead | build a widget and save a dashboard view |
| T8 | Admin | produce the client PDF report with engagement details |
| T9 | Auditor | verify the audit chain and export the evidence pack |
| T10 | any | change own password and theme |
| T11 | non-technical | explain in 60 seconds what the dashboard says |

## 9.7 Dialogs & focus
For every modal and drawer:
- open it; close it with X, the backdrop and Esc (Esc closes the top layer only)
- focus is trapped inside while open
- focus returns to the exact trigger on close
- page scroll is locked behind it

## 9.8 Shortcuts & palette
- **Keys:**
  - number keys `1`–`9` and `0` (`#report`); Governance has no number key
  - `/`, `?`, `Ctrl/⌘+K`, `Esc`, `Alt+←/→`
  - arrows / Home / End in menus; Enter/Space on chart bars
- **`Ctrl+Z`:** is it listed in the `?` help?
- **Suppression:** shortcuts must **not** fire inside inputs or behind a modal.
- **Palette:** every command, and host/finding search.

## 9.9 Themes
- All **17** `data-vt` themes plus Match system.
- Persistence: reload, logout/login, `prefers-color-scheme`. No flash of the wrong theme.
- `cvd` must be colour-blind safe.
- `hc`: text contrast at least 7:1 (`__qaContrast(7, 4.5)`).
- `vintage`: `--border` at least 3:1.

## 9.10 Visual regression
- Screenshot each view × light/dark × 390/1440 into `baseline/`.
- There are no earlier screenshots (run-2's are gone), so there is nothing to diff this run: mark visual diff `NT (no baseline)`. These shots are the baseline for run-4; within run-3, diff before/after a fix with `compare -metric AE`.

## 9.11 Colour discipline
- Non-severity widgets never use severity colours.
- Legends must be readable, and tooltips never clipped.

## 9.12 Universal input fuzz
- Values for every input:
  - empty; spaces only
  - 100 KB (there is no `maxLength` anywhere)
  - emoji; `‮`
  - `"><img src=x onerror=alert(1)>`, `<script>alert(1)</script>`, `javascript:alert(1)`
  - `{{7*7}}`, `${7*7}`
- The value must be escaped everywhere it shows up: tables, drawers, tooltips, chart labels, palette, audit log, exports, emails.

## 9.13 Error boundary
- Use `__qaFault` to serve bad JSON on `GET /api/stores`. The ErrorBoundary fallback must appear, and its recovery action must work.

## 9.14 Print
- Use Playwright `page.pdf()` (headless Chromium) on Dashboard, Report and Findings, in light and dark.
- The rail and buttons must be hidden, there must be no dark ink traps, and tables must not be clipped.

## 9.15 Gaps a production user hits (not covered above)
- **Jargon:** KEV, EPSS, SSVC, ALE, MTTR, CVSS, SLA, CMDB, BU, VEX, RACI, C.H.I., "choke point", "crown jewel". Each one needs an explanation (tooltip, help text or glossary) where it first appears in a view. List every one without, per view (UX Low; Medium on Dashboard and Report, which non-technical readers see).
- **Locale:** set the browser to `de-DE` (decimal comma, day-first dates), `en-IN` (lakh grouping) and `ja-JP`. Numbers, dates and money must be consistent within a screen, CVSS must stay one decimal, and CSV exports must stay machine-readable (no locale commas inside numbers). Also check RTL text inside data (Arabic/Hebrew finding titles) in tables, chips and tooltips.
- **Text scaling:** browser default font size 20 px and 24 px (not zoom). Nothing clips or overlaps; px-fixed text is a finding.
- **Forced colours (Windows High Contrast):** emulate `forced-colors: active` with `Emulation.setEmulatedMedia` in neo, or `page.emulateMedia({ forcedColors: 'active' })` in Playwright (C-NEO-02). Focus rings, severity chips, icons and chart lines must stay visible.
- **Browser Back/Forward:** with a drawer, modal or Findings open, Back closes the top layer or returns to the previous view. It must never leave the app or drop unsaved edits without a warning.
- **Missing integrations:** no AI provider, n8n down or unconfigured, intel never synced, no SMTP. Each feature that depends on one says what's missing and who can fix it, instead of failing on click (Request approval, Run triage, Assistant, Sync NVD).
- **Long operations (> 1 s):** import, export, triage, PDF build and restore show progress, can be cancelled, and leave the UI usable (N-29).
- **Sessions:** C-SES-14/15/16 (idle in another tab, no warning, sign-out with unsaved work), seen from the user's side: what does the user see, and do they lose work?
- **New deploy while a tab is open:** C-DEP-08 (stale chunk) from the user's side.
- **Consistency of Undo:** list which destructive actions offer Undo, which ask for confirmation and which do neither (`ref/sweep.md` destructive card); the same kind of action must behave the same way everywhere.

## 9.16 DB Studio (UX and accessibility only)
DB Studio has its own UI (`127.0.0.1:5050`, `db` profile; screens in `ref/screens.md`). Run 9.1, 9.2, 9.4, 9.7, 9.8 and 9.12 on it. Click SAFE controls only on the main database; MUTATING controls only on an `r5_*` branch; never Restore, Terminate, user/role changes, or anything on its Security page. The feature contracts in `docs/dbconsole-phase{3..8}-contract.md` say what each screen should do. DB Studio security testing isn't part of this plan.

Also re-check N-08, N-19 and N-22.

**Exit:** heuristic, task and consistency tables written to `phase-09-ux.md`.

# REF: screens, routes, overlays (100% coverage)

## Landing (`/`)
- Nav, header CTA, the `#cover` anchor, bottom CTAs and footer. Every app link must target `app/`.
- The WebGL scene (`src/landing/scene.ts`): `navBtns`/`setPlate`, board rows/`setBoard`, `copyBtn`, pointer orbit.

## Pre-auth (`/app/`)
- `SetupScreen.tsx` (shown when no users exist)
- `LoginScreen.tsx`
- `ChangePasswordScreen.tsx` (temporary password)
- API-unreachable screen (`Root.tsx`)

## 11 hash routes (`src/app/lib/common.ts` `VIEWS`, shortcut key in [ ])

**`#dashboard` [1]**
- KPIs, breach risks, charts
- New widget → Widget builder: chart type, measure, group by, split by, sort, show top, layout, Save/Cancel
- Template gallery; Edit/Remove widget; Clear all; drag and resize
- Filters: severity, host, port, tool, BU, KEV, attack path, first seen
- Saved views: Save/Load/Delete/Cancel
- Export: PDF ×2, CSV ×2
- `NoData` CTA

**`#assets` [2]**
- Filters: host, tier, BU, exposure, CMDB; Reset
- Leaderboard rows, tier mix, 3 CSV exports
- `HostAliases.tsx` (Add/Remove)
- `HostDrawer.tsx` (filter dashboard to this host; finding rows)

**`#sla` [3]**
- Edit windows, Defaults, Save/Cancel, CSV
- Breached list, RACI, aging, trajectories, C.H.I. projection, governance trail
- Calendar (8 weeks) and `.ics` export
- `SlaPause.tsx`: reason, Pause/Resume/Cancel

**`#metrics` [4]**
- Severity filter
- Charts: burn-down, flow per scan, MTTR vs target, backlog by age, funnel, 26-week activity, exceptions expiring
- KPIs CSV; weekly digest (Copy, `.md`)
- `Goals.tsx`: CRUD with Type/Measure/Target/Deadline/Tier/BU/KEV/attack path
- SLA matrix

**`#attack` [5]**
- Attack graph, entry points, crown jewels, choke points
- Filter, Campaign, Explain with AI, Go to Asset Inventory
- `TopFixes.tsx`: Campaign, Findings, Inspect

**`#priority` [6]** (alias `#matrix`)
- Quadrants, triage-queue filter
- AI triage: Run, history, Reasoning Trace drawer
- n8n approvals panel

**`#remediation` [7]**
- 4 Kanban columns (To Do / In Progress / In Review / Remediated): move with mouse and keyboard
- Card and team filters; audit trail
- `Campaigns.tsx`: Name, Due, CRUD, remove a card from a campaign, Jira CSV, Complete, Awaiting re-scan

**`#network` [8]**
- Topology; zone and port filters; Reset
- Node intelligence; Open host triage
- Empty-state Upload CTA

**`#retest` [9]**
- Baseline and re-test pickers; Swap A↔B
- Diff groups; Audit CSV
- `CsvBox.tsx`: paste, preview, download
- Check Due Retests; Scheduled Retests (n8n workflow C)

**`#report` [0]**
- `EngagementModal.tsx`: fields, Remove, Save/Cancel
- Theme; section toggles; exec summary Edit/Done/Reset
- Exports: DOCX ×2, PDF ×2, HTML ×2, ZIP ×2, CSV ×2

**`#governance`** (no shortcut key)
- Board summary: Copy, Full report
- `ExceptionRegister.tsx`: filter, select, Request/Approve/Revoke, renewal reason, CSV
- `Frameworks.tsx`: Evidence CSV, "Use its SLA windows"
- `Policies.tsx` (admin only)
- `RiskMoney.tsx`: ALE, by BU, Top 10, what-if, CSV

## Special hashes
`#matrix`, `#host-<real|nonexistent|%E0%A4>`, `#f-<real|nonexistent>`, `#nope`, `#/nope`, a 4 KB hash, `#<script>alert(1)</script>`

## Shell
- Skip links (to main content, to findings)
- Rail: brand, 11 nav links, stat tiles (active / critical / past SLA)
- Buttons: Upload, Data drawer, Inbox, Assistant, `?`, `Ctrl/⌘+K`
- Workspace pill
- Account popover: role badge, Change password, Manage users, theme + Match system, Sign out
- Toasts: conflict reload, save failure, Undo
- `ErrorBoundary`

## Every view
- `PageHead`: exactly one `h1` per view, matching `document.title` (`App.tsx:803`)

## Overlays
- `Upload.tsx`
- `DataDrawer.tsx`: Scans / Workspaces / Threat intel / Security / Backup / Self-test
- `Findings.tsx` is not an overlay: it renders inline at the bottom of the Dashboard (`table.vl-table`; rail tiles, buttons and `/` filter and scroll to it). `BulkBar` and `Detail` (`tr.vl-tr-detail`) are inline in it too. From `Detail`: `LinkedRecords`, `Timeline`, `CvssCalc`, `Evidence`, `LibraryModal`. The host drawer's alias input is on its Profile tab
- `FindingDrawer`, `Inbox`, `ApprovalsModal`, `Rules`, `AuditTrail`, `Palette`, `ShortcutsHelp`
- `Assistant` (+ `src/app/assistant/Md.tsx`)
- `UsersModal`, `MyPasswordModal`, `ThemePicker`, `RejectButton`

## DB Studio (`127.0.0.1:5050`, only with the `db` profile; UX and accessibility only, see P09 9.16)
- Sign-in (password, then 6-digit code when two-factor is on)
- Studio: table list (pinned/recent), table tabs, grid (filters, sort, saved views, record view, JSON editor), row editor
- SQL editor: tabs, saved queries and history (Library), results (table and chart), EXPLAIN plan, query builder, formatter
- Database: Objects, Schema, Diagram, Health, Monitor, Backups, Security (view only)
- Migrations (`#/migrate`)
- Settings: own password, two-factor setup, users list, safe mode, alerts
- `Ctrl+K` palette, `?` help, alert banner, idle sign-out

## Paths prod must NOT serve (real 404, not an HTML soft-404)
`/nope`, `/app/nope`, `/gallery.html`, `/src/main.tsx`, `/server/server.mjs`, `/package.json`, `/.env`, `/.git/config`, `/.git/HEAD`, `/docker/nginx.conf`, `/tests/`, `/design/`, `/assets/nonexistent.js`, `*.js.map`.

Also check: `/app`, `/app/index.html`, `/index.html`, `/assets/`.

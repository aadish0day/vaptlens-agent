# Scale design: any amount of scan data without lag or crashes

Goal (owner, 30 Dec 2026): all 36 lab report folders (`~/Documents/Github/lab/scanners/reports`) in one workspace, and twice that,
with no tab crash, no main-thread freeze over 0.5 s, every screen under 2 s, browser memory flat as data grows, database and API
responsive. Uploads are sent in pieces but saved all or nothing. Nothing saved today is lost; roles, governance checks, audit,
backup/restore, exports and reports keep working.

## The numbers that decide it

Measured with the app's own parsers, upload grouping and import fold (`foldImport`), each lab as one upload, Node harness
(scratch `labs/perlab.mjs`, not in the repo):

| | 3 labs | all 36 labs | twice that (estimate) |
|---|---|---|---|
| stored findings | 21,248 | 296,424 | ~593,000 |
| distinct findings | 21,090 | 286,629 | ~573,000 |
| scans | 3 | 45 | 90 |
| stored size (rows, links in place) | 47 MB | 811 MB | ~1.6 GB |
| rows the current engine builds (one per finding per later scan) | 24,434 | ~7.2 million | ~29 million |

Today the browser downloads every stored finding, and the engine builds a row for each open finding in every later scan
(PERF3 made those rows cheap copies, but there are still millions of them). Every screen then filters and counts those rows.
At 3 labs that is 0.75–1.4 GB and a crash while clicking through the screens (LAG1). Faster code in the browser
cannot reach the target: 811 MB of stored rows is past what one browser string can hold (~512 MB) and several GB as objects,
before any screen runs. The biggest single lab (pygoat, 55,448 findings, 181 MB) is already over one 64 MB request.

**Imports in the browser stop at about 22 labs.** Folding each lab into the workspace the way the app does (`foldImport`,
Node, 4.5 GB heap): one lab's import takes 13 s at 8 labs, 21 s at 10, 32 s at 17; at 23 labs the stored rows no longer
fit in one JavaScript string (`RangeError: Invalid string length`), and the browser's save path makes that string (the
cache's comparison copy). So the fold moves to the server too (stage 4): it needs the latest scan's open findings and
each finding's first row (rules, VEX) — the derived rows give both — and rewrites stored rows only when keys or hosts
move (re-keying, learned aliases) or a file merges into the latest scan: those parts alone are rewritten.

**Server builds measured (stage 2).** 36 labs: 110–123 s in the background after a change (vacuum included), worker
heap 710 MB, API process 1.6 GB RSS, `/api/health` ≤ 3 ms during the build, `vl_findings` ~1 GB live (~2 GB with the space
rebuilds reuse). Twice that (592,848 stored findings, 90 scans, 1 GB stored): 175 s, worker heap 738 MB, API 1.7 GB,
health ≤ 6 ms — memory flat. Not flat: build time, because each of the 11 shards parses every part (95 s of the 175 s);
spilling rows to a per-shard table in one pass is the next step if larger data needs it. After an upload the server's
screens show the previous build until the new one is current (that is the 2–3 minute lag at these sizes); a decision on
findings updates only those findings at once.

**Browser baseline (current build, R-1/PERF3 included, capped at 2.5 GB):** 3 labs (21,248 stored findings): open 5.2 s
(longest freeze 1.8 s, heap 367 MB), Assets 3.6 s (1.6 s freeze), Findings 0.4 s, SLA 2.8 s, Report 9.2 s (7.7 s freeze).
6 labs (78,691): open 19.8 s (8.1 s freeze, heap 1.5 GB), Assets 3.9 s (2.4 s), SLA 3.8 s (1.1 s), Report: tab crashed.

## What the screens read (census of `ctx` readers)

| What | Readers | Server answer |
|---|---|---|
| open findings of the latest scan (`active`, ~13 uses on Dashboard) | Dashboard + widgets, Assets, Attack/Top fixes, Priority, Remediation, Campaigns, SLA calendar, Governance, Risk money, Metrics/Goals, Report, Palette, Assistant, rules, exports | **current findings** table: filter, sort, page, count, group |
| parked (fp/accepted) and fixed | Findings, exports, Governance | same table, by state |
| per-scan counts (`rowsByBatch`, `batches.map`): open, overdue at that scan's date, compliance, all with today's decisions applied | SLA trend, Board summary, Report trend, Data drawer counts, `metricsOf` | **open periods** per finding by scan position, counted in SQL at query time against current decisions |
| one finding's history (`eng.findings[k]`) | Finding page, drawer, audit trail, Exception register, Metrics MTTR | stored with the finding (history list, cycles) |
| per-scan host scope (`eng.scope`, `covers`) | Host drawer, Assets, Data drawer, Retest, integrations | per-scan scope table (small) |
| every row of every scan (`data`) | Findings "all scans", Priority, Retest, CSV/JSON exports, integrations | paged occurrences read from the scan parts; exports streamed |

## Design

1. **Source of truth stays as stored** (R-1): the scans head in `vl_stores` + one part per scan in `vl_scan_parts`, governance
   and the other stores as they are. Everything below is **derived** and can be rebuilt at any time from those, so the
   migration of an existing workspace is "build the derived tables" and loses nothing (both the whole-document form of today's
   images and the R-1 parts form are read).
2. **Engine without per-scan copies** (`summarizeEngine` in `engine.ts`): the same walk as `runEngine` (same merging, scope,
   fixed rules), but per finding it keeps only its current row (enriched once), its history `[scan, lifecycle]` and its open
   periods `[fromPos, toPos, slaStart]`. Gate: on the 254 real files and on lab sets, its current rows equal `runEngine`'s
   latest-scan rows, and per-scan counts from open periods equal counts from `rowsByBatch`.
3. **Engine on the server**, from the same `engine.ts` (bundled with esbuild into `server/engine.bundle.mjs` at build time;
   Node 22 in CI can't import TS), run in a `worker_threads` worker so a recompute never blocks requests. Output written into:
   - `vl_findings (workspace, key, …indexed columns: state, lifecycle, sev, risk, host, tool, first_seen, last_seen, sla_start,
     kev, epss, latest…, row JSONB)`: one row per finding;
   - `vl_finding_periods (workspace, key, from_pos, to_pos, sla_start)`;
   - `vl_scan_scope (workspace, batch, host, source)`;
   - `vl_derived_state (workspace, scans_version, gov_version, …)`: what the derived rows were built from, so a read never
     serves stale data as current (it says "updating" and the screen shows the last complete build).
   Recomputed after every scans save (all findings) and after governance/policy/asset/alias/VEX/intel changes (the engine reads
   exemptions, validation, vectors and paused days from governance: only the findings whose entries changed).
4. **Query API** (every route role-checked and workspace-scoped like the stores):
   `GET /api/ws/:ws/findings` (filters, sort, cursor paging, `count`, `groupBy`), `GET /api/ws/:ws/summary` (the counts and
   top lists the dashboard and header need), `GET /api/ws/:ws/scan-stats` (per-scan open/overdue/compliance with current
   decisions), `GET /api/ws/:ws/findings/:key` (row, history, occurrences from the parts), `GET /api/ws/:ws/hosts`,
   streamed CSV/JSON exports (same formula-safe `csvCell`).
5. **Uploads in pieces, saved all or nothing**: files are parsed in a Web Worker (no freeze); each new scan's rows go to
   `POST /api/ws/:ws/uploads/:id/parts` in pieces of a few MB (a scan bigger than one piece is split), staged in
   `vl_upload_parts` with an expiry; `POST …/commit` runs today's combined save in one transaction (every check, audit
   entries, versions) with the staged parts as the scans change. Nothing is visible until commit; an abandoned upload expires.
6. **Browser**: stops downloading scans at open; App gets the summary and each screen asks for its page or aggregate.
   Governance, assets, aliases, VEX, policy stay in the browser (they hold only findings someone touched).
   Memory then depends on what is on screen, not on the workspace.
7. **Backup/restore/export** stream per part (NDJSON), still accepting format-2 backups.

## Stages (each leaves the app working; each ends with `npm test` and the same measurements at fixed lab counts)

0. Harness: lab seeder through the API and a capped browser probe (open, every screen, heap, long tasks). Baseline.
1. `summarizeEngine` + equality gate (no app change).
2. Server engine worker + derived tables + build on existing workspaces (no app change; gate: server = client).
3. Query API + summary.
4. Batched, all-or-nothing uploads (Web Worker parsing).
5. Screens on the API, heaviest first (App's own `active`/`metrics` first, then Dashboard, Assets, Findings, Report…),
   then stop loading scans at open: only this makes memory flat.
6. Streamed backup/restore/export.

**Today.** Server-side numbers are counted to the server's day (`TZ` in `.env`, default UTC: the team's zone, the same
for every user). The browser used each user's own day; within a few hours of midnight two people in different zones
could see SLA ages differ by one day before, and now see the same numbers.

**Intel.** A build uses only the threat intel the server already holds (database, synced feeds, memory): it never waits
on FIRST/OSV. CVEs it holds nothing for are fetched in the background (50 at a time, once per server run each), and the
workspace is built once more when something arrived; every feed sync rebuilds every workspace.

Section 8 of `docs/all-gaps.md`: UX1/UX3/UX5 change engine output and go into the shared engine before stage 2's gate;
UX2/UX4 are display fixes.

## Status (31 Dec)

Done: stages 1–3; stage 4 for new scans (merge into the latest scan, alias rewrites of older rows, VEX applied to
decisions and import rules are not yet done in server mode, and the import message says so); stage 5 for the header,
dashboard, findings list and a finding's page (other screens show a notice in server mode); text files parsed, and
duplicates and redaction worked out, in a Web Worker; stage 6, backups that stream (format 3, JSON lines: a header,
one line per scan part and evidence set, an end line), for the workspace export/restore, safety copies and
`scripts/backup.mjs`; API memory flat at 1× and 3× the 12-lab data.

Later on 31 Dec: stage 4 complete except import rules (merge into the latest scan, alias / Windows-path / renamed-project
moves of stored rows and their decisions after a safety copy, VEX applied to decisions: `server/fold.mjs`); stage 5 for
Assets, SLA & RACI, the Report and the evidence pack (`server/screens.mjs`, `/screen/:kind`, `/export/ledger`,
`/export/evidence`); an import that takes a normal-mode workspace past the cut-over goes up the server-mode way. Measured
on 36 labs + 3 (296k rows, 163k findings): no crash, server-mode screens ≤ 1.3 s cold and ≤ 0.3 s warm, freezes under
0.8 s (fix-log LAG1). Open: the remaining screens in server mode (Findings, Governance, Metrics, Attack Paths,
Prioritization, Remediation Board, Network Map, Re-Test, Risk & Compliance), import rules in server mode, and normal
mode's 1.6–1.9 s import freeze at 15–31k findings (the cut-over is the owner's call, fix-log LAG2).

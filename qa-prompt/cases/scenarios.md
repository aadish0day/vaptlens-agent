# SCENARIOS: every journey, run in different ways (P14; pieces reused in P01, P05, P09 and P13, in that phase's browser)

A journey is one real goal, end to end. A **variation** reruns the same journey in a different way.
- Each journey lists its **mandatory** variations. Run the baseline first, then each variation as a separate row.
- Every row ends with the journey's **oracle**: what must be true afterwards, checked in UI, API and audit.
- Row ID: `J07-V3b`. Result file: `phase-14-stories.md`.

## Variation operators (how to run "the same thing differently"; journeys run in BrowserOS neo, `core.md` Browser model)
| Code | Axis | Variants | How |
|---|---|---|---|
| **V1** | Input path | a mouse · b keyboard only (Tab/Enter/Space/arrows, no clicks) · c command palette `Ctrl+K` · d shortcut keys `1-0 / ?` · e deep link (`#view`, `#host-x`, `#f-x` + F5) · f direct API from the console | b: key presses only (`page.keyboard.press` in Playwright, `act` key presses in neo); e: set `location.hash`, then reload; f: page-context `fetch` with the same intent |
| **V2** | Role | Admin · Lead · Auditor · Temp · Evil · Anon | switch origin (core.md); the expected result per role comes from `ref/api-limits.md` + `cases/sod-governance.md` |
| **V3** | Data | a empty (`r5-ws-empty`) · b 1 finding · c main (164) · d 66k · e 100k (`r5-ws-scale`) · f hostile (XSS, RTL, emoji, 128-char names, CSV formulas) | load the matching workspace / fixture |
| **V4** | Timing & order | a normal · b double-click / rapid repeat · c reversed or out-of-order steps (e.g. approve before request, export before import) · d interrupt: F5 / Back / close tab mid-action · e long gap: idle past `idleMinutes`, or change the timezone so `AS_OF` crosses a day | b: two clicks < 100 ms apart (`click()` twice in Playwright, two `act` clicks in neo); d: reload during the in-flight request (`__qaFault` delay 3 s first) |
| **V5** | Concurrency | a same user, 2 tabs · b two users (LEAD + LEAD2) · c admin changes your role / disables you mid-flow · d the workspace is deleted, or you're removed, mid-flow | two origins in parallel; a mutation in one, then act in the other |
| **V6** | Environment | a slow (`delayMs 3000`) · b 5xx (`status 500`) · c network down (`'network'`) · d real container stop (`sync`, `postgres`, `n8n`, `mailpit`) · e server restart mid-flow | `__qaFault` for a–c (`[fault]`); `docker compose stop/start` for d–e (serial) |
| **V7** | Presentation | a dark · b `hc` theme · c 390 px · d 768 px · e 200 % zoom · f reduced motion · g timezone `Asia/Kolkata` vs `America/New_York` | a, b: theme picker; c, d: `Emulation.setDeviceMetricsOverride`; e: CSS zoom; f: `Emulation.setEmulatedMedia` (all in neo). g in Playwright (`timezoneId`): neo refuses time-zone overrides |

Rules:
- **Don't combine more than 2 operators in one row.** Exception: J20, the deliberate worst case.
- When a variation reveals a bug, re-run the **baseline** to prove the variation caused it.

## Journeys
| ID | Persona → goal | Baseline steps (short) | Oracle (must hold at the end) | Mandatory variations |
|---|---|---|---|---|
| **J01** | First-time admin → working workspace | setup screen (scratch only) or log in → create Lead/Auditor → create workspace → add members (API) → import 7 files | users listed with the right roles; workspace restricted to its members (C-WS-07); counts = oracle; audit has every step | V1b, V1c, V3f (hostile names), V4d (F5 during import), V7c |
| **J02** | Lead → import and dedupe | Upload 7 files (picker) → preview counts → Import | `175 normalized · 170 unique` as the oracle explains; header active count; Data → Scans lists 7 batches | V1 (drag-drop vs picker vs keyboard), V3d/e, V4b (Import twice), V4d, V6a, V6c (during save), V5b (two users import at once) |
| **J03** | Lead → triage one finding | Findings `/` → search → open Detail → treatment, note, tag, team → move to In Progress on the board | Detail, board, Metrics and audit all agree; reload keeps everything | V1b, V1e (`#f-<key>`), V2 (Auditor sees read-only + reasons), V4b, V5a (409), V6c, V7c |
| **J04** | Lead → bulk triage | select 50 in Findings → BulkBar status / team / campaign | exactly 50 changed; one store save; audit entries as designed; Undo restores all 50 | V1b, V3e (select-all on 100k), V4b, V6b (refused → rollback, N-03) |
| **J05** | Lead → Admin2: risk exception lifecycle | Lead requests (Governance or Detail) → Admin2 approves → until near → Lead requests renewal with a reason → Admin2 approves → Admin revokes | each state shown everywhere (Detail, Register, counts drop from breach); server rules hold (C-SOD-*) | V2 (Admin approves own → refused), V4c (approve with no request), V4e (expiry crossing the day via timezone), V5b (N-01), V1f (crafted PUTs) |
| **J06** | Admin → false positive via VEX | import an OpenVEX statement → `not_affected` applies → Clear VEX | only matching findings change; Clear restores them; audit names the VEX source | V1f (C-VEX-02/03 bypass), V3f (lowercase CVE IDs), V4c (VEX before the scan import) |
| **J07** | Lead → SLA breach handling | find breaches (rail tile → SLA) → pause SLA with a reason → resume → export `.ics` | the breach count drops while paused, in every view; `.ics` events = due groups; hand math = C-ENG-01..09 | V4e (day rollover), V7g (timezones), V2 (Auditor can't pause), V1d (key `3`) |
| **J08** | Lead → campaign to completion | Attack paths / TopFixes → create campaign → add findings → Jira CSV → mark remediated → Awaiting re-scan → import a re-scan → Complete | campaign progress = fixed/total; CSV formula-safe; completion blocked while unverified | V4c (Complete before re-scan), V5b, V6c, V1b |
| **J09** | Lead → retest diff | Retest: baseline A, re-test B → Swap → Audit CSV → CsvBox paste | new / fixed / still-open groups = oracle diff; Swap inverts them | V3a (one scan only), V3f, V4c (same scan as both A and B), V1b |
| **J10** | Lead → Admin by email: critical approval | Priority → request approval → n8n → Mailpit → open the link → decided → ticket/retest created | status in Inbox + Priority; audit verify ok; one ticket | V1 (click in Mailpit = N-04 / paste in a blank tab / curl), V4b (double-click the link), V4c (reject after approve), V6d (n8n down, N-17), V5b (two approvers race, C-APR-19) |
| **J11** | Admin2 → client report | Report: Engagement modal → theme → sections → exec summary → status In review → Admin approves → download all 10 variants | files = screen = oracle; approval rules C-REP-*; editing after approval auto-withdraws it (C-REP-09) | V2 (Lead approves → refused), V4c (edit after approve), V3e (100k export), V7a (dark-theme PDF), V7b |
| **J12** | Lead → custom dashboard | add a widget from a template → build a widget (pairwise options) → drag/resize → save view → reload → load view | persisted per user (LEAD ≠ ADMIN); widget numbers = oracle | V1b (keyboard drag alternative), V7c/d (grid stacking), V3a (`NoData`), V5a |
| **J13** | Lead → asset context | Assets: filter → leaderboard → HostDrawer → add alias → Tier/BU/Exposure | aliases merge hosts across views; tier change moves risk/SSVC as C-ENG-20..34 predict | V1e (`#host-x`, `#host-nonexistent`), V3f, V2 (Auditor) |
| **J14** | Lead → AI triage | Priority → run triage → watch progress → open Reasoning Trace | C-TRI-*: redacted payload, abstention offline, trace escaped | V6a, V4d (reload mid-run), V3f (prompt injection), V2 (Auditor can view, not run) |
| **J15** | Any → assistant Q&A | Assistant → ask about a finding → Explain with AI → copy the answer | masked payload (C-AST-06); safe Markdown; offline answer | V7c, V1b, V3f, V6c |
| **J16** | Admin → user lifecycle | create Temp → Temp logs in and is forced to change password → Admin changes the role → disables → re-enables → resets the password → deletes | each step kills/limits the target's live session immediately (C-SES-07..10) | V5c (the target is mid-edit in another origin), V1b, V2 (Lead tries → 403) |
| **J17** | Admin → workspace lifecycle | create → members (API) → work → Export workspace → Restore into `r5-ws-restore` → delete the scratch workspace | all 13 stores + evidence round-trip; delete needs the 5 s double-click; members can't open it after delete | V5d (a member has it open during delete), V4b (delete double-click timing), V1f (import a tampered backup: N-26, C-IMP-*) |
| **J18** | Auditor → audit evidence | open every view read-only → AuditTrail → `verify` → export audit CSV → Evidence pack | no writes in the network log (P03 auto-save check); verify ok; exports open | V1 (every write via UI + console must be refused), V7c, V1b |
| **J19** | Admin → threat intel refresh | Data drawer → Threat intel → load KEV / EPSS files → Sync (offline) → LinkedRecords on a finding | feeds updated with dates; "unknown" ≠ "clean"; zero outbound requests | V3f (malformed feeds), V2 (Auditor buttons, N-22), V6d (sync stopped) |
| **J20** | Worst case | J02 + J03 + J11 export in one session | nothing lost, nothing duplicated, the UI stays responsive | **V3e + V6a + V7c + light theme** (combined on purpose) |

## Adversarial scenarios (SEC hat): different attackers, same targets
| ID | Attacker | Attempt | Must fail with |
|---|---|---|---|
| A01 | EVIL (other workspace) | read or write `r5-ws-main` via every route; guess run, approval and evidence IDs | 403/404 everywhere (C-WS-*, C-TRI-11, C-APR-32) |
| A02 | Lead (insider) | self-approve via the response's `approveUrl` (C-APR-01), VEX bypass (admin only, so try as Admin2), forge `requestedBy`, forge audit actions (C-AUD-03) | each refused, or logged as a confirmed bug |
| A03 | Auditor | every write in the UI and the console, including `prefs` for another user (`data:{other:{…}}` is ignored; only your own slice is stored) | only own-prefs writes succeed |
| A04 | Anonymous | every route without a cookie; open the decide link without a token; cross-site form POST; framing | 401 / 400 / 415 / 403 / blocked by CSP |
| A05 | Ex-employee | deleted / disabled user replays an old cookie or link | 401; approval links still work only by design (bearer token). Note it |
| A06 | Malicious scan file | upload hostile fixtures (P04 list) | no script runs anywhere (views, exports, emails, AI); tab survives |
| A07 | Shared machine | user B signs in after user A on the same browser | no A data in localStorage, prefill or bfcache (B-21) |

## Exploratory charters (45 min each, session-based; log notes, bugs and questions)
Charter format: "Explore **[area]** with **[resource/technique]** to discover **[risk]**".
1. Explore the **Kanban board** with **keyboard only and a slow network** to discover lost or duplicated moves and audit gaps.
2. Explore **Findings + BulkBar** with **100k rows** to discover freezes, wrong selections and slow exports.
3. Explore **Report** with **hostile data in every field** to discover broken DOCX/PDF/HTML and leaks of internal notes.
4. Explore **Governance** with **two admins and a lead acting at once** to discover SoD holes and confusing states.
5. Explore **Upload** with **every malformed fixture** to discover crashes, silent drops and misleading messages.
6. Explore **Dashboard builder** with **pairwise options at 390 px** to discover layout breaks and wrong aggregations.
7. Explore **session edges** (idle, role change, password change, two tabs) to discover stale UI and data kept after sign-out.
8. Explore **Assistant + AI triage** with **prompt-injection payloads** to discover leaks, hijacked scores and unsafe rendering.
9. Explore **every empty and error state** with `__qaFault` to discover white screens, raw errors and dead ends.
10. Explore **themes × charts** to discover contrast failures, colour-only meaning and clipped tooltips.

## Coverage bookkeeping
- `phase-14-stories.md` holds a matrix: rows J01–J20 + A01–A07; columns = baseline + each mandatory variation.
- Each cell: `PASS` / `FAIL <bug>` / `NT (reason)`.
- `FINAL.md` reports how many cells are filled, out of the total.

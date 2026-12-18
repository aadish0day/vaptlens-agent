# FINAL report + teardown
Load: `core.md`, `progress.md`, `a12-review.md`, and the phase files' summary sections

## `qa-report/run-3/FINAL.md` sections
1. **Executive summary:**
   - health score out of 10
   - PASS / FAIL / NOT TESTED counts per phase
   - `inventory.csv` totals per role
   - completion per tier
2. **Regression table:** every ID in `ref/regression.md` marked FIXED, STILL FAILING, CAN'T REPRODUCE or `NT (no source)`.
3. **Master bug table** in the format from `core.md`, sorted by severity.
4. **Security findings,** grouped by area: AppSec, SoD, Auth, AI/redaction, Infra, STRIDE gaps.
5. **UX findings:** heuristic table, task table, consistency and copy tables, theme parity.
6. **Accessibility:** WCAG 2.2 AA table per success criterion (pass / fail / not tested).
7. **Role matrix,** plus the links and redirects table.
7b. **Production readiness:** config/env table (C-CFG), supply chain and CI gaps (C-SUP), fresh install, upgrade, downgrade and DR drill (C-DEP), operations and data growth (C-OPS), latency/load/soak against the budgets (C-LOAD), product security gaps (C-PROD), and a plain go/no-go for running it in production with the blockers listed.
8. **Consistency matrix** with the oracle values.
9. **Coverage:**
   - `NOT REACHED` rows
   - share of rows tested via neo, `[shell]` and `[neo-fault]`
   - `NEO-LIMIT` items
   - `NOT TESTED` items, each with a reason
   - **code cases:** for each `cases/*.md` file, how many `C-*`/`V-*` rows passed, failed or weren't tested, and every `BUG?` row marked CONFIRMED or REJECTED (with evidence)
   - **no silent drops:** every row ID defined in `cases/` has a result in some `phase-*.md`. Run this from the repo root; anything it prints is missing a result, so add it to the report as `NOT TESTED (dropped)`:
     ```sh
     comm -23 <(grep -ohE '^\| [CV]-[A-Z]+-[0-9]+[a-z]?' qa-prompt/cases/*.md | tr -d '| ' | sort -u) \
              <(grep -ohE '^\| [CV]-[A-Z]+-[0-9]+[a-z]?' qa-report/run-3/phase-*.md | tr -d '| ' | sort -u)
     ```
   - **scenario matrix** (`cases/scenarios.md`): filled cells / total for J01–J20 × their variations, A01–A07, and the charters run
   - **API matrix:** `fails` per role from `tools/api-matrix.js`, each one a bug or a fixed expectation
10. **Top 10 user-facing problems,** then a fix roadmap split into Fix now / Fix soon / Nice to have.
11. **Product gaps.** Stay within the `connect-src 'self'` model: no browser-side SaaS, telemetry, or direct Jira/Slack calls. Candidates:
    - a real 404 page
    - a UI for workspace members
    - a bookmarkable `#findings` URL
    - a way to withdraw an approval
    - an admin settings and integrations page
    - an active-sessions page
    - a viewer for the `_system` audit log
12. **Review notes:** false positives removed in P15, and the `npm test` results and gaps.
13. **Ready for P16:** the confirmed server-side bugs, each with its case ID and the request sequence that reproduces it, so P16 can turn them into `npm test` checks once the user approves.

## Teardown
1. Set `idleMinutes` back to 15 (`PUT /api/settings`). Confirm with a `GET`.
2. Check the stack is healthy:
   - no `r5_lock*` user is still locked
   - `GET /api/health` returns 200
   - `docker ps` shows every service up
3. Close every neo tab you opened. Leave the user's own tabs alone.
4. Delete scratch files outside `qa-report/`. Keep `qa-report/run-3/`, including `baseline/`.
5. List the remaining `r5_*` users and `r5-ws-*` workspaces in `FINAL.md`.
   - Leave earlier runs' data and the n8n setup as they are.
   - Never write passwords into `qa-report/`.

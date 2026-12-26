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
7c. **Release sign-off by role** (`cases/release-roles.md`). One verdict per gate, taken from its IDs' results:
   - Decide by **severity** (`core.md`), not tier: many T1 rows exist to record a Low or Info finding.
   - **NO-GO:** an open Critical or High in its IDs, or a failed T0 row.
   - **OWNER DECIDES:** an open Medium (GO only with the owner's written acceptance).
   - **GO:** only Low/Info open, listed under the gate.
   - **NO THRESHOLD:** a value was measured but nobody set the bar. Record the baseline; it doesn't block, and the owner sets the threshold.
   - **NOT TESTED:** with the reason. A gate whose T0/T1 IDs weren't tested can't be GO.

   | Gate | Passes when | IDs | Role |
   |---|---|---|---|
   | Correctness | engine numbers match the independent oracle; real scanner files import as expected | C-ENG-*, P00b, C-PAR-*, C-REL-20 (landing-page claims) | Engineers |
   | Tooling | every suite fails loudly (non-zero exit); CLIs refuse bad input with one clear line and print no secret | C-CLI-01…05, C-CLI-07, C-REL-17/18 | Engineers |
   | Fuzzing | parser fuzz time box with 0 crashes and 0 hangs, or each one triaged | C-REL-06/07 | Security |
   | Access control | role matrix, SoD and workspace isolation hold server-side | api-matrix, C-SOD-*, C-WS-*, C-API-* | Security |
   | Dependencies | no open High/Critical advisory; images pinned | C-SUP-03/04/05 | Security |
   | Memory | heap and RSS level off over the soak | C-LOAD-04 | Engineers |
   | Performance | LCP ≤ 2.5 s, CLS ≤ 0.1, `inpMax` ≤ 200 ms; API p95 baseline recorded | C-LOAD-05, C-LOAD-01 | Performance |
   | Load | 20 sessions with 0 × 5xx; highest sustained level recorded | C-LOAD-02/03 | SRE |
   | Degradation | each dependency down → a clear message and recovery by itself | C-DEP-05, P13 chaos, C-APR-27, C-TRI-12, C-REL-12, C-REL-15 (hung, not only down) | SRE |
   | Monitoring | health and logs usable; SLOs proposed; an alert reaches a person | C-REL-11, C-OPS-01, C-REL-16 | SRE |
   | Rollback | downgrade and DR drill actually run on scratch; every user-data table restored; a backup taken under load restores | C-DEP-03/04, C-REL-05, C-CLI-06, C-REL-13/14 | Release |
   | Versioning | one version across package, tag, images and app | C-REL-03 | Release |
   | Licensing | licences and data-source notices met | C-SUP-07, C-REL-08 | Legal |
   | Privacy | no secrets or PII in logs, AI prompts or exports | C-OPS-01, C-RED-*, C-PROD-05, C-TRI-22/23, C-NEO-05, C-REL-19 | Legal |
   | Accessibility | WCAG 2.2 AA, no A failures | P11 | QA |
   | Docs | runbooks, upgrade/rollback, env table and docs match the code | C-REL-04, C-CFG-07, C-CHG-23/24, C-REL-19 | Docs |
   | Spec | every feature claim works or is logged | C-SPEC-*, C-CHG-24 | Product |

   End with one line per role (10 lines): GO / NO-GO, and the blocking IDs.
8. **Consistency matrix** with the oracle values.
9. **Coverage:**
   - `NOT REACHED` rows
   - share of rows tested in the browser, `[shell]`, `[fault]` and `[neo]` (P02, P09, P14) and `[neo-backup]` (list each `[neo-backup]` row so the next run repeats it in Playwright)
   - `PW-LIMIT` items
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
3. Close every Playwright browser and the run's neo tab group, and delete `qa-report/run-3/harness/state/` (passwords and session cookies).
4. Delete scratch files outside `qa-report/`. Keep `qa-report/run-3/`, including `baseline/`.
5. List the remaining `r5_*` users and `r5-ws-*` workspaces in `FINAL.md`.
   - Leave earlier runs' data and the n8n setup as they are.
   - Never write passwords into `qa-report/`.

# P00: Baseline, setup, regression gate (T0)
Load: `core.md`, `ref/regression.md`, `ref/api-limits.md` (route list only), `ref/states-oracles.md` (oracle section). **Cases:** `cases/cli-neo.md` (§A, C-NEO-01), `cases/engine-oracle.md` (build the oracle from it). Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in the browser

## Infra & suite
- `[shell]` `docker ps`: are all services healthy?
- `[shell]` `docker compose logs --tail=200` for `web`, `sync`, `postgres`, `n8n`, `mailpit` (and `dbconsole` if the `db` profile is up). Look for:
  - unhandled errors
  - outbound telemetry noise (B-16)
  - Mailpit auth warnings
- Ports: only `127.0.0.1:8080`, `8025` and `5678` may be published, plus `127.0.0.1:5050` while the `db` profile is up (never on `0.0.0.0` or `BIND_ADDR`). `8787` and `5432` must be closed.
- n8n: does it have an owner and the 3 workflows? run-2 set them up but left no notes. If they're missing, set them up and log it in `progress.md`.
- **Tools:** `command -v unzip pdftotext soffice sha256sum magick compare`; `python3 -c "import icalendar"`; `docker image inspect vaptlens-dbconsole` (has `pg_dump`/`psql`); `npm sbom --help` (C-SUP-06); `docker image inspect node:24-alpine postgres:16-alpine` (C-SUP-01/02). Record which ones are present. Rows that need a missing tool become `NT (tool missing)`.
- **Changed code first:** run `git status --short` and `git diff --stat HEAD` (uncommitted), then `git log --oneline main..HEAD` and `git diff --stat main...HEAD` (committed on this branch, not merged), and compare them with `cases/spec-and-changes.md` §A. Its `C-CHG-*` rows go into the first T0 session after P00 (no phase covers DB Studio yet: list its rows as `NT (no plan)`). Add a row for any changed file it doesn't list.
- **T0 shell rows from `cases/prod-readiness.md`:** C-CFG-02 (`VL_TEST`/`VL_QUIET`/webhook secret set or unset) and C-SUP-08 (secrets in git history).
- **Shell rows from `cases/spec-and-changes.md`:** C-CHG-19 (token lint), C-CHG-20 (no-database refusal), C-CHG-22 (new scripts; `test:dbconsole` only against scratch Postgres), C-SPEC-12 (fixture folders the docs name). They need no browser, so they run here.
- **Shell rows from `cases/release-roles.md`:** C-REL-01 (coverage baseline), C-REL-02 (do the tests reach the network?), C-REL-03 (versions and image tags), C-REL-04 (operator docs and runbooks), C-REL-17 (flaky and timezone runs of the suites), C-REL-18 (planted-bug check in a CMD-COPY scratch copy, after C-CLI-02).
- Run `npm test` (B-17), `npm run lint:tokens` and `npm run build`. `npm test` chains the suites listed in `package.json` `test` (12 on 2026-12-22: `scripts/selftest.mjs`, `tests/audit-regression.mjs`, `server/check.mjs`, `verify-intel-pipeline`, `test-7-sources`, `test-all-scenarios-e2e`, `test-deep-suite`, modules 1–3, `test-redaction-leak`, `test-provider-quota`). It stops at the first failure, so also run each suite on its own (C-CLI-01; two have no `npm run test:*` script) and record one result per suite. (CLAUDE.md says `npm test` is only `check.mjs`: doc drift, log it as Low.) Record the chunk sizes. Note SQLite vs Postgres coverage gaps in `server/check.mjs`. Also run `npm run build:dbconsole` (`npm run build` doesn't build DB Studio) and note that `npm test` doesn't include `test:dbconsole` (run it only against a scratch Postgres).
- Grep `route(` in `server/server.mjs` and diff it against `ref/api-limits.md`. Re-confirm these constants:
  - login: 20 attempts per 5 min; lockout 5 failures / 5 min / 15 min
  - `idleMinutes` 5–720
  - body caps
  - username/password rules

## Plan coverage (finds gaps the plan doesn't know about yet)
Run from the repo root. Every line printed is something the plan never names: add a row for it (or a "covered by C-…" note) before P01. On 2026-12-17 all three printed nothing.
```
grep -oE '"/api/[^"]*"' server/server.mjs | sort -u | tr -d '"' | while read r; do grep -qF "$r" qa-prompt/ref/api-limits.md || echo "route: $r"; done
find src/app -name '*.tsx' -exec basename {} .tsx \; | sort -u | while read c; do grep -rqw "$c" qa-prompt || echo "component: $c"; done
grep -rhoE 'process\.env\.[A-Z0-9_]+' server scripts dbconsole | sort -u | sed 's/process.env.//' | while read e; do grep -rq "$e" qa-prompt || echo "env: $e"; done
grep -rhoE 'env\.(VITE_[A-Z0-9_]+|DEV|PROD|MODE)' src | sort -u | sed 's/env.//' | while read e; do grep -rqw "$e" qa-prompt || echo "vite env: $e"; done
grep -oE '"/api/[^"]*"' server/server.mjs | sort -u | tr -d '"' | while read r; do grep -qF "${r%%:*}" qa-prompt/tools/api-matrix.js || echo "not in api-matrix.js: $r"; done
```
The last command is expected to print `/api/auth/login`, `/api/auth/logout` and `/api/auth/password`: they cost logins, so P03 tests them by hand (C-AUTH-*, C-SES-*). Anything else it prints needs a probe added to `tools/api-matrix.js`.

## Control seed
- Always run `node qa-prompt/tools/extract-controls.mjs` (about a second). A commit-date check would miss uncommitted changes like this branch's. Then `git diff --stat -- qa-prompt/ref/controls` shows which areas changed: sweep those first in P01.

## Origins & toolkit
- Save `qa-report/run-3/qa-toolkit.js` (copy of `qa-prompt/toolkit.js`).
- `GET /api/health` on every origin in `core.md` → expect 200, not 421.
- On `/` and `/app/`: `window.__vl` and `window.__vlTest` must be `undefined`, and `__qaLog.thirdParty` must be `[]`.

## Accounts, workspaces, data (UI first)
- Create every `r5_*` user in `UsersModal`: `r5_temp` with a temporary password, `r5_lock1..3` as throwaways. Record setup as `S-001`.
  - If an admin already exists, `POST /api/auth/setup` must return 409. Fresh setup can only be tested on a scratch SQLite instance; document it.
- Create the workspaces in DataDrawer → Workspaces. Set members with `POST /api/workspaces/:ws/members`. Leave `r5-ws-open` with no members.
- Import the 7 `test-data/` files into `r5-ws-main` and `r5-ws-crawl`. Seed `r5-ws-b` with a few findings.
- Set `idleMinutes=720` and record it as a test.
- If the `db` profile is up: sign in to DB Studio as the built-in `admin` and create `r5_dbv` (viewer) and `r5_dbe` (editor) in Settings. This is setup for the P09 9.16 UX sweep, not a test.

## Oracles
- Build `oracle/` scripts with no app imports. Output JSON for all 7 fixtures. The `175 · 170 · 164` numbers are from run-2 (no report survives): first check whether the app still shows them, then explain whatever gap the oracle finds.

## Regression gate
- Write `regression-gate.md` from `ref/regression.md`. Retest now:
  - B-16, B-17 (B-06 is an import test, so it runs in P04)
  - anything else that is quick from the shell
- Tag the rest as `CARRY → Pnn` in `progress.md`.

## Client lifecycles
- Read `decideRequest` (App.tsx), `checkRemediation` and `checkEngagement`. Write the exception, report, Kanban and campaign state tables to `phase-05-states.md`.

## Pilot (first session of run-3 only, about 30 min: test the prompt before trusting it)
Run one small slice of every mechanism. Fix the prompt files, not your notes, wherever they're wrong. Log each fix in `pilot.md`.
1. **Playwright:** a harness script launches Chromium and Firefox, opens one context per role origin, and `page.evaluate` returns a value. If no browser launches, stop and tell the user. Then **neo** (for P02, P09, P14): `tabs action="list"` answers, and a tab in the run's own group opens `http://localhost:8080/api/health` with 200. If neo doesn't answer, those phases run in Playwright: note it in `progress.md`.
2. **Toolkit:** load `toolkit.js` with `addInitScript` on ADMIN. `__qaControls()` on `#network` returns about 10 controls inside `<main>` (it counts the shell too: 42 in all on 2026-12-23). Click one with `__qaMark`/`__qaEffect` and confirm that it reports the effect.
3. **Matrix:** load `tools/api-matrix.js` on ADMIN and AUD (`page.evaluate(fs.readFileSync(path, "utf8"))`; `addScriptTag` is refused by the app CSP `script-src 'self'`), then run `await __qaMatrix("r5-ws-main")`. Each `fails` row is either a wrong expectation (fix the script, and note the route's `server.mjs` line) or a bug (log it). Then run it once on LEAD2 with `{nonMember:true}` against `r5-ws-b`.
4. **Cases:** run the first `C-*` row of `cases/auth-sessions.md`, `api-guards.md` and `parsers.md`. Can the expected result be checked exactly as written? If not, rewrite the row.
5. **Sweep:** do a full P01 sweep of the smallest area (`ref/controls/network.md`, 10 rows). Time it, then scale the session budget in `progress.md` (468 rows in total).
6. **Scenario:** one row, `J03` baseline + `V1b` (keyboard only), from `cases/scenarios.md`.
7. **Evidence:** one E1 screenshot + one E2 JSON saved in the right folders. `progress.md` resumes cleanly in a new session.

## GO / NO-GO
All five must hold: services up · Playwright launches Chromium and Firefox · origin isolation proven · accounts and workspaces live · oracles valid JSON.
If any fails: fix it or stop.

**Exit:** `phase-00-baseline.md`, `regression-gate.md`, `pilot.md` and `progress.md` all exist. Next: `P00b-harness.md`.

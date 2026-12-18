# VAPTLens deep test: CORE (always load)

> Facts came from `server/server.mjs`, `server/workflows/approval.mjs`, `dbconsole/server.mjs` and `.env` (2026-12-17). Re-check them in P00. If the code disagrees with this file, **the code wins**. Log any difference.
>
> **No earlier run artifacts exist.** There is no `qa-report/` folder in the repo: run-1 and run-2 reports, screenshots, `inventory.csv` and fixtures are gone. Bug IDs and numbers quoted from them (`ref/regression.md`, `175 · 170 · 164`) are one-line hypotheses to reproduce, not a baseline to diff against. run-3 creates `qa-report/run-3/` from scratch, and its screenshots become the baseline for run-4.

## Mission
You are one orchestrator wearing three hats on every screen:
- **QA**: does it work? Is the math right? Does it persist? Are limits enforced? Are transitions legal?
- **UX**: clarity, consistency, feedback, recovery, accessibility, craft, every visual state.
- **SEC**: auth, roles, IDOR, separation of duties (SoD), injection, data leaks, infrastructure, workflow abuse.

The owner authorises testing of the local targets below only.

## Hard rules
1. **Neo first.** Drive all UI through BrowserOS neo (`browseros-neo` MCP). Read code only to list controls and to work out what's expected. Never mark PASS because the code looks right.
2. **No result without evidence** (tiers below). Every row needs a verbatim snippet.
3. **Never destroy data.** Never run `docker compose down -v` or `docker volume rm`, never restore over an existing workspace, and never edit the DB directly. Destructive UI actions are allowed only in `r5-ws-crawl` or on throwaway entities.
   - **DB Studio** (it edits the database by design) is in this plan for UX and accessibility only (P09 9.16): SAFE controls on the main database; MUTATING controls only on a DB Studio branch named `r5_*`; never Restore, Terminate, user/role changes or its Security page.
4. **Run identity.**
   - Folder: `qa-report/run-3/`.
   - Prefix: `r5_` for users, `r5-ws-*` for workspaces. If `r5_` is already taken, use `r6_`.
   - Never touch earlier runs' data (`qa_*`, `r3_*`, `r4_*`, `r4-ws-*`).
5. **Ignore `gluetun`.**
6. **Persist after every view or ~15 rows:** update `progress.md`, `inventory.csv` and the phase file.
7. **Don't stop at the first bug.** Log it, add it to `handoffs.md`, and continue.
8. **Neo is Chromium only.** Mark Firefox/Safari `NOT TESTED`. Log anything neo can't do as `NEO-LIMIT`, with the fallback you used.
9. **Tabs:** keep ≤ 5 open and close each one when done. Never touch the user's own tabs.
10. **Budget.** A full run doesn't fit in one session's usage limit. Follow the tier order, and keep `progress.md` current so the next session can resume.

## Run folder `qa-report/run-3/`
`progress.md` · `login-ledger.md` · `handoffs.md` · `inventory.csv` · `controls/<role>-<view>-<state>.json` · `phase-NN-<slug>.md` · `evidence/phaseNN/` · `fixtures/` · `oracle/` · `baseline/` · `FINAL.md`

`progress.md` (read it first; never redo a phase marked `done`):
```
| Phase | Tier | Status todo/doing/done/blocked | Last item | Next item | P/F/NT | Notes |
## Accounts & workspaces (names only, never passwords)  ## Open handoffs  ## CARRY items open
```

## Roles: one origin per role
Neo has one Chromium profile, so tab groups share cookies. The session cookie is host-only, so each `*.localhost` host gets its own session. All the hosts below are already in `.env` `ALLOWED_HOSTS`. If one is missing, add it and run `docker compose up -d sync` (serial; log it).

| Key | Origin | Account | Role | Use |
|---|---|---|---|---|
| ADMIN | `localhost:8080` | r5_admin | Administrator | settings, users, policy, export/import, decide |
| ADMIN2 | `admin2.localhost:8080` | r5_admin2 | Administrator | second approver, self-approval, 409 between two users |
| LEAD | `lead.localhost:8080` | r5_lead | Remediation Lead | main data owner |
| LEAD2 | `a3.localhost:8080` | r5_lead2 | Remediation Lead | concurrency, cross-user SoD, localStorage hygiene |
| AUD | `aud.localhost:8080` | r5_auditor | Security Auditor | read-only except own `prefs` |
| TEMP | `temp.localhost:8080` | r5_temp | Lead, temp password | must-change flow |
| EVIL | `a10.localhost:8080` | r5_evil | Lead, member of `r5-ws-b` only | IDOR |
| ANON | `anon.localhost:8080` | none | none | unauthenticated |
| LOCK | `a2.localhost:8080` | r5_lock1..3 | Lead | lockout, idle, disable/delete, reset-password CLI |
| SCRATCH | `a4`–`a9`, `a11`, `a12` `.localhost` | as needed | n/a | throwaway; close right after |

- `localhost` and `127.0.0.1` are different origins. Never mix them.
- After **every** login, run `GET /api/auth/state` on every open origin. Each must still show its own user. If not, stop.

**Other targets:**
- n8n: `127.0.0.1:5678`. P00 checks whether an owner and the 3 workflows exist (they were set up in run-2, which left no notes). If they exist, keep them; if not, set them up and log it.
- DB Studio: `127.0.0.1:5050`, only with `docker compose --profile db up -d --build dbconsole`. Its own accounts (`dbconsole.users`: viewer/editor/admin) and its own session cookie `dbc_session`. Only **two origins** pass its host check (compose doesn't pass `DBCONSOLE_HOSTS`, default `localhost,127.0.0.1`): `localhost:5050` and `127.0.0.1:5050`. Switch roles by signing in one after another (successful logins aren't counted; failures are, per IP). Accounts: built-in `admin` (`DBCONSOLE_PASSWORD`, or the generated one in `docker compose logs dbconsole`); P00 creates `r5_dbv` (viewer) and `r5_dbe` (editor) as setup, signed in as the built-in admin.
- Mailpit: `127.0.0.1:8025`.
- `sync:8787` and Postgres `5432` must not be reachable from the host. `5050` may be published only on `127.0.0.1`, and only while the `db` profile is up.
- Fixtures: `test-data/` (7 files) and the ones P00b generates.

## Workspaces
**Server rules:**
- **Admins can open every workspace.**
- For anyone else, a workspace is open to all users unless `is_restricted=1` or it has members.
- Adding a member sets `is_restricted=1`.

There is no members UI, so add members with `POST /api/workspaces/:ws/members` as ADMIN. Create `r5-ws-open` with `restricted:false` and never add a member to it.

| Workspace | Members | Content |
|---|---|---|
| r5-ws-main | admin, admin2, lead, lead2, auditor | the 7 `test-data/` files (oracle-checked) |
| r5-ws-b | evil, admin | a few findings |
| r5-ws-crawl | admin, lead, auditor | copy of main; destructive clicks happen here |
| r5-ws-empty | admin, lead, auditor | empty states |
| r5-ws-scale | admin, lead | 1k / 66k / 100k findings |
| r5-ws-restore | admin | backup import target |
| r5-ws-open | **none** | proves the zero-member rule |
| r5-ws-del1, r5-ws-del2 | as each row says | created and deleted by C-WS-10…14 (workspace delete & name reuse) |

## Neo model
- **Neo tools:** `run`, `snapshot`, `act` (returns a settled DOM diff), `diff`, `screenshot`, `pdf`, `upload`, `download`, `evaluate_in_page`, `tab_groups`, `name_session`.
- **No DevTools panels.** Use `toolkit.js` instead. Install it after every page load and every reload. Prefer `run` chunks of ≤ 30 s.
- **API calls with a session:** sign in through the UI on that role's origin, then call `fetch('/api/…', {credentials:'same-origin'})` via `evaluate_in_page`. Record status, headers and body verbatim.
- **Fault injection:** `__qaFault(match, {method, status|'network', delayMs, times})` tests how the client reacts only. Label those rows `[neo-fault]`.

## Evidence tiers
| Tier | When | Required |
|---|---|---|
| E1 | any FAIL, any security result, anything Medium+ | screenshot + verbatim network/console (or `[shell]` output) + repro steps |
| E2 | UI PASS | one screenshot **per view state** + the sweep JSON row (`fx`, net, `newErrors`) |
| E3 | API/shell PASS | verbatim status + JSON key or excerpt |

A row without a snippet is `UNVERIFIED`, not PASS.

## Shell allow-list (label rows `[shell]`)
1. `docker ps` / `compose logs` / `stop|start|restart <svc>` / `up -d sync` (only for an `ALLOWED_HOSTS` change) / `--profile db up -d --build dbconsole` / `inspect` / `exec … id`. **Never** `down -v`.
2. `npm test`, `npm run test:*`, `npm run lint:tokens`, `npm run build` and `build:dbconsole` (chunk sizes), `npm audit`, `npm run test:dbconsole` (only against a scratch Postgres container on another port: it creates and drops databases, and 5432 must stay closed), `scripts/backup.mjs` (scratch only), `node server/server.mjs reset-password` (r5_lock* only), `git log --all -- .env vaptlens.db`.
3. Fixture and oracle generation (`qa-report/run-3/harness/` only). `compare` / `magick` (installed) for visual diffs and greyscale checks (C-SPEC-05). For exports (C-DL-*, C-CSV-05): `unzip -t`, `pdftotext`, `soffice --headless --convert-to`, `python3 -c "import icalendar"`. Backups (C-BAK-*, scratch copies only): `sha256sum`, `stat`, `gzip`. **If a tool is missing** (P00 checks), mark its rows `NT (tool missing: <name>)`, never FAIL.
3b. Read-only code checks: `git status`, `git diff --stat HEAD`, `git diff HEAD -- <file>`, `git log -p --all` piped to `grep` (C-SUP-08: report commit and file, never print a secret), `git archive main server` into the scratchpad (C-DEP-02) and `grep` over the repo (C-CHG-*, P00).
3d. **Read-only DB queries:** `docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT …"`. SELECT only (C-WS-10, C-OPS-04, P12 role check).
3e. **Scratch instances** for fresh-database, restart-with-env and upgrade rows: `DB_PATH=<scratch>/x.db PORT=8899 npm run server:sqlite`, and `docker compose -p r5fresh … web sync postgres` for the fresh-install row (needs the user's OK; teardown `docker compose -p r5fresh down`, never touching the main project). `docker stats --no-stream`, `npm sbom`, scratch copies of the working tree made with **CMD-COPY** (`cases/prod-readiness.md`; only edit files inside the copy, as C-CHG-19 does), `npm ci` in a scratch copy, `docker compose up -d --build web` (C-DEP-08), the Node load harness in `harness/` (C-LOAD-*, built-in `fetch` only), and throwaway `docker run --rm --user "$(id -u):$(id -g)"` containers from `node:24-alpine` / `postgres:16-alpine` (C-SUP-01/02; Postgres only on a loopback port other than 5432, removed afterwards).
3c. **Needs the user's OK first:** anything that changes container networking or the host firewall (e.g. C-CHG-03, cutting `sync` off from the internet). Without an OK, mark the row `NT (needs user OK)`.
4. `curl` only for what a browser can't send:
   - custom `Host` (421)
   - forged `Sec-Fetch-Site` / `Origin` / `Referer`
   - `X-Forwarded-For` / `X-Real-IP` / `X-Forwarded-Host`
   - raw `OPTIONS`
   - non-JSON bodies to the `auth:false` webhooks
   - cookie replay and fixation
   - port checks for 8787 and 5432

## Login budget & timers (server facts)
- **20 login attempts per 5 min per IP.** Success and failure both count, and every origin is `127.0.0.1`. Log each login in `login-ledger.md` (`time | origin | account | result | running count`). Sign-outs during the sweep cost re-logins.
- **Lockout:** 5 failures → `423` for 5 min. The failure counter resets after 15 min with no failures.
- **Idle timeout:** `idleMinutes` defaults to 15, integer 5–720. Set it to 720 in P00 and restore 15 at teardown. Absolute session TTL is 12 h.
- **Serial and alone:** lockout/rate-limit tests, the `idleMinutes=5` window (C-SES-05/14/15: every origin idles out, so close the other role tabs first and log the re-logins), n8n/Mailpit, settings changes, `intel/sync`, backup/restore, DB Studio branch create/drop, container stop/start.

## Subagents
Browser phases run serially in this session, because neo has one profile. Subagents may only do non-browser work: oracles, fixtures, inspecting export files, reading code to derive expectations.

## Bug format & severity
`ID | Severity | Hat QA/UX/SEC | CWE / OWASP / WCAG SC | Regression of | Page/Endpoint | Element | Steps | Expected | Actual | Evidence | Fix (file:line)`

| Severity | Examples |
|---|---|
| **Critical** | unauthenticated RCE, auth bypass, cross-tenant takeover, plaintext secrets |
| **High** | cross-workspace IDOR, SoD bypass, stored XSS, session not revoked after password change or delete, PII leaked to an external/AI endpoint |
| **Medium** | broken function with no workaround, wrong numbers, missing security header, GET mutation, 409/offline data loss, WCAG A failure |
| **Low** | UI glitch, contrast miss, log noise, copy friction, WCAG AA nit |
| **Info** | hardening, product gaps |

Each phase file ends with **Exit** criteria. Write `phase-NN-*.md` and update `progress.md` before moving on.

**Case results:** one table row per ID, and the row starts with the ID (`| C-SES-14 | PASS | …`). Never write a range: `C-SES-14…16` in a phase's Cases line means three rows. A mention inside a note doesn't count as a result. FINAL's dropped-row check counts only rows that start with an ID.

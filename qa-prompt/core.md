# VAPTLens deep test: CORE (always load)

> Facts came from `server/server.mjs`, `server/workflows/approval.mjs`, `dbconsole/server.mjs` and `.env` (2026-12-17). Re-check them in P00. If the code disagrees with this file, **the code wins**. Log any difference.
>
> **No earlier run artifacts exist.** There is no `qa-report/` folder in the repo: run-1 and run-2 reports, screenshots, `inventory.csv` and fixtures are gone. Bug IDs and numbers quoted from them (`ref/regression.md`, `175 · 170 · 164`) are one-line hypotheses to reproduce, not a baseline to diff against. run-3 creates `qa-report/run-3/` from scratch, and its screenshots become the baseline for run-4.

## Read first (2026-12-31)
These override anything below or in `cases/` and `phases/` that says otherwise.
1. **Never test the live app.** `:8080`, `:5050` and the `vaptlens-agent-*` containers hold real data. Start a throwaway stack as in `pages/README.md` (web on `127.0.0.1:5188`) and read every `…:8080` in this suite as `…:5188`; list those origins in its `ALLOWED_HOSTS`.
2. **SQLite is gone.** `DB_PATH`, `VL_DEV_SQLITE`, `--dev-sqlite` and `npm run server:sqlite` no longer exist. A scratch instance is a throwaway Postgres container with `DATABASE_URL=… PORT=8899 npm run server` (commands in CLAUDE.md). A row that only tests SQLite behaviour is `NT (removed)`.
3. **Per-page tests** (all 11 pages, detailed, scripted) are in `pages/`. Run them before the older phases.
4. **Cap memory** on every browser or test run: `systemd-run --user --scope -q -p MemoryMax=2800M …`, one browser at a time. Without a cap the host has run out of memory.

## Mission
You are one orchestrator wearing three hats on every screen:
- **QA**: does it work? Is the math right? Does it persist? Are limits enforced? Are transitions legal?
- **UX**: clarity, consistency, feedback, recovery, accessibility, craft, every visual state.
- **SEC**: auth, roles, IDOR, separation of duties (SoD), injection, data leaks, infrastructure, workflow abuse.

The owner authorises testing of the local targets below only.

## Hard rules
1. **Playwright first.** Drive all UI with Playwright: Node scripts in `qa-report/run-3/harness/` (the `playwright` package and its browsers are installed there), or the Playwright MCP tools when the session has them loaded. Read code only to list controls and to work out what's expected. Never mark PASS because the code looks right. BrowserOS neo is the main browser for P02, P09 and P14 (Browser model, neo), a backup elsewhere when Playwright breaks, and the tool for acting as the user on a real site with their own logins, which no VAPTLens row needs.
2. **No result without evidence** (tiers below). Every row needs a verbatim snippet.
3. **Never destroy data.** Never run `docker compose down -v` or `docker volume rm`, never restore over an existing workspace (scratch databases in C-CLI-06 and C-REL-13/14 are the only exception), and never edit the DB directly. Destructive UI actions are allowed only in `r5-ws-crawl` or on throwaway entities.
   - **DB Studio** (it edits the database by design) is in this plan for UX and accessibility only (P09 9.16): SAFE controls on the main database; MUTATING controls only on a DB Studio branch named `r5_*`; never Restore, Terminate, user/role changes or its Security page.
4. **Run identity.**
   - Folder: `qa-report/run-3/`.
   - Prefix: `r5_` for users, `r5-ws-*` for workspaces. If `r5_` is already taken, use `r6_`.
   - Never touch earlier runs' data (`qa_*`, `r3_*`, `r4_*`, `r4-ws-*`).
5. **Ignore `gluetun`.**
6. **Persist after every view or ~15 rows:** update `progress.md`, `inventory.csv` and the phase file.
7. **Don't stop at the first bug.** Log it, add it to `handoffs.md`, and continue.
8. **Browsers:** Playwright runs Chromium and Firefox on this host. WebKit (Safari's engine) won't launch: it needs `libicu74`, an Ubuntu library that Arch doesn't ship (checked 2026-12-23). Run cross-browser rows in Chromium and Firefox, and mark Safari `NT (WebKit can't launch)`. Log anything Playwright can't do as `PW-LIMIT`, with the fallback you used.
9. **Clean up:** close every page, context and browser at the end of each script. Never attach Playwright to the user's own browser or profile.
10. **Budget.** A full run doesn't fit in one session's usage limit. Follow the tier order, and keep `progress.md` current so the next session can resume.
11. **Line numbers go stale.** A `file:line` in a row is a hint: find the code by the symbol named next to it. At the start of each session, run `node qa-prompt/tools/check-suite.mjs --fix` and fix any `FIX` line it leaves before trusting the rows it names. Its notes list commit-state claims ("uncommitted", "working tree"): recheck those with `git status` before testing them.

## Run folder `qa-report/run-3/`
`progress.md` · `login-ledger.md` · `handoffs.md` · `inventory.csv` · `controls/<role>-<view>-<state>.json` · `phase-NN-<slug>.md` · `evidence/phaseNN/` · `fixtures/` · `oracle/` · `baseline/` · `FINAL.md`

`progress.md` (read it first; never redo a phase marked `done`):
```
| Phase | Tier | Status todo/doing/done/blocked | Last item | Next item | P/F/NT | Notes |
## Accounts & workspaces (names only, never passwords)  ## Open handoffs  ## CARRY items open
```

## Roles: one origin per role
Use one Playwright browser context per role, and keep each role on its own origin below. Contexts already have separate cookie jars, but the session cookie is host-only, so the separate hosts still prove cookie isolation, and many rows name them. After a role's first UI login, save its `storageState` to `harness/state/<role>.json` and load it in later scripts: every reuse saves a login from the budget below. All the hosts below are already in `.env` `ALLOWED_HOSTS`. If one is missing, add it and run `docker compose up -d sync` (serial; log it).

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
- Vite dev server: `127.0.0.1:5173`, only for the XML fuzz row C-REL-07, on `/gallery.html` (no sign-in, no API). Start it for that row and stop it afterwards.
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

## Browser model (Playwright)
- **Harness:** scripts in `qa-report/run-3/harness/` (`import { chromium, firefox } from "playwright"`). Headless by default; `headless: false` only to watch a flow.
- **One context per role:** `browser.newContext({ baseURL: "http://lead.localhost:8080", storageState: "state/lead.json" })`.
- **Workspace after load:** a saved session opens the Default workspace. Pick the run's workspace, and wait until the switch is saved (its `WORKSPACE` audit entry) before reloading: an earlier reload reopens Default (P00 pilot, 2026-12-23).
- **Toolkit:** `context.addInitScript({ path: "../qa-toolkit.js" })` installs `toolkit.js` on every page load and reload, so nothing needs pasting. Call its functions with `page.evaluate`.
- **API calls with a session:** sign in through the UI on that role's origin (or load its state), then `page.evaluate(() => fetch('/api/…', {credentials:'same-origin'}))`. Record status, headers and body verbatim. `context.request` shares the cookies too, but `/api/` refuses cross-site requests, so prefer the in-page `fetch`.
- **Locators and waits:** `page.getByRole(role, { name })`, `getByLabel`, `getByText`. Wait on the thing you expect (`locator.waitFor()`, `page.waitForResponse(...)`), never a bare timeout.
- **Fault injection:** `page.route(pattern, (r) => r.fulfill({ status: 500 }))`, `r.abort()` for a network error, or a delay before `r.continue()` for a slow network. It tests how the client reacts only. Label those rows `[fault]`. The toolkit's `__qaFault` still works, but `page.route` acts at the network layer, so prefer it.
- **Evidence:** `page.screenshot({ path, fullPage: true })`. For E1, also record a trace (`context.tracing.start({ screenshots: true, snapshots: true })`, saved as `evidence/phaseNN/<id>.trace.zip`, opened with `npx playwright show-trace`). Collect console and network with `page.on('console')` and `page.on('response')`.
- **Downloads and PDF:** `const d = await page.waitForEvent('download')`, then `d.saveAs(...)`. `page.pdf()` works in headless Chromium only.
- **Emulation (C-NEO-01…03):** `page.emulateMedia({ colorScheme, reducedMotion, forcedColors })`; context options `viewport`, `deviceScaleFactor`, `hasTouch`, `isMobile`, `locale`, `timezoneId`, `offline` and `javaScriptEnabled`; CPU throttling through a Chromium CDP session (`context.newCDPSession(page)`, `Emulation.setCPUThrottlingRate`).
- **Cookies:** `context.cookies(["http://<origin>/api/"])`. Record attributes, never values (C-NEO-04).
- **Secrets:** `r5_` passwords live in `harness/state/accounts.json` (mode 600) and sessions in `harness/state/*.json`. Before writing any password, create `qa-report/run-3/.gitignore` listing `secrets/`, `harness/state/`, `harness/node_modules/` and `fixtures/real/` (copies of real scans), and confirm with `git check-ignore` (nothing else ignores `qa-report/`). That keeps them out of git, and FINAL deletes it. Never print a password or cookie value into a report or log.
- **Human help:** for something only the user can supply, such as a code from their authenticator, ask in chat and wait.
- **Playwright MCP:** when its tools are loaded, use them to explore one flow by hand; keep anything repeatable as a harness script.

### BrowserOS neo: main browser for P02, P09 and P14, backup elsewhere
- **Which browser:** neo drives P02 (landing page, links, redirects, the WebGL scene), P09 (UX audit) and P14 (the stories and every journey in `cases/scenarios.md`). There the user can watch the run live, the landing page renders on the real GPU and fonts, and the agent explores like a person. Playwright drives every other phase. Neo sets a viewport, media features and touch through CDP: `page.cdp('Emulation.setDeviceMetricsOverride', …)` (390 px works), `Emulation.setEmulatedMedia` (reduced motion, forced colours, dark) and `Emulation.setTouchEmulationEnabled`, all checked on 2026-12-23. Clear them when the row is done. Inside a neo phase, a row that needs something only Playwright has runs in Playwright: C-BRW-06, a time zone or locale, CPU or network throttling, JS off, Firefox, `page.pdf()`, `page.route` or `page.clock`. Each phase file names those rows.
- **If neo is down:** run P02, P09 and P14 in Playwright, and note it in `progress.md`.
- **Backup in a Playwright phase:** only when Playwright can't launch Chromium or Firefox, or one row fails in Playwright for a reason that isn't the app (a `PW-LIMIT` with no fallback). Never for C-BRW rows: those test what neo can't do. Note the Playwright error in `progress.md` first.
- **Before the first neo row of a session:** check that `progress.md` records the user's confirmation that neo's anonymous usage events are off (recorded 2026-12-24). If it doesn't, ask once and record the answer there; an unattended run without it runs the row in Playwright and marks the neo part `NT (needs user)`.
- **Setup:** make `tabs action="list"` the first call, work only in this run's own tab group, and never touch the user's tabs. Keep at most 5 tabs open and close each one when its row is done. Use one `*.localhost` origin per role as in the roles table: neo has one profile, so the host-only cookie is the only thing that keeps roles apart. Recheck `GET /api/auth/state` on every open origin after each login.
- **Logins:** neo's profile keeps its cookies between sessions, so sign each role in once on its own origin and reuse that session. Log every neo login in `login-ledger.md`: it spends the same 20-per-5-minutes budget.
- **Toolkit:** neo has no init scripts, so paste `toolkit.js` with `evaluate_in_page` after every page load and reload. Faults use the toolkit's `__qaFault`, which reaches the page's `fetch` only; label those rows `[fault]`.
- **Evidence:** save a `screenshot` for every journey step and every finding under `evidence/phaseNN/`, named as in Playwright.
- **The user's real profile:** type `r5_` passwords with `act` and `sensitive: true`, and never save them with `credentials add`. Read `history` only for `*.localhost:8080` and `127.0.0.1:5050`, and read cookies only with `Network.getCookies` and explicit `urls`, recording attributes, never values.
- **What doesn't work in neo:** Firefox, and the time-zone, locale, CPU, network-throttling and JS-off overrides (refused again on 2026-12-23 with `target_scope_unsupported`). In a neo phase those rows run in Playwright; in a backup they are `NT (neo backup)`.
- **Labels:** rows run in a neo phase carry `[neo]`. Backup rows in a Playwright phase carry `[neo-backup]`: FINAL lists them, and the next session reruns them in Playwright.

## Evidence tiers
| Tier | When | Required |
|---|---|---|
| E1 | any FAIL, any security result, anything Medium+ | screenshot + verbatim network/console (or `[shell]` output) + repro steps |
| E2 | UI PASS | one screenshot **per view state** + the sweep JSON row (`fx`, net, `newErrors`) |
| E3 | API/shell PASS | verbatim status + JSON key or excerpt |

A row without a snippet is `UNVERIFIED`, not PASS.

## Shell allow-list (label rows `[shell]`)
1. `docker ps` / `compose logs` / `stop|start|restart <svc>` / `up -d sync` (only for an `ALLOWED_HOSTS` change) / `--profile db up -d --build dbconsole` / `inspect` / `exec … id` / `exec -T n8n n8n list:workflow` (read-only, C-CLI-07). **Never** `down -v`.
2. `npm test`, `npm run test:*`, `npm run lint:tokens`, `npm run build` and `build:dbconsole` (chunk sizes), `npm audit`, `npm run test:dbconsole` (only against a scratch Postgres container on another port: it creates and drops databases, and 5432 must stay closed), `scripts/backup.mjs` (scratch only; before `restore`, unset every Postgres variable as C-CLI-06 shows, or set `DATABASE_URL` to an `r5-pg*` scratch container on 127.0.0.1, never the live Postgres (C-REL-14)), `node server/server.mjs reset-password` (r5_lock* only; any account on a scratch `DB_PATH` instance for C-CLI-05, with every Postgres variable unset as C-CLI-06 shows), each suite run on its own with `node <file>` (C-CLI-01; also repeated and with `TZ=` / `LC_ALL=` set, C-REL-17), the DB Studio self-checks `node dbconsole/ddl.mjs` / `schemadiff.mjs` / `mockgen.mjs` (C-CLI-03), `npm run n8n:setup` (C-CLI-07, serial, at the start of P07), `git log --all -- .env vaptlens.db`, and the coverage run `node --test --experimental-test-coverage --test-coverage-include='server/**' server/check.mjs …` (C-REL-01).
3. Fixture and oracle generation, and the parser fuzz harness (C-REL-06), in `qa-report/run-3/harness/` only. `compare` / `magick` (installed) for visual diffs and greyscale checks (C-SPEC-05). For exports (C-DL-*, C-CSV-05): `unzip -t`, `pdftotext`, `soffice --headless --convert-to`, `python3 -c "import icalendar"`. Backups (C-BAK-*, scratch copies only): `sha256sum`, `stat`, `gzip`. **If a tool is missing** (P00 checks), mark its rows `NT (tool missing: <name>)`, never FAIL.
3b. Read-only code checks: `git status`, `git diff --stat HEAD`, `git diff HEAD -- <file>`, `git log -p --all` piped to `grep` (C-SUP-08: report commit and file, never print a secret), `git archive main server` into the scratchpad (C-DEP-02) and `grep` over the repo (C-CHG-*, P00).
3d. **Read-only DB queries:** `docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT …"`. SELECT only (C-WS-10, C-OPS-04, P12 role check).
3e. **Scratch instances** for fresh-database, restart-with-env and upgrade rows: a throwaway Postgres container, then `DATABASE_URL=… PORT=8899 npm run server`, and `docker compose -p r5fresh … web sync postgres` for the fresh-install row (needs the user's OK; teardown `docker compose -p r5fresh down`, never touching the main project). `docker stats --no-stream`, `npm sbom`, scratch copies of the working tree made with **CMD-COPY** (`cases/prod-readiness.md`; only edit files inside the copy, as C-CHG-19, C-CLI-02 and C-REL-18 do), the bad-config starts of C-CLI-04 and scratch servers started with provider or offline env (C-TRI-19…22), `npm ci` in a scratch copy, `docker compose up -d --build web` (C-DEP-08), the Node harness in `harness/` (C-LOAD-*, and C-REL-05/12…15 against the scratch server; built-in `fetch` only), and throwaway `docker run --rm --user "$(id -u):$(id -g)"` containers from `node:24-alpine` / `postgres:16-alpine` (C-SUP-01/02, C-REL-02 with `--network none`, C-REL-12 with a small `--tmpfs` data dir; `r5-pgbk`/`r5-pgbk2`/`r5-pghang` for C-REL-14/15, including `docker pause` / `unpause` of those containers only; Postgres only on a loopback port other than 5432, removed afterwards). `--user` exists to keep root-owned files out of bind mounts: a Postgres container with no bind mount (C-REL-12, tmpfs only) runs without it, because its entrypoint must own the tmpfs. A scratch server may use such a Postgres (`DATABASE_URL=…@127.0.0.1:<port>/… PORT=8899 node server/server.mjs`, C-REL-12). Read-only listings inside an app image (`docker run --rm --entrypoint sh vaptlens-sync:latest -c 'apk list -I'`, C-REL-09). `npm run dev` only for C-REL-07, stopped afterwards.
3c. **Needs the user's OK first:** anything that changes container networking or the host firewall (e.g. C-CHG-03, cutting `sync` off from the internet); installing a scanner or signer (C-REL-09); a cross-architecture `docker buildx` build (C-REL-10); live runs that spend the user's AI provider quota (C-TRI-19…21). Without an OK, mark the row `NT (needs user OK)`. This covers clicks too: Run triage, Ask, Explain with AI, Prompt-Eval and any other control that calls the AI provider run only behind `page.route` stubs unless the row is a live row with the user's OK (run-3's first P01 sweep spent 8 live Gemini runs by clicking them). Controls that write global data (Load Exploit-DB CSV, intel feed refresh) are treated as MUTATING in a scratch workspace and listed in the phase report.
4. `curl` only for what a browser can't send:
   - custom `Host` (421)
   - forged `Sec-Fetch-Site` / `Origin` / `Referer`
   - `X-Forwarded-For` / `X-Real-IP` / `X-Forwarded-Host`
   - raw `OPTIONS`
   - non-JSON bodies to the `auth:false` webhooks
   - cookie replay and fixation
   - port checks for 8787 and 5432
   - the app's HTML as served, to see what shows with scripts off (C-NEO-01 fallback)
   - one POST to n8n's `vaptlens-retest` webhook with the secret header read from a mode-600 scratch file (`-H @file`, deleted after), never typed on the command line (C-REL-16)

**zsh quoting.** The shell is zsh, and two of its features turn a correct command into a fake failure that looks like an app bug. Rule out quoting before you file one:
- `$VAR:x` reads `:x` as a modifier (`:g`, `:h`, `:t`, `:r`, …), so `"$M:generateContent"` loses text and the API answers 404. Write `"${M}:generateContent"`.
- An unquoted `?`, `*` or `[` is a glob, so `curl http://…/cve/X?refresh=1` stops with `no matches found` before anything is sent. Single-quote URLs and regexes.

## Login budget & timers (server facts)
- **20 login attempts per 5 min per IP.** Success and failure both count, and every origin is `127.0.0.1`. Log each login in `login-ledger.md` (`time | origin | account | result | running count`). Sign-outs during the sweep cost re-logins.
- **Lockout:** 5 failures → `423` for 5 min. The failure counter resets after 15 min with no failures.
- **Idle timeout:** `idleMinutes` defaults to 15, integer 5–720. Set it to 720 in P00 and restore 15 at teardown. Absolute session TTL is 12 h.
- **Serial and alone:** lockout/rate-limit tests, the `idleMinutes=5` window (C-SES-05/14/15: every origin idles out, so close the other role tabs first and log the re-logins), n8n/Mailpit, settings changes, `intel/sync`, backup/restore, DB Studio branch create/drop, container stop/start.

## Subagents
Browser phases run serially in this session: the login limit is per IP and every role shares one server, so parallel browsers would muddle the results. Subagents may only do non-browser work: oracles, fixtures, inspecting export files, reading code to derive expectations.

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

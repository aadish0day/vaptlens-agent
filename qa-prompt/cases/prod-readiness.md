# CASES: production readiness (P12 config/CI/supply chain, P13 ops/load/soak; tier per row)
Sources as of 2026-12-17: `server/server.mjs`, `server/workflows/approval.mjs`, `server/intel.mjs`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `.nvmrc`.

Why this file exists: routes, views and roles are covered elsewhere. These rows cover what decides whether the product survives a real deployment: config, versions, upgrades, restarts, load, time and data growth.

Rules:
- **Scratch instance** (`[shell]`, never the live stack): `DB_PATH=<scratch>/x.db PORT=8899 npm run server:sqlite` (SQLite is dev-only, so it doesn't cover Postgres-only behaviour; say so in the row). Use it whenever a row needs a fresh database, a restart with different env, or a deliberately broken config.
- **Read-only DB checks:** `docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "<SELECT …>"`. SELECT only; never INSERT/UPDATE/DELETE/DDL on the live database (core.md rule 3).
- `BUG?` = a hypothesis from the code: confirm or reject it.

## Commands used by the rows (kept out of the tables so the pipes copy cleanly)
**CMD-ENV** (C-CFG-02):
```
docker compose exec sync sh -c 'for v in VL_TEST VL_QUIET N8N_WEBHOOK_SECRET; do if [ -n "$(printenv $v)" ]; then echo "$v set"; else echo "$v unset"; fi; done'
```
**CMD-SECRETS** (C-SUP-08): prints commit, file and line number only, never the matched text:
```
git log -p --all --format='commit %H' | awk '/^commit /{c=$2} /^\+\+\+ b\//{f=substr($0,7)} /AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|BEGIN [A-Z ]*PRIVATE KEY|xox[bp]-|ghp_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|sk-or-v1-[0-9a-f]{20,}|sk-ant-[A-Za-z0-9_-]{20,}/{print c, f}' | sort -u
```
**CMD-COPY** (C-DEP-01, C-SUP-10): a copy of the working tree including uncommitted and untracked files, without ignored ones:
```
mkdir -p <scratch>/copy && git ls-files -co --exclude-standard -z | tar --null -T - -cf - | tar -xf - -C <scratch>/copy
```

## A. Config & environment (`[shell]`, scratch instance)
| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-CFG-01 | T1 | Start the server with each database config form: `DATABASE_URL`; `POSTGRES_URL`; `POSTGRES_HOST` + `POSTGRES_USER` + `POSTGRES_PASSWORD` + `POSTGRES_DB` + `POSTGRES_PORT`; `PGUSER` + `PGPASSWORD` + `PGDATABASE`; none of them | each valid form connects; none → exit 1 naming `PostgreSQL is required` (C-CHG-20). A wrong password / unreachable host → a clear one-line error and a non-zero exit, never a stack trace or a password in the output |
| C-CFG-02 | T0 (run in P00) | command block **CMD-ENV** below: prints which of `VL_TEST`, `VL_QUIET`, `N8N_WEBHOOK_SECRET` are set in the running `sync` container, never a value | `VL_TEST` and `VL_QUIET` are **unset** in the running stack. With `VL_TEST=1` and no `N8N_WEBHOOK_SECRET`, the signing secret is the public constant `vl-test-webhook-secret` (`approval.mjs:97`), and intel timeouts drop to ~1 s (`intel.mjs:26,541`). **BUG? (High if the server accepts `VL_TEST=1` outside tests without a warning)**: expected a startup refusal or a loud warning in the Docker image |
| C-CFG-03 | T1 | `N8N_WEBHOOK_SECRET` unset (scratch): request an approval, restart the server, open the link | the secret is random per process (`approval.mjs:99`), so every outstanding approve/reject link stops working after a restart, and n8n can't sign webhooks. Expected: a startup warning naming the variable; the UI tells the requester the link is dead (N-17 family). Record the actual messages |
| C-CFG-04 | T1 | `ALLOWED_HOSTS` empty, `"*"`, with spaces, with a port (`localhost:8080`) | documented behaviour; never "allow everything" by accident; a host with a port either works or is refused clearly at startup |
| C-CFG-05 | T1 | AI provider vars: `ANTHROPIC_MODEL` / `OPENAI_MODEL` / `GEMINI_MODEL` = garbage; `OLLAMA_URL` / `OLLAMA_HOST` / `OLLAMA_BASE_URL` = a public URL, `file:///etc/passwd`, empty; `OLLAMA_MODEL` = garbage; `OLLAMA_DISABLED=1`; `OLLAMA_AUTO_PROBE=0` | `GET /api/assistant/status` reports the provider as unavailable or the error cleanly; a non-local Ollama URL is refused (`isLocalOllamaUrl`); no key, URL credential or model secret appears in any response, log line or outbound URL |
| C-CFG-06 | T2 | `NVD_API_KEY` set vs unset | the NVD rate pacing changes (650 ms vs 6100 ms per request, `intel.mjs:26`); the key is sent only as a header to NVD, never logged, never in `intel/status` |
| C-CFG-07 | T1 | every variable in `.env.example` and every `process.env.*` read by `server/`, `scripts/` and compose | one table: name · default · secret? · what happens when it's unset · documented in README? Any secret with a usable default, or any variable read but undocumented, is a finding (Low; Medium for secrets) |
| C-CFG-08 | T1 | `idleMinutes`, SLA windows and policy changed, then `docker compose restart sync` | settings persist (they're in the DB); the in-memory login limiter (`attempts = new Map()`, `server.mjs:689`) **resets on restart**. Record it (Info: restart clears brute-force counters; a second `sync` instance wouldn't share them) |
| C-CFG-09 | T1 | `N8N_WEBHOOK_URL` unset, garbage, `http://169.254.169.254/`, and a URL with credentials (`server.mjs:3362`) | unset → approvals report `dispatchStatus:"failed"` honestly (N-17); garbage → a clean error; the URL (and any credentials in it) never shows in a response, the UI or a log line |
| C-CFG-10 | T2 | `scripts/backup.mjs` with `BACKUP_DIR` unset, pointing at a read-only path, and at a path with spaces (scratch) | a clear error or the documented default (`backup.mjs:125`); never a partial file left behind |
| C-CFG-11 | T1 | `VITE_E2E`: `src/main.tsx:24` exposes `window.__vl` / `__vlTest` in dev or when built with `VITE_E2E=1` | `VITE_E2E` appears nowhere in `Dockerfile`, `docker-compose.yml` or `.env.example`; the served bundle has no `__vlTest` (P00 checks `window.__vl` is undefined) |

## B. Versions, build & supply chain (`[shell]`, read-only)
| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-SUP-01 | T1 | Node versions: `.nvmrc` (22), CI (`node-version-file`), `Dockerfile` (`build`/`dev` node 22, `sync`/`dbconsole` node 24) | the runtime is tested on the version it runs: `docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/w -w /w node:24-alpine npm test` (`NT (tool missing)` if the image can't be pulled). CI never runs Node 24: **finding (Low/Med: untested runtime)** |
| C-SUP-02 | T1 | Postgres versions: compose `postgres:16-alpine`, CI `postgres:16-alpine`, the `dbconsole` image's `postgresql18-client` | a plain dump made by the 18 client loads into the 16 server (scratch database on a scratch Postgres 16 container only). Record any syntax the 16 server refuses |
| C-SUP-03 | T1 | image tags: `n8nio/n8n:latest`, `axllent/mailpit:latest`, `node:*-alpine`, `nginx:1.27-alpine`; CI actions pinned by tag (`@v7`) | unpinned `latest` tags and tag-pinned actions mean an upstream change lands without review. **Finding (Low/Med, supply chain)**: pin images by digest and actions by commit SHA |
| C-SUP-04 | T1 | `npm audit` (all, and `--omit=dev`); CI runs `--audit-level=high` | record every advisory. Moderate ones (N-11) never fail CI: decide the policy and log it |
| C-SUP-05 | T1 | `Dockerfile` `dbconsole` stage installs `pg@8.23.1` with `npm install --no-save` outside the lockfile | not covered by `package-lock.json` integrity hashes. **Finding (Low)**: install from the lockfile |
| C-SUP-06 | T2 | `npm sbom --sbom-format cyclonedx > <scratch>/vaptlens.cdx.json`, then **import it into VAPTLens** (`r5-ws-crawl`) | the product reads its own SBOM (dogfooding the CycloneDX parser); record the dependency vulnerabilities it shows vs `npm audit` |
| C-SUP-07 | T2 | licences: `node -e` over `node_modules/*/package.json` `license` fields (no new dependency) | list any GPL/AGPL/unknown licence shipped in the browser bundle or the images (Info) |
| C-SUP-08 | T0 (run in P00) | command block **CMD-SECRETS** below, plus `git log --all -- .env vaptlens.db` | no real secret in any commit (placeholders in `.env.example` are fine; known placeholders: AWS's documented example key `AKIAIO…` and the literal `BEGIN PRIVATE KEY` in `cases/triage-ai-intel.md`, commit `93d124b`, redaction fixtures). A hit: report the commit and file only; never print the secret |
| C-SUP-09 | T1 | CI coverage (`.github/workflows/ci.yml`) | list what CI doesn't do: build the `dbconsole` image or page (`build:dbconsole`), run `test:dbconsole`, run `lint:tokens` separately (it's inside `build`), any browser test, image scanning. Each is a gap row in `phase-12` (Info/Low) |
| C-SUP-10 | T1 | reproducible build: in two fresh scratch copies of the working tree (CMD-COPY), `npm ci && npm run build` | both builds produce the same chunk file names and hashes. A difference means the build isn't reproducible (Low). Record the chunk sizes |

## C. Deploy, upgrade & recovery
| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-DEP-01 | T1 | **Fresh install from the README** on a scratch copy of the working tree (**CMD-COPY**: a `git clone` would build the last commit, not this branch). In the copy, rename the images so the main stack's `vaptlens:latest` / `vaptlens-sync:latest` are never overwritten: `sed -i 's/image: vaptlens/image: r5fresh-vaptlens/' docker-compose.yml`. New `.env` from `.env.example` with a different `WEB_PORT`. Then `docker compose -p r5fresh up -d --build web sync postgres` (Mailpit's and n8n's host ports are fixed in compose and would clash with the main stack: Info). Needs the user's OK; teardown `docker compose -p r5fresh down` from the copy | the README steps alone produce a working stack: setup screen → first admin → import a file. Every missing step or wrong command in the README is a finding. Afterwards `docker images` shows the main stack's image IDs unchanged |
| C-DEP-02 | T1 | **Upgrade:** `git archive main server \| tar -x -C <scratch>/old`, then `ln -s "$PWD/node_modules" <scratch>/old/node_modules`. First check: the old server starts on a scratch SQLite file (`DB_PATH=<scratch>/x.db PORT=8899 node <scratch>/old/server/server.mjs`: `main` uses SQLite whenever no Postgres config is set; the branch needs `DB_PATH` or `--dev-sqlite`); if it can't, record why and stop. Create users/workspace/data, stop it, start the **branch** server on the same file | `migrate()` (`server.mjs:432-451`) upgrades in place; `schema_version` in `vl_meta` moves forward; all data intact; a second start is a no-op. Postgres-only migrations aren't covered by this SQLite run: say so |
| C-DEP-03 | T1 | **Downgrade:** start the `main` server on the file the branch server migrated | refuses to start or works; it must never silently corrupt data. Record which |
| C-DEP-04 | T1 | **Disaster recovery drill** (scratch only): `scripts/backup.mjs` backup of a scratch DB → restore into an empty scratch instance → sign in, open the workspace, `GET /api/audit/:ws/verify` | the app works on the restored data; row counts = before in **every** user-data `vl_*` table (the list is in `cases/release-roles.md` Break-it rows; caches exempt), not only findings; audit verify ok; time the restore |
| C-DEP-05 | T2 | `/api/health` with `postgres` stopped (`docker compose stop postgres`, serial) | 503 `{ok:false, error:"database unavailable"}` (`server.mjs:3739`); the `sync` healthcheck goes unhealthy; recovers by itself after `start` |
| C-DEP-06 | T2 | `docker compose restart sync` **during** an async triage run (`async:true`), an assistant answer, and a store PUT | SIGTERM → `shutdown()` closes the server (`server.mjs:3873`). Record whether the triage run is left `running` forever (**BUG?**: expected `failed` or resumed), whether the PUT landed once, and whether the client recovered (C-SYNC-03) |
| C-DEP-07 | T2 | `docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}}' <each service>` at the start and the end of the run | RestartCount unchanged except for restarts you did on purpose; any unplanned restart = a crash: find it in `compose logs` |
| C-DEP-08 | T2 | the browser after a new deploy: keep a tab open on the old build, rebuild `web`, then use the tab | a lazy chunk from the old build is gone (404 on `/assets/<old>.js`). Expected: a clear "new version, reload" message, never a white screen or a silent broken button |

## D. Operations, time & data growth
| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-OPS-01 | T2 | `docker compose logs sync` over the whole run | structured lines; no passwords, cookies, tokens, API keys, raw scan content or full emails (P12 log rows); errors carry a request id or route |
| C-OPS-02 | T2 | log volume: no `logging:` options in compose | log files grow without a limit. **Finding (Low)**: set `max-size`/`max-file` |
| C-OPS-03 | T2 | no `mem_limit`/`cpus` in compose; run the 100k import (P13) while watching `docker stats --no-stream` | record peak memory per service. A service that can take the whole host is a finding (Low) |
| C-OPS-04 | T2 | read-only: `SELECT relname, pg_size_pretty(pg_total_relation_size(relid)) FROM pg_catalog.pg_statio_user_tables ORDER BY pg_total_relation_size(relid) DESC` before and after P13 | `vl_audit`, `vl_cve_cache`, `vl_workflow_executions`, `vl_triage_results` grow with no pruning or retention setting. **Finding (Info)**: document the retention policy |
| C-OPS-05 | T2 | server time vs browser time: set the browser to `Pacific/Kiritimati` (UTC+14) and `Pacific/Pago_Pago` (UTC−11) | SLA days, "today", audit times and `.ics` dates agree with the server and the oracle (C-ENG-09); no finding flips breached/not breached between two users only because of their time zones, or the difference is explained in the UI |
| C-OPS-06 | T2 | the decide-link expiry and session TTL when the host clock is behind/ahead (NT unless the user OKs changing container time) | record `NT (needs user OK)` with the code reading as evidence |

## E. Load, latency & soak (`[shell]` harness script with Node's built-in `fetch`, no new dependency; sign in once per user and reuse the cookie: the login limiter allows 20 per 5 min per IP)
| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-LOAD-01 | T1 | API latency on `r5-ws-scale` (100k findings): 20 calls each to `GET /api/stores/:ws`, `GET /api/findings?limit=500`, `GET /api/audit/:ws?limit=5000`, `GET /api/audit/:ws/verify`, `GET /api/scans` | record p50/p95. Flag p95 > 1 s on reads, and any response that grows without a limit (`stores` returns everything: record its size in MB) |
| C-LOAD-02 | T1 | 20 concurrent sessions (ADMIN, LEAD, LEAD2, AUD × 5 each, reused cookies) doing a read/write mix on `r5-ws-crawl` for 5 min. Then step up (40, 80 sessions, 5 min each) until p95 doubles or a 5xx appears | 0 × 5xx at 20; 409s only where two writers really collided; no Postgres pool exhaustion or deadlock in the logs; `verify` ok afterwards. Record the **highest level sustained** without 5xx: VAPTLens defines no peak, so the owner sets the 2× target from it (`cases/release-roles.md`, SRE) |
| C-LOAD-03 | T1 | the same concurrent `PUT /api/stores/:ws/remediation` from 2 users, 50 rounds | exactly one winner per round (409 for the other); final state = the last accepted write; audit seq contiguous |
| C-LOAD-04 | T2 | soak: one tab on the app for 2 h, switching views every 30 s with the toolkit; `__qaPerf()` heap at 0, 60, 120 min; `docker stats` RSS of `sync` | heap and RSS level off; no growing listener, canvas or timer count |
| C-LOAD-05 | T2 | Core Web Vitals budgets on `/app/` and `/` (`__qaPerf()`) | LCP ≤ 2.5 s, CLS ≤ 0.1, `inpMax` (slowest interaction, an upper bound for INP) ≤ 200 ms, no long task > 200 ms on view switch (N-24: 675 ms), boot JS recorded in KB. Each miss is a finding (Low/Med) |

## F. Product security gaps (record as findings; most are Info unless they break a promise)
| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-PROD-01 | T1 | look for multi-factor sign-in in VAPTLens accounts | none exists (DB Studio has TOTP; `RoleSwitcher`'s "Simulated 2FA" is a gallery-only demo). **Product gap**: a tool holding client vulnerability data has no MFA for admins. Also C-SPEC-14 |
| C-PROD-02 | T1 | a user's own active sessions: can they see and end them ("sign out everywhere")? | record. Missing = product gap (Info); password change already ends other sessions (C-SES-07) |
| C-PROD-03 | T1 | fresh deploy: between `docker compose up` and the first admin, who can reach the setup screen? | anyone who can reach port 8080 can create the first admin (C-SET-*). With `BIND_ADDR=0.0.0.0` that's the whole network. Expected: documented, or a one-time setup token. **Finding (Medium if the README says to bind publicly before setup)** |
| C-PROD-04 | T1 | password policy: no breached-password check, no history beyond the current hash (C-SES-12) | record (Info) |
| C-PROD-05 | T1 | user deletion: what stays (audit rows keep the username; approvals/tickets keep `requested_by`)? | record what personal data is kept after delete, and whether that's documented (privacy, Info) |

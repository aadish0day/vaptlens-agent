# Release roles: who signs off what (FINAL; new rows run in P00, P02, P04, P12, P13)

This is a generic production-readiness checklist (written for a video codec), translated to VAPTLens. Keep the 10 roles: each one is a hat in FINAL's **Release sign-off by role**. Most checks are already rows in other case files, so this file maps them. A role's verdict comes from those rows' results. New `C-REL-*` rows cover only what nothing else tested (checked 2026-12-19). Codec-only items are listed once as N/A, with the reason.

**Thresholds:** don't borrow the codec numbers (90 % coverage, 72 h fuzz, within 5 % of target, 2× peak for 1 h). Use the budgets this plan already sets (C-LOAD-05: LCP ≤ 2.5 s, CLS ≤ 0.1, `inpMax` ≤ 200 ms). Where there's no budget, record the measured value as a **baseline** and write `NO THRESHOLD (owner sets it)`. A sign-off line can't pass against a bar nobody set.

**Rules:** scratch instances only for drills (`core.md` 3e). Never the live stack's data. DB Studio stays UX-only (P09 9.16), so the Security role doesn't cover it.

## Role map

### 1. Product manager
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| feature-complete sign-off | every feature claim in `PRODUCT.md` / README works or is logged as a doc mismatch | C-SPEC-01…14, C-CHG-24, C-REL-20 |
| release timeline + rollback plan documented | upgrade and rollback steps in the docs; a backup that restores everything | C-REL-04, C-REL-13 |
| stakeholder communication plan | owner's process, not testable here | N/A (process) |
| codec patent licences | third-party data and font terms | C-REL-08, C-SUP-07 |

### 2. Software engineers
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| conformance test vectors | independent oracle vs engine numbers; real scanner formats | P00b oracle, C-ENG-*, C-PAR-* |
| corrupt / truncated / zero-length input | malformed, truncated and empty scan files | C-PAR-*, C-REL-06/07 |
| memory safety | no leaks over a long session (JS has no buffer overflows) | C-LOAD-04 |
| thread safety on parallel paths | concurrent writers, double-decide, races | C-LOAD-03, C-APR-19, C-SYNC-*, C-TRI-11 |
| API versioning, backward compatibility | backup/import format versions; old ↔ new server on one database; stale tab after deploy | C-IMP-02, C-DEP-02/03, C-DEP-08 |

### 3. QA / test engineers
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| unit test coverage ≥ 90 % | measured coverage baseline of the server tests; flaky/TZ runs; do the tests catch planted bugs | C-REL-01, C-REL-17, C-REL-18 |
| integration tests: containers/muxing | import formats in, export formats out (CSV, JSON, PDF, DOCX, ICS, HTML) | C-PAR-*, C-DL-*, C-CSV-* |
| regression suite vs reference streams | earlier bug IDs, locked in P16 | `ref/regression.md`, P16 |
| fuzzing 72 h | time-boxed parser fuzz | C-REL-06/07 |
| performance benchmarks | API latency, Web Vitals | C-LOAD-01, C-LOAD-05 |
| platform matrix (x86, ARM, GPU) | browsers (Chromium and Firefox via Playwright; WebKit can't launch here), widths, CPU architecture of the images | `core.md` rule 8, P10, C-REL-10 |
| (not in the codec list) accessibility | WCAG 2.2 AA | P11 |

### 4. DevOps / infrastructure
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| CI green on all platforms | what CI runs and skips; tests that pass or fail by chance | C-SUP-09, C-REL-17 |
| reproducible builds | two fresh copies build identically | C-SUP-10 |
| images scanned, signed, tagged with the release version | image tags; scan and signature | C-REL-03, C-REL-09 |
| blue/green or canary documented | single-host compose: an upgrade/rollback procedure instead | C-REL-04, C-DEP-02/03 |
| monitoring dashboards | what an operator can see | C-REL-11, C-REL-16 |
| structured logs, correlation IDs | JSON log lines; request id | C-OPS-01 |

### 5. Security engineer
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| static analysis clean | SAST tool, if any; known sinks by grep | C-REL-09, P12 "Real XSS sinks" |
| dependency audit | `npm audit`, unpinned images, out-of-lockfile installs | C-SUP-03/04/05 |
| fuzz results triaged | every fuzz crash or hang triaged | C-REL-06/07 |
| input validation on external input | API guards, parsers, uploads | C-API-*, C-PAR-*, C-EV-* |
| sandboxing, minimal privileges | non-root containers, caps, DB role rights | P12 containers, superuser check |
| DRM / content protection | evidence and export access control | C-EV-*, C-DL-*, api-matrix |

### 6. Performance engineer
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| bitrate accuracy, PSNR/SSIM/VMAF vs baseline | numeric accuracy: risk, SLA, SSVC, CVSS vs the oracle | C-ENG-*, `oracle/` |
| latency budget | Web Vitals and API p95 | C-LOAD-01, C-LOAD-05 |
| hardware acceleration paths | WebGL landing scene and its fallback | P02, P11 |
| ABR ladder | none | N/A (no streaming) |

### 7. SRE / reliability
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| SLOs defined | none exist; propose them from measurements | C-REL-11 |
| alerting rules (pager, not dashboards) | n8n workflow failures only: `error-alerts.json` emails `security-ops@vaptlens.local`; nothing alerts on the app or Postgres | C-REL-11, C-REL-16 |
| graceful degradation (GPU gone → fallback) | Postgres, n8n, Mailpit, `web` or AI down; intel offline; disk full | C-DEP-05, P13 container chaos, C-APR-27, C-TRI-12, C-AST-09, C-INT-02/04, C-REL-12, C-REL-15 |
| circuit breakers on dependencies | timeouts and bounded retries to n8n, AI and intel feeds | C-CFG-03/05, C-TRI-12, C-INT-*, C-REL-15 |
| capacity: load test at 2× peak | highest load sustained (peak is undefined for VAPTLens) | C-LOAD-02 |
| runbooks for the top 5 failures | docs plus one drill | C-REL-04, C-REL-05, C-DEP-04, C-REL-13 |

### 8. Technical writer
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| API docs, every endpoint | an API reference for operators/integrators | C-REL-04 |
| configuration guide | env table vs docs; variables compose never passes | C-CFG-07, C-CHG-23, C-REL-19 |
| troubleshooting guide | runbooks | C-REL-04 |
| changelog | release notes | C-REL-04 |
| migration guide | upgrade guide | C-REL-04, C-DEP-02 |

### 9. Legal / compliance
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| patent licensing (MPEG-LA etc.) | data-source terms and attribution | C-REL-08 |
| open-source licence audit (GPL) | npm licences in the bundle and images; font licences | C-SUP-07, C-REL-08 |
| no PII in logs, no content leakage | logs, AI prompts, exports, data kept after user delete | C-OPS-01, C-RED-*, C-PROD-05, C-REL-19 (`AIRGAPPED` ignored under Docker) |
| export control | none: uses standard crypto (scrypt, HMAC, SHA-256) only | N/A (owner's call; record in FINAL) |

### 10. Release manager
| Codec check | VAPTLens equivalent | Covered by |
|---|---|---|
| version tagged, release branch cut | one version across `package.json`, git tag, image tags and the app | C-REL-03 |
| rollback tested, actually run once | downgrade and DR drill on scratch; a backup taken under load | C-DEP-03, C-DEP-04, C-REL-13, C-REL-14 |
| feature flags for gradual rollout | none (single-tenant, self-hosted) | N/A (record as Info) |
| sign-off matrix | FINAL "Release sign-off by role" | FINAL |
| post-release monitoring window | which signals to watch for 72 h after deploy | C-REL-11 (FINAL recommends) |

**Codec-only, N/A:** PSNR/SSIM/VMAF, CBR/VBR/CRF control, NVENC/VAAPI/VideoToolbox, ABR ladders, DRM, MPEG-LA / Via patent pools, ITU/ISO test vectors. VAPTLens has no video path. Their VAPTLens equivalents are in the tables above.

## New rows
| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-REL-01 | T1 | `[shell]` coverage baseline, from the repo root: `node --test --experimental-test-coverage --test-coverage-include='server/**' server/check.mjs` (verified on Node 26 on 2026-12-19; `check.mjs` imports `server.mjs` in-process, so the server's lines are counted). Then the same with `--test-concurrency=1` and the `tests/*.mjs` files from `npm test` added; if one fails under `--test`, run it alone and record | per-file line/branch/function % (on 2026-12-19, `check.mjs` alone gave `server.mjs` 60 % lines, `intel.mjs` 86 %, `workflows/approval.mjs` **24 %**). List the uncovered lines in security paths: login/lockout, `requireSession`, `crossSiteBlocked`, `checkRemediation`, `checkEngagement`, approval decide/webhook. Each security path with no test = Low. Overall % = baseline, `NO THRESHOLD (owner sets it)` |
| C-REL-02 | T2 | **BUG?** tests reach the network: the coverage run logged `EPSS query failed … timeout`, so `server/check.mjs` appears to call `api.first.org`. Rerun `node server/check.mjs` inside a throwaway container with no network: `docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD":/w -w /w node:24-alpine node server/check.mjs` | without a network, DNS fails at once, so passing and runtime prove nothing. The evidence is the output: `grep -ciE 'query failed|fetch failed|ENOTFOUND|EAI_AGAIN|timeout'` over it must be 0. Any hit = the tests reach the network (CONFIRMED): CI depends on third-party uptime, Low; the fix is `VL_OFFLINE=1` in the test or a stubbed `fetch`. The `no such table: vl_evidence` line is the deliberate "database error is a 500" test, not a finding |
| C-REL-03 | T2 | `[shell]` versions: `package.json` `version`, `git tag`, `image:` lines in `docker-compose.yml`, and any version the app shows: grep `src/` for where a version is rendered (Settings/About, footer) and read what the `/api/health` route returns in `server.mjs` | one version everywhere. On 2026-12-19: `1.0.0`; one tag `v1.0.0-foundation`; app images are `vaptlens:latest`, `vaptlens-sync:latest` and `vaptlens-dbconsole:latest` with no version tag, so a rollback can't name the previous image. **Finding (Low)**. No version visible to users or support = Info |
| C-REL-04 | T2 | `[shell]` operator docs: README, `PRODUCT.md`, `docs/`. Look for: runbooks for (1) Postgres down, (2) disk full, (3) lost admin password (`node server/server.mjs reset-password <user>`, `server.mjs:3887`; on 2026-12-19 only its header comment and `CLAUDE.md` mention it), (4) n8n down / approval emails stuck, (5) restore from backup; a changelog; an API reference; an upgrade + rollback guide (back up first, image tag to return to, what a downgrade does to data) | each missing doc is a finding: runbooks and upgrade/rollback **Low**; changelog and API reference **Info**. Each documented step must match the code (run it on scratch where C-REL-05, C-DEP-04 or C-DEP-02 already do) |
| C-REL-05 | T2 | `[shell]` admin recovery drill on scratch: `DB_PATH=<scratch>/x.db PORT=8899 npm run server:sqlite`, create an admin, stop the server, run `DB_PATH=<scratch>/x.db node server/server.mjs reset-password <user>`, start again, sign in with the printed password through the Node harness (`fetch` to `POST /api/auth/login` on 8899: the scratch server has no UI) | prints a temporary password (record it only in the scratch notes, never in the report); sign-in forces a password change (`must_change`); the reset also unlocks and re-enables the account and ends its sessions (`cliResetPassword`); a `USER_UPDATE` audit entry "reset from the server console" in the system workspace. On Docker the runbook needs `docker compose exec sync node server/server.mjs reset-password <user>`: check C-REL-04's docs give that form |
| C-REL-06 | T1 | `[shell]` parser fuzz, JSON/CSV/text formats in Node: write `qa-report/run-3/harness/fuzz-node.mjs` and run it **from the repo root** (`tsconfig.json` resolves from the current folder, and bare `esbuild` only resolves inside the repo tree). It bundles `src/lib/parsers.ts` with esbuild the way `scripts/selftest.mjs` bundles `engine.ts` (`tsconfig: "tsconfig.json"` resolves `@/`). Corpus: the 6 non-XML `test-data/` files. Seeded PRNG mutations: byte flips, truncation at a random offset, empty and whitespace-only files, a random slice duplicated, very deep JSON nesting, a 1 MB line, NUL bytes, lone surrogates, BOM, CRLF ↔ LF, swapped columns, huge numbers, `NaN`/`Infinity`, `__proto__` keys. Call `parseScanTextRaw(name, text)` in try/catch. Time box: **2 h** (record the real time and iterations) | a crash = any throw that isn't a readable `Error` (TypeError, RangeError, stack overflow); a hang = one call over 2 s; bad output = a finding with no title, a NaN score, an unknown severity or a polluted prototype. Record seed + iteration for each one so it can be reproduced. Zero crashes and hangs, or each one triaged as a bug |
| C-REL-07 | T2 | parser fuzz, XML (`.nessus`, Burp, other XML): Node has no `DOMParser`, so use the browser. Start the Vite dev server (`npm run dev`, 127.0.0.1:5173, for this row only, stopped after). In the browser, open `http://127.0.0.1:5173/gallery.html` (no sign-in, no API) and run `const P = await import('/src/lib/parsers.ts')`. Same mutator (paste it), corpus `await (await fetch('/test-data/synthetic-nessus.nessus')).text()` plus P00b's XML fixtures, for a **30 min** time box in batches of 200 | same crash/hang/bad-output rules as C-REL-06. A call that freezes the tab is a hang: note the seed + iteration first, then reload. `<!ENTITY` / external DTD inputs are refused with the documented message (C-PAR-01/02) |
| C-REL-08 | T2 | feed and asset terms: the app calls NVD (`services.nvd.nist.gov`), FIRST EPSS (`api.first.org`), CISA KEV, OSV and Exploit-DB (`server/intel.mjs`), and bundles KEV/Exploit-DB data. Read each source's **current** terms of use (NVD's developer pages, FIRST's EPSS page, Exploit-DB's licence, CISA, OSV) and record any required notice or attribution. Then grep the app and docs for it (`grep -rniE 'not endorsed|EPSS|attribution' src server README.md PRODUCT.md`). Fonts: `src/landing/fonts/OFL.txt` is present | each required notice that the app or docs don't show = **Low (compliance)**. On 2026-12-19, a grep for "not endorsed" found nothing; confirm whether NVD still requires its notice before logging it. Record the licence of the bundled Exploit-DB data and whether redistributing it in the image is allowed |
| C-REL-09 | T3 | security tooling: is a SAST tool (CodeQL, Semgrep), an image scanner (Trivy, Grype, Docker Scout) or a signer (cosign) installed or in CI? On 2026-12-19 none is installed and CI has none. Don't install one without the user's OK. Without a tool: `docker run --rm --entrypoint sh vaptlens-sync:latest -c 'apk list -I'` (read-only) lists the OS packages of each app image | record what exists. No SAST, no image scan and no signing = Info each, under C-SUP-09. The OS package list goes in the report so a scan can be done later. With the user's OK and a tool: run it and triage every Critical/High |
| C-REL-10 | T3 | ARM64: `docker buildx ls` shows whether `linux/arm64` is available (it needs QEMU/binfmt). If it is, and the user agrees: `docker buildx build --platform linux/arm64 --target sync -t r5-arm-test --output type=cacheonly .` (builds, keeps no image) | builds or fails, recorded. Otherwise `NT (no arm64 builder)`. The docs should say which architectures are supported: missing = Info |
| C-REL-11 | T2 | what an operator can see and be told: `/api/health` (liveness + database), compose healthchecks (`docker inspect --format '{{json .State.Health}}'` per service), JSON log lines on stdout (C-OPS-01), metrics endpoint (none expected), alerting: n8n's `error-alerts.json` on workflow failures only (C-REL-16) | record each. **Product gaps (Info):** no metrics, no alerting on the app or Postgres, no SLOs. Propose SLOs from this run's numbers as a baseline (availability from health checks; p95 from C-LOAD-01; error rate from C-LOAD-02) and the signals to watch for 72 h after a release: health status, 5xx rate in logs, `RestartCount` (C-DEP-07), DB size growth (C-OPS-04) |
| C-REL-12 | T2 | disk full, scratch only: a throwaway Postgres on a small tmpfs mounted at the **parent** of its data dir, `docker run --rm -d --name r5-pgfull -p 127.0.0.1:55433:5432 --tmpfs /var/lib/postgresql:size=128m -e POSTGRES_PASSWORD=<scratch> postgres:16-alpine` (no `--user`: no bind mount, and its entrypoint must own the tmpfs); a scratch server on it (`DATABASE_URL=postgres://postgres:<scratch>@127.0.0.1:55433/postgres PORT=8899 node server/server.mjs`); set up an admin and a workspace. Fill the disk with a ballast file, `docker exec r5-pgfull dd if=/dev/zero of=/var/lib/postgresql/ballast bs=1M count=<free MB − 2>`, then save through the API from the Node harness (store PUT, evidence upload; the scratch server has no UI, so the UI's reaction to a failed save is P13's `[fault]` 500/503 cells). Free it with `docker exec r5-pgfull rm /var/lib/postgresql/ballast` | the save fails with a clear 5xx/503 and a readable error body; `/api/health` goes 503 if Postgres is down; nothing half-written (store versions, `GET /api/audit/:ws/verify` passes once space is back). Record whether Postgres PANICked and restarted (likely on a failed WAL write) and whether the app reconnected by itself, without restarting `sync`. Remove the container afterwards (`docker stop r5-pgfull`) |

## Break-it rows (added 2026-12-22)
Each row tests a weak spot the code shows, not a codec item. Facts were checked on 2026-12-22 against `fd116d2` plus the working tree.
- `scripts/backup.mjs:144-153` snapshots 8 tables with `Promise.all` and no transaction. Restore deletes those plus `vl_sessions`.
- The schema has 21 `vl_*` tables. Nine hold user data that no backup carries: `vl_scans`, `vl_redacted_findings`, `vl_triage_runs`, `vl_triage_results`, `vl_agent_runs`, `vl_approvals`, `vl_tickets`, `vl_retests`, `vl_workflow_executions`. The workspace export (`server.mjs:2253`) carries only stores and evidence.
- `vl_cve_cache`, `vl_intel_feeds` and `vl_exploitdb` are caches the app can fetch again. Their absence is not a finding.
- The pool sets `statement_timeout`, which Postgres enforces itself, and `connectionTimeoutMillis` (`server.mjs:124-126`). It has no client-side `query_timeout`.
- Every n8n workflow names `error-alerts.json` (`vlErrorAlerts001`) as its error workflow. That workflow emails `security-ops@vaptlens.local` through the same Mailpit SMTP.
- n8n runs error workflows only for production executions. Runs started from the editor don't fire them.

| ID | Tier | Steps | Expected |
|---|---|---|---|
| C-REL-13 | T1 | `[shell]` DR completeness, scratch only. Prefix **every** command in this row with `env -u DATABASE_URL -u POSTGRES_URL -u POSTGRES_HOST -u PGHOST -u PGUSER -u PGPASSWORD -u PGDATABASE`: `server.mjs:85` picks Postgres whenever `DATABASE_URL`, `POSTGRES_URL` or `POSTGRES_HOST` is set, even with `--dev-sqlite`, and a stray one would point `restore` at a real database. Start `DB_PATH=<scratch>/a.db PORT=8899 npm run server:sqlite`. From the Node harness, fill every user-data table the API can reach without n8n: a workspace, a scan (`POST /api/scans`), a triage run (`VL_OFFLINE=1`, local provider), an approval request, a retest and a ticket. Record any table you couldn't fill. Count rows in all 21 `vl_*` tables with `node:sqlite` (`new DatabaseSync(path, {readOnly: true})`). Run `backup`, then `restore` into an empty `<scratch>/b.db` and count again. Then restore the same file over `a.db` (scratch, so rule 3 allows it) after adding one more approval | every user-data table round-trips. **Predicted BUG (High):** after the DR restore the nine tables are empty, so approval history, triage results, retests and tickets are lost. Over the live DB they keep rows newer than the backup, mixed with older stores (a second finding, Med: `restore` mixes two points in time). Pass only if the counts match table by table. A run where "the app opens" is not a pass. Caches and `vl_sessions` (restore deletes sessions on purpose) are exempt |
| C-REL-14 | T2 | `[shell]` backup under write load. Postgres only: `node:sqlite` is synchronous, so SQLite gives a false pass. Start a throwaway `r5-pgbk` on 127.0.0.1:55434 (the C-REL-12 recipe without `--tmpfs`) and a scratch server on it. For 2 min, a Node harness loop has ADMIN create workspace `r5-bk-N`, add LEAD, and LEAD save a store in it. Meanwhile run `env -u POSTGRES_URL -u POSTGRES_HOST -u PGHOST -u PGUSER -u PGPASSWORD -u PGDATABASE DATABASE_URL=postgres://postgres:<scratch>@127.0.0.1:55434/postgres node scripts/backup.mjs backup --out <scratch>` 20 times. In each file, check that every `workspace` in stores, evidence and members exists in workspaces, and every member `user_id` exists in users | 0 orphans in 20 files. Any orphan: restore that file into a fresh `r5-pgbk2` on 55435 with the same command, `DATABASE_URL=…@127.0.0.1:55435/postgres` and `restore <file>`. If the FK makes the whole transaction fail, that is a **BUG (Med)**: a backup taken during use verifies but can't be restored (fix: one `REPEATABLE READ` transaction). 0 orphans doesn't prove it's safe; record the window ("no orphan in 20 tries") |
| C-REL-15 | T2 | `[shell]` hung database (dead is C-DEP-05). Scratch only: `r5-pghang` on 127.0.0.1:55436 (C-REL-12 recipe) and a scratch server on 8899. (i) Warm the pool with 10 requests and run `docker pause r5-pghang` **within 5 s**: idle connections close after 30 s (`idleTimeoutMillis`), and fresh ones fail fast at `connectionTimeoutMillis` 5 s, which would hide the hang. Then run then `curl -sS -m 90 -o /dev/null -w '%{http_code} %{time_total}\n' http://127.0.0.1:8899/api/health` and 20 parallel signed-in `GET /api/workspaces` from the harness. Run `docker unpause` after 60 s. (ii) Leave it idle for 40 s, pause again, probe once more, then unpause. Record which case each result came from | health answers 503 within ~5 s and requests fail fast in both cases. **Predicted BUG? (Med):** in case (i), health and requests hang for the whole pause, because nothing client-side times out a query on an open connection. Record the times. After unpause, everything recovers with no restart and no write is applied twice (store versions; `GET /api/audit/:ws/verify` ok). Note: the compose healthcheck's `timeout: 5s` marks `sync` unhealthy, but plain compose restarts nothing |
| C-REL-16 | T2 | `[shell]` + browser, does the alert reach anyone? Live stack, serial, P13 rules. (a) `docker compose stop sync`, then trigger a **production** run of `retest-scheduler`: `curl -sS -X POST -H @<scratch>/hdr -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:5678/webhook/vaptlens-retest`. `hdr` holds the `X-VAPTLens-Webhook-Secret: …` line, built from `.env` in one command (mode 600, deleted after), so the secret isn't in `ps`. Then `docker compose start sync`. (b) Repeat with `mailpit` stopped too. (c) Check what alerts on a `sync` 5xx or a health 503 | (a) Mailpit (browser, 127.0.0.1:8025) gets one mail to `security-ops@vaptlens.local` within 1 min, naming the workflow and the failed node. (b) **Predicted BUG? (Low):** the alert takes the "Alert Email Failed" branch and is lost, because the only alert channel shares the failed SMTP. Record whether n8n's executions list or `compose logs n8n` still shows it. (c) Nothing: record as a product gap (Info) under C-REL-11. A run started from the n8n editor isn't valid evidence |
| C-REL-17 | T1 | `[shell]` flaky and timezone-sensitive tests. Run `node scripts/selftest.mjs` and `node server/check.mjs` 5 times each, with check.mjs prefixed by `env -u DATABASE_URL -u POSTGRES_URL -u POSTGRES_HOST -u PGHOST -u PGUSER -u PGPASSWORD -u PGDATABASE` so it stays on its temp SQLite, then once each with `TZ=Pacific/Kiritimati` (+14), `TZ=America/St_Johns` (−3:30), `TZ=Asia/Kathmandu` (+5:45) and `TZ=UTC`. If `locale -a` lists it, also run once with `LC_ALL=tr_TR.UTF-8` | same exit code and pass count in every run. A test that both passes and fails on the same code is flaky (Low; name it). A failure in only some TZs is a date bug: `localDay()` (`engine.ts:1758`) uses local dates, and C-ENG-09 tests the browser side. Med if it moves an SLA or breach, else Low |
| C-REL-18 | T2 | `[shell]` do the tests catch real bugs? In a CMD-COPY scratch copy, make one change at a time, run the suite that should catch it, then revert. (1) `checkRemediation` returns at once → `node server/check.mjs`. (2) `crossSiteBlocked` returns false → check.mjs. (3) the lockout limit +100 → check.mjs. (4) `auditHash` (`server.mjs:816`) drops one field → check.mjs and `tests/audit-regression.mjs`. (5) `scrubPii` (`adapter.mjs:205`) returns its input → `tests/test-redaction-leak.mjs`. (6) Critical SLA days +1, once in each copy: `SLA_DAYS` (`src/lib/data.ts`, the engine's fallback, which the self-tests use) and `SLA_DEFAULTS` (`src/lib/engine.ts`, which seeds the app's SLA settings in `App.tsx` and the Defaults button) → `scripts/selftest.mjs` | each change makes at least one suite fail. A change no suite catches means that security path has no test (Low each). List them beside C-REL-01's uncovered lines. Codec "≥ 90 % coverage": `NO THRESHOLD (owner sets it)` |
| C-REL-19 | T2 | `[shell]` config that never reaches the container. List every `process.env.X` read in `server/**` and compare it with the `sync` service's `environment:` block in `docker-compose.yml`. Compose has no `env_file`. Drop dev and test-only names (`DB_PATH`, `VL_TEST`, `VL_DEV_SQLITE`, `PG*`, `POSTGRES_*` when `DATABASE_URL` is set) | on 2026-12-23, `sync` never gets `VL_INTEL_AUTOSYNC` (new in `18bde54`), `AIRGAPPED`, `OFFLINE`, `OLLAMA_URL`/`OLLAMA_HOST`/`OLLAMA_DISABLED`/`OLLAMA_AUTO_PROBE` or `OPENROUTER_VERIFIER_MODEL`. None are in `.env.example` or the README. Under Docker, setting them in `.env` does nothing (**Low**; Med for `AIRGAPPED`/`OFFLINE`, since an operator who sets them believes data stays inside). Test rows that set these (C-CFG-06, C-TRI-22) must use a scratch `node server/server.mjs` |
| C-REL-20 | T2 | product claims (PM): every number and capability on the landing page (`src/landing/Landing.tsx`, `data.ts`), e.g. "20 formats" (`Landing.tsx:290`). Import one file of each format into a throwaway workspace `r5-ws-fmt`, never `r5-ws-a`, so P04's counts stay clean (fixtures from P00b; `FORMATS_HELP` at `parsers.ts:15` lists 19 entries, some covering two formats) | each claim is true in the product, or it's a finding (Low; Med if a security or compliance claim is false). Record the count you could actually import |

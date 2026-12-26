# P12: System security & infra (T2; CARRY clickjacking, SSRF, X-Forwarded-Host)
Load: `core.md`. **Cases:** `cases/cli-neo.md` (C-CLI-04), `cases/api-guards.md` (nginx rows), `cases/spec-and-changes.md` (C-CHG-23/24 config and doc parity, C-SPEC-14 no-2FA claim), `cases/release-roles.md` (C-REL-08 data-source terms, C-REL-09 security tooling, C-REL-19 variables compose never passes to `sync`), `cases/prod-readiness.md` §A, §B, §F (C-CFG-*, C-SUP-*, C-PROD-*), and `ref/attack-matrix.md` (the web-attack checklist; run its C-SEC-04 row and tick each covered/N/A class against the rows it names). Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in the browser

## Headers
Check every location:
- `/`, `/app/`, `/api/health`, `/api/nope`, `/assets/*.js`
- `/healthz` (B-13), a 404, and a 502 (with `sync` stopped)
- DB Studio, when the `db` profile is up: `127.0.0.1:5050/`, `/healthz`, a 404 and a 401 (`/api/session` with no cookie). Headers only; compare with the main app's set

Required:
- **CSP:** `connect-src 'self' data: blob:` (exactly this: `data:`/`blob:` are needed for exports; any other source is a FAIL), `form-action 'none'`, `frame-ancestors 'none'`. Is `style-src` using `'unsafe-inline'`?
- `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP, `X-Frame-Options`.
- HSTS: note how it behaves on HTTP vs HTTPS.
- `Cache-Control`: `no-store` on `/api/*`.

Look for `add_header` inheritance gaps in `docker/nginx.conf`.

## Bundle
- **Network:** 0 third-party requests over the whole run (union of `__qaLog.thirdParty`) and 0 CSP violations.
- **Bundle contents:**
  - `.map` files are not served
  - no secrets or internal URLs in the JS
  - `__vl` is absent

## AppSec
- **Clickjacking:** frame `/app/` from a local `data:` or `blob:` page.
- **Evidence served as the wrong type:** open HTML and SVG files that contain script directly.
- **Host header injection:** put a forged `Host` / `X-Forwarded-Host` into approval email links.
- **SSRF:** in every URL, webhook, intel and Ollama field, try `http://169.254.169.254`, `http://sync:8787` and `http://postgres:5432`.
- **Bombs:** zip, CSV and XML.
- **`Content-Disposition`:** on export, evidence and report downloads, with workspace names that contain `"` and `;`.
- **ReDoS:** send 50 KB strings to search, QueryBuilder and the palette; watch long tasks.
- **Real XSS sinks** (the app has no `dangerouslySetInnerHTML`; the only `innerHTML` is numeric text in `src/landing/scene.ts:523`), so test these data-fed sinks directly. React 18.3 still renders `javascript:` URLs; the page CSP (`script-src 'self'`, `docker/security-headers.conf`) is what stops them in the app, and an exported file has no CSP:
  - `href={r.url}` in `LinkedRecords.tsx:232`: vendor-advisory URLs come from NVD references, and Exploit-DB URLs (`LinkedRecords.tsx:37`, `e.url`) can come from an Exploit-DB CSV loaded in DataDrawer. Load a feed whose URL column is `javascript:alert(1)` / `data:text/html,…`: the link must not render as clickable (C-CHG-08 covers NVD references)
  - `<img src={eng.logo}>` (`Report.tsx:732`, `EngagementModal.tsx:196`): the server doesn't validate the logo. PUT an engagement with `logo: "https://example.invalid/x.png"`: CSP `img-src 'self' data: blob:` blocks it in the app (`log.csp`); then export the HTML report and open it from disk: does the client's browser fetch the remote URL (a tracking beacon in a client deliverable)?
  - the HTML report string builder in `Report.tsx` and the finding `.html` export: every field escaped (C-DL-06)
  - `<img src={x.url}>` in `Evidence.tsx:138,189`: server accepts only image data URLs (C-EV-02)
- **Log injection:** CRLF and ANSI codes in audit `detail`, evidence names and triage fields. `docker compose logs sync` must stay clean, and passwords, cookies and tokens must never be logged.
- **Cost abuse:** send 50 rapid `assistant/ask`, `triage/run` and `intel/lookup` calls. Is there a rate limit? Record the server's time and CPU (Info/Low).

## STRIDE
- Write one table per trust boundary:
  - browser ↔ nginx
  - nginx ↔ sync
  - sync ↔ postgres
  - sync ↔ n8n
  - n8n ↔ mailpit
  - sync ↔ LLM
  - sync ↔ intel feeds (NVD, FIRST EPSS, CISA KEV, Exploit-DB, OSV)
  - sync ↔ the `backups` volume, and `scripts/backup.mjs` output files
  - browser ↔ DB Studio, and DB Studio ↔ postgres (name the threats; mark the rows `GAP: not in this plan` where no test exists)
- For each threat, name the test row that covers it, or write `GAP`.

## Containers & repo (`[shell]`)
- **Ports:** only the expected ones are published.
- **`docker inspect`:**
  - `ReadonlyRootfs`, `no-new-privileges`
  - `sync` runs as non-root `USER node`; writes outside `/tmp` and `/data/backups` fail with `EROFS`
  - `web` has a HEALTHCHECK
  - env vars contain no secrets
- **Compose and services:** N-09; n8n and Mailpit auth; `dbconsole` in the `docker inspect` list too (`read_only`, `no-new-privileges`, `USER node`, no `cap_drop`).
- **Images and limits:** C-SUP-03 (`latest` tags, tag-pinned CI actions), C-OPS-02 (no log rotation), C-OPS-03 (no memory/CPU limits).
- **Postgres role:** read-only `SELECT rolname, rolsuper, rolcreatedb FROM pg_roles WHERE rolname = current_user` (core.md read-only rule). The app connects as `POSTGRES_USER`, which the official image creates as a superuser. **Finding (Medium, least privilege)** if `rolsuper` is true: the app needs only its own tables.
- **Repo:**
  - `git log --all -- .env vaptlens.db`
  - `npm audit` (N-11)

**Exit:** headers table, STRIDE table, container table, the env-var table (C-CFG-07) and the supply-chain/CI table (C-SUP-*) written to `phase-12-infra.md`; C-PROD-* recorded as product gaps.

# CASES: request pipeline, nginx, error responses (P08, P12)
Source: `handler` (`server.mjs:3706`) and `docker/nginx.conf`.

The server checks every request in this order (each check answers before the next runs):
1. `OPTIONS` → 405
2. Host not allowed → 421
3. Cross-site → 403
4. POST/PUT/PATCH without `application/json` → 415
5. `/api/health`
6. Route match: no path → 404; wrong method → 405
7. Session → 401
8. Temporary password (`must_change`) → 403
9. Role → 403
10. Body read: over the limit → 413; bad JSON → 400

So the **body is read only after auth**.

| ID | Steps | Expected |
|---|---|---|
| C-API-01 | `OPTIONS` on any `/api/*` | 405, `Allow: GET, POST, PUT, PATCH, DELETE`, no `Access-Control-*` |
| C-API-02 | `Host: evil.test` | 421 `Unknown host. Add it to ALLOWED_HOSTS on the server.` |
| C-API-03 | `Sec-Fetch-Site: cross-site` and `same-site` | 403 `Cross-site requests are not allowed` (only `same-origin` and `none` pass) |
| C-API-04 | no `Sec-Fetch-Site`, `Origin: http://evil.test` | 403; Origin matching Host → passes; no Origin but a foreign Referer → 403 |
| C-API-05 | `POST /api/nope` with `text/plain` | **415, not 404** (the content-type check runs before routing) |
| C-API-06 | `DELETE /api/health`, `POST /api/health` | 405 |
| C-API-07 | `GET /api/auth/login` | 405 `Method not allowed` (path exists) |
| C-API-08 | no cookie + a 100 MB POST to `/api/stores/x/scans` | 401 straight away; the body is never read, so no memory spike |
| C-API-09 | signed in + 65 MB body | nginx 413 (`client_max_body_size 64m`) |
| C-API-10 | signed in + 300 KB to `/api/audit/:ws` (cap 256 KB) | 413 `Payload too large` from the app (**B-02:** run-2 saw nginx 502) |
| C-API-11 | `%E0%A4` inside `:ws` | 400 `Bad URL` |
| C-API-12 | `/api/stores/..%2f..%2fetc`, `/api/stores/..%2fx`, `/api/stores/x%00` | nginx resolves `..%2f` when it picks a location (checked 2026-12-23): `/api/stores/..%2f..%2fetc` becomes `/etc`, leaves `/api/` and gets the landing page (200 HTML, the P2-02 soft 404). `/api/stores/..%2fx` stays under `/api/` and reaches the API: 401 signed out; signed in, 403 or 404 for the odd workspace name. `%00` → nginx 400. Never a file read |
| C-API-13 | store PUT with `version`: `1e20`, `2147483648`, `-1`, `"1"`, `1.5` | `Number.isInteger(1e20)` is true, so it passes validation and overflows the DB integer → **500** (**B-03**). The others → 400 `Send the version you loaded…` |
| C-API-14 | every 4xx/5xx body | `{error: "…"}` plus an optional `code`, and no stack trace, SQL or path. 500 → `Something went wrong on the server.` |
| C-API-15 | the 108 `fail()` rules | each user-visible message reaches the UI as written (a readable toast or banner), never as `Request failed (400)` |
| C-API-16 | `GET /api/findings?limit=0 \| 501 \| abc \| -5` | `0` and `abc` → default 200 (`Number(x) \|\| 200`); `501` → 500; `-5` → 1 |
| C-API-17 | `GET /api/audit/:ws?limit=0 \| 6000 \| -1` | clamped to 1–5000 (`0`/`abc` → 2000) |
| C-API-18 | `GET /api/intel/cve/cve-2021-44228`, `CVE-1`, `CVE-..%2f` | lowercase: record whether it works or fails; the other two → 400 `Invalid CVE format. Expected CVE-YYYY-NNNN` |
| C-API-19 | `?refresh=1` on intel cve as AUD | 403 `Your role can't refresh intelligence.` |
| C-API-20 | `POST /api/triage/run` with neither `scanId` nor findings | 400 `Provide scanId or a non-empty findings array` |
| C-API-21 | `POST /api/assistant/ask` with role `system` in messages | 400 `Unsupported message role at index N` (no system-prompt injection through the API) |

## nginx (`docker/nginx.conf`)
| ID | Steps | Expected |
|---|---|---|
| C-NGX-01 | `/nope`, `/app/nope`, `/server/server.mjs`, `/package.json` | `location /` uses `try_files … /index.html`, so **200 HTML** (soft-404, **B-14**) rather than the file. Confirm no source file is served |
| C-NGX-02 | `/.env`, `/.git/HEAD`, `/.anything` | `location ~ /\.` → blocked (403/404), with security headers |
| C-NGX-03 | `/assets/nonexistent.js` | real 404 (`try_files $uri =404`), with `Cache-Control: public, max-age=31536000, immutable` |
| C-NGX-04 | `/healthz` | the comment says every location repeats the security headers; verify `/healthz` really has CSP and nosniff (**B-13**) |
| C-NGX-05 | `/` and `/app/` | `Cache-Control: no-cache`, plus the full header set; `server_tokens off`, so no nginx version |
| C-NGX-06 | `/api/*` responses | check `Cache-Control: no-store` on JSON API responses (the app sets it for HTML decide pages). If missing on JSON → **BUG?** (bfcache / shared-machine) |
| C-NGX-07 | `/app` without the slash | `Location` keeps `:8080` (**B-05**) |
| C-NGX-08 | `/manifest.webmanifest` | `application/manifest+json` (**B-15**) |

# REF: web-attack matrix (Security Engineer role 5)

Maps the PortSwigger Web Security Academy classes (the user's own notes, `~/Documents/Obsidian/Cybersecurity/PortSwigger`) onto VAPTLens, so the security sweep is a checklist, not a guess. Each class is **covered** (existing rows test it — run those), **N/A** (the architecture has no such sink — confirm the sink is absent, don't invent one), or a **gap** (a new `C-SEC-*` row below).

VAPTLens shape that decides applicability: React SPA (classic runtime, no `dangerouslySetInnerHTML` but one `innerHTML` in `scene.ts`), Node API `server/server.mjs` (Postgres via parameterised queries, scrypt **session cookies — no JWT**, role check per route), nginx (CSP `connect-src 'self' data: blob:`, security headers, single upstream), n8n webhooks (`X-VAPTLens-Webhook-Secret`), AI providers (Gemini/Groq) for triage, and dbconsole (separate `:5050`, admin-only, its own contract). **Authorized**: the user's own self-hosted project, their own notes. Run live payloads only in a scratch workspace, and AI/global-feed/dbconsole-shell rows only with the user's OK (core rule 3c).

| # | PortSwigger class | VAPTLens | Where |
|---|---|---|---|
| 01 | SQL injection | covered | parameterised everywhere; `cases/api-guards.md`, `cases/parsers.md` (titles/filters into stores). Confirm no string-built SQL in `server.mjs` / `intel.mjs` |
| 02 | XSS (reflected/stored/DOM) | covered | P12 real-sink list (`<img src={eng.logo}>` `Report.tsx:732`, `scene.ts` innerHTML), `cases/parsers.md` stored-XSS via scan fields |
| 03 | CSRF | covered | `C-API-03/04` (Sec-Fetch/Origin/Referer), cookie `SameSite=Strict` (`C-SES-01`) |
| 04 | Clickjacking | covered | P12 frame `/app/`, `X-Frame-Options`/`frame-ancestors` |
| 05 | DOM-based | covered | `scene.ts` innerHTML (numeric only), hash routing — P12 XSS sinks, P02 hash/`#//evil` |
| 06 | CORS | covered | `C-API-01` (no `Access-Control-*`), `C-API-04` Origin |
| 07 | XXE | covered | `C-PAR-01/02` (`<!ENTITY`, Billion Laughs, external entity) |
| 08 | SSRF | covered | P12 `169.254.169.254` / `sync:8787` / `postgres` in every URL/webhook/intel/Ollama field |
| 09 | HTTP request smuggling | **gap** | `C-SEC-02` |
| 10 | OS command injection | **gap** (only dbconsole backup shell-out) | `C-SEC-01` |
| 11 | Server-side template injection | N/A (no ejs/handlebars/pug/`new Function`/`eval` in `server/`) — confirm via `C-SEC-03` on report/remediation render |
| 12 | Path traversal | covered | `C-API-12` (`..%2f`, `%00`; nginx resolves before the API) |
| 13 | Access control / IDOR / BOLA | covered | `C-WS-*` (workspace isolation, the two High run-3 bugs), `C-USR-*`, `cases/release-roles.md` role matrix, `tools/api-matrix.js` |
| 14 | Authentication | covered | `cases/auth-sessions.md` (lockout, rate limit, temp password), `C-PW-*` |
| 15 | WebSockets | N/A (the API is request/response; no `ws://`) — confirm no WebSocket upgrade in `server.mjs`/nginx |
| 16 | Web cache poisoning | covered-ish | P12 Host/`X-Forwarded-Host` into email links; nginx doesn't cache `/api`. See `C-SEC-04` |
| 17 | Insecure deserialization | **gap** (backup/restore + workspace JSON import) | `C-SEC-05` |
| 18 | Information disclosure | covered | `C-DL-10` (no hashes/sessions/tokens in export), `C-TRI-23`/`C-AST` PII masking, error-message checks |
| 19 | Business logic | covered | `cases/sod-governance.md` (SoD, two-person rule), `cases/approvals.md`, `C-REL-18` |
| 20 | HTTP Host header attacks | covered | `C-API-02` (421 `ALLOWED_HOSTS`), P12 `X-Forwarded-Host` in approval links |
| 21 | OAuth | N/A (no OAuth; local accounts only) |
| 22 | File upload | covered | `C-EV-02/03` (evidence MIME/JPEG re-encode), `C-PAR-*` scan-file size/shape, 8 MB limit |
| 23 | JWT | N/A (session cookies, scrypt; no `jsonwebtoken`) — do **not** add JWT rows |
| 24 | Essential skills (recon) | covered | `cases/prod-readiness.md`, P12 headers/third-party-request census |
| 25 | Prototype pollution | covered | `cases/parsers.md` `__proto__`/`constructor` keys in scan JSON |
| 26 | GraphQL | N/A (REST only) |
| 27 | Race conditions | covered | `cases/scenarios.md` V4 double-submit, `C-APR-*` approval races, 409 optimistic-version |
| 28 | NoSQL injection | N/A (Postgres only) |
| 29 | API testing | covered | `tools/api-matrix.js` (every route × role), `cases/api-guards.md` |
| 30 | Web LLM attacks | covered | `cases/triage-ai-intel.md` (prompt injection via finding fields, PII exfil to provider — BUG-P06-04, masking) |
| 31 | Web cache deception | **gap** (nginx `/api` vs static) | `C-SEC-04` |

CBBH extras not already above: command injection (10 → `C-SEC-01`), file inclusion/LFI (→ `C-API-12` traversal), session security (→ `C-SES-*`), broken auth/brute force (→ `cases/auth-sessions.md`). No new sink.

## New rows — genuine gaps (define the C-SEC IDs)

Run in P08 (C-SEC-01/02/03/05 — API/backend) and P12 (C-SEC-04 — infra). Live payloads in a scratch workspace only.

| ID | Tier | Input | Expected |
|---|---|---|---|
| C-SEC-01 | T2 | dbconsole backup (`/api/backup`, admin): a database/table/branch name with `; `, `$(...)`, backticks, `--`, a newline, or a leading `-` | the arg is passed to `pg_dump`/`psql` as a value, never through a shell (`spawn` with an argv array, not `exec`), or is rejected. **BUG** if a name reaches a shell. dbconsole only; admin + own password; needs the user's OK (core 3c) |
| C-SEC-02 | T2 | `[shell]` to nginx: `Content-Length` + `Transfer-Encoding: chunked` together; a smuggled second request line in the body | nginx rejects or normalises; the Node upstream never sees two requests from one. Single upstream, so low risk — record the result, don't force a finding |
| C-SEC-03 | T1 | report/remediation render: a finding title / engagement field / remediation snippet containing `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}` | the literal text appears in the DOCX/PDF/HTML; never `49`. Confirms no template/`eval` sink (the matrix says N/A — this proves it) |
| C-SEC-04 | T2 | `[shell]` `GET /api/auth/state/nonexistent.css` and `/api/findings;.css` (cache-deception suffixes); check nginx caching rules | no `/api` response is cached or served to the next client; `Cache-Control` on `/api` is private/no-store. **BUG** if an authed `/api` body is cached by path suffix |
| C-SEC-05 | T1 | restore / workspace JSON import (`format:2`): a payload with `__proto__`, a huge nested array, a store name not in `STORE_NAMES`, a version far in the future | rejected or sandboxed; no prototype pollution, no unbounded memory, unknown store → 4xx. Ties to `C-DL-10` (what the export contains) from the other side (what import accepts) |

**Fuzz + dependency (role 5 checklist, already in the suite):** parser fuzz `C-REL-06`; `npm audit` and dependency CVEs `cases/prod-readiness.md`; Docker sandboxing (`no-new-privileges`, `cap_drop`) `N-09` in P12; static analysis = `npm run build` + `__vl.runSelfTests()` + this matrix. DRM/content-protection: N/A.

## OWASP cross-check (external standard, verified 2026-12-24)

Checked the above against OWASP WSTG v4.2 (11 categories) and the OWASP API Security Top-10 so the Security Engineer can tie the suite to a published standard, not just PortSwigger. No missing category — every item maps to a row above or to an existing case:

- **WSTG v4.2** — all 11 categories covered: Info gathering → `cases/prod-readiness.md`+P12; Config/deploy → P12+prod-readiness §A/B/F; Identity → `C-USR-*`; Authn → `cases/auth-sessions.md`; Authz → `C-WS-*`/`tools/api-matrix.js`; Session → `C-SES-*`; Input validation → classes 01/02/07/12/25 above; Error handling (no stack-trace/path leak) → `C-DL-10`+the API 4xx/5xx body checks in `cases/api-guards.md`; Cryptography → scrypt (`cases/auth-sessions.md`) + HTTPS/disk-encryption (project decision, not app code); Business logic → `cases/sod-governance.md`; Client-side (incl. localStorage holds only `vaptlens.ws.current`, no secrets — server is source of truth) → P12.
- **API Top-10** — API1 BOLA → `C-WS-*`; API2 → auth; **API3 object-property-level auth / mass assignment → `cases/sod-governance.md` + P05**: the store PUT persists the whole client JSON with only per-route role + optimistic-version checks (`server.mjs` `value=$1`), so content rules (SoD, two-person, SLA/policy edits) are server-unenforced — the documented `decideRequest` gap (`CLAUDE.md`), already hit by BUG-P05-03/04; API4 → rate limit + 8 MB cap + BUG-P01-01 pool burst; API5 BFLA → `tools/api-matrix.js`; API6 → `cases/approvals.md`; API7 SSRF → P12; API8 → P12/prod-readiness; API9 (no dev/test endpoint in prod: `window.__vl` is dev/`VITE_E2E` only) → `cases/spec-and-changes.md`; **API10 unsafe consumption of upstream feeds → `C-INT-08`** (malformed KEV/EPSS/Exploit-DB), which also covers a hostile live-fetch response — CSP `connect-src 'self'` blocks arbitrary third-party fetches, so the only live upstreams are the few first-party intel/AI routes.

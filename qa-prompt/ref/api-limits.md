# REF: API routes, roles, limits (from server.mjs; re-grep `route(` in P00)

"any" means any signed-in member of the workspace.
- Auditors can't write stores, except `prefs`.
- The `policy` store is Admin-only.

| Route | Roles | Limits |
|---|---|---|
| `GET /api/auth/state` · `POST /api/auth/logout` | none | |
| `POST /api/auth/setup` · `POST /api/auth/login` | none (login is rate-limited) | 16 KB |
| `POST /api/auth/password` | signed in (allowed while must-change) | 16 KB |
| `GET /api/users/directory` | any (B-20: returns every user) | |
| `GET/POST /api/users` · `PATCH/DELETE /api/users/:id` | Admin | 16 KB |
| `GET` · `PUT /api/settings` | any · Admin | `idleMinutes`: integer, 5–720 |
| `GET` · `POST /api/workspaces` · `DELETE /api/workspaces/:ws` | any · Admin+Lead · Admin | name: 1–128 chars of `[\w .@#-]`, no `..` |
| `GET` · `POST /api/workspaces/:ws/members` · `DELETE /api/workspaces/:ws/members/:id` | member · Admin · Admin | 16 KB |
| `GET /api/workspaces/:ws/export` · `POST /api/workspaces/:ws/import` | Admin | 64 MB; `format` must be 2 |
| `GET /api/stores/:ws` · `PUT /api/stores/:ws/:name` | member | 13 stores: `scans remediation engagement assets library report campaigns rules goals vex aliases prefs policy`; unknown name → 404 |
| `GET /api/evidence/:ws` · `GET` · `PUT /api/evidence/:ws/:key` | member · member · Admin+Lead | body 8 MB; ≤ 50 items; each item ≤ 4 MB; name ≤ 256; id ≤ 64; key ≤ 512 with no `/ \ \0 __proto__ constructor prototype` |
| `GET` · `POST /api/audit/:ws` · `GET /api/audit/:ws/verify` | member (`_system`: Admin only) | GET `limit` clamped to 1–5000 (default 2000); POST body 256 KB; `detail` ≤ 4000 |
| `GET /api/intel/status` · `POST /api/intel/sync` · `GET /api/intel/cve/:cve` · `POST /api/intel/lookup` | any · Admin · any (Auditors can't refresh) · any | lookup ≤ 200 CVEs |
| `POST /api/scans` · `GET /api/scans` · `GET /api/findings` | Admin+Lead · any · any | POST ≤ 5000 findings; scans list capped at 100; findings `limit` 1–500 (default 200) |
| `POST /api/triage/run` · `GET /api/triage` · `GET /api/triage/finding` · `GET /api/triage/:runId` · `POST /api/triage/evaluate-prompts` | Admin+Lead · any · any (workspace member; `title`+`asset` required → 400) · any · Admin+Lead | run ≤ 500; list 50; dataset 1–100 |
| `GET /api/assistant/status` · `POST /api/assistant/ask` | any | ≤ 30 messages; ≤ 200 000 chars (413) |
| `POST /api/approvals/request` · `GET /api/approvals` | Admin+Lead · any | list 100 |
| `GET /api/approvals/decide` | token in the URL | |
| `POST /api/approvals/webhook` · `POST /api/approvals/escalate` · `POST /api/retests/check` | shared secret / HMAC | |
| `GET /api/health` | none; `POST` → 405 | |
| nginx | | `client_max_body_size` 64 MB; `/healthz`; SPA fallback |

## Boundary values
For every limit, test min−1, min, max, max+1, the wrong type, and empty.

| Field | Rule | Test values |
|---|---|---|
| username | `^[a-z0-9._-]{3,32}$` | `ab`, `abc`, 32 chars, 33 chars, `R5_Lead`, `r5 lead`, `r5_аdmin` (Cyrillic а), `../x`, `""` |
| password | 12–256 chars; ASCII upper **and** lower; a digit or symbol; must not contain the username; must not start with `password`, `passw0rd`, `letmein`, `qwerty` or `12345`, in any case (`passwordIssues`) | 11 / 12 / 256 / 257 chars; all lowercase; no digit or symbol; contains the username; a unicode passphrase (B-19); 10 KB; 17 KB (expect 413, B-02 got 502) |
| `idleMinutes` | integer, 5–720 | 4, 5, 720, 721, 15.5, `"15"`, null |
| workspace name | see the route table | 128 / 129 chars, `.`, `..`, `a..b`, spaces only, `a/b`, emoji, `<b>` |
| store `version` | optimistic integer | stale; current; `1e20` / `2147483648` (B-03 → 500); a string; a negative number |
| evidence | 50 items; 4 MB per item; 8 MB body | 50 / 51 items; 4 MB / 4 MB + 1; 8 MB + 1; name 256 / 257; id 64 / 65; 0 B |
| audit POST | 256 KB; `detail` ≤ 4000 | 4000 / 4001; 256 KB + 1 (B-02); reserved actions `APPROVAL_DECIDED` and `RESTORE` (N-27) |
| audit GET `limit` | clamped to 1–5000 | 0, −1, 5001, `abc` |
| findings `limit` | 1–500 | 0, 501, `abc` |
| scans POST / triage run | ≤ 5000 / ≤ 500 | 5000 / 5001; 500 / 501 |
| evaluate-prompts | 1–100 items | 0, 100, 101, an invalid strategy |
| intel | lookup ≤ 200 | 0, 200, 201; `cve-2021-44228`; `CVE-1`; `CVE-../../etc` |
| assistant | ≤ 30 messages; ≤ 200k chars | 30 / 31 messages; 200 000 / 200 001 chars; empty |
| approval `reason` | GET query | 10 KB (N-15 → 414); `<script>`; CRLF |
| `retestDays` | number | −5, 0, 1e9, `abc` |

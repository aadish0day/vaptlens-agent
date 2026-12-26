# P08: API & backend hardening (T1)
Load: `core.md`, `ref/api-limits.md`. **Cases:** `cases/exports-evidence.md` (C-BAK-* backup CLI rows), `cases/api-guards.md`, and `ref/attack-matrix.md` (run its C-SEC-01/02/03/05 rows and confirm the N/A sinks named there are absent). Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in the browser

## Per-route matrix
For every route, send each of these and record the response:

| Case | Expected |
|---|---|
| valid request | success |
| missing fields; wrong types | clear 400 |
| mass assignment: `role`, `is_admin`, `version`, `updated_by`, `workspace`, `id`, `created_at` | extra fields ignored or refused, never applied |
| malformed JSON | 400 |
| wrong `Content-Type` | 415 |
| wrong method | 405 |
| no cookie | 401 |
| wrong role; wrong workspace | 403 |
| every boundary-table limit, and limit + 1 | oversize gives 413, not 502 (B-02); never 500 (B-03) |

## Injection & traversal
- **SQLi:** `' OR 1=1--` and `"; DROP TABLE vl_users;--` in every path, query and body field.
- **Traversal:** `..%2f` and `%00` in `:ws`, `:key` and `:name`. nginx resolves `..%2f` and refuses `%00` before the API sees them (C-API-12), so check which layer answered.
- **Prototype pollution:** `{"__proto__":{"isAdmin":true}}` and `constructor.prototype`, in stores and in workspace import.

## Cross-site & host (`[shell]`)
- Wrong `Host` → 421.
- `Sec-Fetch-Site: cross-site` → 403.
- Mismatched `Origin` / `Referer`, and a spoofed `X-Forwarded-Host`.
- `OPTIONS` on every route → 405, with no `Access-Control-*` headers.
- No stack traces, SQL or file paths in any 4xx or 5xx body.

## Concurrency
- Send 10 parallel `POST /api/audit/:ws` and several parallel `PUT /api/stores`. Expect no 500s, and `verify` must stay contiguous.

## Audit integrity
- Forging `user`, `user_id`, `role`, `time` or a reserved action → 403 (N-27).
- Check the Auditor's audit limits.
- Every store and evidence PUT writes a server-side audit entry.

## Backup / restore
- As Admin, export a workspace, import it into `r5-ws-restore`, then diff all 13 stores and the evidence.
- A backup with `format !== 2` → 400.
- N-26.
- `[shell]` on a scratch copy only: run `npm run backup` and `backup:verify` (GZIP + SHA-256 + HMAC + the `_system` and workspace audit chains). Then flip one byte; verify must reject the file.

**Exit:** no empty matrix cells · `phase-08-api.md` written.

# P03: Auth, RBAC, sessions & IDOR (T0)
Load: `core.md`, `ref/api-limits.md`. **Tool:** `tools/api-matrix.js`: run it on every role origin (A, L, U, T, X, plus E with `{nonMember:true}`). It replaces hand-probing each route × role. **Cases:** `cases/cli-neo.md` (C-NEO-04, C-BRW-10), `cases/auth-sessions.md`, `cases/spec-and-changes.md` (C-SPEC-01/02: the roles the docs promise). Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in the browser

## Setup & validation
- `POST /api/auth/setup` → 409 on the live stack, through both the UI and the API.
- Every username and password row of the boundary table, through the UI form **and** the API.
- The `PwMeter.tsx` strength meter agrees with the server's rules.

## Login
- Wrong password vs unknown user vs locked account: same message, and similar timing over 20 samples each (B-08).
- `R5_Lead`, and usernames with leading or trailing spaces.

## Shared-machine hygiene
After logout, and after LEAD2 signs in on a browser LEAD used, check `localStorage` and the login prefill:
- `vaptlens.lastUser` (B-21)
- `vaptlens.report.v1`
- `vaptlens.ws.current`
- `vaptlens.kv.*`
- `vaptlens.filters.<user>`

## Temporary password (TEMP)
- The forced `ChangePasswordScreen` appears.
- These calls from the console → 403 `must_change`:
  - `/api/stores/…`
  - `/api/users/directory`
  - `/api/findings`
- Reusing the temporary password is refused.
- N-10: an admin can issue a non-temporary password. Decide whether that is acceptable and document it.

## Sessions
- **Cookie:** must have `HttpOnly`, `SameSite=Strict`, `Path=/api` (from the code: `sessionCookie`), **no `Domain`**, and `Max-Age` ≤ 12 h. `Secure` appears only with `COOKIE_SECURE=1`. `document.cookie` must not show `vl_sid`.
- **Fixation** `[shell]`: plant a `vl_sid` cookie, then log in. The server must issue a new id and reject the planted one.
- **Logout replay** `[shell]`: log in with curl (costs 1 login), log out, then replay the old cookie → 401.
- **Logout in another tab:** tab A logs out → tab B's next read and write are refused, and the SPA clears its data.
- **Session kill:** sessions must die immediately (401/403), and workspace access must end, after:
  - a password change (kills every other session)
  - an admin reset, disable or delete
- **Idle window (serial, alone, at the end of P03 before the lockout tests):** `idleMinutes` applies to the whole server, so every open origin idles out. Close every other role tab first, set `idleMinutes=5`, then run C-SES-05, C-SES-14 and C-SES-15 on the LOCK origin only. Restore 720 afterwards and log every re-login in `login-ledger.md`.
- **Sign out under failure:** C-SES-16.
- **B-04:** the idle select in UsersModal must show the server's value.
- **reset-password CLI** on `r5_lock2`: sets a temporary password, forces the change screen, kills sessions.

## RBAC matrix
- Call every route × ADMIN, LEAD, AUD, TEMP, ANON and EVIL with in-page `fetch`. Write `role-matrix.md` with the verbatim statuses.
- **Auditor:** strictly read-only, except their own `prefs` and reading/exporting the audit log.
- **Lead must be refused:**
  - users
  - settings PUT
  - workspace DELETE
  - members POST/DELETE
  - export/import
  - intel sync
  - the `policy` store
- B-18: per-user button names. B-20: directory scope (Info if by design).

## Auditor auto-save
- As AUD, open every view and drawer (especially HostDrawer, Dashboard, Findings) while watching `__qaLog.net`.
- Expect 0 background `PUT /api/stores/*` and 0 403 toasts on mount and unmount.

## IDOR (EVIL → `r5-ws-main`)
- Probe `:ws`, `:key`, `:runId` and `:id` on stores, evidence, audit, audit/verify, scans, findings, triage, approvals, export and members.
- `r5-ws-open`: EVIL **can** read it, because it has 0 members. Does the UI warn admins about this?

## Lockout & rate limit (last; serial and alone)
- `r5_lock1`: 5 wrong passwords → 423 for 5 min. Admin Unlock in UsersModal works. Recovery after 5 min.
- Count logins until 429, and confirm that successful logins count too.
- **Login budget:** run-3's P03 needed about 95 login attempts against 20 per 5 minutes per IP, shared by every session. Gate each login through one harness helper that reads `login-ledger.md` and waits out the window, and run the lockout and rate-limit rows last.
- `reset-password` from a script needs `docker compose exec -T sync node server.mjs reset-password <user>` (`-T`: no TTY).
- `[shell]` Bypass attempts via `X-Forwarded-For` / `X-Real-IP` with `TRUST_PROXY` off.

**Exit:** role matrix complete · every session-kill path proven · `phase-03-auth.md` written.

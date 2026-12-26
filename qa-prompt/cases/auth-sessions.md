# CASES: auth, sessions, users (P03). Derived from `server/server.mjs`; line numbers as of 2026-12-18

Format: `ID | origin/role | steps | expected (source)`. "Expected" is what the code does. When the code's behaviour is itself a bug, the row says **BUG?**: confirm it in the browser and file it.

## Login (`server.mjs:1401-1506`)
| ID | Who | Steps | Expected |
|---|---|---|---|
| C-AUTH-01 | ANON | log in as `R5_Lead` and as `" r5_lead "` with the right password | 200: the username is trimmed and lower-cased (`:1414`) |
| C-AUTH-02 | ANON | wrong password vs unknown user, 20× each; time them | both 401 `Wrong username or password.`. An unknown user is checked against `DUMMY_HASH`, so timings should be similar |
| C-AUTH-03 | LOCK | 5 wrong passwords | 5th → 423 `Too many failed attempts. Locked for 5 minutes.` (`:1440-1474`) |
| C-AUTH-04 | LOCK | while locked, use the **correct** password | 423. The lock check runs **before** the password check (`:1420`), so it answers in ~0 ms → B-08 timing enumeration. **BUG?** |
| C-AUTH-05 | LOCK | 4 wrong, wait 16 min, 1 wrong | counter resets to 1 (`isExpired` after 15 min, `:1447`); not locked |
| C-AUTH-06 | LOCK | lock, wait 5 min, wrong once | counter restarts at 1 (`locked_until <= now`) |
| C-AUTH-07 | ADMIN | lock a user, then PATCH `{unlock:true}` (UsersModal Unlock) | `failed=0, locked_until=NULL`; next login works |
| C-AUTH-08 | ADMIN→LOCK | disable a user, log in with the right password, then the wrong one | right → 403 `This account is disabled…`; wrong → 401. A disabled account is distinguishable only once the password is known (`:1479`) |
| C-AUTH-09 | any | 21 logins in 5 min (success + fail mixed) | 21st → 429 `Too many sign-in attempts from this address…`. Every attempt counts, including successes (`noteAttempt`, `:1412`) |
| C-AUTH-10 | [shell] | 21 attempts with a different `X-Real-IP` / `X-Forwarded-For` each time | still 429: the client IP comes from the socket unless `TRUST_PROXY=1` (`clientIp`, `:614`) |
| C-AUTH-11 | ANON | a login body over 16 KB | 413 `Payload too large`. **B-02:** via nginx it came back 502 |
| C-AUTH-12 | ANON | `{"username":["x"],"password":{}}` | 401 (values are coerced with `String()`), never 500 |
| C-AUTH-13 | ANON | `Content-Type: text/plain` with a JSON body | 415 `Send JSON…` (dispatcher `:3726`) |
| C-AUTH-14 | each login | `_system` audit | `LOGIN` / `LOGIN_FAILED` rows; "after N failed attempt(s)" appears on the next success |

## Sessions & cookie (`server.mjs:738-810`)
| ID | Who | Steps | Expected |
|---|---|---|---|
| C-SES-01 | [shell] | read `Set-Cookie` on login | `vl_sid=<43 chars>; Path=/api; HttpOnly; SameSite=Strict; Max-Age=43200`. `Secure` only with `COOKIE_SECURE=1`, or `TRUST_PROXY` + `X-Forwarded-Proto: https`. No `Domain`. **Path is `/api`, not `/`** |
| C-SES-02 | [shell] | send `Cookie: vl_sid=AAAAAAAAAAAAAAAAAAAAAAAA` (planted), then log in | the login response sets a **new** random token (`randomBytes(32)`); the planted token gets 401 on `/api/stores` (no fixation) |
| C-SES-03 | [shell] | a token shorter than 20 chars or containing `.` | treated as no cookie → 401 `signed_out` (`readSid` regex `[A-Za-z0-9_-]{20,}`) |
| C-SES-04 | [shell] | log in, log out, replay the old cookie | 401, and the response clears the cookie (`Max-Age=0`, dispatcher catch) |
| C-SES-05 | LOCK | `idleMinutes=5`; idle 6 min; any call | 401 `Signed out after 5 minutes idle.` `code:"idle"`; session row deleted; UI shows the idle message. `last_seen` only updates when > 60 s old, so expect up to 1 min of slack |
| C-SES-06 | any | 12 h after login, even while active | 401 (absolute TTL `SESSION_MAX_HOURS`) |
| C-SES-07 | LEAD in 2 origins | change password in A | A stays signed in; B → 401 on next call (`DELETE … AND id <> current`, `:1544`) |
| C-SES-08 | ADMIN→LEAD | PATCH role / `disabled:true` / `resetPassword:true` | the target's sessions are deleted at once, so the next call → 401 (`:1684`) |
| C-SES-09 | ADMIN→LEAD | PATCH only `name` | sessions survive. Name change is cosmetic, so this is expected |
| C-SES-10 | ADMIN→LEAD | DELETE the user | sessions deleted (`:1718`); the open tab → 401 → login screen, with in-memory data cleared |
| C-SES-11 | TEMP | after login, call `/api/stores/x`, `/api/users/directory`, `/api/findings` | 403 `Change your temporary password first.` `code:"must_change"` (`:3772`); `/api/auth/*` still works |
| C-SES-12 | TEMP | change password with `next` = the temporary password | 400 `Choose a password you haven't just used.`. Only the **current** hash is compared (no history) |
| C-SES-13 | TEMP | wrong `current` | 400 `Your current password is wrong.` |
| C-SES-14 | LOCK (`r5_lock3`), 2 tabs on `a2.localhost:8080` | in the P03 idle window (`idleMinutes=5`): work in tab A without pause; leave tab B in the background for 6 min | each tab keeps its own `lastAct` (`App.tsx:359-377`); B's timer calls `signOut()` → `AUTH.logout()` (`shell/utils.ts:5`), which ends the **shared** server session. **BUG? (Medium: an idle background tab signs out the tab you're working in, and its unsaved edits)**. Expected: activity in any tab counts, or B only locks itself |
| C-SES-15 | LEAD | no warning before idle sign-out (`App.tsx:374-377` signs out at once) | WCAG 2.2.1 (Timing Adjustable, level A): the user must be warned and able to extend. **BUG? (Medium, WCAG A)** |
| C-SES-16 | LEAD | `signOut` waits for `P.idle()` with no `catch` (`shell/utils.ts:5-15`). Click Sign out (a) while a store save is retrying (`__qaFault('/api/stores',{status:503})`), (b) while a store is blocked by a 409, (c) with `POST /api/auth/logout` failing (`[fault]` 500 / network) | Sign out always completes, or says why it can't (unsaved work) and offers a choice. A button that does nothing, or a session left alive server-side after the UI says "Signed out", is a FAIL |

## Passwords (`passwordIssues`, `:621`)
| ID | Steps | Expected |
|---|---|---|
| C-PW-01 | 11 / 12 / 256 / 257 chars | `at least 12 characters` / OK / OK / `at most 256 characters` |
| C-PW-02 | `alllowercase123` | `upper and lower case` |
| C-PW-03 | `NoDigitsOrSymbols` | `a number or symbol` |
| C-PW-04 | password contains the username, in any case | refused (case-insensitive `includes`) |
| C-PW-05 | a passphrase with no ASCII letters, e.g. `пароль пароль пароль` (`Pässwörd ünïcödé phrase` still has ASCII letters and passes) | refused: `/[a-z]/` and `/[A-Z]/` are ASCII-only (B-19). A long unicode passphrase can't be set. **BUG?** (UX) |
| C-PW-06 | `PwMeter.tsx` vs server | the meter must never say "strong" for a value the server refuses |

## Users (`:1559-1728`)
| ID | Who | Steps | Expected |
|---|---|---|---|
| C-USR-01 | ADMIN | create usernames `ab`, 33 chars, `R5_x`, `r5 x`, `r5_аdmin` (Cyrillic) | each → 400 (`^[a-z0-9._-]{3,32}$`). The UI should lower-case or warn before submit |
| C-USR-02 | ADMIN | create an existing username | 409 `That username is taken.` |
| C-USR-03 | ADMIN | role `"Superuser"` | 400 `Pick a role.` |
| C-USR-04 | ADMIN | display name of 81+ chars, `<img src=x onerror=alert(1)>`, or a control character | stored truncated to 80, or 400 `Invalid characters in name.`; always escaped wherever it's shown |
| C-USR-05 | ADMIN (only admin) | demote or disable yourself | 409 `Keep at least one active administrator.` |
| C-USR-06 | ADMIN | delete your own account | 409 `You can't delete your own account.` |
| C-USR-07 | ADMIN | create a user without `mustChange` | allowed (N-10): the admin then knows a permanent password. Decide the policy |
| C-USR-08 | LEAD/AUD | `GET /api/users/directory` | 200 with **every active user** (`:1559`, B-20): usernames, names and roles across all workspaces |
| C-USR-09 | LEAD/AUD | `GET /api/users`, POST, PATCH, DELETE | 403 `Your role (…) can't do that.` |
| C-USR-10 | UsersModal | a11y tree | every per-row button includes the username ("Reset password r5_x"), not just "Reset password" (B-18) |
| C-USR-11 | UsersModal | idle select when the server has 720 | shows 720 or "12 h". **B-04:** options are only 5/15/30/60/240 |
| C-USR-12 | ADMIN | `PUT /api/settings {idleMinutes: 4 \| 721 \| 15.5 \| "15"}` | 400 `Idle sign-out is 5–720 minutes.` for each |

## Setup (`:1347-1400`)
| ID | Steps | Expected |
|---|---|---|
| C-SET-01 | `POST /api/auth/setup` on the live stack | 409 `Setup is already done. Sign in instead.` |
| C-SET-02 | two setup requests at once on a fresh scratch DB | exactly one admin is created; the other → 409 (re-check at `:1376`) |

## Workspaces & members (`:982-1000`, `:1754-1936`)
Access rule (`requireWorkspace`):
- **Admins skip the membership check** and can open every workspace.
- Anyone else is refused when `is_restricted=1` **or** the workspace has ≥ 1 member, unless they are a member.
- Adding a member sets `is_restricted=1` (`:1877`).
- `POST /api/workspaces` is restricted only if the body has `restricted:true`; in that case the creator is added as a member.

| ID | Who | Steps | Expected |
|---|---|---|---|
| C-WS-01 | EVIL | `GET /api/stores/r5-ws-main` | 403 `You do not have access to this workspace.` (`code:"workspace_forbidden"`) |
| C-WS-02 | EVIL | `GET /api/stores/r5-ws-open` (created with `restricted:false`, no members ever) | **200**: open to every user. Does the UI show admins that it's open? |
| C-WS-02b | ADMIN | `GET /api/stores/r5-ws-b` (admin not a member) | 200: admins see everything. Expected, but document it, because "member of r5-ws-b only" doesn't apply to admins |
| C-WS-03 | any | `GET /api/stores/_system` or `/api/stores/..` | 404 `No such workspace` (`:983`) |
| C-WS-04 | ADMIN | add an existing member | 409 `User is already a member of this workspace.` |
| C-WS-05 | ADMIN | member `userId` containing `'` or `;` | 400 `Invalid characters in userId.` |
| C-WS-06 | LEAD | create a workspace with a duplicate name | 409 `A workspace with that name already exists.` |
| C-WS-07 | LEAD | create a workspace in DataDrawer → Workspaces, then `GET /api/stores/<it>` from EVIL | the client sends only `{name}` (`store.ts:348`), so `is_restricted=0` and there are no members. **Every user, including EVIL, can read and write it** until an admin adds a member through the API, and there is no members UI to do that. **BUG (High: new workspaces are exposed by default)**. Confirm in the browser |
| C-WS-08 | ADMIN | add a member, then remove the last member | the workspace stays restricted (`is_restricted=1`), so only admins can open it. Expected; check the UI explains this |
| C-WS-09 | LEAD | `GET /api/workspaces` | lists only workspaces the Lead can open (`:1758`: open ones plus memberships); never names restricted workspaces they can't open |

### Workspace delete & name reuse (`DELETE /api/workspaces/:ws`, `server.mjs:1819-1830`)
Only `vl_stores`, `vl_evidence` and `vl_workspace_members` reference `vl_workspaces` with `ON DELETE CASCADE` (`:207`, `:211`, `:227`). These tables hold a plain `workspace TEXT` with no foreign key, so their rows outlive the workspace: `vl_audit` (`:215`), `vl_scans` (`:272`, and `vl_redacted_findings` through it), `vl_triage_runs` (`:308`), `vl_agent_runs` (`:338`), `vl_approvals` (`:360`, and tickets/retests through it), `vl_workflow_executions` (`:412`). Use throwaway workspaces `r5-ws-del1` / `r5-ws-del2` only.
| ID | Who | Steps | Expected |
|---|---|---|---|
| C-WS-10 | ADMIN | in `r5-ws-del1`: upload scans via `POST /api/scans`, run triage, request an approval; then delete the workspace. Read-only SELECT counts per table for `workspace='r5-ws-del1'` (`cases/prod-readiness.md` rules) | record what's left. Data kept on purpose (audit) must be documented; anything else left behind is a finding (Medium: deleted client data isn't deleted) |
| C-WS-11 | LEAD (not a member of the old one) | recreate `r5-ws-del1`, then `GET /api/scans`, `/api/findings`, `/api/triage` and `/api/approvals`, each with `?workspace=r5-ws-del1`, and `GET /api/audit/r5-ws-del1` | the new workspace starts **empty**. If the old scans, findings, triage runs, approvals or audit entries appear to the new owner → **BUG? (High: another team's data is resurrected by reusing a name)** |
| C-WS-12 | any | open an approve link issued for `r5-ws-del1` before the delete | refused (404/410) with a clear page; it must not create a ticket or retest in a recreated workspace of the same name |
| C-WS-13 | ADMIN | after C-WS-11, `GET /api/audit/r5-ws-del1/verify` | the new workspace's chain starts clean, or continues the old one by documented design. Record `seq` of the first new entry and the verify result |
| C-WS-14 | ADMIN | delete a workspace while LEAD has it open (V5d) | LEAD's next call → 403/404 with a clear message; pending edits aren't written to a recreated workspace of the same name |

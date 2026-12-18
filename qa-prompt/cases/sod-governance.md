# CASES: separation of duties, exceptions, report approval (P05)
Server rules: `checkRemediation` (`server.mjs:1109-1249`) and `checkEngagement` (`:1275-1311`). They run on `PUT /api/stores/:ws/remediation|engagement`, and **only when the sent `version` equals the stored version** (a stale version → 409 first, `:1975`).
Client mirror: `decideRequest` (`App.tsx:1649`).
Policy defaults: `sod:true`, `twoPerson:false`, `maxDays {critical 30, high 90, medium 180, low 365, info 365}`.

Run every case twice:
1. through the UI;
2. as a crafted PUT from the console: `GET /api/stores/:ws` → change `remediation.data[key]` → PUT `{data, version}`.

Record the exact server message.

## Requests
| ID | Who | Change | Expected |
|---|---|---|---|
| C-SOD-01 | LEAD | `{state:"requested", requestedBy:"r5_lead"}` | 200 |
| C-SOD-02 | LEAD | `requestedBy:"r5_lead2"` (someone else's name) | 403 `A request has to be made in your own name.` |
| C-SOD-03 | AUD | any remediation PUT | 403 `Your role (Security Auditor) can't change remediation.` (`:1960`) |
| C-SOD-04 | LEAD2 | while LEAD's renewal is pending (`state:"accepted", pendingRenewal:true`), change a **different** finding and save | should be 200. **N-01 root cause:** the condition at `:1129` fires for every *unchanged* accepted+pendingRenewal entry, so any other user's save → 403. **BUG** |
| C-SOD-05 | LEAD | withdraw your own request (`requested` → null) | 200 |
| C-SOD-06 | LEAD | clear someone else's request | 403 `Only an administrator can reject someone else's request.` |

## Decisions (accept risk / false positive)
| ID | Who | Change | Expected |
|---|---|---|---|
| C-SOD-10 | LEAD | `state:"accepted"` or `"fp"` | 403 `Only an administrator can accept risk or mark a false positive. Request it instead.` |
| C-SOD-11 | ADMIN | accept with no prior request (sod on) | 403 `Separation of duties: someone else has to request this…` |
| C-SOD-12 | ADMIN | approve **their own** request | 403 (same message). In the UI: toast `N request(s) are yours` (`App.tsx:1668`) |
| C-SOD-13 | ADMIN | approve LEAD's request with `approvedBy:"r5_admin2"` | 400 `An approval has to be recorded in your own name.` |
| C-SOD-14 | ADMIN2 | approve LEAD's request correctly | 200; `approvedBy=r5_admin2`, plus an audit entry |
| C-SOD-15 | ADMIN | accept with `until` = yesterday | 400, but the message says `…can last at most N days…`, which is wrong copy for a past date (**N-06**) |
| C-SOD-16 | ADMIN | accept a critical finding with `until` = today+30 / +31 | 200 / 400 (`maxDays.critical=30`). Repeat for high (90), medium (180), low (365) |
| C-SOD-17 | ADMIN | policy `maxDays.high=0`, then accept a high finding | `0` is falsy, so the code falls back to the **minimum** of all maxDays (`:1214`). Record it; **BUG?** if 0 was meant to mean "never" |
| C-SOD-18 | ADMIN | revoke or clear an approved exception | 200; LEAD doing the same → 403 `Only an administrator can revoke or clear…` |
| C-SOD-19 | LEAD | change `cvssVector` | 403 `Only an administrator can re-score a finding.` |
| C-SOD-20 | ADMIN | renewal approved with an empty reason | 200. The server never checks the reason (**N-05**) |
| C-SOD-21 | policy `sod:false, twoPerson:true` | ADMIN accepts a critical/KEV finding without a request | 403 `Two-person rule: critical and KEV decisions need a request from a second person.` |
| C-SOD-22 | same policy | ADMIN accepts a **medium, non-KEV** finding alone | 200 (the two-person rule covers critical/KEV only) |
| C-SOD-23 | any | a key that isn't in the scans (unknown finding) | treated as critical/KEV (`critOrKev = !fact`) |

## VEX false-positive path: H-02 (`:1166-1186`)
The VEX path skips both the own-name rule and SoD. It is taken when `state:"fp", by:"VEX", vexId` is non-empty and there is no `approvedBy`.
| ID | Who | Change | Expected |
|---|---|---|---|
| C-VEX-01 | ADMIN | finding **with** CVE-X; `vexId:"anything"` | 403/400. vexId must contain one of the finding's CVEs |
| C-VEX-02 | ADMIN | finding with CVE-X; `vexId:"junk CVE-X"` | **200**. The match is a substring check, with no VEX statement behind it. **BUG (High, SoD bypass)** |
| C-VEX-03 | ADMIN | finding **without CVEs** (e.g. a config issue); any vexId | **200**. `factCves.length===0` means any vexId passes. **BUG (High)** |
| C-VEX-04 | LEAD | the same as 02/03 | 403 (admin only) |
| C-VEX-05 | ADMIN | after 02/03 | is the finding gone from every count (§5.2) with no audit entry naming a real VEX doc? Is there one entry per change, attributed to the admin? |

## Report approval (`checkEngagement`)
| ID | Who | Change | Expected |
|---|---|---|---|
| C-REP-01 | LEAD | engagement `status:"Approved"` | 403 `Only an administrator can approve the report.` |
| C-REP-02 | ADMIN | approve with `approvedBy` set to another user | 400 `An approval has to be recorded in your own name.` |
| C-REP-03 | ADMIN | edit engagement fields, then approve | 403 `Separation of duties: whoever edits the report can't also approve it.` (lastEditor = engagement `updated_by`) |
| C-REP-04 | ADMIN | edit a field **and** approve in the same PUT | 403 (content changed) |
| C-REP-05 | ADMIN | edit **only the report store** (exec summary, sections), then approve the engagement that LEAD last edited | **likely 200.** `lastEditor` only tracks the engagement store, so an admin who wrote the report text can approve it. **BUG? (SoD gap)** |
| C-REP-06 | ADMIN2 | approve after LEAD edited | 200 |
| C-REP-07 | LEAD | approved report → set `status:"Draft"` or `"In review"` | **200.** Leaving `Approved` is never checked (`if (n.status !== "Approved") return`) (**N-07**) |
| C-REP-08 | LEAD | approved report → change a field but keep `Approved` | 403 `The report changed after approval; save it as In review…` |
| C-REP-09 | LEAD | approved report → edit the **report store** (exec summary) | 200, **and** the server flips the engagement to `In review`, clears `approvedBy`/`approvedAt`, writes audit `REPORT_WITHDRAWN`, and returns `engagementVersion` (`:2026-2062`). Changing only `theme`, or setting `hidden` to `{}`, must **not** withdraw it |
| C-REP-10 | UI | after C-REP-09 | the Report view shows "In review" immediately, with no stale "Approved" badge and no 409 on the next engagement save |

## Imports (N-26)
| ID | Who | Steps | Expected |
|---|---|---|---|
| C-IMP-01 | ADMIN | `POST /api/workspaces/:ws/import` with a remediation entry `{state:"accepted", requestedBy:"r5_admin", approvedBy:"r5_admin"}` | the import bypasses `checkRemediation`: a self-approved exception gets restored (**N-26**). Expected: re-validate, or flag it in audit |
| C-IMP-02 | ADMIN | import with `format: 1` | 400 `This isn't a VAPTLens backup (format 2).` |
| C-IMP-03 | ADMIN | import evidence with 51 items, or a non-image URL | 400 `Imported evidence list too long…` / `Invalid imported evidence image URL.` |
| C-IMP-04 | ADMIN | import `{"__proto__":{"isAdmin":true}}` inside stores | no pollution: `({}).isAdmin` stays undefined on the server (check via the next request's behaviour) and in the client after load |

## Client ↔ server parity
| ID | Steps | Expected |
|---|---|---|
| C-PTY-01 | for each 403 above | the UI must prevent the action, or show the server's message. It must **never** leave the board or card in the new state with a success toast (**N-03**). After a refusal the store is blocked (`store.ts:254`), so check that the user is told to reload |
| C-PTY-02 | a refused Kanban move | no `PATCH … moved` audit entry is left behind (**N-02**) |

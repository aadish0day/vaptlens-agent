# CASES: approvals, tokens, n8n webhooks (P07)
Source: `server.mjs`:
- request route `:3272-3396`
- decide route `:3399-3455`
- `applyApprovalDecision` `:3086-3165`
- webhook, escalate and retests routes `:3456-3666`
- state tables in `server/workflows/approval.mjs`

| ID | Who | Steps | Expected / code fact |
|---|---|---|---|
| C-APR-01 | LEAD | `POST /api/approvals/request` (valid) | 201 `{approvalId, status:"pending", expiresAt, approveUrl, rejectUrl, dispatchStatus}`. **The requester receives both signed decision links in the response.** Opening `approveUrl` approves the request, and `decided_by` is recorded as the approver's email. This is the root cause of **H-01**. **BUG (High)** |
| C-APR-02 | LEAD | request as AUD | 403 (role); TEMP → 403 `must_change` |
| C-APR-03 | LEAD | `title` empty; `approverEmail` = `""`, `x` | 400 `title is required` / `Valid approverEmail is required` |
| C-APR-04 | LEAD | `approverEmail` = `"@"` and `"a@b"` | **201.** The only check is `includes("@")`. **BUG? (Low)** |
| C-APR-05 | LEAD | `approverEmail: "a@x.test\r\nBcc: evil@x.test"` | check the n8n execution and the Mailpit headers: is there an extra recipient? (SMTP header injection) |
| C-APR-06 | LEAD | `assetRef`: `10.0.0.5`, `a@b.co` / `2001:db8::1`, `db01.prod-corp.com` | first two → 400 `Unredacted assetRef is not allowed`. The IPv6 and FQDN values **pass** (`RAW_IPV4_RE`/`RAW_EMAIL_RE` only, `:3292`). **BUG (B-01 family)** |
| C-APR-07 | LEAD | `title`/`aiReasoning` containing real hosts and IPs (UI path) | check what reaches the email: **N-16** said it goes out unmasked |
| C-APR-08 | LEAD | `severity:"<b>x</b>"`, `ssvcDecision:"<img src=x>"`, `riskScore: 1e9 \| -5 \| "abc"` | strings sliced to 24 chars and escaped in the email and UI. riskScore clamped to 0–100; `abc` → 0 |
| C-APR-09 | LEAD | `ttlHours`: 0, 1, 168, 169, `abc` | clamped 1–168: 0 → 72 (`0 \|\| 72`), 169 → 168, `abc` → 72 |
| C-APR-10 | LEAD | `workspace` you aren't a member of | 403. A missing workspace defaults to `"Default"`: does `Default` exist, and who can see it? |
| C-APR-11 | [shell] | request with `Host: sync` (allowed by default `ALLOWED_HOSTS`) through nginx, and directly if reachable | links are built from the `Host` header (`:3337`), so check whether the email can carry `http://sync/...` or another allowed host. Link-host injection, limited to allowed hosts |
| C-APR-12 | any | open approve and reject links in a blank tab (`Sec-Fetch-Site: none`) | approve → 200 HTML. Reject token on the same approval → 409 `Approval already decided (approved)` |
| C-APR-13 | any | click the link **inside Mailpit** (`:8025` → `:8080`, `same-site`) | 403 `Cross-site requests are not allowed` (**N-04**) |
| C-APR-14 | any | open the link from a **different site** (e.g. a `data:` page with the link, simulating webmail) | `Sec-Fetch-Site: cross-site` → **403**. Real email clients will never be able to approve. **BUG (High for the product)**: the decide route needs a cross-site exemption or a landing page |
| C-APR-15 | any | expired token (`ttlHours:1`, wait, or tamper `exp`) | 410 `Approval link is expired` |
| C-APR-16 | any | flip one char of the token / of the HMAC | 400 `Approval link is <reason>` |
| C-APR-17 | any | approve token of approval A with approval B's id (cross-approval) | 400 `Invalid token for decision` (hash mismatch) |
| C-APR-18 | any | reuse an approve link | 409 `Approval already decided (approved)` |
| C-APR-19 | any | `Promise.all` two approve requests on the same token, and approve + reject at once | `applyApprovalDecision` checks the status first (`:3095`), then runs `UPDATE … WHERE id = $6` **with no status condition in the UPDATE and no row lock** (`:3111`), so two requests can both pass the check. Expect exactly one winner; if two tickets/retests or two audit rows appear → **BUG (race)** |
| C-APR-20 | any | `retestDays`: −5, 0, 1e9, `abc` | `max(1, Number \|\| 7)`: −5 → 1 day; 0 → 7; `abc` → 7; **1e9 → `Invalid Date` → `toISOString` throws → 500 inside the transaction**. **BUG?** |
| C-APR-21 | any | `disposition`: `false_positive`, `<script>`, empty, on a reject link | only `false_positive` is kept; anything else → `accepted_risk` |
| C-APR-22 | any | a 10 KB `reason` | `reason` is sliced to 1000, but a 10 KB URL → nginx **414** (**N-15**). Expect a clear error page |
| C-APR-23 | any | open the decide URL with `Accept: application/json` or `?format=json` | a JSON body instead of HTML; both carry `no-store` + nosniff |
| C-APR-24 | any | link prefetch (Mailpit or a browser preview) | a GET that mutates. Check whether merely previewing the mail decides the request |
| C-APR-25 | — | status `escalated` | decidable like `pending` (`:3095`). It is **missing from `APPROVAL_STATUSES`** in `approval.mjs:30`: state-table mismatch. Log it |
| C-APR-26 | — | withdrawing a request | **no route sets `cancelled`**, so a pending request can never be withdrawn. Product gap; re-confirm |
| C-APR-27 | n8n stopped | request | 201 with `dispatchStatus:"failed"`; status stays `pending` forever (**N-17**). The UI must say the email wasn't sent and offer a resend |
| C-APR-28 | [shell] | `POST /api/approvals/webhook` with no signature, a wrong one, a stale timestamp, or a replay | 401 `Invalid or missing X-VAPTLens-Signature`. A replay of a valid one → 409 or rejected |
| C-APR-29 | [shell] | webhook with a valid signature but no `decision` / `decision:"maybe"` | 400 `approvalId and decision ('approved' \| 'rejected') are required` |
| C-APR-30 | [shell] | `/api/approvals/escalate`, `/api/retests/check` with a bad or missing secret | 401; with a good one → escalated/reminded counts, and the Mailpit mail arrives |
| C-APR-31 | [shell] | n8n `/webhook/vaptlens-retest` with an invalid body | expected 400 `validation_error`; run-2 got 200 (**N-18**) |
| C-APR-32 | ADMIN | `GET /api/approvals` from EVIL for `r5-ws-main` | 403; no tokens or token hashes in any list response |
| C-APR-33 | any | after every decision | `GET /api/audit/:ws/verify` ok; `APPROVAL_REQUESTED` and the decision entries are present; the n8n `recordWorkflowExecution` payload stores `[signed]` instead of the URLs |

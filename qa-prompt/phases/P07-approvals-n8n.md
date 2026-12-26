# P07: Approvals, n8n & Mailpit (T0, SERIAL ONLY; CARRY P7-23)
Load: `core.md`, `ref/states-oracles.md` (Approval machine only), `ref/api-limits.md` (approval rows). **Cases:** `cases/spec-and-changes.md` (C-CHG-35), `cases/cli-neo.md` (C-CLI-07 before the first n8n row; C-NEO-05 at the end of the phase), `cases/approvals.md`. Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in the browser

## Setup check
- n8n is at `:5678`, and its owner is set (N-14).
- These workflows are active: `critical-approval`, `escalation`, `retest-scheduler`.
- Credentials are bound: Webhook Header Auth, API Header Auth, SMTP → mailpit.

## End to end
1. Request an approval in the UI. Check that `POST /api/approvals/request` goes out, the n8n execution log shows a run, and a mail arrives in Mailpit.
2. Check the mail:
   - no real hostnames or IPs (N-16)
   - correct `Host:Port` links
   - escaped HTML
3. Click Approve **inside Mailpit**. N-04: is `Sec-Fetch-Site: same-site` refused with 403?
4. Paste the same link into a blank tab (`Sec-Fetch-Site: none`).
5. Inbox and Priority update, and `/api/audit/:ws/verify` reports valid.
6. Repeat steps 1–5 for Reject.

## Tokens & abuse
- **Bad tokens:**
  - expired → 410
  - tampered HMAC → 400
  - reused → 409
  - an approve token used to reject → 400
  - missing token
  - a token from another approval, or from another workspace
- **H-01:** the requester redeems their own token.
- **Transitions:** test every pair in the Approval machine.
- **Mutation by GET:** a double-click, and link prefetch.
- **Bad parameters:**
  - `retestDays`, with the values from the boundary table
  - `disposition=<script>`
  - a 10 KB `reason` (N-15)

## Races
- Fire an approve **and** a reject on the same token with `Promise.all`, then do the same with two approves. Exactly one call may win, with exactly one audit entry.
- **Two-person rule:** the secondary approver is required, and one person can't fill both roles.

## Withdraw
- Find a path to `cancelled`. If none exists, log a product gap.

## Webhooks (`[shell]` + browser)
- **n8n webhooks:** `POST /webhook/vaptlens-approval` and `/webhook/vaptlens-retest` with invalid bodies must return `400 validation_error` with `details` and `request_schema` (N-18).
- **sync failure:** simulate one. Expect `maxTries: 3`, then `502 upstream_error`, and the Error Workflow fires.
- **Server webhooks:** `/api/approvals/webhook`, `/escalate` and `/api/retests/check`. Send each of these:
  - no secret, a wrong secret, a bad HMAC, a stale timestamp
  - a replayed request
  - malformed JSON, a non-JSON body (expect 415?), a 64 MB body
  - a target in another workspace

## Escalation & retest mail (CARRY)
- Shorten an SLA so a request is overdue. Call `/api/approvals/escalate` with the secret via `[shell]` (don't wait for the hourly run). The escalation mail must arrive.
- Same for the retest scheduler and `/api/retests/check`.

## Failure recovery
- Stop n8n and request an approval. N-17: is the UI honest about what happened? Is the request queued or lost?
- Start n8n and check that it recovers.
- Repeat with Mailpit.

**Exit:** token matrix and race results recorded · `phase-07-approvals.md` written.

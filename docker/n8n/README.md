# n8n Workflow Automation Integration

VAPTLens Agent connects to a containerized **n8n** instance to manage multi-step critical finding approvals, SLA escalations, and retest verification reminders.

## Quick Start

1. Set the optional webhook environment variables in `.env` so the `sync` API service can dispatch signed webhook events to n8n:

   ```env
   N8N_WEBHOOK_URL=http://n8n:5678/webhook/vaptlens-approval
   N8N_WEBHOOK_SECRET=<generate with: openssl rand -hex 32>
   ```

2. Start the stack (`web`, `postgres`, `sync`, `mailpit`, and `n8n` all start automatically):

   ```bash
   docker compose up -d --build
   ```

   n8n will be available on loopback at `http://127.0.0.1:5678` (with `N8N_SECURE_COOKIE=false` for local HTTP access and persistent state stored in the `n8n-data` volume), and Mailpit's inbox UI at `http://127.0.0.1:8025`.

## Required n8n Credentials

No secrets, passwords, or API keys are stored in the workflow JSON templates. Before testing or activating any workflow, create the following credentials in the n8n UI (**Credentials → Add Credential**) and bind them to each matching node:

| Credential Name (Suggested) | Exact n8n Credential Type | Used By | Purpose |
|---|---|---|---|
| `VAPTLens Webhook Header Auth` | `httpHeaderAuth` (**Header Auth**) | `Webhook` triggers in `critical-approval.json` and `retest-scheduler.json` | Validates inbound webhook requests from VAPTLens (header e.g. `X-Webhook-Secret` matching `N8N_WEBHOOK_SECRET`). |
| `VAPTLens API Header Auth` | `httpHeaderAuth` (**Header Auth**) | `HTTP Request` nodes in all 3 workflows | Authenticates outbound requests to `http://sync:8787/api/...` inside the Compose network. |
| `VAPTLens SMTP` | `smtp` (**SMTP**) | `Send Email` nodes in all 3 workflows | Dispatches manager approval emails, SLA escalation notices, and analyst retest reminders. |

> **Important:** After importing a workflow, open every `Webhook`, `HTTP Request`, and `Send Email` node and explicitly select the corresponding credential you created, then update `fromEmail` on the SMTP nodes for your mail domain.

## Importing the Workflows

The 4 templates (plus `error-alerts.json`) are mounted read-only inside the n8n container at `/home/node/workflows`:

- **Via n8n UI:** Open `http://127.0.0.1:5678`, click **Add Workflow → ... → Import from File**, and select each file from `docker/n8n/workflows/`.
- **Via CLI:**

  ```bash
  docker compose exec n8n n8n import:workflow --input=/home/node/workflows/critical-approval.json
  docker compose exec n8n n8n import:workflow --input=/home/node/workflows/escalation.json
  docker compose exec n8n n8n import:workflow --input=/home/node/workflows/retest-scheduler.json
  docker compose exec n8n n8n import:workflow --input=/home/node/workflows/approval-outcome.json
  ```

After binding credentials, configure an **Error Workflow** in n8n Settings for unattended schedules (`escalation.json` and `retest-scheduler.json`), verify each node, and toggle each workflow **Active**.

## Workflows

### 1. Critical Finding Approval (`workflows/critical-approval.json`)

- **Trigger:** `POST /webhook/vaptlens-approval` (`httpHeaderAuth`).
- **Validation:** `Validate Schema` (Set IIFE) + `If Params Valid` validates `findingId`, `title`, `severity`, `riskScore`, `aiReasoning`, `managerEmail`, `approveUrl`, and `rejectUrl`. Invalid payloads return HTTP `400` (`validation_error` with `details` and `request_schema`).
- **Processing:** Emails the manager with AI triage reasoning, composite risk score, and signed single-use `approveUrl` / `rejectUrl` buttons, then posts confirmation to `POST http://sync:8787/api/approvals/webhook`.
- **Error Handling:** `Send Approval Email to Manager` and `Callback VAPTLens Approval API` use `retryOnFail: true` (`maxTries: 3`, `waitBetweenTries: 5000`) and `onError: "continueErrorOutput"`, routing failures to a sanitized HTTP `502` (`upstream_error`) response; success returns HTTP `200`.

### 2. SLA Escalation (`workflows/escalation.json`)

- **Trigger:** `Schedule Trigger (Every 1 Hour)`.
- **Processing:** Calls `POST http://sync:8787/api/approvals/escalate` (`httpHeaderAuth`). When `escalated` items are returned (`> 0`), splits them out and emails each secondary approver via `smtp`. For n8n's call each item carries the second approver's own signed `approveUrl` / `rejectUrl` (minted then; the request mail's links keep working), and the mail says what to do; a decision through them is recorded as the second approver (`decided_by`). A signed-in check from the Priority page gets no links.
- **Error Handling:** HTTP Request and SMTP nodes use `retryOnFail: true` (`maxTries: 3`, `waitBetweenTries: 5000`) and `onError: "continueErrorOutput"` wired to `Capture Escalation Error`.

### 3. Retest Scheduler (`workflows/retest-scheduler.json`)

- **Triggers:** `Schedule Trigger (Daily)` (09:00) and on-demand `POST /webhook/vaptlens-retest` (`httpHeaderAuth` + Set IIFE schema validation returning `400` on invalid input).
- **Processing:** Calls `POST http://sync:8787/api/retests/check`. If `dueFindings` (or `dueCount`) `> 0`, splits due/still-open findings and emails the assigned analyst via `smtp`.
- **Responses & Errors:** HTTP Request and SMTP nodes use `retryOnFail: true` (`maxTries: 3`, `waitBetweenTries: 5000`) and `onError: "continueErrorOutput"`. Webhook-triggered runs return structured `200` or sanitized `502` JSON; scheduled runs complete or capture sanitized error metadata without calling `Respond to Webhook`.

### 4. Approval Outcome (`workflows/approval-outcome.json`)

- **Trigger:** `POST /webhook/vaptlens-approval-outcome` (`httpHeaderAuth`), called by VAPTLens after every approve/reject (signed link or webhook). The URL is `N8N_OUTCOME_WEBHOOK_URL`, else `N8N_WEBHOOK_URL` with `vaptlens-approval` replaced by `vaptlens-approval-outcome`.
- **Processing:** Answers `202`, then emails `notifyEmails`: the approver, the second approver once the request was escalated, and `APPROVAL_NOTIFY_EMAIL` (else `RETEST_NOTIFY_EMAIL`). VAPTLens users have no email address, so the requester sees the outcome in the app's Inbox instead.
- **Errors:** a failed mail never undoes the decision. It is reported back (`approval_outcome_failed` → audit `APPROVAL_DISPATCH_FAILED`) and fails the run for the Error Alerts workflow.

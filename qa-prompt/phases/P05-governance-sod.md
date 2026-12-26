# P05: Governance, SLA, remediation, retest, metrics, report & SoD (T0)
Load: `core.md`, `ref/states-oracles.md`, and `phase-05-states.md` from P00. **Cases:** `cases/exports-evidence.md` (download rows), `cases/views.md` (SLA, Metrics, Remediation, Report, Governance sections), `cases/sod-governance.md`, `cases/engine-oracle.md` (SLA/risk rows). Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in the browser

## Governance
- **Board summary:** Copy (check `log.clip`) and Full report.
- **Exception lifecycle:**
  1. Lead requests an exception.
  2. Admin approves it.
  3. It expires.
  4. It is renewed with a reason. Also try renewing with an empty reason (N-05).
  5. It is revoked.
- **Frameworks:** Evidence CSV, "Use its SLA windows".
- **Policies:** Admin can edit. Lead and Auditor must be refused in the UI and via `PUT /api/stores/:ws/policy` → 403.
- **RiskMoney:** recompute the ALE for 3 findings by hand.

## SLA
- Edit the windows, including `NaN`, 0, negative values and 10000. Check Defaults, Save, Cancel and CSV.
- Countdowns and the breached list must match your hand calculation. Include historical KEV dates and open findings from earlier batches.
- **Pause:**
  - with and without a reason
  - Resume / Cancel
  - paused findings are honoured in every metric
- **Calendar:** 8 weeks. Open the `.ics` and check `DTSTART` and the timezone.
- **Edge dates:** month end, Feb 29, DST changes in `America/New_York` vs `Asia/Kolkata`.

## Remediation & retest
- **Kanban:** move cards through all 4 columns by mouse **and** keyboard. Check the team and card filters.
- N-01, N-02, N-03: a refused or conflicting move must roll back, write no audit entry and show no success toast.
- **Campaigns:** CRUD, Jira CSV, Complete, Awaiting re-scan, Undo.
- **Retest:**
  - pickers, Swap A↔B
  - diff vs the oracle; Audit CSV
  - CsvBox paste / preview / download
  - Check Due Retests; Scheduled Retests

## Metrics
- Every chart vs the oracle.
- Goals CRUD with Undo, the SLA matrix, KPIs CSV, weekly digest (Copy, `.md`).

## Report exports
**Setup:** fill the Engagement modal, then go through the themes, section toggles, and exec summary Edit/Done/Reset.

**Download every variant with Playwright (`page.waitForEvent('download')`):** DOCX ×2, PDF ×2, HTML ×2, ZIP ×2, CSV ×2.

**Open each file** with `unzip`, `pdftotext` or the PDF skill, and check:
- **Content:**
  - it matches the screen; charts render; no blank pages; no truncated text
  - `approvedBy` is correct
- **Safety:**
  - XSS payloads are inert
  - internal analyst notes are **not** in the DOCX
  - ANSI codes and `\x00` don't corrupt the DOCX XML
  - CSV cells are formula-safe, including leading whitespace, newlines and pipes
- **Format:**
  - the PDF has a text layer (N-13)
  - filenames are safe

## Separation of duties (SoD)
Test each case two ways: through the UI, and with a crafted `PUT /api/stores/:ws/remediation|engagement` sent from the console.
- **Acting as someone else:** request or approve in another user's name (`requestedBy` / `approvedBy`).
- **Self-approval:**
  - approve your own exception or false-positive request
  - approve a report you edited yourself
- **Lead overreach:**
  - reject someone else's request, or re-score a finding
  - edit the SLA or policy store directly
- **Approved report:** edit it without it resetting to In Review (N-07).
- **H-02:** mark a false positive "by VEX" with no VEX statement.
- **N-26:** an import that carries a self-approved exception.

## Illegal transitions
- Every pair in the state tables (both files).
- Also: approve an expired exception; renew without a reason; complete a campaign whose findings are unverified.

**Exit:** state tables tested · every export opened · SoD matrix filled · `phase-05-governance.md` written.

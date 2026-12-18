# REF: state machines, oracles, cross-view consistency

## State machines (`server/workflows/approval.mjs`)
Test every from→to pair:
- **Legal:** expect a 2xx and exactly one audit entry.
- **Illegal:** expect a 4xx, with no state change and no audit entry.
- **Unreachable by any endpoint:** mark `N/A (unreachable)` and name the endpoints you checked.

| Machine | Legal transitions |
|---|---|
| Approval | pending→approved/rejected/expired/cancelled · approved→cancelled · rejected→pending · expired→pending/cancelled · cancelled→none |
| Ticket | pending_dispatch→open/dispatch_failed/closed · dispatch_failed→pending_dispatch/open/closed · open→in_progress/resolved/closed · in_progress→resolved/open/closed · resolved→closed/reopened · reopened→in_progress/resolved/closed · closed→reopened |
| Retest | requested→scheduled/running/fixed/still_open/failed/cancelled · scheduled→running/fixed/still_open/failed/cancelled · running→fixed/still_open/failed/cancelled · still_open→requested/scheduled/running/fixed/cancelled · failed→requested/scheduled/running/cancelled · fixed→requested · cancelled→none |

**Withdrawing a request:** `cancelled` exists, but run-2 found no route that withdraws an approval request. Find which endpoint reaches `cancelled`, if any.

**Client-side lifecycles:** in P00, read `decideRequest` (App.tsx), `checkRemediation` and `checkEngagement` (server), and write out the full state tables for these, then test them like the machines above:
- finding / Kanban status
- exception: request → approve → expiry → renewal → revoke
- report: Draft → In Review → Approved
- campaign: active → awaiting re-scan → complete

## Oracles (`oracle/`, standalone; never import app code)
For each fixture, output JSON with:
- raw row count; post-dedupe count; duplicates across files
- counts by severity
- unique hosts and CVEs; CVSS per finding; KEV and EPSS flags
- SLA due date and breach status for a fixed `AS_OF`
- ALE per finding and per BU

**Known gap:** run-2 reported `175 normalized · 170 unique (5 duplicates)`, but the header showed `ACTIVE 164`. The oracle must account for every one of the 6 findings between 170 and 164.

## Consistency matrix: the same number everywhere
| Metric | Must agree with the oracle |
|---|---|
| Active findings | rail tile · Dashboard KPI · Findings counter · Metrics backlog · Report exec summary · CSV row count |
| Critical / KEV | rail · Dashboard · Findings filter · Priority quadrants · Report |
| Past SLA | rail · SLA breached list · Metrics · Report · `.ics` events |
| Hosts | Assets leaderboard · Network nodes · HostDrawer · Dashboard host filter |
| ALE | RiskMoney · Board summary · Report · RiskMoney CSV |
| Retest diff | Retest groups · Audit CSV · oracle diff |

Re-check the matrix after each of: deleting a scan, a VEX import, a status change, an exception approval, an SLA pause, and applying a filter (filtered numbers must be labelled as filtered).

Any mismatch is a FAIL, Medium or higher.

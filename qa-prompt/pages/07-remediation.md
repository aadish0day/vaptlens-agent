# Remediation Board (C-PREM)

Views: `src/app/views/remediation/`. Columns: To Do, In Progress, In Review, Remediated (waiting for a re-scan).

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PREM-01 | Column counts | against statuses in the export | match; "not assigned" + "team assigned" = To Do |
| C-PREM-02 | Every card reachable | scroll each column | the count in the header can all be seen |
| C-PREM-03 | Move by buttons | forward and back on one card | moves once per click; disabled ends say why; reload keeps it |
| C-PREM-04 | Move by drag and by keyboard | | same result; drop target shown |
| C-PREM-05 | Every move logged and undoable | audit trail, Undo | one entry each; Undo returns the card |
| C-PREM-06 | Team and text filters | each team, combined, reset | counts follow |
| C-PREM-07 | Card opens the finding | click title | details; back where you were |
| C-PREM-08 | Top fixes | counts and campaign | the findings a fix closes are exactly those listed |
| C-PREM-09 | Campaigns | create (no name, no date, past date, no findings), add, remove, complete, Jira CSV | messages clear; completing blocked until verified |
| C-PREM-10 | Rules | create, run on import, delete, bad regex | applies as written; preview count; no freeze |
| C-PREM-11 | Remediated then re-scanned | import a scan that still finds it | reopens as a regression with a note |
| C-PREM-12 | Auditor | every move | disabled with a reason; server 403 |
| C-PREM-13 | Large-data mode | | available, or a plain notice |

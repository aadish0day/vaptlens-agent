# Metrics & KPIs (C-PMET)

Views: `src/app/views/metrics/`. MTTR runs from first detection to the first scan that covered the host and no
longer found the issue.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PMET-01 | Fixed and MTTR | from the two scans: fixed set and days between dates | counts and days match |
| C-PMET-02 | SLA compliance | fixed within SLA / all fixed and open past due | formula stated on screen and matches |
| C-PMET-03 | Recurrence, regressions, pending verification | reopen one, mark one remediated | move accordingly |
| C-PMET-04 | Scan coverage | hosts in the latest scan / ever seen | matches |
| C-PMET-05 | Risk acceptance, KEV past due | accept one; check KEV rows | match |
| C-PMET-06 | Trend sentence | "backlog shrinking by N per scan", "cleared in N scans" | follows from the flow numbers; no absurd dates (say "not at this rate") |
| C-PMET-07 | Charts | burn-down, flow per scan, MTTR vs target, age, funnel, activity, expiring exceptions | each equals the oracle; labelled axes; a text alternative |
| C-PMET-08 | Severity filters and table rows | click each | the findings it names |
| C-PMET-09 | Goals | create each type, past deadline, scopes, edit, delete, Undo | progress right; kept after reload; Auditor can't |
| C-PMET-10 | Weekly digest and KPI CSV | copy, clipboard blocked, export | same numbers as screen |
| C-PMET-11 | Rows are keyboard reachable | clickable table rows | Tab and Enter work |
| C-PMET-12 | Single scan | `hostile` or one-scan workspace | says trends need two scans; no fake zeros |
| C-PMET-13 | Large-data mode | | available, or a plain notice |

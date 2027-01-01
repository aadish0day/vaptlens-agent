# Prioritization Matrix (C-PPRI)

Views: `src/app/views/priority/`. Risk ≥ 40 is high; effort ≥ 6 (1–10) is high.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PPRI-01 | Every finding in one quadrant | sum of four | equals active (or says which are left out) |
| C-PPRI-02 | Quadrant rule | recompute risk ≥ 40 from the export | counts match |
| C-PPRI-03 | Queue | click each quadrant | lists that quadrant only; empty says so |
| C-PPRI-04 | Apply dashboard filters | toggle with a filter on | numbers follow and say they are filtered |
| C-PPRI-05 | Effort and SSVC per row | a few | explained somewhere; stable after reload |
| C-PPRI-06 | Exposure and sensitivity selects | change | effect visible or explained; kept |
| C-PPRI-07 | Multi-agent triage | offline, with 0 findings | states it can't, or labels samples as samples |
| C-PPRI-08 | Manager email and approver | bad email, same as self | refused with a reason |
| C-PPRI-09 | Check SLA escalations | without n8n | says what happened; no false "sent" |
| C-PPRI-10 | Large-data mode | | available, or a plain notice |

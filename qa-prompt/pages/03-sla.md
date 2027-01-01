# SLA & RACI (C-PSLA)

Views: `src/app/views/sla/`. Windows: Critical 14 d, High 30 d, Medium 90 d, Low 180 d (stricter for some tiers),
from first detection or reopening to `AS OF`. Info, accepted and false positive have none.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PSLA-01 | Breached count | recompute due dates from the export | equals header, cards and list |
| C-PSLA-02 | Severity cards | breached per severity, window text | match, including tier-specific windows |
| C-PSLA-03 | Days left | three rows by hand | correct across month ends; negative shown as overdue |
| C-PSLA-04 | Compliance per scan | the trend | within-SLA share matches the rows of each scan |
| C-PSLA-05 | Breach cards and RACI cells | click each | opens findings with exactly that filter and count |
| C-PSLA-06 | RACI totals | per team | match owners and roles set on findings |
| C-PSLA-07 | Edit windows | 0, negative, text, huge, blank; save; defaults; cancel | invalid refused with a message; recalculates everywhere; audited; Admin only (also on the server) |
| C-PSLA-08 | Raise tickets for unassigned criticals | click, click again, Undo | exactly the number shown; button disabled after with a reason |
| C-PSLA-09 | Calendar | click each week | lists that week's findings; past weeks say overdue; dates consecutive, no gaps |
| C-PSLA-10 | `.ics` export | open in a parser | one event per finding with the due date; names escaped; time zone safe |
| C-PSLA-11 | Audit log link | open | the audit page, filtered sensibly |
| C-PSLA-12 | Pause and resume effect | pause one, reload | due date moves by the paused days, on this page and the table |
| C-PSLA-13 | Large-data mode | same workspace | same counts and lists, "first 50" stated |
| C-PSLA-14 | Missing features **[hand]** | | export of the breached list, email/notify owners, holidays/business days: note absences |

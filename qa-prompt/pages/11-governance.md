# Risk & Compliance (C-PGOV)

Views: `src/app/views/governance/`.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PGOV-01 | Framework cards | gaps, watch, pass of each | equal the controls listed inside |
| C-PGOV-02 | Control rows | open each Gap | its findings really map to that control |
| C-PGOV-03 | Use its SLA windows | apply, cancel | windows change everywhere, audited, Admin only, can be undone |
| C-PGOV-04 | Evidence CSV | per framework | rows match; formula-safe |
| C-PGOV-05 | Exception register | filter, select, request, approve (not own), renew, revoke, expiry, CSV | matches decisions in the table; two-person rule for Critical/KEV |
| C-PGOV-06 | Risk in money | recompute exposure for one host | formula stated; host total not above its parts; what-if not saved |
| C-PGOV-07 | Board summary | copy, full report | numbers equal the other pages |
| C-PGOV-08 | Policies | separation of duties, two-person, max days: toggle | enforced at once on screen **and on the server** |
| C-PGOV-09 | Non-admin | Lead, Auditor | policies hidden or read-only; server 403 |
| C-PGOV-10 | Claims wording **[hand]** | | never says "compliant"; says it supports an assessment |
| C-PGOV-11 | Large-data mode | | available, or a plain notice |

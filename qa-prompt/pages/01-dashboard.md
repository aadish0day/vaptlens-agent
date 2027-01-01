# Dashboard and findings table (C-PDSH)

Views: `src/app/views/dashboard/`, `src/app/views/findings/`, `src/ui/VulnTable.tsx`. Oracle: the findings CSV export
checked against the raw scan files, then every number computed from those rows.

## Numbers
| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PDSH-01 | Nothing lost on import | compare raw `.nessus` items (host, port, name) with the export | none missing, none invented, severities equal |
| C-PDSH-02 | Header strip | Scans, Active, Critical, SLA breached, Threat index | equal the oracle; same on every page |
| C-PDSH-03 | KPI cards and quick filters | Active (with "new this scan"), Critical, SLA breached, Hosts affected, KEV, Ransomware, 0-Day, EOL, Attack path, KEV overdue, > 6 months | each count equals the rows its click leaves |
| C-PDSH-04 | Every chart mark | click each bar, slice, cell, point | the table count equals the mark's value; a second click or the chip removes it |
| C-PDSH-05 | Every widget's totals | severity, hosts, SLA, per-batch trend, heatmap, OWASP, CVSS | totals add to the active count (false positives and accepted excluded, also in history charts) |
| C-PDSH-06 | Categories are right | OWASP, ATT&CK, EOL, exploitable, per finding, on real Nessus files | follow the vulnerability, not scan facts ("Credentialed scan: no", host OS) |
| C-PDSH-07 | Highest-risk card | first five | the five highest risks, ties stable after reload |
## Filters and views
| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PDSH-10 | Drop-down filters | Severity, Tool, Host, Business unit, Port; then two together | table and every widget agree; chips show each; one clear-all |
| C-PDSH-11 | First seen | 7 / 15 / 30 days, 6 months, All | counts follow the engine's date (`AS OF`) |
| C-PDSH-12 | Search | name, host, CVE, port, tag, rule id, `%`, `'`, 200 chars | finds what a user would expect; literal match; no result shows an empty state |
| C-PDSH-13 | Saved views | save, load, rename, delete; reload; another user | restores the filters exactly; private to the user |
| C-PDSH-14 | Filters after reload and page change | set, leave, return, reload | kept or cleared consistently, never applied without a visible sign |
## Widgets
| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PDSH-20 | New widget | each chart type × group × measure × split × sort × top | renders; numbers match; invalid combinations can't be saved |
| C-PDSH-21 | Templates | add every template | each shows data or says why not; no duplicates of ids |
| C-PDSH-22 | Edit, remove, Undo | on several | Undo puts it back in place; persists after reload |
| C-PDSH-23 | Move, resize, width | buttons and drag, at 1440 and 390 | keyboard alternative works; no overlap; layout persists per user |
| C-PDSH-24 | Export menu | every PDF and CSV entry | file matches the screen and filters |
## Findings table
| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PDSH-30 | Row opens downward | click a row; click again; keyboard Enter on the chevron | details under the row, no side panel; only one layout jump; focus kept |
| C-PDSH-31 | Sort | every header, both directions | correct order including numbers, `—`, dates; default is severity then risk; choice remembered |
| C-PDSH-32 | Queues | Active · Accepted & FP · Fixed | counts add up; Fixed shows the fix date and has its own export |
| C-PDSH-33 | Columns, density, group noise | each option | applied and remembered; grouped counts add to the total |
| C-PDSH-34 | Show more / paging | past 100 rows | every finding reachable; sort and selection kept |
| C-PDSH-35 | Advanced filter and library | rules with AND/OR, save, reuse | match count equals rows; bad input handled |
| C-PDSH-36 | Select and bulk bar | select all, assign team, status, tickets, validate, campaign, more, clear | acts on exactly the selected rows; one audit entry each; Undo restores all |
| C-PDSH-37 | Mark N remediated | confirm and cancel | names the count; cancel changes nothing; marked rows leave Active; a re-scan that still sees one reopens it |
| C-PDSH-38 | Export & Tickets | CSV, fixed CSV, OpenVEX, Jira, ServiceNow, Jira status sync | files valid; importing the OpenVEX back marks the same findings |
## Inside a finding
| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PDSH-40 | Description and evidence | a Nessus, a Burp and a Trivy finding | readable (paragraphs, not one block of scan facts); "Show all" works; CVE and reference links correct |
| C-PDSH-41 | Why this risk | recompute from the factors shown | equals the score; exploit facts shown are used or explained |
| C-PDSH-42 | Owner, RACI, status, validation, tags | change each, reload | kept; audit entry each; risk changes are explained |
| C-PDSH-43 | Ticket | raise, raise again, open board | one ticket; reference shown in table, board and export |
| C-PDSH-44 | SLA pause and resume | with and without a reason | reason required; days left freeze then continue; visible on SLA page |
| C-PDSH-45 | False positive and exception | request, as same admin try to approve, approve as second admin, reject, revoke, expiry | separation of duties held on screen and server; counts update everywhere |
| C-PDSH-46 | Notes and screenshots | add, `<script>`, 5 KB, image, huge file, non-image | literal text; limits stated; kept after reload and in evidence export |
| C-PDSH-47 | CVSS re-score | both versions | vector valid, score matches the standard, severity and SLA follow, can be undone |
| C-PDSH-48 | Intel, AI triage, explain | offline | disabled or says offline; no spinner forever |
| C-PDSH-49 | Save write-up to library | save, apply to another finding | text copied, editable |
## Scale
| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PDSH-60 | Parity | server mode on the same data | same header, severity and top-risk numbers as normal mode |
| C-PDSH-61 | Server-mode table | search, severity, sort, KEV only, breached only, open a row, decide | same rows as normal mode; decisions saved |
| C-PDSH-62 | 50k+ findings **[hand]** | lab data | no freeze over 1 s; every finding reachable; exports complete |

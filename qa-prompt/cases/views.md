# CASES: per screen (P01 sweep follow-up, P05, P09)

Sources: `src/app/views/<view>/*.tsx` plus `ref/controls/<area>.md`. Quoted strings are the app's real toast/banner text. If the copy doesn't appear, or differs, record it.

**Every view:**
- Run the P01 state matrix (data / empty / filtered-to-zero / loading / error / read-only) first.
- In each case, `RO_REASON` / `readOnly ?` / `ctx.isAdmin` mark the controls the Auditor or non-admins should see **disabled with a reason**.

## Dashboard (`dashboard/`)
| ID | Steps | Expected |
|---|---|---|
| V-DSH-01 | New widget → build one of every chart type × measure (pairwise: chart × measure × group × split × sort × top × layout) | renders without console errors; numbers = oracle using the C-ENG-70…75 rules; `"Widget saved"` |
| V-DSH-02 | Remove a widget → Undo | `"Widget removed"` → restored in the same place |
| V-DSH-03 | Reset layout | `"Layout reset"`; persists after reload; per-user (LEAD's ≠ ADMIN's) |
| V-DSH-04 | Saved views: save, rename/update, load, delete one, delete all | toasts `"View saved"`, `"View updated"`, `"View: …"`, `"All saved views deleted"`; Cancel leaves nothing behind; a 128-char or XSS view name is escaped |
| V-DSH-05 | Export PDF ×2 / CSV ×2 | `"Capturing dashboard…"` → `"Building PDF…"` → file. With `__qaFault` or a 100k dataset: `"Couldn't capture the dashboard"` / `"Couldn't build the PDF"` are readable, and the UI recovers |
| V-DSH-06 | Add a widget when the canvas is full | `"Scrolled to it at the end of the canvas."`, and focus moves to the new widget |
| V-DSH-07 | Every filter (Severity, Host, Port, Tool, BU, KEV, Attack path, First seen) | every widget, rail tile and `Findings` respects it; Reset clears all; filters survive navigation but not other users |
| V-DSH-08 | `r5-ws-empty` | `NoData` CTA opens Upload; no NaN, `undefined` or empty charts |
| V-DSH-09 | AUD | builder/edit/remove are hidden or disabled with a reason; AUD's own layout prefs still save (`prefs` is allowed) |
| V-DSH-10 | drag / resize with keyboard (if supported), at 390 / 768 | the grid stacks; nothing overlaps; the layout isn't corrupted when you return to 1440 |

## Assets (`assets/`)
| ID | Steps | Expected |
|---|---|---|
| V-AST-01 | **Import assets CSV** (CMDB): valid file with host, owner, BU, tier, exposure | `"N assets imported (owner, business unit, tier, exposure)"` + `"Risk, SSVC and attack paths recalculated."`; Risk/SSVC changes match C-ENG-20..34 |
| V-AST-02 | the same import with: an empty file / no host column / only invalid rows / formula cells / 10k rows / `tier=9`, `exposure=banana` | `"Empty CSV file"` / `"No assets found in CSV"` ("Check that the file has a host column…") / invalid values rejected or defaulted (record which) / `"Couldn't import assets"` stays readable |
| V-AST-03 | Alias a host to itself | `"A host cannot be aliased to itself"` |
| V-AST-04 | Alias A→B, then B→A (needs two hosts that stay separate: build them in a scratch workspace, since a chain run after V-AST-03 merges the second host away) | `"That name already points here the other way"` with the "Remove the alias on …" hint |
| V-AST-05 | Alias a host that other aliases already point to | `"Other aliases already point to …"`; no alias chains or cycles |
| V-AST-06 | After aliasing | merged host in leaderboard, Network, HostDrawer, Findings and exports; counts = oracle with aliases applied |
| V-AST-07 | Tier / BU / Exposure / CMDB filters + Reset; 3 CSV exports | exports respect the filters; formula-safe |
| V-AST-08 | HostDrawer → "Filter dashboard to this host" | the dashboard filter is set; Back returns to Assets |
| V-AST-09 | AUD | import / alias controls disabled with `RO_REASON` |

## SLA (`sla/`)
| ID | Steps | Expected |
|---|---|---|
| V-SLA-01 | Edit SLA windows (Admin only) → each severity × tier: 0, negative, `NaN`, 10000 → Save / Defaults / Cancel | invalid values blocked with a message; Defaults = `SLA_DEFAULTS`; Cancel discards; a `log("SLA", …)` audit entry on Save |
| V-SLA-02 | LEAD / AUD | "Edit SLA windows" restricted (`restricted={!ctx.isAdmin}`) |
| V-SLA-03 | "Assign unassigned criticals" primary button (dispatch) | disabled when there are none; AUD: restricted; assigns exactly the shown count |
| V-SLA-04 | Pause with a reason → `"SLA paused"`; Resume from the banner → `"SLA resumed"`; Pause with an empty reason | the banner reads `"SLA paused since <date> by <user>"`; is an empty reason allowed? (record it); C-ENG-03 math holds everywhere |
| V-SLA-05 | Breach cards / RACI cells / Breached findings button | each opens Findings with the matching filter (`slaStatus: Breached`, team) and the count matches |
| V-SLA-06 | Calendar: click each week cell; Export `.ics` | the cell toggles its list (`aria-pressed` or equivalent); disabled when empty; `.ics` per C-DL-07 |
| V-SLA-07 | Governance audit trail: CSV, Verify | CSV formula-safe; Verify OK, or `"Couldn't verify the audit log"` under a fault |

## Metrics (`metrics/`)
| ID | Steps | Expected |
|---|---|---|
| V-MET-01 | every chart vs oracle (burn-down, flow per scan, MTTR vs target, backlog by age, funnel, 26-week activity, expiring exceptions) | numbers match; MTTR uses `MTTR_TARGET` (critical 15 vs SLA 14: is the difference explained?) |
| V-MET-02 | Weekly digest Copy | `"Digest copied"` and `log.clip` equals the text; with the clipboard blocked → `"Copy blocked here"` / `"Select the text and copy it."` |
| V-MET-03 | Goals: create every type/measure, target, deadline in the past, tier/BU/KEV/attack-path scopes; edit; delete; Undo | progress math correct; a past deadline is flagged; AUD read-only |
| V-MET-04 | SLA matrix (per-tier inputs) | edits flow into SLA days (C-ENG-08); admin only? record it |

## Attack paths & Top fixes (`attack/`)
| ID | Steps | Expected |
|---|---|---|
| V-ATK-01 | graph, entry points, crown jewels, choke points | consistent with `buildAttackGraph` on the oracle data; empty-state text when there are no internet-facing hosts |
| V-ATK-02 | Create a campaign from a choke point and from TopFixes | `"Campaign created"` / `"Under Remediation → Campaigns."`; contains exactly those findings |
| V-ATK-03 | Explain with AI | C-AST-09; masked payload |
| V-ATK-04 | keyboard navigation of the graph; 390 px | nodes reachable; a list alternative exists |

## Priority (`priority/`)
| ID | Steps | Expected |
|---|---|---|
| V-PRI-01 | quadrants vs SSVC / risk | every finding is in exactly one quadrant; counts = oracle |
| V-PRI-02 | Request approval | `"Approval requested"`; with n8n down → still `"Approval requested"` but with `dispatchStatus:failed`, or `"Approval request failed"`. The text must say whether the email went out (N-17) |
| V-PRI-03 | Escalation check | `"Escalation check complete"` / `"Escalation check failed"` |
| V-PRI-04 | Prompt evaluation with **no findings** | uses built-in synthetic samples (Log4j2, Terrapin): the UI must label them as samples, not real findings |
| V-PRI-05 | n8n approvals panel | lists pending, decided and escalated items with correct statuses; tokens never shown |

## Remediation & Campaigns (`remediation/`)
| ID | Steps | Expected |
|---|---|---|
| V-REM-01 | Create a campaign with no name / no due date / no findings in scope | `"Campaign name is required"` / `"Due date is required"` / `"No findings in scope"` |
| V-REM-02 | Add findings already in the campaign | `"Nothing new to add"` |
| V-REM-03 | Remove a finding from a campaign | `"Removed from <name>"` + Undo |
| V-REM-04 | Kanban move by mouse and keyboard in all 4 columns; team / card filters | C-SOD + N-01/02/03; AUD buttons disabled with `RO_REASON` (N-19) |
| V-REM-05 | Jira CSV export; Complete; Awaiting re-scan | formula-safe; Complete blocked while findings are unverified (record the rule) |

## Network (`network/`)
| ID | Steps | Expected |
|---|---|---|
| V-NET-01 | topology, zone / port filters, Reset, node intelligence, Open host triage | subnets follow `subnetOf`; IPv6 / FQDN hosts placed sensibly; filters stack; Reset clears |
| V-NET-02 | `r5-ws-empty` | empty state with an Upload CTA |
| V-NET-03 | 66k / 100k findings | renders or degrades gracefully (no tab freeze) |

## Retest (`retest/`)
| ID | Steps | Expected |
|---|---|---|
| V-RET-01 | pick A/B, Swap, groups vs oracle diff | C-ENG / J09 |
| V-RET-02 | CsvBox Copy | `"CSV copied"`; with the clipboard blocked → `"Copy blocked here"` / `"The CSV text is selected below — copy it manually."`, and the text is actually selected |
| V-RET-03 | Check Due Retests / Scheduled Retests | lists `vl_retests` with due dates; AUD read-only |

## Report (`report/`)
| ID | Steps | Expected |
|---|---|---|
| V-REP-01 | Engagement modal: every field, a 10 KB text, XSS, Remove, Save / Cancel | escaped everywhere (modal, report, DOCX, PDF, HTML) |
| V-REP-02 | **Client logo upload** (`accept="image/*"`): PNG, **SVG with `<script>`**, a 20 MB image, a renamed non-image | stored as a data URL in the engagement store (the server doesn't validate it). The SVG must never execute (`<img>` only, including in the HTML export); a huge logo must not break the engagement save (8 MB / 64 MB caps); a broken file → `"Couldn't load logo"` |
| V-REP-03 | Approve as Admin (not the last editor) → then a Lead edits the exec summary | `"Report moved back to In review"` / `"Saved as In review."` (C-REP-09) |
| V-REP-04 | every download | `"Building Word document…"`, `"Building PDF…"`, `"Building evidence pack…"` → files; failures → `"Couldn't build the Word file"` / `"Couldn't build the PDF"` / `"Couldn't save HTML report"` / `"Couldn't build the evidence pack"` / `"Couldn't save the evidence pack"`, then the UI recovers |
| V-REP-05 | themes × section toggles | the hidden sections are really absent from every file format |

## Governance (`governance/`)
| ID | Steps | Expected |
|---|---|---|
| V-GOV-01 | Board summary Copy / Full report | `"Board summary copied"`; with the clipboard blocked → `"Select the text to copy it"` |
| V-GOV-02 | Admin requests a renewal of their own exception | `"Requested renewals wait for another administrator."` |
| V-GOV-03 | Admin requests an exception | `"Waiting for another administrator to approve."` |
| V-GOV-04 | Revoke | `"Exception revoked"`; admin only; affects counts at once |
| V-GOV-05 | Policies (admin only): SoD on/off, two-person rule, maxDays | C-SOD-11/21/22/16/17 change behaviour **immediately**; LEAD / AUD can't see or edit them (or see them read-only) |
| V-GOV-06 | Frameworks: Evidence CSV, "Use its SLA windows" | the SLA windows change to the framework's values, with an audit entry |
| V-GOV-07 | RiskMoney: ALE, by BU, top 10, what-if, CSV | ALE recomputed with C-ENG-60…64 (host total < sum of its findings); what-if is never persisted unless saved |

## Findings overlay (`findings/`)
| ID | Steps | Expected |
|---|---|---|
| V-FND-01 | Raise tickets for findings that already have them | `"All selected findings already have tickets"` |
| V-FND-02 | A decision that needs a reason, without one | `"Give a reason first"` |
| V-FND-03 | **Sync statuses from a Jira CSV export** (`syncJiraCsv`: columns `issue key`, `status`, `summary`, labels) | valid → `"Jira statuses synced"`; no changes → `"Nothing to change"`; bad file / missing columns / formulas / 50k rows → `"Couldn't read that Jira export"`. Done/Resolved issues move findings to Resolved, and they leave the active posture |
| V-FND-04 | Undo an action that can't be undone | `"Not undone"` explains why |
| V-FND-05 | Rules (`Rules.tsx`): create / edit / delete a rule with QueryBuilder; a rule that matches everything; an invalid regex | `applyRules` effect = expected; no ReDoS freeze (50 KB value) |
| V-FND-06 | Columns / density / group noise / queue / search with special characters (`"`, `\`, `(`, emoji) | no crash; search is literal |
| V-FND-07 | Show 200 more / Show all on 100k | responsive; VirtualList keeps keyboard focus |
| V-FND-08 | admin-only Detail actions (`ctx.isAdmin` at `Detail.tsx:1525-1558`): re-score, approve, decide | LEAD / AUD see them disabled with a reason; server confirms (C-SOD-19) |

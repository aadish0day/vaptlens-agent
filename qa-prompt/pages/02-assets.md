# Asset Inventory (C-PAST)

Views: `src/app/views/assets/`. Score: the worst finding's risk leads and each next one counts half
(`assetScoreOf`); bands Severe 850+, High 700+, Medium 500+, Low.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PAST-01 | Host list | compare with the hosts in the export | every host once; "N hosts ever scanned" matches |
| C-PAST-02 | Per-host counts | severities per row | equal the export rows of that host |
| C-PAST-03 | Asset score and band | recompute from the host's open risks | equal; meter, number and band agree |
| C-PAST-04 | Business-unit cards | hosts, open, critical, crown jewels, score | sums match the register; a click filters the list |
| C-PAST-05 | Crown jewels | Tier 1 count | equals the register |
| C-PAST-06 | Filters | host search, tier, exposure, BU, CMDB, combined, reset | list and counts follow; empty result explained |
| C-PAST-07 | Asset import | valid, empty, no host column, unknown tier/exposure values, unknown host, formulas, 10k rows | message names what was accepted and what wasn't; risk, SSVC and attack paths recalculate |
| C-PAST-08 | Import persists and is logged | reload; audit log | kept; one entry |
| C-PAST-09 | Asset exports | all three | columns complete, formula-safe, respect filters or say so |
| C-PAST-10 | Host drawer | open each tab | findings match the row; "Filter dashboard to this host" works and Back returns |
| C-PAST-11 | Edit a host **[hand]** | owner, BU, tier, exposure in the drawer | saved, recalculated everywhere, audited; Auditor can't |
| C-PAST-12 | Host aliases | alias to itself, A→B then B→A, chain, remove | refused with a reason; merged counts everywhere; removing splits back or says it can't |
| C-PAST-13 | Keyboard rows | open a host without a mouse | works |
| C-PAST-14 | Large-data mode | same workspace | same hosts, scores, counts |
| C-PAST-15 | Missing features **[hand]** | | sort the host list, search by owner, delete a stale host, bulk edit: note which are absent |

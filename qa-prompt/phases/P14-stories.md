# P14: End-to-end stories (T2, CARRY; run each as ONE scripted story)
Load: `core.md`, `ref/states-oracles.md`, **`cases/scenarios.md` (the main file for this phase: 20 journeys × variation operators V1–V7, 7 adversarial scenarios, 10 exploratory charters)**. The S-00x stories below are the minimum; the scenario matrix is the full run
**Browser:** BrowserOS neo (`core.md`, Browser model) for the stories and journeys. In Playwright: the V7g (time zone) variations. S-007's slow network uses `__qaFault` delays, because neo can't throttle the network.

| ID | Story |
|---|---|
| S-001 | Import scans A and B → dedupe → AI triage → request approval → approve via Mailpit → UI status → audit verify → export PDF, DOCX and CSV → open the files and check them against the oracle |
| S-002 | Import 2 scans → delete 1 → Dashboard, SLA, Assets and Metrics recompute (consistency matrix) |
| S-003 | Concurrent edit of the same finding from 2 origins → 409 → resolved |
| S-004 | Change a password → old sessions die. Delete a user → their sessions and access end immediately |
| S-005 | Stop n8n mid-approval → restart → approval state and audit stay consistent |
| S-006 | Export a workspace → import it into a fresh workspace → diff all 13 stores and the evidence |
| S-007 | Worst case: light theme + 390 px + slow network + 100k findings |
| S-008 | The Auditor attempts every write action via the UI and via console `fetch` |

**Personas to cover across the stories:**
- first-time admin, heavy returning admin
- Lead, Auditor
- anonymous visitor, malicious insider (EVIL)
- spam-clicker, careless user
- keyboard-only user, non-technical user

**Coverage matrix:** Feature × Role × Input size × Network state × Theme × Viewport. Mark every untested cell `NOT TESTED (reason)`.

**Exit:** `phase-14-stories.md` written.

# REF: run-2 open bugs (retest; record FIXED / STILL FAILING / CAN'T REPRODUCE with E1 evidence)
**The run-1/run-2 reports are not in the repo** (no `qa-report/` folder), so the one-line description below is all there is. Treat each ID as a hypothesis: reproduce it from its description, then record FIXED / STILL FAILING / CAN'T REPRODUCE. A row whose description is too thin to reproduce becomes `NT (no source)`. run-2 resolved N-12 and overturned N-20 (not bugs).

| ID | run-2 state | Phase |
|---|---|---|
| H-01 | Requester can redeem their own approve URL; the decision is recorded as the approver | P07 |
| H-02 | Admin marks a critical/KEV finding FP "by VEX" without a VEX statement | P05 |
| N-01 | A pending renewal makes every other user's remediation save fail with 403 | P05 |
| N-02 | A refused (403) or lost (409) Kanban move still writes an audit entry | P05 |
| N-03 | After a refused save the card stays moved and a success toast appears | P05/P09 |
| N-04 | Approve link clicked inside Mailpit → cross-site 403 | P07 |
| N-05 | A renewal with an empty reason returns 200 | P05 |
| N-06 | Wrong copy when the `until` date is in the past | P05 |
| N-07 | A Lead can set an approved report back to Draft | P05 |
| N-08 | Esc in Upload opens a native `confirm()` | P09 |
| N-09 | postgres has no `no-new-privileges` or `cap_drop`; n8n has no healthcheck; Mailpit has no auth | P12 |
| N-14 | n8n's owner could be claimed by anyone | P12 |
| N-10 | An admin can issue a non-temporary password | P03 |
| N-11 | `npm audit` reports vite (moderate) | P12 |
| N-13 | Report PDF is image-only (2.3 MB, no text layer) | P05/P11 |
| N-15 | A 10 KB reason returns 414 | P07 |
| N-16 | Approval email shows title and AI reasoning unmasked | P07 |
| N-17 | With n8n or Mailpit down, the approval stays pending forever | P07 |
| N-18 | The retest webhook returns 200 for an invalid body | P07 |
| N-19 | Auditor sees disabled Kanban buttons | P01/P09 |
| N-22 | Auditor can click Lookup MITRE / Sync NVD and gets a 403 toast | P01/P09 |
| N-21 | Landing says "Sign up", but only admins create accounts | P02 |
| N-23 | At 390 px, controls are under 24/44 px | P10 |
| N-24 | Switching to Dashboard takes 675 ms | P11 |
| N-25 | The audit entry for a Kanban move is lost during an outage | P13 |
| N-26 | An admin import restores a self-approved exception | P05/P08 |
| N-27 | A Lead can POST reserved audit actions | P08 |
| N-28 | Timeline mixes UTC and local times | P04 |
| N-29 | A 100k-row CSV freezes the tab for > 3 min with no progress or cancel | P13 |
| B-01 | Triage accepts an IPv6/FQDN `assetRef` | P06 |
| B-02 | Oversized audit/password bodies → nginx 502 instead of 413 | P08 |
| B-03 | `version: 1e20` → 500 | P08 |
| B-04 | The idle select shows 5 min while the server has 720 | P03 |
| B-05 | `/app` redirect drops `:8080` from `Location` | P02 |
| B-14 | `/nope` returns a 200 soft-404 | P02 |
| B-15 | The manifest is served as `application/octet-stream` | P02 |
| B-06 | Nessus and Nuclei findings for the same CVE on the same host and port aren't merged: run-2 saw CVE-2015-3306 counted 5 times and CRITICAL at 18 against about 11 distinct issues (fix idea then: a cross-source alias on host + port + CVE). Recovered from a run-2 session transcript on 2026-12-23. Run-3 P00 already saw it in one 7-file import: the same CVE on the same host and port 21 kept as two critical rows, one from Nessus and one from Nuclei | P04 |
| B-07 | A `.nessus` containing `]]>` is rejected as malformed | P04 |
| B-10 | A deep CycloneDX file overflows the stack | P04 |
| B-11 | A PNG renamed to `.nessus` is parsed as CSV | P04 |
| B-12 | A corrupt Nuclei line is skipped silently | P04 |
| B-08 | A locked account answers faster than an unknown user (enumeration) | P03 |
| B-13 | `/healthz` has no CSP or nosniff | P12 |
| B-16 | n8n DNS noise for `api.n8n.io` | P00 |
| B-17 | `npm test` times out on EPSS | P00 |
| B-18 | UsersModal buttons don't name the user | P03 |
| B-19 | Password rules are ASCII-only: a unicode passphrase can't be set (C-PW-05) | P03 |
| B-20 | The user directory lists every user to a Lead | P03 |
| B-21 | The login form is prefilled with the previous user (`vaptlens.lastUser`) | P03 |

**CARRY items** (not tested in run-2; mandatory this run):
- P14 stories run as scripted stories
- keyboard-only journey, `aria-live`, zoom, Lighthouse
- clickjacking, SSRF, `X-Forwarded-Host` in email links
- Reasoning Trace drawer; escalation email
- `stop web`, offline / slow network, JS disabled / cookies blocked
- responsive widths other than 390 and 768
- landing pointer / plates / reduced motion

# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Security analysts and vulnerability managers who triage scanner findings every day, and security leads who approve exceptions and sign off remediation. The app has three roles: Remediation Lead, Administrator and Security Auditor (there is no separate Analyst role; analysts sign in as Leads). Auditors are read-only. Leads cannot change policy, users or delete workspaces. Admins manage users, policy and backups.

The job: turn hundreds or thousands of findings from several scanners into a prioritized, owned, SLA-tracked remediation queue, and get approvals recorded with an audit trail.

## Product Purpose

VAPTLens is a self-hosted, multi-user vulnerability analytics workbench. It ingests scanner output (Nessus, OpenVAS, ZAP, Burp Suite, Nuclei; CSV, XML, JSON), normalizes and de-duplicates findings, scores risk (CVSS, EPSS, KEV, SSVC), tracks SLAs, runs remediation and approval workflows, and produces executive reports. Success is a team that spends its time on the findings that matter and can show who decided what, and when.

## Positioning

Privacy plus explainable triage. Scans are parsed in the browser and nothing goes to third parties (the CSP enforces same-origin connections). Accounts, workspace data, evidence and the hash-chained audit log live on the team's own server. AI triage is multi-agent and grounded in NVD data, and every decision carries a reasoning trace a reviewer can open and check. A cloud scanner dashboard or a plain LLM wrapper cannot truthfully claim both.

## Operating Context

Self-hosted behind HTTPS with Docker (nginx, API, PostgreSQL). Used on analyst desktops all day and checked on mobile at 390px width. Views include ingestion, dashboard, asset inventory, SLA and RACI, prioritization matrix, remediation board, network map, re-test verification, findings and an executive report that prints on white. The first eight are numbered rail items that double as keyboard shortcuts.

## Capabilities and Constraints

- Roles are enforced by the server on every route. The UI checks are for UX only, never the sole guard.
- Approval rules (separation of duties, two-person rule, risk-acceptance limits) are enforced by the server on every remediation save and decision (`checkRemediation` in `server/server.mjs`); the page applies the same rules for a clear message first.
- No analytics, CDNs, remote fonts or third-party fetches: the nginx CSP enforces `connect-src 'self'`.
- Exports are formula-injection safe (`csvCell` / `toCsv`).
- Vocabulary is exact and must be kept verbatim: CISA KEV, Zero-day, EOL, CVSS, SLA Breached, Crown Jewel, Quick Wins, Verified fixed; IDs and hosts such as CVE-2021-41773 and 10.100.1.25:445/tcp.
- Server data is readable by the server (decided 2026-10-07: no client-side vault).

## Brand Commitments

Name: VAPTLens (VAPTLens Agent for the AI-triage edition). The logo is a placeholder lens-reticle mark; four candidate marks exist and none is chosen. Voice is plain and operator-to-operator: "you" for the user, never "I" or "we", sentence case, verb-led buttons, one factual line for empty states, no emoji. Copy must never imply upload or cloud processing: say "in your browser" and "stays on this machine".

## Evidence on Hand

Sample scan files and fixtures in `dataset/`, `test-data/` and `tests/`. There are no real customers, testimonials, benchmarks or case studies. Do not invent any.

## Product Principles

1. Severity owns color. Nothing else in the data may borrow a severity hue, and severity never relies on color alone.
2. Privacy is visible, not just promised: the interface never suggests data leaves the machine.
3. Every automated decision is explainable and traceable to its inputs; unknown stays "insufficient data", never a guess.
4. The server is the authority; the UI never relies on its own checks alone.
5. Density in service of scanning: numbers and IDs are the content.

## Accessibility & Inclusion

The app ships 17 selectable themes, including `cvd` (colour-blind safe) and `hc` (high contrast, 7:1 text). Text holds at least 4.5:1 in every theme, focus is always visible, every control reaches a 44px target on coarse pointers, and motion drops to instant under `prefers-reduced-motion`.

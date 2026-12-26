# P04: Ingestion, parsers, findings, analytics (T1; CARRY P4-14 leftovers)
Load: `core.md`, `ref/states-oracles.md`, `ref/sweep.md` (cards only, if needed). **Cases:** `cases/spec-and-changes.md` (C-CHG-01, C-CHG-16, C-CHG-31, C-CHG-32, C-CHG-34, C-SPEC-13), `cases/exports-evidence.md` (CSV + evidence rows), `cases/parsers.md`, `cases/release-roles.md` (C-REL-06, C-REL-07 parser fuzz), `cases/sync-store.md`, `cases/engine-oracle.md`. Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in the browser

## Every parser in `src/lib/parsers.ts`
Formats:
- Vulnerability scanners: Nessus CSV, Nessus XML, OpenVAS, Qualys Scan, Qualys Asset Report, Nmap, Burp, ZAP XML, ZAP JSON, Nikto XML, Nikto JSON, Wapiti, Nuclei JSONL, Nexpose
- Code and dependency tools: SARIF, Trivy, Grype, CycloneDX, Dependency-Check, OSV, Snyk, OpenVEX
- Generic text/CSV (`parseScanText`)

For each format, import all of these:
- a minimal valid file and a typical file
- an empty file, a header-only file, a truncated file
- a file with the wrong extension (detection must go by content)
- "Import as" with a mismatched scanner

Import through the file picker **and** by drag-and-drop. Compare counts, severity, CVEs, CVSS, hosts and dedupe against the oracle.

Re-check B-07, B-10, B-11 and B-12.

## OpenVEX & aliasing
- VEX statuses: `not_affected`, `fixed`, `under_investigation`. Lowercase CVE IDs. Clear VEX.
- Import the same vulnerability via Nmap (IP), Nessus/Burp (FQDN) and Trivy (image), and the same scan as both `.nessus` and CSV.
- Expect one canonical host, keeping the higher CVSS.
- Spot-check against the oracle: SSVC (Immediate / Out-of-Cycle / Scheduled / Defer), choke points, crown jewels, TopFixes.

## Hostile inputs (`fixtures/`)
- **Size and structure:** 0 B, 1 row, 100k rows (stack guard above 65k), 100 MB+, XXE / Billion Laughs, renamed binary (`.png`/`.zip` → `.nessus`), deeply nested CycloneDX.
- **Encoding and CSV layout:**
  - UTF-8, UTF-16LE, Latin-1, BOM
  - `;` and tab delimiters; CRLF vs LF
  - missing, duplicate, reordered and lowercase headers
  - a 1 MB cell; emoji; RTL text
- **Injection:**
  - XSS in title, host, output and port
  - CSV formulas: `=cmd|' /C calc'!A0`, `+`, `-`, `@`, `\t=`, ` \n|cmd`
- **Odd values:**
  - hosts: bare `host:port`, `fe80::1%eth0`
  - severities: `Negligible`/`Trivial`, `Banana`
  - SARIF `security-severity: 0.0`; a corrupt line in Nuclei JSONL
- **Duplicates:** the same upload twice; overlapping CVEs from two scanners.

Record the exact UI response: graceful error, freeze, or crash. Hand any XSS finding IDs to P05 and P09 in `handoffs.md`.

## Zero-leak parsing
- During import, `__qaLog.net` must show 0 bytes of scan content until Save, Sync or Triage.
- Do the `PUT /api/stores/:ws/scans` and `POST /api/scans` payloads contain raw IPv4, IPv6 or FQDNs?
- Check "Export redacted JSON" and Upload presets (Save, Delete).

## Findings overlay
- Open it from every entry point: rail tiles, SLA buttons, the drawer, `/`.
- Check: search, Queue, Columns, density, Group noise, Rules, Tickets, Edit, Remediate / Remediate all, Show 200 more / Show all.
- Selection and BulkBar: Status, Team, Campaign, Validate, Raise tickets, Clear, Cancel.
- Export CSV and open it: are formulas escaped?

## Detail, LinkedRecords, Timeline
- **Detail:** treatment, notes (with XSS), tags, Approve, Return to queue, Raise ticket, Explain with AI, Load EPSS, Save to library, See attack paths, board link.
- **`.html` export:** open it and confirm the XSS is inert.
- **LinkedRecords:**
  - rows for NVD, MITRE, `EDB-*`, KEV and EPSS
  - staleness labels (`STALE_DAYS=7`)
  - "unknown" vs "clean"
  - `rel="noreferrer"`
  - **0 outbound fetches when it renders**
- **Timeline:** scan history plus audit events (`oldKeys`), 160-char note previews, Show all, expand. UTC vs local time (N-28).

## CvssCalc, Evidence, LibraryModal
- **CvssCalc:**
  - valid 3.1 and 4.0 vectors
  - invalid vectors: `CVSS:3.1/AV:X`, empty, 5 KB
  - Use scanner score; Save / Cancel
- **Evidence:**
  - types: PNG, JPG, PDF, HTML, SVG with `<script>`, renamed `.exe`
  - sizes: 0 B, 4 MB, 4 MB+1, an 8 MB+1 body, the 51st item
  - names: a duplicate name, `../../x`
  - opening a file must never run script in the app's origin
  - server rule: only base64 JPEG/PNG/WebP/GIF are accepted; SVG/HTML/PDF → 400, which the UI must show clearly. The 4 MB limit applies to the base64 text, i.e. about 3 MB of image (C-EV-02/04)
- **LibraryModal:** create / edit / delete, plus `Ctrl+Z`.

## 409 concurrency
- LEAD and LEAD2 edit the same finding. The second save must get 409, the "Someone else changed this workspace" toast, and a working Reload.
- Repeat with the same user in two tabs.
- A 409, or a dirty queue in workspace A, must not block switching to B and must not leak edits into B.

## Dashboard
- Every widget vs the oracle.
- Widget builder, **pairwise** across chart × measure × group × split × sort × top × layout.
- Templates; drag and resize; saved views; Clear all.
- Export PDF and CSV and open the files.
- Layouts are per user: LEAD's layout ≠ ADMIN's.

## DataDrawer
- **Scans:** inline edit, scope counts, delete one batch → re-check the consistency matrix.
- **Workspaces:** create, switch, 5-second double-click delete. Note: there is no members UI (product gap).
- **Threat intel:**
  - all 6 feeds: KEV, EPSS, Exploit-DB, NVD, MITRE, OSV
  - external links; VEX preview; Clear VEX; Clear feeds
  - valid and malformed KEV JSON, EPSS CSV and Exploit-DB CSV
  - as the Auditor: Lookup MITRE and Check OSV (N-22)
- **Security:** the summary must match the server settings.
- **Backup:** Export workspace, Evidence pack (`.zip`), Restore.
- **Self-test:** run `runSelfTests()`. Should this tab show in production?

**Exit:** every parser has a row · oracle matched or bug filed · consistency matrix filled · `phase-04-ingestion.md` written.

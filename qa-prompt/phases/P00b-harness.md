# P00b: Build the test harness (T0, right after P00 GO; no browser for most of it)
Load: `core.md`, `cases/engine-oracle.md`, `cases/parsers.md`, `ref/api-limits.md`

Why: scripts make the deep checks repeatable and cheap. Write each one once and re-run it every phase and every run.
Location: `qa-report/run-3/harness/`. **Never** inside `src/` or `server/`.
Every script prints JSON and exits non-zero on mismatch. Commit nothing.

## H1: Fixture generator (`harness/gen-fixtures.mjs` → `fixtures/`)
**Valid files: one minimal and one typical per format.** Shapes come from the detection rules in `cases/parsers.md`:

| Format | Must contain |
|---|---|
| Nessus `.nessus` | `<NessusClientData_v2><Report><ReportHost name="…"><ReportItem port= severity= pluginID= pluginName=>` with `cve`, `cvss3_base_score` |
| Nessus CSV | header `Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution` |
| Burp | root `<issues><issue>` |
| ZAP XML | root `<OWASPZAPReport><site><alerts><alertitem>` |
| ZAP JSON | `{"@programName":"ZAP","site":[…]}` |
| Nmap | root `<nmaprun><host><address addr=…><ports><port><service>` |
| Nikto XML | `<niktoscan>` |
| Nikto JSON | `[{"host":…,"vulnerabilities":[…]}]` |
| Qualys Scan | `<SCAN><IP value=…>` + `HEADER/KEY value="DATE"` |
| OpenVAS | its report root (read `parseOpenVAS` for the root name) |
| Nuclei | JSONL of `{"template-id","info":{"severity"},"host"}` |
| SARIF | `{"runs":[{"tool":…,"results":[…]}]}` + `security-severity` |
| Trivy | `{"SchemaVersion":2,"ArtifactName":…,"Results":[{"Vulnerabilities":[…]}]}` |
| Grype, OSV, Snyk, Dependency-Check, Wapiti | read each `parse*` function for the minimal keys, then write them down in `harness/README.md` |
| CycloneDX | `{"bomFormat":"CycloneDX","vulnerabilities":[…]}` |
| OpenVEX | `{"@context":"https://openvex.dev/ns…","statements":[…]}` |
| Generic JSON | an array of objects |
| Generic CSV | a header row plus at least one data row |

**Hostile files** (named `PARSE-xx-*`):
- **Size:** 0 B, header-only, 1 row, 100k rows, 100 MB
- **Structure:** truncated XML/JSON, Billion Laughs, XXE (SYSTEM), `<!ENTITY` inside CDATA (C-PAR-01), `]]>` (B-07), deep CycloneDX (10k levels), PNG renamed `.nessus`
- **Encoding:** UTF-16LE, Latin-1, BOM
- **CSV layout:** `;` and tab delimiters, CRLF; missing, duplicate, reordered and lowercase headers
- **Content:** a 1 MB cell, emoji/RTL, XSS in every text field, CSV formulas (C-CSV-01..07)
- **Odd values:** `host:port`, `fe80::1%eth0`, severities `Banana`/`Negligible`, SARIF `0.0`, a corrupt Nuclei line, a Burp file named `.nessus`

Plus fixtures for the other phases:
- **Assets:** an assets CSV (V-AST-01/02)
- **Jira:** a Jira CSV (V-FND-03)
- **Intel feeds:** KEV JSON, EPSS CSV, Exploit-DB CSV, each valid and malformed
- **OpenVEX:** a file matching `test-data` CVEs
- **Evidence:** PNG/JPEG/WebP/GIF/SVG/HTML/BMP; a 3.2 MB PNG (C-EV-04)
- **Logos:** a PNG, a script SVG, a 20 MB image (V-REP-02)

## H2: Independent oracle (`harness/oracle.py` → `oracle/*.json`; Python, so it can't import the app's engine)
**Rules:**
- **Do not import** anything from `src/` or `server/`. Write small independent readers for the 7 `test-data` files (`dataset/` holds only a README on 2026-12-16; PRODUCT.md says otherwise: C-SPEC-12). For XML, plain regex extraction of `ReportHost`/`ReportItem` is enough.
- Output per file and combined:
  - raw rows; normalized; unique (state your dedupe key, and explain any difference with the app's 170)
  - by severity
  - unique hosts and CVEs
  - per host and total: ALE (C-ENG-60…64)
  - dashboard measures for the default widgets (C-ENG-70…75)
  - per finding: CVSS, KEV (from `server/kev-bundled.json` is allowed: it's data, not code), SLA `daysLeft` for a given `AS_OF`, risk per C-ENG-20 formula (with the EOL floor, C-ENG-24), SSVC per C-ENG-30 tree, ALE. The app now scores with live EPSS/KEV from `/api/intel/lookup` (C-CHG-30): compare against an app started with `VL_OFFLINE=1`, or feed the harness the EPSS values that lookup returned
- Add `--as-of YYYY-MM-DD` and `--tier host=1,...` options, so P05 and P13 can recompute after changes.
- Self-check: the oracle reproduces the worked examples C-ENG-01/02/20/21/22 exactly.

## H3: API role-matrix runner (`qa-prompt/tools/api-matrix.js`, in-page)
- Paste it into each role origin and run `await __qaMatrix("r5-ws-main")`. It returns one row per route: `{route, method, status, expected, pass, error}`.
- The expected statuses per role are inside the script (from `ref/api-limits.md`). **Update the table in the script, not your notes**, if P00 finds a route change.
- It only sends **safe probes**: GETs, plus writes with invalid or harmless bodies that are refused by role or validation before any change. Real mutating checks stay manual (P03/P08).
- Save each role's output to `evidence/phase03/matrix-<role>.json`. Diff the roles to build `role-matrix.md`.
- **This script has not been run yet.** Its first run is part of the pilot (P00 §Pilot). Fix it in place if a probe is wrong.

## H4: Header & path sweep (`harness/headers.sh`, `[shell]`)
- `curl -sI` every location in P12 + every path in `ref/screens.md`. Print status, `Content-Type`, CSP, nosniff, Referrer-Policy, Permissions-Policy, X-Frame-Options, Cache-Control.
- Diff the output against the previous run.

## H5: Visual-regression diff (`harness/visual-diff.sh`)
- `compare -metric AE baseline/<x>.png run/<x>.png diff/<x>.png` for every pair. List any diff above 0.5 % of pixels.

**Exit:** H1–H5 exist and run; `oracle/*.json` valid; matrix runner verified on one origin; `harness/README.md` explains how to re-run each.

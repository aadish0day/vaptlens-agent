# CASES: scanner parsers and auto-detection (P04)
Source: `parseScanTextRaw` (`src/lib/parsers.ts:2897`). Detection runs in this order:

1. Strip the BOM and trim the text.
2. If the first character is `<` (XML):
   - Reject any `<!ENTITY` or `<!DOCTYPE … SYSTEM|PUBLIC` **anywhere in the text**.
   - Match on the root element or filename:

     | Root / filename | Parsed as |
     |---|---|
     | `NessusClientData` **or filename `.nessus`** | Nessus |
     | `issues` | Burp |
     | `OWASPZAPReport` | ZAP |
     | `nmaprun` | Nmap |
     | `niktoscan` | Nikto |
     | `SCAN` + `IP` | Qualys |
     | (OpenVAS root) | OpenVAS |
     | anything else | error `this XML format isn't recognised (root <x>)` |

3. If the first character is `{` or `[` (JSON or JSONL):
   - Nuclei (`template-id`/`info`)
   - then CycloneDX (`bomFormat`), OpenVEX, SARIF (`runs`), ZAP JSON (`site`), Grype, OSV, Snyk, Trivy (`Results`+`ArtifactName|SchemaVersion`), Dependency-Check, Wapiti (`vulnerabilities`+`infos`), Nikto JSON
   - then Generic JSON
   - otherwise the error `this JSON format isn't recognised`
4. Anything else is parsed as CSV: no header row or no data → `no header row and data were found`. A Nessus CSV uses a 0-4 severity scale.

| ID | Input | Expected |
|---|---|---|
| C-PAR-01 | a real Nessus/Burp report whose **plugin output contains the text `<!ENTITY`** (e.g. an XXE finding) inside CDATA | the whole file is rejected with `XML entity declarations … are forbidden`, because the check is a raw regex over the text. **BUG? (False rejection of real XXE findings)**. Compare B-07 (`]]>`) |
| C-PAR-02 | Billion Laughs / external entity | rejected before `DOMParser` with that message; no hang |
| C-PAR-03 | `<!DOCTYPE html>` without SYSTEM/PUBLIC | allowed past the guard → `isn't recognised (root <html>)` |
| C-PAR-04 | a Burp XML file named `x.nessus` | the filename wins → parsed as Nessus → 0 findings or a confusing error. The UI should say so |
| C-PAR-05 | a PNG renamed `.nessus` | first character isn't `<`, so it goes to CSV → `Unrecognised CSV` (**B-11**). Expected: "not a scan file" |
| C-PAR-06 | UTF-8 BOM + XML / JSON / CSV | the BOM is stripped and the file parses normally |
| C-PAR-07 | UTF-16LE file | likely garbage or a CSV error. Record the UI message |
| C-PAR-08 | Nuclei JSONL with one corrupt middle line | 2 findings, and the corrupt line is skipped **silently** (**B-12**). Expected: "1 line skipped" |
| C-PAR-09 | an empty JSON array `[]` / `{}` | `the JSON is malformed` / `isn't recognised`, never a crash |
| C-PAR-10 | CycloneDX nested ~10k deep | `Maximum call stack size exceeded` (**B-10**). Expected: a readable error, with the tab still responsive |
| C-PAR-11 | a CSV header only | `no header row and data were found` |
| C-PAR-12 | a CSV with a `;` / tab delimiter, CRLF, lowercase or reordered headers, a missing `Host` | detected, or the column-mapping UI appears (`Map required columns`) |
| C-PAR-13 | a Nessus CSV with severity 0–4 vs a generic CSV with words | Nessus is mapped through the 0-4 scale; generic word severities such as `Negligible`, `Trivial` and `Banana` → info or rejected. Record each |
| C-PAR-14 | a JSON object matching two formats (e.g. has both `runs` and `Results`) | the first match in the order above wins. Record it |
| C-PAR-15 | the "Import as" override with the wrong scanner (Upload has no such override today: record N/A, and **BUG?** only if the spec promises one) | refused with a clear message, or 0 findings with a warning; never silently wrong data |
| C-PAR-16 | scan dates | `scanDate` = the latest of the row dates and the document date; check it shows in the Data drawer → Scans |
| C-PAR-17 | 5001 findings via `POST /api/scans` | 400 `Maximum 5000 findings per scan upload`. What does the UI do for a 66k / 100k file? (**N-29** freeze) |
| C-PAR-18 | `POST /api/scans` with a finding missing `title`, or a non-object | 400 `Missing title at index N` / `Invalid finding at index N` |
| C-PAR-19 | `POST /api/scans` with an IPv4/email `assetRef` | 400 (`:2475`); IPv6/FQDN pass (B-01 family) |
| C-PAR-20 | each of the 23 formats: minimal + typical + truncated | the per-format row table in `phase-04` gives the detected format and tool, counts vs the oracle, and any error text |

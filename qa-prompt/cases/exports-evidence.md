# CASES: exports, CSV safety, evidence (P04, P05)
Sources:
- `src/app/lib/save.ts`: `csvCell` at `:45`, `toCsv` at `:57`; `saveFile` in `src/app/lib/export.ts:29`
- evidence routes: `server.mjs:2085-2173`

## CSV safety (`csvCell`)
What `csvCell` does:
- removes `\0`
- if the trimmed value is **not** a plain number and starts with `= + - @ | %` (or the raw value starts with `\t \r \n`), it prefixes `'` **and drops the leading whitespace**
- quotes the value if it contains `" , \r \n \t ;`

| ID | Cell value (put it in a finding title, host, note, tag, team, campaign, workspace) | Expected in **every** CSV export |
|---|---|---|
| C-CSV-01 | `=cmd\|' /C calc'!A0` | `'=cmd\|' /C calc'!A0` (quoted if needed) |
| C-CSV-02 | `+1+1`, `-2+3`, `@SUM(A1)`, `%0A`, `\|cmd` | each prefixed with `'` |
| C-CSV-03 | `-12.5`, `+7`, `42` | left as numbers (no `'`) |
| C-CSV-04 | `  =1+1` (leading spaces), `\t=1+1`, `\n=1+1`, entered in a note or tag (import trims these fields, so an imported title never keeps them) | `'=1+1`; the leading whitespace is dropped. Check it doesn't merge into the previous column |
| C-CSV-05 | `a,b;c"d` + newline | one quoted cell, `""` escaping; opens as a single cell in LibreOffice (`soffice --headless --convert-to` or by eye) |
| C-CSV-06 | `\u0000` inside the value | removed |
| C-CSV-07 | `＝cmd` (full-width `=`), `‮` RTL override | record how they come out; RTL override shouldn't flip column order when viewed |
| C-CSV-08 | every CSV button (list: `grep -n "toCsv\|saveFile" ref/controls/*.md`) | **all** of them go through `toCsv`; any CSV built by hand is a bug |

## Downloads (all formats)
| ID | Check | Expected |
|---|---|---|
| C-DL-01 | filename for a workspace or engagement named `a"b;c`, `../x`, emoji, 128 chars | a safe filename; no path or header breakage |
| C-DL-02 | every export with **0 findings** | a valid empty file with headers or a "nothing to export" message; never a corrupt file |
| C-DL-03 | every export with **100k findings** | finishes, or shows progress/cancel; tab stays responsive (N-29); the CSV row count equals the oracle |
| C-DL-04 | DOCX/ZIP | `unzip -t` OK; the DOCX `document.xml` is valid XML even with ANSI/`\x00`/emoji in findings; no analyst-only notes; `docx`/`jszip` chunks load only on click |
| C-DL-05 | PDF | `pdftotext` returns text (N-13: image-only?); page count sane; no blank pages; dark theme doesn't produce a black page |
| C-DL-06 | HTML report / finding `.html` export | open it from disk: XSS payloads are escaped; no external requests (check in a fresh browser context); `approvedBy` correct |
| C-DL-07 | `.ics` | valid `BEGIN:VCALENDAR`; one `VEVENT` per due group; `DTSTART` date-only or with TZ; `SUMMARY` escaped (`,;\n`); imports into a calendar parser (`python3 -c "import icalendar"` if available, otherwise by eye) |
| C-DL-08 | weekly digest `.md` / Copy | the same text in both; numbers equal the Metrics view |
| C-DL-09 | Evidence pack `.zip` | contains every evidence image + a manifest; hashes (if any) match; nothing from other workspaces |
| C-DL-10 | Export workspace (backup JSON) | `format: 2`; contains all 13 stores + evidence; no password hashes, sessions or tokens |

## Evidence (`PUT /api/evidence/:ws/:key`, Admin/Lead)
| ID | Input | Expected (`server.mjs:2112-2156`) |
|---|---|---|
| C-EV-01 | a PNG/JPEG/WebP/GIF data URL | 200; the image renders in Evidence and the evidence pack |
| C-EV-02 | **SVG, HTML, PDF, BMP** | 400 `Invalid evidence image: must be a base64 JPEG, PNG, WebP or GIF data URL.` The UI picker uses `accept="image/*"`, so SVG/BMP can be selected: the UI must show this message, not a generic error |
| C-EV-03 | an HTML file renamed `.png` (the UI re-encodes pictures to JPEG before upload, so send C-EV-02/03 through the API as well) | rejected client-side, or stored as `data:image/png`. If stored, it renders only through `<img>`, so no script runs. Confirm it is never opened as a document |
| C-EV-04 | a 3.2 MB PNG | **base64 inflates the size about 1.33×**, so this is ~4.3 MB of data URL → 400 `Evidence item exceeds 4MB limit.` Check the UI's stated limit matches what actually works (~3 MB binary) |
| C-EV-05 | 51 items / body over 8 MB | 400 `Evidence list too long (max 50 items).` / 413 |
| C-EV-06 | names: `""`, 257 chars, `../../x`, `a..b`, a control char | 400 `Invalid evidence item name.` (`..` anywhere is refused, even in `report..png`) |
| C-EV-07 | key with `/`, `\`, `__proto__`, 513 chars | 400 `Bad evidence key` |
| C-EV-08 | AUD put / EVIL get | 403 / 403 |
| C-EV-09 | two users adding evidence to the same finding at once | the second gets 409; the UI offers a reload; nothing is lost silently |
| C-EV-10 | delete an evidence item, then `Ctrl+Z` | restored, or the UI says undo isn't available |

## Backup CLI (`scripts/backup.mjs`; `[shell]`, P08, **scratch copy only**: `DB_PATH` = a copy of a test DB, never the live Postgres; **never** `restore` against real data)
| ID | Steps | Expected (`backup.mjs:250-305`) |
|---|---|---|
| C-BAK-01 | `backup --out <scratch>`, then `verify <file>` | `.json.gz` + `.sha256` (+ `.hmac` when `BACKUP_SECRET` is set); verify OK |
| C-BAK-02 | delete the `.sha256` → verify | refused: `Mandatory checksum companion file … is missing!` (unless `allowMissingChecksum`; find out which flag or caller sets it) |
| C-BAK-03 | **no `BACKUP_SECRET`**: edit the gzip, recompute `.sha256` with `sha256sum`, delete `.hmac` → verify | **passes**: the SHA-256 file has no key, so this proves integrity, not authenticity. **BUG? (Med)**: without a secret, a tampered backup verifies. Expected: warn loudly, or require a secret for restore |
| C-BAK-04 | with `BACKUP_SECRET`: delete `.hmac` / wrong secret / no `--secret` but `.hmac` present | each refused with its own message (`…no HMAC signature file…`, `…Signature mismatch.`, `…no --secret was provided…`) |
| C-BAK-05 | truncated gzip, valid gzip of non-JSON, JSON missing tables | verify fails with a clear error, never a stack trace |
| C-BAK-06 | the backup file's contents | holds `vl_users` password hashes? sessions? decision tokens? Record what's inside; that drives how it must be stored (file permissions of the output: `stat -c %a`) |
| C-BAK-07 | `schedule --interval 1 --keep 2` (scratch, stop after 3 min) | exactly 2 kept; old ones deleted; no partial files left after Ctrl+C |

## Report content (`report/utils.ts` `buildDocx`)
| ID | Check | Expected | Code says |
|---|---|---|---|
| C-DL-11 | add an analyst note to a finding ("internal: client is slow to patch"), then generate the client DOCX | internal notes are **not** in the client deliverable, or a section toggle clearly includes them | **"Analyst notes: …" is written whenever the findings section (`R.show(9)`) is on** (`:424`), and the on-screen Report doesn't show notes, so the file ≠ the screen. **BUG? (Med: internal notes leak to the client)** |
| C-DL-12 | 164 findings → DOCX findings section | the report says it lists the top 50 of 164 | `R.top.slice(0, 50)`: check for a visible "top 50 of N" line; silent truncation is a finding |
| C-DL-13 | the logo in the DOCX | PNG/JPEG/WebP embedded; SVG/GIF silently skipped (`:123`); the UI should say so (V-REP-02) |
| C-DL-14 | Jira / ServiceNow CSV from Findings (`findings/utils.ts` `jiraCsv`, `snowCsv`) | both use `toCsv`, so C-CSV-01…07 must pass in both; column headers import cleanly into Jira/ServiceNow CSV import formats | code verified to use `toCsv` |

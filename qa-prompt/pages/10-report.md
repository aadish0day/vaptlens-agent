# Executive Report (C-PREP)

Views: `src/app/views/report/`.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PREP-01 | Numbers | summary, distribution, SLA, hosts, top risks, ledger, appendices | equal the dashboard and the export |
| C-PREP-02 | Section toggles | untick each, all | section absent on screen and in every download; all off is handled |
| C-PREP-03 | Engagement details | every field, 10 KB, `<script>`, remove, cancel | escaped everywhere; kept after reload |
| C-PREP-04 | Logo | png, svg with script, 20 MB, renamed text file | safe, bounded, clear error |
| C-PREP-05 | Themes | Slate, Navy, Crimson | applied on screen and in files; readable |
| C-PREP-06 | Word | open `document.xml` | same totals and sections; no missing glyphs |
| C-PREP-07 | PDF | `pdftotext` | same totals; no heading alone at a page foot; tables not cut |
| C-PREP-08 | HTML | open offline | self-contained; no script from scan text |
| C-PREP-09 | CSV and ZIP | ledger, evidence | every finding; evidence files intact |
| C-PREP-10 | Executive summary edit | edit, done, reset, reload | kept; numbers in edited text are not silently stale |
| C-PREP-11 | "Only findings that match the filters" | with a filter | stated on the report and in files |
| C-PREP-12 | Draft → review → approve | two users | no self-approval; an edit sends it back to review |
| C-PREP-13 | Large ledger **[hand]** | thousands | page stays usable; downloads complete |
| C-PREP-14 | Print | browser print | prints light, no app chrome |

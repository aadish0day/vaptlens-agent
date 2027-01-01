# Re-Test Verification (C-PRET)

Views: `src/app/views/retest/`. Same CVE or rule + host + port; fixed only if the re-test scanned the host.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PRET-01 | Diff groups | compute from the raw files | Verified fixed, New, Reopened, Persistent, Not re-tested, Not in scope all match |
| C-PRET-02 | Nothing counted twice | sum of groups | equals the union of both scans |
| C-PRET-03 | Pick A and B | same scan twice, B older than A, swap | refused or labelled; numbers invert sensibly |
| C-PRET-04 | Risk delta | ΣCVSS A and B | matches; percent sign and wording agree |
| C-PRET-05 | Host left out of the re-scan | the omitted host | listed as not re-tested, never fixed, with the reason |
| C-PRET-06 | Group lists | click each | that group's rows; count matches |
| C-PRET-07 | Preview, copy, download | including clipboard blocked | rows equal the groups; formula-safe |
| C-PRET-08 | Due retests | run | states what is due or that none are |
| C-PRET-09 | One scan only | one-scan workspace | says two scans are needed |
| C-PRET-10 | Scan names | many scans on one date | distinguishable in the pickers (tool, files) |
| C-PRET-11 | Large-data mode | | available, or a plain notice |

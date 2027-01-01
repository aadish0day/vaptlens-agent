# Page audit (run-4): every page, in detail

One file per page. Each row is one test with its own ID; record one result per ID: `PASS`, `FAIL` (bug), `GAP`
(missing or weak, not broken) or `NT` (not tested, with the reason). Results go in `qa-report/run-4/results/`
(local only). Never write a finding into this folder: it is in the public repo.

## Rules
- Throwaway stack only. Never the `vaptlens-agent-*` containers or ports 8080 / 5050 (the owner's real data).
- Build the production images from a frozen copy of the tree and test those, not `node server/server.mjs`:
  a file missing from the image only shows there.
- One browser at a time, under `systemd-run --user --scope -p MemoryMax=2500M`; `free -m` first. `tools/page-audit/lib.mjs`
  stops Chrome from leaving the cap.
- Real scanner output (CLAUDE.md, "Owner's rules"); derived copies (re-dated, items removed) only in a scratch folder.
- Never mark PASS from reading code. A number passes only against a value computed outside the app.
- Every change is checked again after a reload.

## Set up
```
S=<scratch>/audit; rsync -a --exclude node_modules --exclude .git --exclude qa-report --exclude .env ./ $S/snap/
(cd $S/snap && docker build --target runtime -t vl-audit-web:snap . && docker build --target sync -t vl-audit-sync:snap .)
docker network create vl-audit-net
docker run -d --rm --name vl-audit-pg --memory=1g --network vl-audit-net --network-alias postgres -e POSTGRES_PASSWORD=<pw> -e POSTGRES_DB=vl postgres:16-alpine
docker run -d --rm --name vl-audit-sync --memory=1800m --network vl-audit-net --network-alias sync -e DATABASE_URL=postgres://postgres:<pw>@postgres:5432/vl -e PORT=8787 -e HOST=0.0.0.0 -e TRUST_PROXY=1 -e ALLOWED_HOSTS=localhost,127.0.0.1,sync -e VL_OFFLINE=1 vl-audit-sync:snap
docker run -d --rm --name vl-audit-web --memory=256m --network vl-audit-net -p 127.0.0.1:5188:80 vl-audit-web:snap
```
Teardown: `docker stop vl-audit-web vl-audit-sync vl-audit-pg; docker network rm vl-audit-net`.

## Test data
`oracle.json` is `python3 -I tools/page-audit/oracle.py <dataDir> <today>`. `shell.mjs` changes only workspaces and users it makes itself (except two decisions in `main`), and its `signin` block locks accounts: run it last, and wait 5 minutes (or restart `sync`) before signing in again.

`seed.mjs <dataDir> <extra files…>` needs a fresh server. It makes `au_admin`, `au_admin2`, `au_lead`, `au_auditor`
(one random password in `qa-report/run-4/state/pw`) and four workspaces:

| Workspace | Content |
|---|---|
| `main` | `old-*.nessus` (real scans re-dated 4 months back, 3 non-info items removed), then `new-*.nessus` (the same hosts, 4 other items removed, one host left out), then `assets.csv` (owner, business unit, tier, exposure) |
| `empty` | nothing |
| `hostile` | `hostile.csv`: HTML/script in name and description, formula starts (`= + - @`), RTL and emoji, 5 KB text, 400-char name |
| `multi` | two small real files of every scanner folder |

`main` must end with: active = scan A − removed-in-B + removed-from-A; some SLA breaches; some Fixed; some
Not re-scanned.

## Run
```
node qa-prompt/tools/page-audit/seed.mjs $S/data <files…>
node qa-prompt/tools/page-audit/sweep.mjs              # static checks, all 11 pages (rows S-<PAGE>-01…16)
node qa-prompt/tools/page-audit/checks.mjs <oracle.json> [page…]   # numbers, actions, persistence, roles (rows C-P…)
python3 -I qa-prompt/tools/page-audit/mkbad.py $S/data/new-<x>.nessus $S/bad
node qa-prompt/tools/page-audit/shell.mjs $S/data $S/bad [block…]  # upload, backup, failures, two tabs, approvals, users, sign-in
```
Then work through the rows the scripts don't cover by hand (marked **[hand]**), with the screenshots in
`qa-report/run-4/shots/` open.

## Files
| File | Page | Prefix |
|---|---|---|
| `00-every-page.md` | applies to all pages | C-PALL |
| `01-dashboard.md` | Dashboard and the findings table | C-PDSH |
| `02-assets.md` | Asset Inventory | C-PAST |
| `03-sla.md` | SLA & RACI | C-PSLA |
| `04-metrics.md` | Metrics & KPIs | C-PMET |
| `05-attack.md` | Attack Paths | C-PATK |
| `06-priority.md` | Prioritization Matrix | C-PPRI |
| `07-remediation.md` | Remediation Board | C-PREM |
| `08-network.md` | Network Map | C-PNET |
| `09-retest.md` | Re-Test Verification | C-PRET |
| `10-report.md` | Executive Report | C-PREP |
| `11-governance.md` | Risk & Compliance | C-PGOV |
| `12-shell.md` | Upload, Data drawer, Inbox, palette, account pages, sign-in | C-PXT |

## Skills
`.claude/skills/` (local, not in git) holds 18 skills from `petrkindlmann/qa-skills` (MIT). Load one only for its
job: `exploratory-testing` for the **[hand]** rows, `accessibility-testing` for C-PALL keyboard and screen-reader
rows, `security-testing` for roles and injection, `visual-testing` for theme and width screenshots,
`performance-testing` for timings.

# Checks for every page (C-PALL)

Run these on each of the 11 pages; record `C-PALL-nn/<page>`. `sweep.mjs` covers 01–12; the rest are **[hand]** or in
`checks.mjs`.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PALL-01 | Clean load | open the page by hash, watch console and network | no errors, no 4xx/5xx under `/api/` |
| C-PALL-02 | Widths | 1440, 768, 390 | no sideways scroll; nothing cut off or overlapping |
| C-PALL-03 | Themes | light, dark, high contrast | every text ≥ 4.5:1 (large 3:1); severity never by colour alone |
| C-PALL-04 | No junk values | read the whole page | no `NaN`, `undefined`, `Infinity`, `[object …]`, empty badges or lone separators |
| C-PALL-05 | Structure | headings, landmarks, tab title | one `h1`; title names the page; no skipped heading level |
| C-PALL-06 | Names | every control and field | an accessible name; fields have a label, not only a placeholder |
| C-PALL-07 | Target size | 1440 and 390 | ≥ 24×24 px, or spaced so the 24 px circle is free (WCAG 2.5.8) |
| C-PALL-08 | Production headers | behind nginx | no CSP violation; no request to another origin |
| C-PALL-09 | Empty workspace | switch to `empty` | says why it is empty and offers Upload; no charts of nothing |
| C-PALL-10 | Large data | force server mode (`vaptlens.bigRows=1`) | the page works with the same numbers as normal mode, or says plainly what is missing and offers a way on |
| C-PALL-11 | Speed | `multi` and `main` | usable within 2 s; no task over 500 ms |
| C-PALL-12 | Roles on screen | Admin, Lead, Auditor | controls the role can't use are disabled **with a reason**; none enabled that then fails |
| C-PALL-13 | Roles on the server | as Auditor and Lead, send each write the page can send (`fetch`) | 403 and nothing changes |
| C-PALL-14 | Keyboard **[hand]** | Tab through the page | order follows the layout; focus always visible; no trap; everything reachable |
| C-PALL-15 | Dialogs **[hand]** | open each, Esc, click outside, Tab | focus moves in, stays in, returns to the opener; Esc closes only the top layer |
| C-PALL-16 | Reload and back | filter/select something, reload; go to another page and Back | the page and what was chosen survive as the app promises; Back goes back |
| C-PALL-17 | Slow server **[hand]** | delay `/api/` 3 s (`page.route`) | a loading state; no flash of empty or wrong numbers; buttons don't double-submit |
| C-PALL-18 | Server error **[hand]** | answer 500 to the page's requests | a readable message with a retry; no blank page; nothing shown as saved that wasn't |
| C-PALL-19 | Offline save **[hand]** | go offline, change something, come back | the change is kept or clearly refused; never silently lost |
| C-PALL-20 | Two tabs **[hand]** | change the same thing in two sessions | the second is told (409 message), neither change is silently lost |
| C-PALL-21 | Hostile text | `hostile` workspace | scan text shows literally; `window.__xss` stays 0; layout holds with 400-char names |
| C-PALL-22 | Exports | every download on the page | file opens; same numbers as the screen; filters respected or stated; cells starting `= + - @` are neutralised |
| C-PALL-23 | Wording **[hand]** | read every label, toast, tooltip, empty state | plain, one term per thing, says what happens next; counts agree in number ("1 finding") |
| C-PALL-24 | Destructive actions **[hand]** | anything that deletes or changes many records | asks first, names the count, offers Undo or a backup |
| C-PALL-25 | Cross-page numbers | active, critical, past SLA, hosts, fixed | the same on every page that shows them (`ref/states-oracles.md`) |

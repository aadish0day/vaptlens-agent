# P01: Every-control sweep & crawl (T0)
Load: `core.md`, `ref/sweep.md`, `ref/screens.md`, and **one** `ref/controls/<area>.md` at a time, for the area you're sweeping. Drop it before loading the next. **Cases:** the matching section of `cases/views.md`, and `cases/cli-neo.md` C-BRW-08 (HAR of the whole sweep). After the generic sweep of an area, run its `V-*` rows (the real toasts, validation messages and role gates from the code)

## Sweep
- Run the `ref/sweep.md` loop for **ADMIN, LEAD and AUD** across every view, overlay and tab in `ref/screens.md`.
- Run the pre-auth screens as **TEMP** and **ANON**.
- Work one view at a time. Write `inventory.csv` after each view.

## State matrix (every view)
Every state needs a deliberate UI: a skeleton or spinner, empty-state guidance with a CTA, a readable error with a retry, or an explained read-only mode. A white screen, raw JSON or the text `undefined` is a FAIL.

| State | How to trigger |
|---|---|
| data | `r5-ws-main` |
| empty | `r5-ws-empty` |
| filtered to zero | apply a filter that matches nothing |
| loading | `__qaFault('/api/', {delayMs: 3000})` |
| error | `__qaFault('/api/stores', {status: 500})`, then `{status: 'network'}` |
| read-only | AUD origin |

## Deep links
- Open every hash in `ref/screens.md` while signed in and while signed out. Press F5 on each.
- Test the special hashes. An unknown hash must show a helpful message, not redirect silently.
- Re-judge `#host-nonexistent` (run-2 overturned N-20).

## Paths
- Check every path in `ref/screens.md`. Hidden files must return a real 404, not a soft-404.
- `/assets/nonexistent.js` must return 404.

## Known patterns to watch
- **N-19:** disabled controls for the Auditor need an explanation.
- **N-22:** controls that are enabled but return 403.
- **B-18:** unnamed per-user buttons in `UsersModal`.

**Exit:** `NOT REACHED = 0` · static cross-check done · every FAIL has a bug ID · `phase-01-sweep.md` written.

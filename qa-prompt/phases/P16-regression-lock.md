# P16: Lock confirmed bugs into `npm test` (after P15; **needs the user's approval before editing repo code**)
Load: `core.md`, `a12-review.md` (confirmed bugs only), `server/check.mjs` (read its client/step pattern first)

Goal: every **confirmed** server-side bug gets an automated check, so a fix can't silently regress.

## Rules
- **Ask the user first.** This edits `server/check.mjs`, which is project code, and the file may already have uncommitted work. Only append; never rewrite existing steps. Don't commit unless the user asks.
- **`npm test` must stay green today.** Put each check for an open bug behind an env flag, so it states the **intended** behaviour but only fails when you opt in:
  ```js
  const KNOWN = process.env.VL_KNOWN_BUGS === "1";
  async function knownBug(id, fn) {            // id = run-3 bug ID
    try { await fn(); console.log("-> " + id + " FIXED (passes now: remove the knownBug wrapper)"); }
    catch (e) { if (KNOWN) throw e; console.log("-> " + id + " still open (VL_KNOWN_BUGS=1 to fail on it)"); }
  }
  ```
  Once a bug is fixed, unwrap its check so it becomes a normal assertion.
- Each check uses `check.mjs`'s own `client()` cookie jar and temp SQLite. Create users and workspaces inside the check, with unique names.
- `npm test` chains every suite in `package.json` `test` and stops at the first failure. Add checks to `server/check.mjs` only (it owns the server client). Run `node server/check.mjs` directly while iterating.
- After adding checks, run `npm test` and `VL_KNOWN_BUGS=1 npm test`. The first must pass; the second must fail **only** on the open IDs. Paste both outputs into `phase-16-regression.md`.

## Checks to write (only for bugs P15 confirmed; the request sequence is in the case row)
| Bug / case | Assertion (intended behaviour) |
|---|---|
| H-01 / C-APR-01 | the response to `POST /api/approvals/request` must **not** include `approveUrl` / `rejectUrl` (or the requester's use of them must be refused) |
| H-02 / C-VEX-02/03 | admin PUT remediation `{state:"fp", by:"VEX", vexId:"junk"}` on a finding without CVEs → 4xx; `vexId:"x CVE-…"` with no VEX statement → 4xx |
| C-WS-07 | a workspace created by a Lead through `POST /api/workspaces {name}` must not be readable by a non-member Lead |
| N-01 / C-SOD-04 | with user A's pending renewal stored, user B's save changing a **different** key → 200 |
| C-REP-05 | an admin who changed the report store can't approve the engagement under SoD |
| N-07 / C-REP-07 | a Lead moving an Approved engagement back to Draft → 403 (if the user decides that's the policy) |
| N-05 / C-SOD-20 | renewal approval with an empty reason → 400 |
| N-26 / C-IMP-01 | an import containing a self-approved exception → refused or flagged |
| N-27 / C-AUD-03 | Lead `POST /api/audit` with each server-reserved action → 403 |
| B-01 / C-TRI-05, C-APR-06 | triage / approval with IPv6 or FQDN `assetRef` → 400 |
| B-03 / C-API-13 | store PUT `version: 1e20` → 400 (not 500) |
| C-APR-19 | two concurrent approves on one token → exactly one 200, one ticket |
| C-APR-20 | decide with `retestDays=1e9` → 400 or clamped, never 500 |
| C-TRI-06/07 | triage `threshold:"abc"` / `maxRetries:"abc"` → 400 or default, never NaN in the stored run |
| C-SYNC / client-only bugs | not in `check.mjs` (server-only). List them in `phase-16` as "needs a browser test" |

**Exit:** both `npm test` runs recorded; the open/fixed list matches `FINAL.md`.

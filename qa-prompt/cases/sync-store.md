# CASES: client save queue, conflicts, offline, errors (P04, P09, P13)
Source: `src/lib/store.ts`.

How it works:
- `api()` times out after 20 s, or 60 s for store PUTs.
- Saves are queued per store, and a save with no changes is skipped.
- When a save fails, the outcome depends on the status code (rows below).

Notes:
- `[neo-fault]` rows use `__qaFault`. Run the real-server variant too wherever possible.
- Nothing in `src/` registers `beforeunload`.

## Outcomes per status (`store.ts:243-270`)
| ID | Inject on `PUT /api/stores/*` | Expected from the code | UX bar |
|---|---|---|---|
| C-SYNC-01 | 409 (real: two origins) | store **blocked** (`conflict`); pending edit dropped; toast offers Reload | after the toast, make another edit to the same store **without** reloading. The code discards it silently (`_flush` returns false when blocked). The user must see that it wasn't saved. **BUG?** (data loss) |
| C-SYNC-02 | 403 / 400 / 404 / 413 | store blocked (`refused`); message shown | same check as 01; the screen must roll back to the server state (N-03) |
| C-SYNC-03 | 500 / 502 / 503 / network | status `offline`; retries after 2, 4, 8 … 60 s | banner shows "offline/retrying"; once the fault is cleared, the edit saves exactly once |
| C-SYNC-04 | 429, 415, 421, 423 | **treated as offline → retried forever** with backoff | a non-network error looping silently is a bug; the user should get a real message. **BUG?** |
| C-SYNC-05 | 401 (idle) on save | `auth` event → login screen. The pending edit is kept, but `_flush` returned false with no retry | after signing back in: is the edit saved, lost, or duplicated? Record it |
| C-SYNC-06 | 30 s delay on a GET | at 20 s: `The server took too long to answer.` | a readable message plus retry; no spinner forever |
| C-SYNC-07 | 70 s delay on a PUT | at 60 s: abort → "too long", treated as offline → retry | if the server completed the first PUT, the retry gets 409. Expected: no duplicate data, and a clear conflict message |

## Data-loss paths
| ID | Steps | Expected |
|---|---|---|
| C-LOSS-01 | `__qaFault('/api/stores',{status:'network'})`; edit; close the tab | no `beforeunload` anywhere, so the edit is lost with no warning. **BUG (Medium)** |
| C-LOSS-02 | edit, then switch workspace while the PUT is in flight (delay it 3 s) | the code drops the pending value when the workspace changed (`ws !== cacheWs`, `:233`). Record whether the edit was saved to the old workspace or lost |
| C-LOSS-03 | 409 in workspace A, then switch to B and edit | B saves normally; A's block never leaks into B |
| C-LOSS-04 | two quick edits to the same store | serialized through `_chain`; final server state = the last edit; version +2 |
| C-LOSS-05 | `prefs` from two tabs of the same user | last write wins (`:1965`); no 409 ever. Expected |
| C-LOSS-06 | offline edit, then go online | exactly one PUT per store with the latest value, and exactly one audit entry |

## Audit writes from the client
| ID | Steps | Expected |
|---|---|---|
| C-AUD-01 | Kanban move refused (403) or conflicted (409) | the store save fails, so the `POST /api/audit` for the move must not happen, or must be compensated (**N-02**) |
| C-AUD-02 | audit POST during an outage | toast `Couldn't record this in the audit log`; is it re-sent later? (**N-25**) |
| C-AUD-03 | LEAD POSTs `{action:"APPROVAL_DECIDED"}` / `"RESTORE"` | 403 `Client audit events cannot forge system actions.` (run-2 **N-27** says some got through: list every reserved action the server writes and try each one) |
| C-AUD-04 | AUD POSTs a non-read/export action | 403 `Security Auditors can only log read/export audit events.` |
| C-AUD-05 | `detail`: 4000 / 4001 chars, or with `\u0000` | 200 / 400 `Audit detail is text up to 4000 characters without null bytes.` |
| C-AUD-06 | `GET /api/audit/:ws/verify` after all of the above | `ok`, chain contiguous |

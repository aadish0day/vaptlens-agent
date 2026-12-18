# P13: Chaos & scale (T2; containers serial; CARRY stop web, offline, JS/cookies)
Load: `core.md`. **Cases:** `cases/sync-store.md`, `cases/prod-readiness.md` §C, §D, §E (C-DEP-*, C-OPS-*, C-LOAD-01…03). Run every `C-*` row in them and record one result row per ID; `BUG?` rows are hypotheses from the code, so confirm or reject each one in neo

## Browser chaos
- **Interrupted work:** refresh in the middle of an import, a save and a triage run.
- **Navigation:** rapid Back/Forward.
- **Concurrency:** two users editing the same thing.
- **Browser settings:**
  - JS disabled (`<noscript>`); cookies blocked
  - OS theme change; timezone change

## Container chaos
- Stop one service at a time with `docker compose stop <svc>`, observe the app in neo, then `start` it again. Services: `sync`, `postgres`, **`web`**, `n8n`, `mailpit`.
- Expect each time:
  - a clear banner, never a white screen
  - automatic recovery once the service is back
  - an honest warning before unsaved edits are lost (`store.ts` has no localStorage fallback)
- Re-check N-25.

## Fault matrix `[neo-fault]`
Every cell must show a sensible UI and no stuck spinner:
- **Statuses:** 400, 401, 403, 404, 409, 413, 415, 421, 423, 429, 500, 502, 503, network, a 10 s delay.
- **Actions:** store save, login, upload/import, export, approve, triage, assistant.

## Scale
- Load 0, 1, 1000, 66,000+ (the stack guard) and 100,000 findings. Check every view and every export at each size.
- N-29: is there a progress bar or a cancel option?

**Exit:** chaos table, fault matrix, deploy/upgrade/DR results (C-DEP-*), ops and data-growth results (C-OPS-*) and the latency/load table with p50/p95 (C-LOAD-01…03) written to `phase-13-chaos.md`.

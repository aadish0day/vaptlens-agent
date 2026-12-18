# VAPTLens deep test prompt (run-3), split to save tokens

`test.md` and `QA-PROMPT.md` in the repo root are older single-file versions of this plan; run-3 doesn't use them.

**Load per session:** `core.md` + **one** phase file + only the `ref/` files that phase lists. Don't load everything.

Start prompt to paste:
```
Read qa-prompt/core.md, then qa-report/run-3/progress.md (if it exists), then the phase file it points to
(first run: qa-prompt/phases/P00-baseline.md). Load only the ref files that phase lists. Run it.
```

| File | Content | Load when |
|---|---|---|
| `core.md` | rules, run setup, role origins, workspaces, neo model, evidence, shell, login budget, bug format | always |
| `toolkit.js` | in-page telemetry + control enumerator + fault injector + contrast/overflow/perf | read once per session, paste via `evaluate_in_page` after every page load |
| `ref/sweep.md` | every-control sweep algorithm + control-type test cards | P01, P09 |
| `ref/screens.md` | all routes, views, overlays, controls to cover | P01, P09, P10 |
| `ref/api-limits.md` | API route/role table + boundary-value table | P03, P06, P07, P08 |
| `ref/states-oracles.md` | state machines + oracles + cross-view consistency matrix | P04, P05, P07, P14 |
| `ref/controls/<area>.md` | generated: every control in `src/app` (label, handler, disabled/role gate, file:line); 468 rows, 14 areas | P01/P09: **only the area you're sweeping** |
| `tools/api-matrix.js` | in-page role × route matrix: 50 safe probes, 6 roles, expected statuses from `server.mjs` | P00 pilot, P03 (every role origin), P08 |
| `tools/extract-controls.mjs` | regenerates `ref/controls/` (`node qa-prompt/tools/extract-controls.mjs`) | P00, every run |
| `cases/*.md` | test cases derived from the code, with exact expected results and file:line: `auth-sessions` (P03), `sod-governance` (P05), `approvals` (P07), `api-guards` (P08/P12), `parsers` + `sync-store` (P04/P13), `engine-oracle` (P00 oracle, P04/P05), `triage-ai-intel` (P06), `exports-evidence` (P04/P05), **`scenarios`** (P14: journeys × variations, attackers, charters), `spec-and-changes` (**uncommitted branch changes, run first**, + every PRODUCT.md promise: 17 themes, vocabulary, roles), `views` (per-screen: real toasts, validation messages, role gates; P01/P05/P09) | only the files the phase lists |
| `cases/prod-readiness.md` | production readiness from the code: config/env, Node/Postgres versions, supply chain, CI gaps, fresh install, upgrade/downgrade, DR drill, restarts, logs, data growth, time zones, load/latency/soak budgets, product security gaps (MFA, setup claim) | P12 (§A, §B, §F), P13 (§C, §D, §E), P09/P11 (a few rows) |
| `ref/regression.md` | run-2 open bug IDs + where to retest | P00 (then only the rows for your phase) |
| `phases/P00`…`P16` | one phase each. **P00b** builds the harness (fixtures, independent oracle, header sweep, visual diff). **P16** turns confirmed bugs into `npm test` checks (only with the user's OK) | one per session |
| `phases/FINAL.md` | FINAL.md sections + teardown | last |

Order (by risk): P00 (includes a pilot) → P00b → P01 → P03 → P05 → P07 → P04 → P06 → P08 → P09 → P11 → P10 → P02 → P12 → P13 → P14 → P15 → FINAL → P16 (optional, ask the user first).
Tiers: **T0** P00 P00b P01 P03 P05 P07 · **T1** P04 P06 P08 P09 P11 · **T2** P02 P10 P12 P13 P14.
A row's own tier (the `Tier` column in `cases/prod-readiness.md`) overrides its phase's tier: T0 rows inside later phases run in the first session after P00.

**When BrowserOS neo is down:** run a shell-only session. It needs no browser: P00's shell parts (infra, suites, builds, coverage greps, regression gate), P00b's oracle and fixtures (H1, H2, H4), and most of `cases/prod-readiness.md` (C-CFG, C-SUP, C-DEP, C-OPS, C-LOAD-01…03). Mark the browser rows `NT (neo down)` and keep going.

# VAPTLens deep test prompt (run-3), split to save tokens

## Page audit (newest, run this first)
Detailed tests for each of the 11 pages, with scripts that check the numbers against the scan files themselves: [`pages/README.md`](pages/README.md).
```
Read qa-prompt/pages/README.md, set up the throwaway stack, then run tools/page-audit and report bugs and gaps per page.
```

## Older full suite (run-3)
`test.md` and `QA-PROMPT.md` in the repo root are older single-file versions of this plan; run-3 doesn't use them.

**Load per session:** `core.md` + **one** phase file + only the `ref/` files that phase lists. Don't load everything.

Start prompt to paste:
```
Read qa-prompt/core.md, then qa-report/run-3/progress.md (if it exists), then the phase file it points to
(first run: qa-prompt/phases/P00-baseline.md). Load only the ref files that phase lists. Run it.
```

| File | Content | Load when |
|---|---|---|
| `core.md` | rules, run setup, role origins, workspaces, browser model (Playwright; neo for P02, P09, P14), evidence, shell, login budget, bug format | always |
| `toolkit.js` | in-page telemetry + control enumerator + fault injector + contrast/overflow/perf | installed on every page load by `context.addInitScript` (core.md, Browser model) |
| `ref/sweep.md` | every-control sweep algorithm + control-type test cards | P01, P09 |
| `ref/screens.md` | all routes, views, overlays, controls to cover | P01, P09, P10 |
| `ref/api-limits.md` | API route/role table + boundary-value table | P03, P06, P07, P08 |
| `ref/states-oracles.md` | state machines + oracles + cross-view consistency matrix | P04, P05, P07, P14 |
| `ref/controls/<area>.md` | generated: every control in `src/app` (label, handler, disabled/role gate, file:line); 468 rows, 14 areas | P01/P09: **only the area you're sweeping** |
| `tools/api-matrix.js` | in-page role × route matrix: 50 safe probes, 6 roles, expected statuses from `server.mjs` | P00 pilot, P03 (every role origin), P08 |
| `ref/attack-matrix.md` | web-attack checklist (31 PortSwigger classes → VAPTLens coverage, N/A, or a new `C-SEC-*` gap row); the Security Engineer's map |
| `tools/check-suite.mjs` | lints the suite against the repo: undefined or duplicate row IDs, missing paths, `file:line` refs whose symbol moved (`--fix` rewrites them), commit-state notes to recheck (`node qa-prompt/tools/check-suite.mjs --fix`) | P00, and after editing the suite |
| `tools/extract-controls.mjs` | regenerates `ref/controls/` (`node qa-prompt/tools/extract-controls.mjs`) | P00, every run |
| `cases/*.md` | test cases derived from the code, with exact expected results and file:line: `auth-sessions` (P03), `sod-governance` (P05), `approvals` (P07), `api-guards` (P08/P12), `parsers` + `sync-store` (P04/P13), `engine-oracle` (P00 oracle, P04/P05), `triage-ai-intel` (P06), `exports-evidence` (P04/P05), **`scenarios`** (P14: journeys × variations, attackers, charters), `spec-and-changes` (**uncommitted branch changes, run first**, + every PRODUCT.md promise: 17 themes, vocabulary, roles), `views` (per-screen: real toasts, validation messages, role gates; P01/P05/P09) | only the files the phase lists |
| `cases/prod-readiness.md` | production readiness from the code: config/env, Node/Postgres versions, supply chain, CI gaps, fresh install, upgrade/downgrade, DR drill, restarts, logs, data growth, time zones, load/latency/soak budgets, product security gaps (MFA, setup claim) | P12 (§A, §B, §F), P13 (§C, §D, §E), P09/P11 (a few rows) |
| `cases/release-roles.md` | the 10 release roles (product, engineering, QA, DevOps, security, performance, SRE, docs, legal, release) mapped to existing IDs, plus `C-REL-*` rows for the gaps: coverage baseline, hermetic tests, version tags, runbooks, admin recovery, parser fuzz, data-source terms, security tooling, ARM64, monitoring/SLOs, disk full; break-it rows: DR completeness, backup under load, hung Postgres, alert drill, flaky/TZ suites, planted bugs, env vars compose drops, landing claims | P00, P02, P04, P12, P13; FINAL sign-off |
| `cases/cli-neo.md` | command line and browser depth: each test suite on its own and its exit codes, DB Studio self-checks, bad-config starts, `reset-password` and `restore` edge cases, `n8n:setup` idempotency (`C-CLI-*`); the Playwright capability probe, forced-colours/reduced-motion/touch emulation, cookie jar and address-bar URL checks (`C-NEO-*`), and what only Playwright can do (`C-BRW-*`) | P00, P03, P07, P11, P12, P13 |
| `ref/regression.md` | run-2 open bug IDs + where to retest | P00 (then only the rows for your phase) |
| `phases/P00`…`P16` | one phase each. **P00b** builds the harness (fixtures, independent oracle, header sweep, visual diff). **P16** turns confirmed bugs into `npm test` checks (only with the user's OK) | one per session |
| `phases/FINAL.md` | FINAL.md sections + teardown | last |

Order (by risk): P00 (includes a pilot) → P00b → P01 → P03 → P05 → P07 → P04 → P06 → P08 → P09 → P11 → P10 → P02 → P12 → P13 → P14 → P15 → FINAL → P16 (optional, ask the user first).
Tiers: **T0** P00 P00b P01 P03 P05 P07 · **T1** P04 P06 P08 P09 P11 · **T2** P02 P10 P12 P13 P14.
**Short run** (about 1–2 days of sessions): the T0 phases, then FINAL. Run T1 and T2 only after T0's bugs are fixed; a full run takes several days.
A row's own tier (the `Tier` column in `cases/prod-readiness.md`, `cases/release-roles.md` and `cases/cli-neo.md`) overrides its phase's tier: T0 rows inside later phases run in the first session after P00.

**When Playwright can't launch a browser:** switch the browser rows to the neo backup (`core.md`, Browser model), or, if neo is down too, run a shell-only session. **When neo is down:** run P02, P09 and P14 in Playwright. It needs no browser: P00's shell parts (infra, suites, builds, coverage greps, regression gate), P00b's oracle and fixtures (H1, H2, H4), most of `cases/prod-readiness.md` (C-CFG, C-SUP, C-DEP, C-OPS, C-LOAD-01…03), `cases/release-roles.md` except C-REL-07, and `cases/cli-neo.md` §A and §B (C-CLI-*). Mark the browser rows `NT (no browser)` and keep going.

## Playwright and neo: which runs where
The suite uses both (`core.md`, Browser model). **BrowserOS neo** drives P02 (landing page), P09 (UX audit) and P14 (stories and journeys), where watching a real browser and exploring like a person matter most. **Playwright** drives every other phase: access control, data, faults, scale and cross-browser. Rows inside those phases that need a Playwright-only feature still run in Playwright, and each phase file names them.

Where Playwright beats neo:
- **Firefox as well as Chromium.** Neo is Chromium only (C-BRW-01).
- **Emulation that neo refused.** Neo's probe was refused time zone, locale, CPU throttling, network throttling and JS-off. Playwright has them all (C-NEO-01, C-BRW-02/06/07).
- **Faults at the network layer.** `page.route` reaches script chunks and raw responses, not just the page's `fetch` (C-BRW-05).
- **A fake clock and true concurrency.** `page.clock` for timers, and two contexts clicking in the same millisecond (C-BRW-03/04).
- **Fewer logins.** Each role's session is saved with `storageState` and reused.
- **Better evidence.** Traces and HAR files (C-BRW-08), and accessibility-tree baselines (C-BRW-09).
- **A clean profile every run,** and a script that can rerun every bug it found.

Where neo beats Playwright:
- **You can watch it.** A visible window, live view and session replay show what the agent clicked and what the app did.
- **A real browser on your screen,** with your GPU and fonts: it matters for the WebGL landing page and visual polish.
- **It can hand control to you mid-test** and carry on afterwards.
- **It suits exploring,** where the agent pokes around the app the way a person would.

Playwright can't run WebKit on this host (Safari rows: `NT`).

## Automatic run (model and effort switch per phase)
Three agents in `.claude/agents/` (local, not in git) each run one phase in a fresh context, with the model and effort fixed in their files:
- `qa-deep` (Opus, high): P00b, P03, P05, P07, P08, P12, P15, FINAL
- `qa-mid` (Sonnet, high): P04, P06, P13
- `qa-fast` (Sonnet, medium): P01, P02, P09, P10, P11, P14

The main session only dispatches, so set it to Sonnet at low effort (`/model sonnet`, `/effort low`), then paste:
```
Run qa-prompt run-3 automatically. Read the "Automatic run" section of qa-prompt/README.md and qa-report/run-3/progress.md.
Take phases in this order, not the order of progress.md's table: P00b P01 P03 P05 P07 P04 P06 P08 P09 P11 P10 P02 P12 P13 P14 P15.
One phase at a time: start the agent that section names for the next phase that isn't done, with the task "Run phase <id>",
and start nothing else until its completion notice arrives. When it reports back, copy its proposed prompt fixes into
qa-report/run-3/prompt-fixes.md, then check progress.md: if the phase is partial, start the same agent again for the rest.
Give me its bugs and questions in 3 lines, then start the next phase. Stop after P07, then run FINAL with qa-deep.
Never commit, never run P16.
```
For the full run, change "Stop after P07" to "Stop after P15". Agents can't ask you questions: they mark such steps `NT (needs user)`, so read `handoffs.md` in the morning.


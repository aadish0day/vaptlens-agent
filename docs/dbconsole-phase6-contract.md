# DB Studio Phase 6 (SQL editor, items 61–74): contract between parallel agents

Five agents work at the same time. **Edit only the files you own.** Code against this contract; note deviations.

| Agent | Owns | Items |
|---|---|---|
| server | `dbconsole/server.mjs`, `dbconsole/check.mjs` | 62, 63, 64, 65/66, 72, 73 (API) |
| editor | `src/dbconsole/SqlEditor.tsx`, `src/dbconsole/sqlformat.ts`, `src/dbconsole/css/sqled.css` | 61, 67 (keybinding), 68, 69 |
| results | `src/dbconsole/SqlView.tsx`, `src/dbconsole/Results.tsx`, `src/dbconsole/css/results.css` | integration + 62, 63, 64, 67 (run), 70, 73 (UI) |
| library | `src/dbconsole/Library.tsx`, `src/dbconsole/History.tsx`, `src/dbconsole/css/library.css` | 65, 66, 72 (UI) |
| plan | `src/dbconsole/Plan.tsx`, `src/dbconsole/Builder.tsx`, `src/dbconsole/css/plan.css` | 71, 74 |

Lead-owned, read-only: `api.ts` (new types `StatementResult`, `SqlResult.results`, `SavedQuery`, `ServerHist`),
`Studio.tsx` (`Ctx`), `dbconsole.css`, `main.tsx`, `scripts/check-tokens.mjs`, `dbconsole/sqlguard.mjs`
(`statements(sql)` → `[{from, to}]`, `statementAt(sql, pos)`).
General rules as in Phase 3 (`docs/dbconsole-phase3-contract.md` "Rules for everyone"): `@/ui` components (chart
components exist: `V.BarChart`, `V.LineChart`, `V.ScatterChart`, `V.DonutChart` — read their props in `src/ui/`),
tokens-only CSS (`dbc-` prefix), `npx tsc --noEmit` clean for your files, 390 px, accessible, **no builds, never the
live DB, never `.env`, Docker only for the server agent's throwaway Postgres** (`docker run -d --name dbc-p6-pg
--tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=p6pass -p 127.0.0.1:55444:5432 postgres:16-alpine`, removed at
the end). No new npm dependencies (CodeMirror's search, multi-cursor and autocomplete come with `codemirror`'s
`basicSetup`; import from `@codemirror/search`, `@codemirror/autocomplete`, `@codemirror/view` which are installed
as its dependencies).

## Server

- `POST /api/sql` body gains `params?: string[]` and `runId?: string` (client-made id, `/^[A-Za-z0-9_-]{1,40}$/`).
  - **62**: response keeps the existing fields (last statement) and adds `results: StatementResult[]`, one per
    statement in order (`sql` = that statement's text, from `statements()` positions; for a multi-statement simple
    query, pg returns an array of results: map them to the statement texts; total rows across all results capped
    at `MAX_ROWS`, each result's `capped` set when cut). Statements without rows (DDL) have `fields: []`.
  - **63**: with `params` (max 100, each a string or null), the SQL must be one statement: run with the extended
    protocol and `values: params` (types RAW). The client turns `:name` placeholders into `$1…` itself.
  - **64**: while a run is in progress, the server knows its backend pid: `select pg_backend_pid()` on the client
    before running, kept in a per-session map `runId → pid`. `POST /api/sql/cancel {runId}` (any role, only the
    caller's own session's runs) calls `pg_cancel_backend(pid)`; the cancelled run answers 400 "Cancelled" with
    `code: "57014"` and `cancelled: true` in the error extra. Works inside an open transaction too (the tx client's pid).
- **65/66 saved queries**: table `dbconsole.queries (id bigserial pk, owner text not null, name text not null, folder
  text not null default '', description text not null default '', sql text not null, shared boolean not null default
  false, created_at timestamptz default now(), updated_at timestamptz default now())`, in `main`, created with the
  console tables, added to the default `PROTECTED` list (server default AND docker-compose.yml? — **no**, compose is
  lead-owned: just say so in the report). Routes: `GET /api/queries` → `{ rows: SavedQuery[] }` (own + shared,
  `mine` flag, ordered folder, name); `POST /api/queries` `{action: "save", id?, name, folder, description, sql,
  shared}` (create or update own; editors/admins may share; viewers may save private ones), `{action: "delete", id}`
  (own; admins may delete any), `{action: "import", items: [{name, folder?, description?, sql}]}` (bulk, max 500:
  lets the UI move the old localStorage `dbc-saved` list to the server). Limits: name ≤ 120, folder ≤ 120,
  description ≤ 2000, sql ≤ 200 000 chars, 2000 queries per user.
- **72 history**: table `dbconsole.history (id bigserial pk, at timestamptz default now(), username text, database
  text, sql text, ok boolean, ms numeric, rows bigint, error text)` in `main`; every `/api/sql` run is recorded
  (sql truncated to 20 000 chars; recording never fails the run); keep at most 5000 rows per user (delete oldest on
  insert, cheaply: every 100th insert). `GET /api/history?q=&from=&to=&ok=&minMs=&before=&limit=&all=` → `{ rows:
  ServerHist[] }` own entries (admins with `all=1` see everyone's), `q` = case-insensitive substring, `from/to`
  ISO dates, `ok` = `1|0`, `minMs`, `before` = id paging, `limit` ≤ 200. `POST /api/history {action: "delete", ids}`
  / `{action: "clear"}` (own). Add `dbconsole.history` to the server's default PROTECTED list too.
- **73 streamed export**: `POST /api/sql/export` with a **form** body is not allowed (JSON only); instead `GET
  /api/sql/export?sql=<urlencoded>&format=csv|json&params=<json array>` is awkward for long SQL — so: `POST
  /api/sql/export` JSON `{sql, params?, format: "csv" | "json"}` streams the response (no row cap):
  one statement only, always `begin read only` (refuses writes even for admins), `declare c no scroll cursor for …`,
  `fetch 5000` in a loop, writing CSV (header row; values through the same formula-injection-safe quoting as
  `csvCell` in `src/app/lib/save.ts` — port the rule, don't import TS) or a JSON array, with `content-disposition:
  attachment; filename="query-<stamp>.csv"`. Honour client disconnects (stop fetching, rollback). Statement timeout
  10 minutes. Logged in activity as `export`.
- Tests in `check.mjs` (Phase 6 block): multi-statement `results` (3 statements: select, update in a tx…; keep it to
  a scratch table), params (incl. a value containing `'); drop table` staying a value), cancel (run `select
  pg_sleep(10)` with a runId, cancel from a second request, answer 400 cancelled within ~2 s), saved queries CRUD +
  sharing visibility between two users + viewer limits + import, history recorded/search/paging/delete, export
  streams > MAX_ROWS rows as CSV with formula-safe cells and refuses a write statement. Keep everything passing.

## Editor (`SqlEditor.tsx`, `sqlformat.ts`)

- **61** `formatSql(sql)`: an in-repo formatter, deterministic, never changes meaning: keywords upper-cased (outside
  strings/identifiers/comments/dollar quotes), major clauses on new lines (`SELECT`, `FROM`, `WHERE`, `GROUP BY`,
  `HAVING`, `ORDER BY`, `LIMIT`, `JOIN …`, `UNION`, `INSERT INTO`, `VALUES`, `UPDATE`, `SET`, `DELETE FROM`,
  `RETURNING`, `WITH`), select lists one item per line indented, `AND`/`OR` in WHERE on new lines, subqueries
  indented, statements separated by a blank line; leaves `$$…$$` bodies, string literals, quoted identifiers and
  comments untouched. Export also `formatSql.selfCheck()` or put assertions in a `if (import.meta.vitest)`-free way:
  write a small exported `checkFormat()` that throws on failure (the lead runs it via esbuild in a scratch script).
  Must be idempotent (`format(format(x)) === format(x)`) and tokens-preserving (removing whitespace and upper-casing
  both sides gives equal strings).
- `EditorHandle` (exported type) gains: `format(): void` (formats the selection or the whole doc, one undo step),
  `insert(text: string): void` (at the cursor, replacing the selection), `openSearch(): void`, `value(): string`.
  Keep existing members (`focus`, `select`, `selection`).
- New `SqlEditor` props (all optional): `onRun(mode: "all" | "statement")` — **67**: `Ctrl/Cmd+Enter` = run the
  statement under the cursor (or the selection), `Ctrl/Cmd+Shift+Enter` = run all; `Shift+Alt+F` = format.
  Keep any existing props/keymaps working (read the file; today Ctrl+Enter probably runs everything — the results
  agent will pass `onRun` and handle both modes).
- **68**: make sure find/replace (`Ctrl+F`, `Ctrl+H` or the CodeMirror default) and multi-cursor (`Alt+click`,
  `Ctrl+D` select next occurrence) work and look right with the DB Studio tokens (style the search panel in
  `css/sqled.css`).
- **69 snippets**: export `SNIPPETS: { label: string; detail: string; body: string }[]` (select *, select with
  where/order/limit, insert, update, delete, join on FK (placeholder), create table, create index, explain analyze,
  with/CTE, upsert (on conflict), group by/count, window function) and wire them into autocomplete as snippet
  completions (`snippetCompletion` from `@codemirror/autocomplete`) plus an exported `SnippetMenu(props: { onPick:
  (body: string) => void })` component (a `V.Popover` list) the results agent puts in the toolbar. Bodies use
  CodeMirror snippet syntax `${name}` for fields; `SnippetMenu.onPick` gets the body, and `EditorHandle.insert`
  must accept snippet syntax (use `snippet(body)` to insert with tab stops).

## Results (`SqlView.tsx` integration, `Results.tsx`)

- Run (67): toolbar Run runs the selection, else the statement under the cursor when there are several statements
  and the user chose "statement" (Ctrl+Enter), else all (Ctrl+Shift+Enter / Run all). Show which statement ran.
- **62**: when `results.length > 1`, result tabs ("1 select · 12 rows", "2 update · 3 affected", …) above the grid,
  each tab rendering its own grid/message; the last one active by default.
- **63**: before running, find `:name` placeholders (not inside strings, comments, `::casts`, dollar quotes; use the
  same lexing ideas as sqlguard's masking) and `$1`-style ones; if any, open a "Parameters" dialog (one input per
  name, NULL checkbox, values remembered per tab in localStorage), rewrite `:name` → `$n` and send `params`. Only for
  single-statement runs (show an error otherwise).
- **64**: a Cancel button replaces Run while running (sends `/api/sql/cancel {runId}`; Esc also cancels); the old
  Overview cancel stays as is.
- **70 chart**: a "Chart" view toggle next to the grid for the active result: pick chart type (bar, line, scatter,
  donut), X column, Y column(s) (numeric columns detected from values); uses `V.*Chart` components; up to 2000 points.
- **73**: "Download all rows" (CSV / JSON) → `POST /api/sql/export` with fetch + blob (or streaming to a file via
  `showSaveFilePicker` when available, else blob) — for the statement that produced the active result.
- Mount: `SnippetMenu` (editor agent) and Format button in the toolbar; `SavedPanel` and `ServerHistoryDrawer`
  (library agent) replacing today's saved list / history drawer (keep local history as an offline fallback only if
  the server route fails); `PlanView` (plan agent: same export, richer) and a "Query builder" button opening
  `QueryBuilder` (plan agent) whose `onInsert` puts SQL into the editor.

## Library (`Library.tsx`, `History.tsx`)

- `SavedPanel`: folders (collapsible groups; "Unfiled"), search, each item: name, description, shared badge, owner
  when not mine; actions: open, rename/move/describe (dialog), share toggle (editors+), delete; "Save current" (name,
  folder with suggestions from existing folders, description, shared) → `POST /api/queries`. One-time migration:
  if localStorage `dbc-saved` has entries and the server list loaded, offer "Move N saved queries from this browser"
  → `import`, then clear the key.
- `ServerHistoryDrawer`: server history with search (debounced), date range (`V.DateRangePicker` or two date
  inputs), "failed only", "slower than" (ms), grouped by day like today's `HistoryDrawer`, paging ("Load more"),
  open (loads SQL), delete one / clear mine; admins: "Everyone" toggle (`all=1`). Keep `History.tsx`'s existing
  exports (`HistoryDrawer`, `addHistory`, `loadHistory`, `HistEntry`) working for the offline fallback.

## Plan (`Plan.tsx`, `Builder.tsx`)

- **71** `PlanView(props: { plan: Plan })` keeps its signature; add a "Graph" / "Tree" toggle: the graph is a
  top-down node diagram (SVG or positioned divs, no new deps) with each node's type, relation/index, rows
  (estimated vs actual when analyzed, highlighting big misestimates), time share bar (self time / total), and the
  slowest node highlighted; click a node to see all its properties. Scrollable/pannable for big plans; works at 390 px
  (falls back to the tree by default on narrow screens).
- **74** `QueryBuilder(props: { ctx, open, onClose, onInsert })`: uses `GET /api/schema` (tables with columns; read
  `SqlView.tsx` for its shape) and `POST /api/meta` for foreign keys: pick a base table, add joins offered from FKs
  (both directions), tick columns (with table aliases), add filters (column, operator, value — values inlined as
  quoted literals with `'` doubled; numbers unquoted when the text is numeric), order by, limit; live SQL preview;
  "Insert into editor" → `onInsert(sql)`.

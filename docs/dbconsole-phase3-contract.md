# DB Studio Phase 3 (table grid, items 18–38): contract between parallel agents

Five agents work at the same time. **Edit only the files you own.** Other files may change under you; never
rewrite or reformat them. If you need something from a file you don't own, write against this contract and
note it in your report.

| Agent | Owns (may edit) | Items |
|---|---|---|
| server | `dbconsole/server.mjs`, `dbconsole/check.mjs` | API below (22, 23, 24, 25, 28, 29, 31, 34, 38) |
| filters | `src/dbconsole/Filters.tsx`, `src/dbconsole/css/filters.css` | 22, 23, 24, 25, 26 (UI) |
| cells | `src/dbconsole/Cells.tsx`, `src/dbconsole/css/cells.css` | 18, 19, 32, 33, paste parser for 20 |
| grid | `src/dbconsole/TableView.tsx`, `src/dbconsole/css/grid.css` | integration + 20, 21, 27, 28, 29, 30, 31, 34, 35 |
| sidebar | `src/dbconsole/Studio.tsx`, `src/dbconsole/Search.tsx`, `src/dbconsole/css/side.css` | 36, 37, 38 (UI) |

Shared, read-only for agents (the lead edits them): `src/dbconsole/api.ts` (types `Filter`, `FilterGroups`,
`SortKey`, `RowsResponse`, `Referencing`, `SearchHit`, `OPS`, `NO_VALUE_OPS`), `src/dbconsole/dbconsole.css`,
`src/dbconsole/main.tsx`, `scripts/check-tokens.mjs`.

## Rules for everyone

- Classic JSX runtime (`import React from "react"`), components from `import * as V from "@/ui"` (see the
  components in `src/ui/`, e.g. `V.Popover`, `V.Select` (options `{value,label}`, `ariaLabel`), `V.Checkbox`
  (`label`, `checked`, `onChange(bool)`), `V.IconButton` (`icon`, `label`, `size`), `V.Button`, `V.Modal`,
  `V.Drawer`, `V.JsonViewer`, `V.Kbd`, `V.CopyButton`, `V.Alert` (tone `info|success|warning|error`),
  `V.SegmentedControl` (options are **strings**)). Icons: names in `src/ui/icons.ts`/`icons-extra.ts`.
- CSS: tokens only (`var(--space-3)`, `var(--radius-card)`, `var(--text-sm)`, `var(--ink-muted)`, …); no raw px
  except 1px borders/2px focus rings. Class prefix `dbc-`. Run `node scripts/check-tokens.mjs`.
- Look at existing patterns in `src/dbconsole/` and `dbconsole.css` first and match them (`.dbc-toolbar`,
  `.dbc-field`/`.dbc-flabel`, `.dbc-grid`, `.dbc-badge`, `.dbc-muted`, `.dbc-faint`, `.dbc-pre`).
- Check with `npx tsc --noEmit`; only errors in **your** files count (others may be mid-edit).
- Do **not** run `npm run build`, `npm run build:dbconsole`, or anything that writes `dist/`; the lead builds.
- Do **not** touch the live database or the running Docker services. Never run SQL against `DATABASE_URL` from
  `.env`. The server agent uses its own throwaway Postgres container (below).
- Keyboard and screen readers: real buttons, labels, visible focus, `aria-*` where needed.
- Keep code style: the dbconsole files use modern TS/React (`const`, hooks), loose types OK.

## Server API (server agent implements; UI agents call it via `api()` in `api.ts`)

### `POST /api/rows` (extended)
Body: `{ schema, name, limit, offset, q, filters?: Filter[], groups?: FilterGroups, sort?: SortKey | SortKey[], count?: "exact" | "auto" }`

- `groups` (OR of AND-groups) wins over `filters` when present and non-empty. `filters` stays as one AND group
  (old clients, FK hash links). The search `q` is ANDed with the whole filter expression.
- Operators (`OPS`): `= != > >= < <= like ilike not like not ilike` (value), `in` / `not in` (value: JSON array
  string `["a","b"]`, else comma-separated, trimmed; max 1000 items), `between` (value .. value2, inclusive),
  `is null`, `is not null`, `is empty` (`col = ''` or, for json/jsonb, `'{}'`/`'[]'`; for other types
  `col::text = ''`), `is not empty`, `json path` (value = SQL/JSON path; `jsonb_path_exists(col::jsonb, value::jsonpath)`),
  `sql` (value = raw WHERE fragment, col ignored).
- `sql` filters: the whole rows query then runs inside `BEGIN READ ONLY` with the extended protocol
  (`queryMode: "extended"`, one statement), `set local statement_timeout = '10s'`, and is rolled back. Errors
  come back as 400 with the Postgres message. Allowed for every role (it is read-only).
- `ref` (foreign-key filter): `col` must be the single local column of a foreign key whose target table is
  `ref.table`; condition becomes `col in (select <fk ref column> from <ref.table> where <ref.col op value>)`.
  `ref.col` is validated against the referenced table's columns. 400 otherwise.
- `sort`: an object (old) or an array of up to 5 `{col, dir}`; unknown column → 400. Default order: primary key.
- Count: response `{ rows, total, estimated, limit, offset }`. With `count: "exact"` always `count(*)`.
  Default `"auto"`: if there is no filter and no search and the planner estimate (`pg_class.reltuples`) is above
  200 000, return the estimate with `estimated: true`; otherwise exact.
- Values in `in`/`between` are cast by Postgres from text like `=` is today (parameters, never inlined).

### `POST /api/emptycols` → `{ empty: string[], sampled: boolean }`
Body `{ schema, name }`. Columns whose every value is NULL or empty string (text-like) in the table. Tables
with > 100 000 rows (estimate) are checked on `tablesample system (5)` → `sampled: true`. One query
(`count(col)`/`count(nullif(col::text, ''))` per column). Viewer allowed.

### `POST /api/referencing` → `{ refs: Referencing[] }`
Body `{ schema, name, pk }` (`pk` = primary-key object of one row). For every foreign key in any table that
points at this table: `{ schema, name, fkName, columns (referencing cols), refColumns (cols in this table),
count (rows pointing at this row), filters (Filter[] for those rows: col = value per column, ready for
tableHash) }`. Only FKs whose `refColumns` values can be read from the row. Counts capped with
`limit 1001` (count 1001 means "1000+"). Viewer allowed.

### `POST /api/truncate` → `{ ok: true }`
Body `{ schema, name, restartIdentity?: boolean, cascade?: boolean }`. Editor role, refused when read-only (403),
refused for protected tables (403, same message style as the SQL guard). Always destructive: goes through the
safety gate and needs `confirmed: true` (the page's 428 dialog handles it; the confirm payload's `destructive`
says "empties a table", `affected` = `[{ sql, rows: <exact count> }]`). Logged in activity as `truncate`.

### `GET /api/search?q=` → `{ results: SearchHit[] }`
Case-insensitive substring match (min 2 characters) on names of tables, views, materialized views, columns
(`table` = their table), functions (`detail` = arguments), indexes and constraints (`table`), triggers
(`table`), enums (`detail` = labels), sequences. User schemas only (no `pg_catalog`, `information_schema`,
`pg_toast`). Max 60 results; exact name matches first, then tables/views, then the rest. Viewer allowed.

### Existing, unchanged, used by the grid
`POST /api/batch` (`{schema, name, ops: [{kind: insert|update|delete, pk?, values?}], dryRun?}` → `{sql, rows, undo}`),
`POST /api/meta`, `GET /api/tables`, `GET /api/backup?scope=data&inserts=1&tables=schema.name`.

## UI modules (stubs exist with the final signatures; implement the bodies, keep the exports)

- `Filters.tsx`: `FilterPanel`, `SortEditor`, `SavedViews`, `ViewState`, `filterCount`, `groupsOf`.
  FilterPanel: draft state; "Add condition" (AND within a group), "Add OR group", per-condition column / operator /
  value (value hidden for `NO_VALUE_OPS`, two inputs for `between`, a textarea-ish input for `sql` with a note
  that it runs read-only), a "through a foreign key" choice for FK columns (pick the referenced table's column;
  load its meta with `api("meta", {schema, name})`), Apply / Clear, Enter applies. Must fit 390 px wide.
  SortEditor: list with up/down/remove, add column, asc/desc toggle. SavedViews: menu (V.Popover) listing saved
  views, "Save current view…" with a name, delete; localStorage key `"dbc-views:" + schema + "." + name`.
- `Cells.tsx`: `JsonEditor` (tree via `V.JsonViewer` or own collapsible tree + edit as text with live JSON
  validation), `ValueViewer` (json → tree; bytea `\x…` hex: if magic bytes say PNG/JPEG/GIF/WebP show
  `<img src="data:…">` (CSP allows `data:` images), else hex dump of the first 4 KB; long text: wrap toggle and
  character count; geometry: show the text and a note that maps aren't available offline), `RecordView`
  (form-style list of all columns for `rows[index]`, prev/next buttons + keyboard ←/→ (`[`/`]`), "Edit" calls
  onEdit), `formatRows` (TSV for spreadsheets, CSV via `toCsv` from `@/app/lib/save`, JSON array, INSERT
  statements `insert into "schema"."name" ("a", "b") values (...)` with SQL-escaped literals, NULL as null,
  Markdown table with `|` escaped), `CopyMenu` (V.Popover with the formats; `navigator.clipboard.writeText`),
  `parsePaste` (TSV/CSV with quotes; header detection as documented).
- `Search.tsx` + `Studio.tsx`: pinned tables (pin button on hover/focus of a sidebar row, pinned section on top),
  recent tables section (last 8 opened, from the route), global search: under the sidebar search box a
  "Search columns, functions… too" option (or automatic when 2+ chars) listing `SearchHit`s grouped by kind;
  table hits open the table, column hits open the table, other kinds open `#/db/objects`. Keyboard: arrow keys
  in the result list or plain tab order; Esc clears. Must work in the mobile drawer (sidebar at < 768 px).
- `TableView.tsx` (grid agent) integrates: FilterPanel (replace the old inline `Filters` component; state
  `groups`; FK hash links become `groupsOf(initialFilters)`), SortEditor (multi-sort; clicking a header still
  sorts by that one column, shift+click adds it), SavedViews in the toolbar, rows request with
  `groups`/`sort[]`/`count`, "~" + "Count exactly" when `estimated`, hide-empty-columns toggle (uses
  `/api/emptycols`, persists in the column prefs), keyboard grid (arrows move a focused cell, Enter/F2 edit,
  Esc cancel, Space toggles row selection, Home/End, PageUp/PageDown change page, Ctrl+C copies the focused
  cell), CopyMenu for selected rows (or the page when none), paste (Ctrl+V on the focused grid with no cell
  editing → parsePaste → a confirm dialog previewing N rows → `batch` inserts (respects "Review before saving":
  stage? no: inserts always apply immediately with Undo, like Insert row)), duplicate row (button in the row
  drawer: opens the insert drawer prefilled, skipping identity/generated columns and PK columns with defaults),
  bulk edit (selected rows → dialog: column + value or NULL → `batch` updates, or staged when review mode is on),
  truncate (Structure tab danger zone, beside Drop: "Empty table" with restart identity / cascade options →
  `/api/truncate`), aggregate footer (when rows are selected: for each numeric column visible, count / sum / avg /
  min / max of the selected rows, in a compact strip above the pagination; or for the focused column only, your
  call, keep it readable at 390 px), referencing rows (in the row drawer: "Referenced by" list from
  `/api/referencing` with counts linking to `tableHash(schema, name, filters)`), RecordView toggle (toolbar
  button "Record view" showing the page's rows one at a time), JsonEditor in the row drawer for json/jsonb
  columns, ValueViewer in the existing value drawer.

## Server agent: test database

Start your own: `docker run -d --name dbc-p3-pg --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=p3pass -p 127.0.0.1:55439:5432 postgres:16-alpine`
then `DATABASE_URL=postgres://postgres:p3pass@127.0.0.1:55439/postgres node dbconsole/check.mjs`. Add assertions
for every new route/operator to `check.mjs` (a new block; keep the existing ones passing; the backup/branch block
skips without pg_dump, that is expected). Remove the container when done (`docker rm -f dbc-p3-pg`). Also run
`node dbconsole/ddl.mjs`.

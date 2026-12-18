# DB Studio Phase 8 (import & usability, items 91–100): contract between parallel agents

Three agents work at the same time. **Edit only the files you own.** Code against this contract; note deviations.

| Agent | Owns | Items |
|---|---|---|
| server | `dbconsole/server.mjs`, `dbconsole/check.mjs`, new `dbconsole/mockgen.mjs` | 91, 92, 93, 94, 99, 100 API |
| data | `src/dbconsole/DataTools.tsx`, `src/dbconsole/Import.tsx`, `src/dbconsole/TableView.tsx`, `src/dbconsole/Database.tsx`, `src/dbconsole/css/data.css` | 91–94 UI, 98 (copy link), 99 UI |
| shell | `src/dbconsole/Studio.tsx`, `src/dbconsole/Palette.tsx`, `src/dbconsole/prefs.ts`, `src/dbconsole/main.tsx`, `src/dbconsole/css/shell.css` | 95, 96, 97, 100 client |

Lead-owned, read-only: `api.ts`, `dbconsole.css`, `scripts/check-tokens.mjs`, `Dockerfile` (the lead adds
`mockgen.mjs` to its COPY line), everything else. The data agent must keep `Database.tsx` exports (`useLoad`,
`Loading`, `Failed`, `CodeCell`, `Grid`, `DatabaseView`) and TableView's props unchanged; the shell agent must keep
`Ctx`/`Session` exports and all existing routes, and keep `main.tsx` importing every `./css/*.css` file.
Rules as in earlier phases (`docs/dbconsole-phase3-contract.md` "Rules for everyone"): `@/ui` components, tokens-only
CSS (`dbc-` prefix), `npx tsc --noEmit` clean for your files, 390 px, light + dark, keyboard accessible, **no builds,
never the live DB, never `.env`, Docker only for the server agent's own throwaway Postgres** (`docker run -d --name
dbc-p8-pg --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=p8pass -p 127.0.0.1:55447:5432 postgres:16-alpine`;
check.mjs listens on 5197 and 52xx ports: use the ones it already uses; remove the container at the end).

## Server

- **91 mock data**: `dbconsole/mockgen.mjs`, pure ESM, no dependencies, deterministic with a seed:
  `generateRows(columns, count, opts)` where `columns` are `{name, type (format_type text), nullable, default, enumValues?,
  maxLength?, fk?: {values: any[]}, unique?, generator?}` and `generator` (optional override) is one of `"name",
  "first_name", "last_name", "email", "phone", "company", "city", "country", "address", "url", "ipv4", "ipv6",
  "uuid", "word", "sentence", "paragraph", "int", "float", "money", "bool", "date", "timestamp", "json", "hex",
  "cve", "severity", "null", "default"` (skip the column, let the default fill it) or `{pick: string[]}`; otherwise
  inferred from type + column name (`email` → email, `*_at`/timestamp → timestamp, `ip` → ipv4, `cve*` → cve,
  `severity` → severity, `uuid` → uuid, jsonb → small json, numeric(p,s) within range, varchar(n) ≤ n, arrays,
  enums from `enumValues`, booleans, `inet`, `cidr`, `bytea` hex). Unique columns get unique values; nullable
  columns ~10% null unless opted out. Export `GENERATORS` (list with labels) and a self-check (`node
  dbconsole/mockgen.mjs` prints "mockgen.mjs: all passed"). Route `POST /api/mock` (editor) `{schema, name, count
  (1–100000), seed?, columns: {[col]: generator | {pick} | "default" | "null"}, dryRun?: boolean}`: reads table
  meta + enum labels + FK target values (sample up to 1000 distinct existing referenced keys; error if a required FK
  has none), generates, inserts in batches of 1000 in one transaction, through `gate()` (write route), protected
  tables refused; `dryRun` returns `{preview: rows[0..20]}` without inserting. Returns `{inserted, ms}`. Logged.
- **92/93 import**: extend `POST /api/import` with `onConflict?: {target: string[] (columns with a unique index/PK),
  action: "nothing" | "update", update?: string[] (default: all imported non-target columns)}` → `INSERT … ON
  CONFLICT (target) DO NOTHING / DO UPDATE SET c = excluded.c`; `coerce?: {trim?: boolean, emptyAsNull?: boolean,
  booleans?: boolean (yes/no/y/n/1/0/true/false/on/off), numbers?: boolean (strip thousands separators "1,234"),
  dates?: "auto" | "dmy" | "mdy" | "ymd"}` applied server-side before insert; response `{inserted, updated?,
  skipped?, ms}` (use `xmax = 0` trick in RETURNING to count inserted vs updated). JSON import stays client-side
  parsing (the UI sends rows as arrays like CSV). New `POST /api/import/sql` (editor): raw body (`Content-Type:
  application/sql` or `text/plain`, max 20 MB — mirror how `/api/restore` takes a raw body) or JSON `{sql}`; runs
  the script in one transaction on the session's database through `gate()` as if it were `/api/sql` (destructive
  confirm, protected tables, viewer refusal, `redactSql` for logs, migrations recorded for DDL); `COPY … FROM
  stdin` blocks refused with a clear message (tell the user to use Backups → Restore for pg_dump files); returns
  `{statements, ms}`.
- **94 `POST /api/copytable` (editor)** `{from: {database?, schema, name}, to: {database?, schema, name}, mode:
  "create" | "append" | "replace", withData: boolean, withIndexes?: boolean}`: databases are main or branches
  (`dbPool`); same database: `create table … (like … including all)` + `insert … select`; across databases: build
  the DDL from the source catalog (reuse `/api/definition` / schemadiff snapshot code) on the target, then stream rows
  with a cursor (5000 per batch) into the target in one transaction there. `replace` = truncate target first
  (destructive confirm). Protected target refused. Returns `{rows, ms}`. Logged; DDL recorded as a migration.
- **99 activity**: `GET /api/activity` gains `user`, `from`, `to` (ISO), `q` (substring on target/detail), keeps
  `action`, `before`, `limit`; `GET /api/activity/export?format=csv|json&…same filters` streams all matching rows
  (CSV formula-safe like `/api/sql/export`), admin only (others: their own rows only, both routes — check what the
  route allows today and keep the rule consistent). Also `GET /api/activity/facets` → `{users: [], actions: []}`.
- **100 prefs**: table `dbconsole.prefs (username text, key text, value jsonb, updated_at timestamptz, primary key
  (username, key))` in `main` (+ PROTECTED default). `GET /api/prefs` → `{prefs: {key: value}}` for the signed-in
  user; `POST /api/prefs {set: {key: value}, remove?: string[]}` (viewer may; keys `/^dbc-[a-z0-9-]{1,60}$/`, value
  JSON ≤ 256 KB each, ≤ 200 keys per user). Not logged in activity (too chatty).
- Tests in `check.mjs` (Phase 8 block) for all of the above incl. role refusals, mock determinism and FK/unique/enum
  handling on scratch tables, upsert counts, coercion, SQL import (incl. refused COPY, a protected table, rollback on
  error), copy table same-db and to a branch DB (create a branch the way existing tests do), activity filters +
  export, prefs limits.

## Data UI (`DataTools.tsx`, `Import.tsx`, `TableView.tsx`, `Database.tsx`)

- **91 `MockDialog`**: count, seed, per-column generator picker (defaults from the server's inference: call
  `/api/mock` with `dryRun` to preview 20 rows in a small grid; columns with defaults/identity/generated default to
  "default"), Generate → insert, toast count, refresh grid. Button "Generate data" in the table toolbar (editors).
- **92/93 `Import.tsx`**: accept `.csv`, `.tsv`, `.json` (array of objects, or `{rows: […]}`, or NDJSON), `.sql`
  (→ `/api/import/sql` with confirm; show statement count; works for the whole database, not just this table);
  options: upsert (target picker from PK/unique columns, do nothing vs update + which columns), coercion toggles,
  date order. Keep the existing CSV mapping UI. Rename the toolbar button to "Import".
- **94 `CopyTableDialog`**: target database (main + branches from `/api/branches`), schema, name (default
  `<name>_copy`), mode, with data, with indexes; button "Copy to…" in the table's actions menu.
- **98 copy link**: "Copy link" button in the table toolbar copying `location.href` (the hash already holds filters)
  plus the sort/visible columns if they're not in the hash yet (check how TableView serialises its state; add what's
  missing to the hash in a backward-compatible way), using `V.CopyButton` or the clipboard + toast.
- **99 Activity tab** (`Database.tsx`): filters (user, action from facets, date range, search), paging as today,
  Export CSV/JSON (admin) via fetch + blob.

## Shell UI (`Studio.tsx`, `Palette.tsx`, `prefs.ts`, `main.tsx`)

- **95 `CommandPalette`**: Ctrl/Cmd+K anywhere (not while typing in an input other than the palette's own? — Ctrl+K
  works everywhere, it's not a text shortcut), fuzzy search over: tables/views (from `ctx`/the sidebar list) → open,
  pages (SQL editor, Database tabs, Diagram, Migrations tabs, Health/Monitor/Security tabs, Settings), actions (new
  query tab → `#/sql`, new table, toggle theme, sign out, show shortcuts, global search → reuse `Search.tsx`'s
  `/api/search` for columns/functions), recent tables first. `V.Modal`-style overlay, arrow keys, Enter, Esc,
  grouped results, highlighted matches, `aria-activedescendant` listbox pattern.
- **96 `ShortcutHelp`**: `?` (when not typing) and from the palette; lists all shortcuts by area (global, table grid —
  read TableView/Filters for the keys they handle, SQL editor — read SqlEditor/SqlView, diagram), `V.Kbd`.
- **97 table tabs**: a tab strip at the top of `<main>` (below the alert banner) holding open tables and the SQL
  editor; opening a table from the sidebar/palette adds or focuses its tab; middle-click/× closes; keep each table
  view mounted while open (hidden with `hidden`) so filters/scroll/staged edits survive switching (cap 8 open, LRU
  closes the oldest without staged changes — if TableView has no way to report staged changes, just cap and close the
  oldest); tabs persist in localStorage `dbc-open-tabs`; at 390 px the strip scrolls horizontally. Non-table pages
  (Database, Health, …) don't get tabs: they replace the content as today with the strip still visible.
- **100 `prefs.ts`**: `hydratePrefs()` (called in `main.tsx` before render, with a short timeout so a slow server
  doesn't block; skipped when signed out — 401) copies server prefs into localStorage for the synced keys:
  `dbc-theme`, `dbc-timeout`, `dbc-limit`, `dbc-tabs`, `dbc-open-tabs`, saved views/pins/recent keys (find their
  exact names/prefixes in Filters.tsx, Search.tsx, TableView.tsx), `dbc-diagram-loose`. `startPrefSync()` (started
  after sign-in in Studio) pushes changed synced keys to `/api/prefs` (compare with last pushed snapshot every 5 s,
  on `visibilitychange` hidden and `pagehide`; debounce; errors ignored), and re-hydrates after sign-in (a different
  user on the same browser must not inherit the previous user's prefs: clear synced keys on sign-out).

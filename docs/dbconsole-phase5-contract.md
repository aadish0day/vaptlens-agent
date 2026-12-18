# DB Studio Phase 5 (migrations & comparison, items 56–60): contract between parallel agents

Three agents work at the same time. **Edit only the files you own.** Code against this contract; note deviations.

| Agent | Owns | Items |
|---|---|---|
| engine | `dbconsole/schemadiff.mjs` (new) | 56 (diff engine: snapshot A vs B → ordered script) |
| server | `dbconsole/server.mjs`, `dbconsole/check.mjs` | 56 (snapshot + routes), 57, 58/59 (compare), 60 |
| ui | `src/dbconsole/Migrations.tsx` (stub exists), `src/dbconsole/css/migrate.css` | the Migrations page: Diff, History, Compare, Export tabs |

Lead-owned (read-only for agents): `Studio.tsx` (route `#/migrate/<diff|history|compare|export>` and the
"Migrations" nav link already render `<MigrationsView ctx tab>`), `api.ts`, `dbconsole.css`, `main.tsx`,
`scripts/check-tokens.mjs`, `Schema.tsx` (UI may import `useDdl`, `FormDialog`, `Field`, `Text`), `Database.tsx`
(UI may import `useLoad`, `Loading`, `Failed`, `Grid`, `CodeCell`), `Backups.tsx` (`downloadDump`).

General rules are the same as Phase 3/4 (`docs/dbconsole-phase3-contract.md` "Rules for everyone"): `@/ui`
components, tokens-only CSS (`dbc-` prefix; `node scripts/check-tokens.mjs`), `npx tsc --noEmit` clean for your
files, works at 390 px, accessible; **no builds; never the live database, never `.env`; Docker only for your own
throwaway Postgres (server agent: `docker run -d --name dbc-p5-pg --tmpfs /var/lib/postgresql/data -e
POSTGRES_PASSWORD=p5pass -p 127.0.0.1:55442:5432 postgres:16-alpine`, removed at the end; engine agent may use
`dbc-p5e-pg` on 55443 the same way)**.

## Snapshot format (server builds, engine reads). One schema of one database.

```js
{
  schema: "public",
  tables: { [name]: {
    kind: "table" | "partitioned",
    comment: string | null,
    columns: [{ name, type /* format_type */, nullable: bool, default: string | null,
                identity: "always" | "by default" | null, generated: string | null /* expr */, comment: string | null }],
    constraints: [{ name, type: "p"|"u"|"f"|"c"|"x", def /* pg_get_constraintdef, schema-qualified refs */ }],
    indexes: [{ name, def /* pg_get_indexdef */, constraint: bool /* backs a PK/unique constraint: skip */ }],
    triggers: [{ name, def /* pg_get_triggerdef */, enabled: bool }],
  } },
  views: { [name]: { kind: "view" | "materialized view", def /* pg_get_viewdef */, comment } },
  functions: { [name + "(" + identity args + ")"]: { kind: "function" | "procedure", def /* pg_get_functiondef */, comment } },
  enums: { [name]: { labels: string[], comment } },
  domains: { [name]: { def /* full create domain statement */, comment } },
  sequences: { [name]: { def /* create sequence … with options */, ownedBy: "table.column" | null } },
  extensions: string[],   // installed in this database (informational: engine emits `create extension if not exists` for missing)
}
```

## Engine: `dbconsole/schemadiff.mjs` (pure, no database access)

`export function diffSchemas(from, to, opts?)` → `{ statements: [{ sql, object, kind, action: "create"|"alter"|"drop", destructive: bool, note?: string }], warnings: string[] }`
— the statements that turn database state `to` (the **target**, what exists now) into `from` (the **source**, what
we want). I.e. "make target look like source". `opts.targetSchema` (default `to.schema`): every emitted name is
qualified with it; definitions captured from the source schema (`pg_get_*def` text with `source.schema.` prefixes)
are rewritten to the target schema (only qualified occurrences `"src".` / `src.` at identifier boundaries — be
careful, explain the limitation in a comment). Order: extensions → schemas-level types (enums, domains) → sequences
→ tables (create) → columns (add/alter) → constraints (PK/unique/check, then FKs last, after all tables exist) →
indexes → views (in dependency-safe order: drop dependent views before altering columns they read, recreate after)
→ functions → triggers → comments; drops in reverse order (FKs dropped first). Rules:
- Column changes: add, drop (destructive), type change (`alter column … type … using …::type`, destructive note),
  nullability, default, identity add/drop/set, generated (can't alter: drop+add, destructive).
- Constraint changed (same name, different def) → drop + add. Index changed → drop + create.
- Views: changed def → `create or replace view` when only adding trailing columns isn't checkable → just drop + create
  (note dependents); matviews: drop + create.
- Functions: changed def → the source `def` (it is already `CREATE OR REPLACE`); dropped → `drop function name(args)`.
- Enums: new labels → `alter type add value` (position via before/after); removed/reordered labels → warning
  (Postgres can't drop enum values), no statement.
- Renames are not detected (a renamed column = drop + add): say so in a warning when a table has both a dropped and
  an added column of the same type.
- Every identifier quoted; reuse `ident()` from `./ddl.mjs` (import it) for names.
- `export function scriptOf(result)` → one SQL text: a header comment, statements separated by `;\n\n`, destructive
  ones preceded by `-- DESTRUCTIVE: …`.
Self-check: `node dbconsole/schemadiff.mjs` runs assertions on hand-built snapshots (every rule above), ending
`schemadiff.mjs: all passed`. Optionally verify scripts on a throwaway Postgres: build two schemas, snapshot them by
hand (or with SQL), apply the script, compare.

## Server

- `snapshot(db, schema)`: builds the format above from the catalog of database `db` (`poolFor(db)`; `db` must be
  the main database or a DB Studio branch: `isBranch`) and schema. Exclude extension-owned objects.
- `POST /api/diff` `{ from: {db?, schema}, to: {db?, schema} }` → `{ statements, warnings, script, fromLabel, toLabel }`
  (engine result + `scriptOf`). Viewer allowed (read-only).
- `POST /api/diff/apply` `{ to: {db?, schema}, script }` (admin; read-only refused; gate as a write route so safe
  mode + destructive confirmation apply — the 428 `confirm` lists the destructive statements): runs the script on
  the target database in one transaction (`psql`-style splitting is not needed: run statement by statement from the
  engine output — so the client sends `{from, to}` again and the server recomputes the diff and applies exactly
  `statements` whose index is in `pick: number[]` (default all); refuse if the recomputed diff differs from
  `expect: string` (a hash of the script the user reviewed) with 409 "The schemas changed since you looked: compare
  again"). Records a migration (below). Protected tables: refuse statements that drop/alter them (403).
- **Migration history (57)**: table `dbconsole.migrations (id bigserial pk, at timestamptz default now(), username
  text, database text, source text /* ddl|reorder|sql|diff */, label text, sql text not null)`, created on startup
  like the other console tables (in `main`). Recorded after a successful apply of `/api/ddl` (not dry run),
  `/api/reorder`, `/api/diff/apply`, and `/api/sql` / `/api/tx` runs whose statements `classify()` (sqlguard)
  marks as DDL (create/alter/drop/comment/grant/revoke/truncate excluded — record only schema-changing keywords:
  create, alter, drop, comment, grant, revoke, rename via alter). Recording failures never fail the user's request.
  Routes: `GET /api/migrations?limit&before&database` → `{ rows: [{id, at, username, database, source, label, sql}] }`
  (viewer); `GET /api/migrations/export?from&to&database` → a `.sql` file download (`content-disposition`), each
  migration as `-- migration 0007 · 2026-12-17 10:20 · admin · ddl · <label>` + its SQL + `;`; `POST /api/migrations`
  `{action: "delete", ids}` (admin) to prune. Console tables always use `main`.
- **Compare (58/59)**: `POST /api/compare` `{ left: {db?, sql} | {db?, schema, name}, right: same, key: string[], limit? }`
  → `{ columns: string[], onlyLeft: Row[], onlyRight: Row[], changed: [{ key: Row, left: Row, right: Row, cols: string[] }], same: number, truncated: bool }`.
  Both sides run read-only (`begin read only`, extended protocol: one statement, `statement_timeout` 30s), values
  as text (`RAW`), max 50 000 rows per side read (truncated → true), results capped at 500 per list. Key columns
  must exist on both sides; default key = the table's primary key when both sides are tables; required for queries.
  Columns compared = intersection by name (report `columnsOnlyLeft/Right`). Viewer allowed.
- **Schema export (60)**: `GET /api/schema-sql?schema=&db=` → `.sql` download of the whole schema's DDL via
  `pg_dump --schema-only --no-owner --no-privileges -n <schema>` (preamble stripped like `/api/definition`), catalog
  fallback built from the snapshot + engine (`diffSchemas(snapshot, emptySnapshot)` gives a create script — the
  engine agent should make sure diffing against an empty snapshot yields a full create script). Viewer allowed.
- `GET /api/databases` may already exist via `/api/branches`; the UI uses `/api/branches` (main + branches) to fill db pickers.
- Tests in `check.mjs` (Phase 5 block): diff between two schemas in the test DB (create table, add/drop column,
  index, view, function, enum value), apply → re-diff is empty, expect-hash mismatch 409, destructive 428, viewer
  403, migration rows recorded for ddl/sql/diff apply, export file content, compare (tables by PK and two queries,
  changed/onlyLeft/onlyRight correct, a write attempt inside a compare query fails), schema-sql fallback content.
  Keep all existing blocks passing. The engine agent writes `schemadiff.mjs` at the same time: if it's not ready when
  you test, wait and re-check; never edit it.

## UI: Migrations page (`Migrations.tsx`)

Tabs (`V.Tabs` or the same tab style as Database.tsx; hash `#/migrate/<tab lower-case>`):
- **Diff**: two pickers "Source (what you want)" and "Target (what to change)": database (main + branches from
  `GET /api/branches`) × schema (from `/api/objects` `schemas` of the main db, or a free text field when the db is a
  branch). "Compare" → `/api/diff`; show warnings (`V.Alert` warning), the statements as a checklist grouped by
  object with destructive ones marked, the full script (`.dbc-pre`, Copy, Download .sql), and for admins "Apply to
  target" → `/api/diff/apply` with `pick` + `expect` (a SHA-256 hex of the shown script via `crypto.subtle`), the
  page's 428 flow handles confirmation. Empty diff → "Identical".
  Hint text: typical use = make a branch (Backups tab), change it, then diff branch → main to get the migration.
- **History**: list of migrations (time, user, database, source, label, SQL collapsed), filter by database, "Load
  more", export all / export a range as `.sql` (download through `fetch` + blob like `downloadDump` in Backups.tsx),
  admins can delete selected.
- **Compare**: left/right each either "Table" (db + schema + table pickers) or "Query" (db + SQL textarea,
  monospace), key columns (multi-select of common column names; defaults to the PK for tables), "Compare" →
  `/api/compare`; result: summary counts (same / changed / only left / only right), three sections, changed rows show
  left vs right with changed cells highlighted (`.dbc-diff-old` / `.dbc-diff-new` styles, tokens: use the danger /
  success tones subtly), truncated notice.
- **Export**: pick db + schema → "Download schema SQL" (`/api/schema-sql`) and a preview (`.dbc-pre`, first 400 lines
  from the same response text).

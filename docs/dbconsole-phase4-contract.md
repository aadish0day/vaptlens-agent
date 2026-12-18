# DB Studio Phase 4 (schema & DDL, items 39–55): contract between parallel agents

Four agents work at the same time. **Edit only the files you own.** Other files change under you; never
rewrite or reformat them. Code against this contract; note any deviation in your report.

| Agent | Owns | Items |
|---|---|---|
| ddl | `dbconsole/ddl.mjs` | every new DDL op below + its self-check |
| server | `dbconsole/server.mjs`, `dbconsole/check.mjs` | routes, meta/objects extensions, reorder, concurrently, protection, tests |
| structure | `src/dbconsole/Schema.tsx`, `src/dbconsole/TableView.tsx`, `src/dbconsole/css/schema.css` | table Structure tab: 39 (table definition), 40, 41, 42, 48 (table/column comments + grid header), 49, 50, 51, 52, 54 (rename impact), 55 (table deps) |
| objects | `src/dbconsole/Objects.tsx`, `src/dbconsole/Database.tsx`, `src/dbconsole/css/objects.css` | Database → Objects tab: 39 (definitions), 43, 44, 45, 46, 47, 53, 48 (comments on objects), 55 (deps of objects) |

Shared, read-only for agents (lead edits): `src/dbconsole/api.ts` (`Column` now has `comment`, `identityKind`,
`generatedExpr`; `Meta` has `comment`, `partitioning`, `partitionOf`; types `Partitioning`, `Deps`, `DepItem`),
`src/dbconsole/Studio.tsx` (`Ctx`), `dbconsole.css`, `main.tsx`, `scripts/check-tokens.mjs`. `Schema.tsx` exports
`useDdl`, `FormDialog`, `Field`, `Text`, `TypeList` — the structure agent owns Schema.tsx but **must keep these
exports and their signatures** (objects agent imports them).

## Rules for everyone
Same as Phase 3 (`docs/dbconsole-phase3-contract.md`, "Rules for everyone"): classic JSX, `@/ui` components (see
`src/ui/`; `V.SegmentedControl` takes string options; `V.Alert` tones info|success|warning|error; `V.Select`
options `{value,label,description?}`), tokens-only CSS with `dbc-` prefix (`node scripts/check-tokens.mjs`),
`npx tsc --noEmit` (only your files must be clean), **no builds, no Docker except the server agent's own
throwaway Postgres, never the live database, never `.env`**. Accessible controls, works at 390 px wide.
Destructive operations always go through the existing review modal (`useDdl().open({..., danger: true, confirmName?})`).
Read-only sessions/viewers: hide edit buttons when `ctx.session.readOnly` (server refuses anyway).

## DDL ops (ddl agent builds in `buildDdl`; server runs them through `POST /api/ddl`; UIs send them)

`buildDdl(op)` returns **a string or an array of strings** (several statements, run in order in the same
transaction). Every op has `schema`; table ops also `name` (the table). Identifiers via `ident()`, expressions via
`expr()` (extend its safety scan where needed; it already refuses `;`, comments, `$`, backslash), types via `type()`.

Changed:
- `add_column` / `create_table` column def: `identity: true | "always" | "by default"` (true = by default),
  `generated: "<expr>"` → `generated always as (<expr>) stored` (no default, no identity together; fail otherwise).
- `create_index`: `+ method` (`btree|hash|gin|gist|brin|spgist`, default btree → `using <method>`),
  `include: string[]` (`include (...)`), `where: "<expr>"` (partial), `concurrently: true`
  (`create index concurrently`; unique allowed). `columns` items may also be `{ expr: "<expr>" }` for expression
  indexes (wrapped in parentheses) or `{ name, opclass?, desc? }` objects; plain strings keep working.

New:
| op | fields | SQL |
|---|---|---|
| `add_check` | `constraint?`, `check` (expr), `notValid?` | `alter table … add constraint … check (…) [not valid]` |
| `add_unique` | `columns[]`, `constraint?` | `alter table … add constraint … unique (…)` |
| `validate_constraint` | `constraint` | `alter table … validate constraint …` |
| `set_identity` | `column`, `identity: "always"\|"by default"\|"none"` | add/set/drop identity on an existing column (`add generated … as identity` when the column has none — pass `had: boolean`) |
| `comment` | `target: table\|column\|view\|materialized view\|function\|procedure\|index\|schema\|type\|domain\|sequence\|trigger\|constraint`, `name` (object), `column?`, `table?` (for trigger/constraint: `comment on trigger x on tbl`), `args?` (function identity args, validated as a type list), `text` (string or null → `is null`) | `comment on … is '…'` (quote-doubling) |
| `duplicate_table` | `to`, `withData` | `create table s.to (like s.name including all)` [+ `insert into s.to select * from s.name`] (array) |
| `create_view` | `query` (must start with `select`/`with`/`values`, single statement — the server's extended protocol enforces that), `materialized?`, `replace?` (views only), `withData?` (matview, default true), `columns?` (names) | `create [or replace] [materialized] view …` |
| `drop_view` | `materialized?`, `cascade?` | |
| `refresh_matview` | `concurrently?` | `refresh materialized view [concurrently] …` |
| `create_enum` | `labels[]` (strings, quoted as literals) | `create type … as enum (…)` |
| `add_enum_value` | `value`, `before?` / `after?` | `alter type … add value '…' [before\|after '…']` |
| `rename_enum_value` | `from`, `to` | `alter type … rename value '…' to '…'` |
| `create_domain` | `type`, `notNull?`, `default?`, `check?` | `create domain … as … [default (…)] [not null] [check (…)]` |
| `create_composite` | `fields: [{name, type}]` | `create type … as (…)` |
| `drop_type` | `cascade?` (types, enums, domains: `kind: "type"\|"domain"`) | |
| `create_schema` / `drop_schema` (`cascade?`) / `rename_schema` (`to`) | `schema` is the schema | |
| `create_sequence` | `start?`, `increment?`, `ownedBy? {table, column}` | |
| `set_sequence` | `sequence`, `value` (integer string), `isCalled` (default true) | `select setval('"s"."seq"', <int>, <bool>)` — validate value `/^-?\d{1,19}$/` |
| `drop_sequence` | `sequence`, `cascade?` | |
| `create_function` | `definition` (full text) | the text itself, after checking it starts (ignoring whitespace/case) with `create [or replace] (function\|procedure) ` — it may contain `$$`, `;` inside the body; the server's extended protocol rejects a second statement |
| `drop_function` | `function`, `args` (identity args string, validated: only letters/digits/_/space/,/./"/[]/()), `kind: "function"\|"procedure"`, `cascade?` | |
| `create_trigger` | `trigger`, `timing: before\|after\|instead of`, `events: (insert\|update\|delete\|truncate)[]`, `updateOf?: string[]`, `forEach: row\|statement`, `when?` (expr), `function: {schema, name}` | `create trigger … on <table> for each … [when (…)] execute function s.f()` |
| `drop_trigger` / `enable_trigger` (`enabled: boolean`) | `trigger` | |
| `create_partition` | `partition` (name), `bound` (text after `for values`, or `"default"`; checked with the `expr()` rules) | `create table s.partition partition of s.name for values …` or `… default` |
| `detach_partition` | `partition` | `alter table … detach partition s.partition` |

`ddl.mjs` self-check (`node dbconsole/ddl.mjs`) asserts the exact SQL of every op and the refusals (bad names,
injection attempts in expr/args/query text where the builder can see them, wrong field combos). Keep all existing
assertions; the final line stays `ddl.mjs: all passed (DDL builder + SQL guard)`.

## Server (server agent)

- `POST /api/ddl`: handle array results from `buildDdl`. Ops containing `concurrently: true` (create_index) can't
  run in a transaction: refuse mixing them with other ops; `dryRun` returns `{sql, applied: false, untested: true}`
  without running it (the UI says "can't be tried first: runs outside a transaction"), apply runs it alone outside
  a transaction. Protection: extend the protected check to `drop_view`, `drop_type`, `drop_schema`, `rename_schema`,
  `drop_sequence`, `drop_function`, `detach_partition`, `duplicate_table` (source fine; target name must not be
  protected), reorder, `comment` (allowed), and `drop_schema` of any schema containing a protected table. Activity:
  logged as today (`ddl`).
- `POST /api/meta`: add `comment` (table), per column `comment`, `identityKind` (`always|by default|null` from
  `attidentity`), `generatedExpr` (from `pg_get_expr` when `attgenerated = 's'`, with `default` null then),
  `partitioning` (`pg_partitioned_table`, `pg_get_partkeydef`, children via `pg_inherits` + `pg_get_expr(relpartbound)`),
  `partitionOf` (parent + bound when `relispartition`).
- `GET /api/objects`: add `schemas` (`{name, owner, comment, tables (count)}`, user schemas), `sequences`
  (`{schema, name, last_value, increment, start, ownedBy: "table.column" | null, comment}`; read last_value
  through `pg_sequences`), `domains` (`{schema, name, type, notNull, default, checks: string[], comment}`),
  `composites` (`{schema, name, fields: [{name, type}], comment}`), and `comment` on views/functions/enums/triggers;
  functions get `kind: "function"|"procedure"|...` and keep `def`.
- `POST /api/definition` `{kind, schema, name, args?}` → `{ sql }` for kind `table|view|materialized view|function|procedure|trigger|index|sequence|type|enum|domain|schema`.
  Tables: run `pg_dump --schema-only --table=<schema.name>` (helpers `pgEnv`/`runTool` exist; strip the SET/comment
  preamble and `ALTER … OWNER` lines) and when pg_dump is missing build it from the catalog (columns + constraints +
  indexes). Others: `pg_get_viewdef` (wrap in create view), `pg_get_functiondef`, `pg_get_triggerdef`,
  `pg_get_indexdef`, sequences/types/domains/enums from the catalog. Viewer allowed.
- `POST /api/deps` `{kind, schema, name, args?}` → `Deps`: `dependsOn` (what this object needs: tables a view
  reads, the function a trigger calls, the referenced tables of FKs, types used by columns, owning table of a
  sequence) and `dependents` (views/matviews reading it, FKs pointing at it, triggers on it, functions whose source
  text mentions its name: `detail: "mentions the name in its source"` — this is a text match, say so). Use
  `pg_depend` (+ `pg_rewrite` for views) and `pg_constraint`. Viewer allowed.
- `POST /api/impact` `{schema, name, column?, to}` → `{ follows: DepItem[], breaks: DepItem[] }` for a rename:
  views, FKs, indexes, triggers follow automatically (`follows`); function/procedure bodies, and the view
  definitions of other schemas' code that refer to it by text (functions mentioning the old name) go in `breaks`.
  Viewer allowed.
- `POST /api/reorder` `{schema, name, columns: string[] (all columns, new order), dryRun}` (editor; protected
  tables refused; gate as a write route): recreate the table in one transaction: create `<name>_reorder_tmp` with the
  column definitions in the new order (types, not null, defaults, identity kind, generated exprs), copy rows
  (`insert … overriding system value select <cols>`), re-create the constraints and indexes
  (`pg_get_constraintdef`/`pg_get_indexdef`), re-point owned sequences, drop the old table, rename the new one and
  its constraints/indexes back to the original names, restore the table and column comments, restore grants
  (`aclexplode` or skip with a note). Refuse (400, explain why) when anything depends on the table: views or
  matviews, FKs pointing at it, triggers, RLS policies, partitions/parent, inheritance, publications. `dryRun`
  runs it all and rolls back, returns `{ sql }` (the full script). Logged as `ddl` with detail `reorder`.
- Tests in `check.mjs` (new Phase 4 block): every new op applied on a test table/schema (and dryRun), meta fields,
  objects fields, definition for each kind (table via catalog fallback when pg_dump is missing), deps both ways,
  impact, reorder (data and defaults/identity survive, refusal when a view depends on it), concurrently index
  (dryRun untested + apply), protected refusals, viewer/read-only refusals. Throwaway Postgres:
  `docker run -d --name dbc-p4-pg --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=p4pass -p 127.0.0.1:55440:5432 postgres:16-alpine`;
  remove it at the end. The ddl agent is writing `ddl.mjs` at the same time; if an op isn't there yet when you
  test, wait and re-run (check the file), don't write it yourself.

## Structure tab (structure agent; `TableView.tsx` Structure part + `Schema.tsx` dialogs)

- Column dialog: identity (none / by default / always → `identity` on add, `set_identity` on edit), generated
  column (expression → `generated`; only on add: Postgres can't make an existing column generated), comment
  (→ `comment` op with `target: "column"`).
- Constraints section: "Add check" (expression, NOT VALID option; "Validate" button on not-valid ones),
  "Add unique" (multi-column picker), FK dialog becomes multi-column (pairs of local column → referenced column;
  referenced columns loaded from that table's meta) — existing `add_fk` already takes arrays.
- Index dialog: method, multiple columns with order (asc/desc) and expression entries, include columns, partial
  `where`, unique, "Build without locking writes (concurrently)" — with the untested note in the review.
- Table section: comment (edit inline), "Duplicate table" (name + with data), "Reorder columns" (drag handle or
  up/down list → `/api/reorder` preview/apply in the same review modal style; show the server's refusal reason),
  "Definition" (shows `/api/definition` kind table in a `.dbc-pre` with Copy), "Dependencies" (`/api/deps`).
- Partitions: when `meta.partitioning`, list partitions with bounds (links to them) + "Add partition" (name, bound
  with helper text per strategy, or default) + detach; when `meta.partitionOf`, a line "Partition of X for values …".
- Rename table/column dialogs: before applying, show `/api/impact` (`follows` as "updates automatically",
  `breaks` as a warning list).
- Grid header: show the column comment as the header button's `title` and a small comment marker; table comment
  under the table title.

## Objects tab (objects agent; `Objects.tsx` + `Database.tsx`)

Move the Objects tab body out of `Database.tsx` into `ObjectsView` in `Objects.tsx` (Database.tsx keeps its other
tabs and renders `<ObjectsView ctx view>`; the `view` callback opens the existing code viewer). Sub-tabs: Schemas,
Views, Functions, Triggers, Types (enums, domains, composites), Sequences, Extensions, Roles (roles/extensions stay
read-only for now: Phase 7). For each kind: list (existing look), **Definition** (via `/api/definition`, in the code
viewer), **Dependencies** (`/api/deps`, a small drawer/modal list with links to tables via `tableHash`), comment
editing, and create/edit/drop forms using `useDdl` + `FormDialog` from `Schema.tsx`:
- Schemas: create, rename, drop (cascade option; confirmName = schema name).
- Views / materialized views: create (name, schema, SQL textarea monospace, materialized toggle), edit view
  (prefilled `create or replace`), refresh matview (concurrently option), drop.
- Functions/procedures: create/edit in a monospace textarea (prefill edit with the existing `def`; new one with a
  template `create or replace function public.fn() returns trigger language plpgsql as $$ begin return new; end $$`),
  drop (args from the list).
- Triggers: create (table, timing, events, update-of columns, for each, when, function picker from the functions
  list filtered to `returns trigger`), enable/disable, drop.
- Types: enums (create with labels, add value with position, rename value), domains (create), composites
  (create), drop.
- Sequences: create, set value (value + is_called), "Reset to start", drop.
Keep a search box per list if one exists; keep mobile layout (cards or horizontally scrolling tables like today).

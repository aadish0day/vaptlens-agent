# DB Studio Phase 7 (monitoring & security, items 75–90): contract between parallel agents

Five agents work at the same time. **Edit only the files you own.** Code against this contract; note deviations.

| Agent | Owns | Items |
|---|---|---|
| server | `dbconsole/server.mjs`, `dbconsole/check.mjs`, `dbconsole/sqlguard.mjs` | 75–84, 88, 90 API, viewer function guard, admin gate for security ops |
| ddl | `dbconsole/ddl.mjs` | 79, 85, 86, 87, 89 statement builders (+ self-checks) |
| health | `src/dbconsole/Health.tsx`, `src/dbconsole/css/health.css` | 75, 76, 79, 80 UI |
| monitor | `src/dbconsole/Monitor.tsx`, `src/dbconsole/Database.tsx`, `src/dbconsole/css/monitor.css` | 77, 78, 81, 82, 83 (terminate in Overview), 84 UI |
| security | `src/dbconsole/Security.tsx`, `src/dbconsole/css/security.css` | 85–90 UI |

Lead-owned, read-only: `Studio.tsx` (routes `#/health/<tab>`, `#/monitor/<tab>`, `#/security/<tab>` already wired; nav
entries exist; `AlertBanner` mounted at the top of `<main>`), `api.ts`, `dbconsole.css`, `main.tsx`,
`scripts/check-tokens.mjs`, `Schema.tsx` (reuse `useDdl`, `FormDialog`, `Field`, `Review` for DDL with SQL preview),
`Database.tsx` exports `useLoad`, `Loading`, `Failed`, `CodeCell`, `Grid` (the monitor agent owns Database.tsx but must
keep these exports). Stub exports in Health/Monitor/Security (`*_TABS`, `*Tab`, `*View`, `AlertBanner`) are final:
keep the names and tab lists (a tab list may change only by telling the lead).
Rules as in earlier phases (`docs/dbconsole-phase3-contract.md` "Rules for everyone"): `@/ui` components (charts:
`V.LineChart`, `V.BarChart`, `V.Sparkline`, `V.Gauge` — read their props), tokens-only CSS (`dbc-` prefix), `npx tsc
--noEmit` clean for your files, 390 px, keyboard accessible, **no builds, never the live DB, never `.env`, Docker only
for the server/ddl agents' own throwaway Postgres** (server: `docker run -d --name dbc-p7-pg --tmpfs
/var/lib/postgresql/data -e POSTGRES_PASSWORD=p7pass -p 127.0.0.1:55445:5432 postgres:16-alpine`; ddl: same with
`dbc-p7-ddl`, port 55446; remove at the end). Roles: `ctx.session.user.role` is viewer/editor/admin; read-only mode
is `ctx.session.readOnly` (read Studio.tsx `Session`). Hide or disable what the role can't do, with a reason.

## Server

- **Viewer function guard (security fix).** Viewers' SQL (`/api/sql`, `/api/explain`, `/api/sql/export`, the raw
  SQL filter condition in `/api/rows`, `/api/compare` queries) runs read-only, but functions with side effects still
  work in a read-only transaction. Add to `sqlguard.mjs` an exported `sideEffectCall(sql)` → name or null that finds
  calls (outside strings/comments/quoted identifiers, case-insensitive, schema-qualified too) to: `pg_terminate_backend`,
  `pg_cancel_backend`, `pg_reload_conf`, `pg_rotate_logfile`, `pg_signal_backend`, `pg_promote`, `pg_switch_wal`,
  `pg_create_restore_point`, `pg_start_backup`/`pg_backup_start`, `pg_stop_backup`/`pg_backup_stop`,
  `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, `pg_file_write`, `lo_import`, `lo_export`,
  `lo_unlink`, `lo_from_bytea`, `lo_put`, `dblink*`, `pg_advisory*lock*`, `set_config`, `pg_notify`, `nextval`,
  `setval`, `pg_create_*replication_slot`, `pg_drop_replication_slot`, `pg_logical_emit_message`,
  `pg_sleep*` (no: allowed), `txid_current`/`pg_current_xact_id` (allowed). Refuse with 403 "Viewers can't call
  <name>" for viewers (and in `DBCONSOLE_READONLY` mode) before running. Editors/admins unaffected. Tests.
- **75 `POST /api/maintenance` (editor)** `{action: "vacuum"|"analyze"|"reindex", schema, name?, full?, verbose?,
  concurrently?}`: VACUUM [FULL] [ANALYZE] / ANALYZE / REINDEX TABLE [CONCURRENTLY] on a table, or the whole database
  when `name` is omitted (admin only for the whole database and for VACUUM FULL). Runs outside a transaction on its own
  connection, statement timeout 30 min, through `gate()` (VACUUM FULL and REINDEX are "destructive"-level confirms:
  they lock the table; say so in `why`). Protected tables: allowed (maintenance doesn't change data). Logged.
  Returns `{ ok, ms, notices: string[] }` (collect VERBOSE notices via `client.on("notice")`).
- **76 `GET /api/advisor`** → `{ items: [{ id, level: "error"|"warning"|"info", category: "performance"|"security"|
  "schema", title, detail, object: {schema, name, kind}?, fix?: string (SQL suggestion, never run automatically),
  doc?: string }] }`. Checks: tables without a primary key; foreign keys without a supporting index (leading columns);
  unused indexes (idx_scan = 0, not unique/PK, table older than stats reset); duplicate/overlapping indexes (same
  columns prefix); table bloat estimate (dead tuples ratio > 20% and n_dead > 10k from pg_stat_user_tables) and
  never-vacuumed/analyzed tables; sequences near their max (> 80%); RLS disabled on tables in exposed schemas
  (info level; public only); RLS enabled but no policies (warning); tables/functions owned by superuser with
  SECURITY DEFINER functions without `search_path` set (warning); roles with login and no password expiry that are
  superuser (info); `pg_stat_statements` missing (info). Each check is one catalog query; the route never fails as a
  whole (a failed check becomes an info item saying so).
- **77 metrics sampler**: table `dbconsole.metrics (at timestamptz, database text, connections int, active int,
  xact_commit bigint, xact_rollback bigint, blks_hit bigint, blks_read bigint, tup_returned bigint, tup_inserted
  bigint, tup_updated bigint, tup_deleted bigint, db_size bigint, longest_query_s numeric, waiting_locks int)` in
  `main`, sampled every 30 s for `main` (and the session's branch db is not sampled), kept 7 days (purge hourly),
  started with the server (unref'd timer; failures logged, never crash). `GET /api/metrics?range=1h|6h|24h|7d` →
  `{ points: [{at, connections, active, tps, cacheHit, dbSize, longestQuery, waitingLocks, rowsPerSec: {read,
  inserted, updated, deleted}}] }` with rates computed between consecutive samples (counter resets → null),
  downsampled to ≤ 360 points. Add `dbconsole.metrics` to the default PROTECTED list (lead edits compose).
- **78 `GET /api/logs?q=&level=&limit=&file=`**: if the role can (superuser or `pg_read_server_files`/
  `pg_monitor` + `pg_ls_logdir()`), list log files (`pg_ls_logdir()`), read the newest (or `file`, validated against
  the list) tail with `pg_read_file(path, offset, len)` (last 2 MB), parse lines (stderr/csvlog/jsonlog by
  `log_destination`), filter by level (`ERROR|WARNING|LOG|FATAL|PANIC`) and text; return `{ available: true, files,
  file, lines: [{at?, level?, pid?, text}] }` newest first, ≤ 2000. Otherwise `{ available: false, reason }` (e.g.
  logging_collector off, no permission). Admin only (logs can contain SQL from other users).
- **79** autovacuum per table: `GET /api/autovacuum?schema=&name=` → `{ options: {key: value} (from reloptions),
  defaults: {key: value} (from pg_settings autovacuum_*), stats: {last_vacuum, last_autovacuum, last_analyze,
  last_autoanalyze, n_dead_tup, n_live_tup, vacuum_count, autovacuum_count} }`. Changing goes through `/api/ddl` with
  the ddl agent's `set_reloptions` / `reset_reloptions` ops.
- **80 `GET /api/stats?kind=indexes|tables|io`** → rows from `pg_stat_user_indexes` (+ size, unique, definition,
  idx_scan, idx_tup_read, idx_tup_fetch), `pg_stat_user_tables` (seq_scan, idx_scan, n_tup_*, n_live/dead, last_*),
  `pg_statio_user_tables` (heap/idx/toast hit & read, hit ratio). Plus `statsReset` from pg_stat_database.
- **81 `GET /api/pgsettings`** → `{ rows: [{name, setting, unit, category, short_desc, context, source, pending_restart,
  boot_val, reset_val, min_val, max_val, enumvals}] }` (pg_settings). Read-only; no ALTER SYSTEM.
- **82 `GET /api/replication`** → `{ role: "primary"|"standby", wal: {current_lsn | receive/replay lsn, replay lag},
  replicas: pg_stat_replication rows, slots: pg_replication_slots rows (with retained WAL bytes), subscriptions/
  publications counts }`; works (empty arrays) on a single server.
- **83 `POST /api/terminate {pid}` (admin)**: like `/api/cancel` but `pg_terminate_backend`; refuses the console's own
  backends (pids of the pool clients and open tx clients) with 400 "That is DB Studio's own connection"; logged.
- **84 alerts**: thresholds in `dbconsole.settings` key `alerts` (extend `/api/settings` GET/POST): `{ enabled,
  dbSizeMb?, connectionsPct? (of max_connections), longQueryS?, waitingLocks?, cacheHitPct? (below), replicationLagS?,
  deadTuplesPct? }`. `GET /api/alerts` → `{ alerts: [{ id, level, title, detail, since, href? }] }` evaluated from
  the latest metrics sample + current state (cheap: one query per check, cached 15 s). Viewer can read.
- **88 `GET /api/privileges?schema=&name=`** → table and column privileges per grantee
  (`information_schema.role_table_grants`, `role_column_grants`, plus `relacl` parse for `PUBLIC`), with
  `grantable`; without name: schema privileges (`has_schema_privilege` per role / `nspacl`).
- **90 `GET /api/conninfo`** → `{ host, port, database, user, serverVersion, ssl: {in_use, version, cipher} (from
  pg_stat_ssl for the console's backend), sslMode (from the connection string, password removed), dsn: string
  (postgres://user@host:port/db?sslmode=… — never the password), psql: string }`. Viewers may read.
- **Admin gate for security DDL**: ops `create_role`, `alter_role`, `drop_role`, `grant_role`, `revoke_role`,
  `grant`, `revoke`, `create_policy`, `alter_policy`, `drop_policy`, `set_rls`, `create_extension`,
  `drop_extension`, `update_extension` through `/api/ddl` require admin (the ddl agent exports `ADMIN_OPS` as a Set
  from ddl.mjs; import it). Passwords in `create_role`/`alter_role` must never be logged in activity, migrations or
  history (log the SQL with the password replaced by `'***'`; the ddl agent exports `redact(sql)` for it).
- Tests in `check.mjs` (Phase 7 block) for every route, role refusals (viewer/editor where admin is required),
  the viewer function guard (incl. quoted/commented decoys that must NOT be refused, e.g. `select 'pg_terminate_backend'`),
  maintenance runs, advisor finds a table without PK and an unindexed FK on a scratch table, metrics sampling (call the
  sampler function directly), terminate refusing the console's own pid, conninfo never containing the password,
  security ops refused for editors. Keep everything passing.

## DDL (`ddl.mjs`)

New `buildDdl` ops (same validation style; identifiers through the existing helpers; literals quoted safely):
- 79 `set_reloptions {schema, name, options: {key: value}}` (whitelist: autovacuum_* and toast.autovacuum_* table
  storage parameters, fillfactor; numbers/booleans validated), `reset_reloptions {schema, name, keys}`.
- 85 `create_role {role, login, password?, superuser, createdb, createrole, inherit, replication, bypassrls,
  connlimit?, validUntil?, inRoles?: string[]}`, `alter_role {role, …same optional fields, rename?}`, `drop_role
  {role, reassignTo?}` (with reassignTo: `REASSIGN OWNED BY … TO …; DROP OWNED BY …; DROP ROLE …` as an array),
  `grant_role {role, member, admin?}`, `revoke_role {role, member}`. Password: `PASSWORD '<doubled quotes>'`.
- 86 `grant {privileges: string[] (SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, USAGE, CREATE,
  EXECUTE, ALL), on: "table"|"schema"|"sequence"|"function"|"all_tables_in_schema"|"all_sequences_in_schema"|
  "all_functions_in_schema", schema, name?, columns?: string[] (table only; SELECT/INSERT/UPDATE/REFERENCES), to:
  string[] (role names or PUBLIC), withGrantOption?}`, `revoke` same shape with `from` and `cascade?`; plus
  `default_privileges {schema, forRole?, grant: boolean, privileges, on: "tables"|"sequences"|"functions", roles}`.
  Validate privilege/object combinations.
- 87 `set_rls {schema, name, enabled, force?}`, `create_policy {schema, name, policy, command: ALL|SELECT|INSERT|
  UPDATE|DELETE, permissive: boolean, roles: string[], using?, check?}` (using/check are raw SQL expressions, like
  check constraints: passed through, previews roll back), `alter_policy {schema, name, policy, rename?, roles?, using?,
  check?}`, `drop_policy {schema, name, policy}`. Export `POLICY_TEMPLATES: [{id, label, description, command, using,
  check}]` (owner-only via a column = current_user, read-all/write-owner, tenant via `current_setting('app.tenant')`,
  deny all, authenticated read) with `{col}` placeholders the UI fills.
- 89 `create_extension {name, schema?, version?, cascade?}`, `drop_extension {name, cascade?}`, `update_extension
  {name, version?}`.
- Export `ADMIN_OPS` (Set of the security op names above) and `redact(sql)` (replaces `PASSWORD '…'` literals with
  `PASSWORD '***'`, handling doubled quotes). Self-checks in the existing `node dbconsole/ddl.mjs` run for every new
  op (exact SQL strings, injection attempts in names and passwords, invalid combinations refused), and run the
  generated SQL against your throwaway Postgres (port 55446) to prove it is valid.

## Health UI (`Health.tsx`) — tabs Advisor, Maintenance, Statistics

- Advisor: grouped by level/category with counts, each item expandable (detail, object link `#/t/schema/name`, fix SQL
  with Copy and "Open in SQL editor" (write it to a new query tab: read SqlView.tsx's localStorage tabs format, or
  just copy), refresh. Empty state when all good.
- Maintenance: pick table (or whole database for admins) + action (Vacuum, Vacuum full, Analyze, Reindex,
  concurrently), what it does and what it locks in plain words, Run (428 confirm flow is global), shows notices and
  time; recent maintenance runs from `/api/activity` filtered by `maintenance` if easy. Per-table autovacuum panel
  (79): stats + current options vs defaults, edit with `useDdl` (`set_reloptions`/`reset_reloptions`) and SQL preview.
- Statistics: Indexes (usage, size, unused highlighted, sortable), Tables (seq vs idx scans, live/dead, last
  vacuum/analyze), I/O (hit ratio bars); stats reset time shown.

## Monitor UI (`Monitor.tsx`, `Database.tsx`) — tabs Charts, Logs, Server, Alerts

- Charts: range picker (1h/6h/24h/7d), line charts for connections (active vs total), TPS (commit/rollback), cache hit
  %, DB size, longest running query, waiting locks, rows/s; auto-refresh 30 s while visible; empty state explaining
  the sampler starts collecting now.
- Logs: available → file picker, level filter, search (debounced), newest first, monospace, level colour, load;
  unavailable → the reason and how to enable (`logging_collector = on`, grant `pg_read_server_files`).
- Server: pg_settings searchable/filterable by category, "needs restart" (`pending_restart`) and "changed from
  default" filters; replication panel (82) with role, lag, replicas, slots (retained WAL warning).
- Alerts: thresholds form (admin; others read-only) → `/api/settings`; current alerts list. `AlertBanner`: polls
  `/api/alerts` every 60 s (pause when tab hidden), shows the most severe active alert (count of others), link to
  Monitor → Alerts, dismiss per alert id (sessionStorage), never covers content (in flow, compact).
- Database → Overview: add "Terminate" next to the existing Cancel on running queries (admin only, confirm text says
  it ends the client's session and rolls back its transaction).

## Security UI (`Security.tsx`) — tabs Roles, Privileges, Row security, Extensions, Connection

- Roles (85): list (from `/api/objects` roles), create/edit (attributes, password with `V.PasswordInput`, valid until,
  member of), drop (with reassign-to), membership grant/revoke; all through `useDdl` with SQL preview (passwords shown
  as `***` in the preview: use `redact` from the server's preview response if it gives it, else redact client-side).
- Privileges (86, 88): pick a schema/table → grid of grantees × privileges (table + column level); grant wizard:
  privileges checkboxes, object scope (table/schema/all tables in schema/sequences/functions), columns, roles, grant
  option → preview → apply; revoke per cell; default privileges.
- Row security (87): tables with RLS state (enabled/forced, policy count); per table: toggle RLS/force, list policies
  (command, roles, using, check, permissive), create from template (POLICY_TEMPLATES via a small `GET`? — no: import
  them as data from a copy in Security.tsx; keep in sync with ddl.mjs by matching ids) or custom, edit, drop.
- Extensions (89): installed (version, update available) and available list with search; install (schema, cascade),
  update, drop (cascade warning) — admin only.
- Connection (90): host, port, db, user, server version, SSL state, DSN and psql command with Copy (no password),
  hint how to connect from the host vs inside Docker.
- Non-admins see everything read-only with a note.

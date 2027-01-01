/* VAPTLens DB Studio: a small Postgres console (table editor, SQL runner, structure view).
   node:http + pg, no framework. Admin/dev tool: run it on loopback only (see docker-compose.yml, profile "db").
   Env: DATABASE_URL (required), DBCONSOLE_PASSWORD (the built-in "admin" account; unset = a random one is generated and printed at startup),
        DBCONSOLE_PORT (5050), DBCONSOLE_HOST (127.0.0.1), DBCONSOLE_READONLY=1 (refuse writes for everyone),
        DBCONSOLE_HOSTS (accepted Host names, default localhost,127.0.0.1), DBCONSOLE_IDLE_MINUTES (sign out after this long idle, default 30),
        DBCONSOLE_PROTECTED (tables the console never drops, truncates, renames or empties; comma list, see PROTECTED). */
import http from "node:http";
import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AsyncLocalStorage } from "node:async_hooks";
import { Transform } from "node:stream";
import pg from "pg";
import { ADMIN_OPS, buildDdl, DdlError, redact } from "./ddl.mjs";
import { classify, protectedHit, sideEffectCall, statements } from "./sqlguard.mjs";
import { diffSchemas, scriptOf } from "./schemadiff.mjs";
import { GENERATORS, generateRows, inferGenerator } from "./mockgen.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.DBCONSOLE_PORT || 5050);
const HOST = process.env.DBCONSOLE_HOST || "127.0.0.1";
const GENERATED = !process.env.DBCONSOLE_PASSWORD;
// ponytail: generated password lives in memory, so it changes on every restart (sessions do too); set DBCONSOLE_PASSWORD to keep one
const PASSWORD = process.env.DBCONSOLE_PASSWORD || crypto.randomBytes(12).toString("base64url");
const READ_ONLY = process.env.DBCONSOLE_READONLY === "1";
const HOSTS = (process.env.DBCONSOLE_HOSTS || "localhost,127.0.0.1").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
const SESSION_MS = 8 * 3600e3;
const IDLE_MS = Math.max(0.01, Number(process.env.DBCONSOLE_IDLE_MINUTES) || 30) * 60e3;
const PROTECTED = (process.env.DBCONSOLE_PROTECTED ?? "vl_audit,vl_users,vl_sessions,vl_meta,vl_settings,vl_workspaces,dbconsole.activity,dbconsole.users,dbconsole.settings,dbconsole.migrations,dbconsole.queries,dbconsole.history,dbconsole.metrics,dbconsole.prefs,dbconsole.sessions")
  .split(",").map((s) => s.trim()).filter(Boolean);
const ROLES = ["viewer", "editor", "admin"];
/* who is calling: set per request, read anywhere below (logAct, ro, the SQL runner's open transaction) */
const als = new AsyncLocalStorage();
const me = () => als.getStore() || {};
const ro = () => READ_ONLY || me().role === "viewer";
const MAX_BODY = 2 * 1024 * 1024;
const MAX_ROWS = 50000; // export and import cap; the grid asks for 50/100/500
const MAX_IMPORT_BODY = 16 * 1024 * 1024;

if (!process.env.DATABASE_URL) fail("DATABASE_URL is not set");
if (PASSWORD.length < 8) fail("DBCONSOLE_PASSWORD must be 8+ characters (or leave it unset to get a generated one)");
function fail(msg) {
  console.error("dbconsole: " + msg);
  process.exit(1);
}

/* One pool for the database in DATABASE_URL ("main"), plus a small one per branch a session switches to.
   `pool` resolves to the caller's database on every use; the console's own tables (accounts, settings, activity)
   always live in main. */
const OWN_PIDS = new Set(); // backends of the console's own pool connections: /api/terminate refuses them
const MAIN_DB = decodeURIComponent(new URL(process.env.DATABASE_URL).pathname.slice(1)) || "postgres";
function mkPool(database, kind) {
  const u = new URL(process.env.DATABASE_URL);
  if (database) u.pathname = "/" + encodeURIComponent(database);
  if (kind) {
    u.username = LOGINS[kind].role;
    u.password = LOGIN_PW;
  }
  const p = new pg.Pool({ connectionString: u.toString(), max: database ? 3 : 5, statement_timeout: 30000, application_name: "vaptlens-dbconsole" });
  p.on("error", (e) => console.error("dbconsole pool:", e.message));
  p.on("connect", (c) => OWN_PIDS.add(c.processID));
  p.on("remove", (c) => OWN_PIDS.delete(c.processID));
  return p;
}
/* DB1-DB4: viewers' and editors' database work never runs as the DATABASE_URL user (a superuser in the Docker
   install). Each signs in as its own login role, made or repaired on first use: no superuser, no role that reads or
   writes server files, runs programs or signals backends, no membership in a superuser role, and no blanket
   pg_read_all_data / pg_write_all_data (privileges only add up, so those can't be narrowed). Instead DB_SETUP grants,
   in each database they use (main or a branch), and again for every object made later (an event trigger):
   - viewers: USAGE on the schemas and SELECT on every table, view and sequence;
   - editors: the same, plus INSERT/UPDATE/DELETE on tables and nextval on sequences, CREATE in the schemas, and
     everything on what their role made;
   - never anything in schema dbconsole (the console's accounts, sessions, settings, activity), never a write on the
     VAPTLens app's vl_* tables (its users, sessions, audit, settings, data: changed through the app or by an admin),
     and on vl_users, vl_sessions and vl_approvals only the columns in SECRET_SAFE (no password hash, session id or
     approval token; a column the app adds later stays hidden until listed).
   Editors can't make functions, procedures, aggregates, operators, casts or rules (their code would run as whoever
   touches the table, the superuser included), schemas (one named after the superuser is searched first by the
   VAPTLens API) or vl_* names (a table a later app version expects). Both see the monitoring views (pg_monitor),
   and bypass row-level security; /api/maintenance runs as the table owner for editors (no pg_maintain: with it an
   editor could LOCK vl_users and stall the app). Admins keep the DATABASE_URL user. If the roles can't be set up or can't sign in, that user's database
   work is refused, never run as the superuser. */
const LOGINS = {
  viewer: { role: "dbconsole_viewer", grants: ["pg_monitor"] },
  editor: { role: "dbconsole_editor", grants: ["pg_monitor"] },
};
// ponytail: new password every start (only its SCRAM verifier is sent); a second DB Studio on the same Postgres
// re-sets it, and each side sets it again when a sign-in is refused (28P01)
const LOGIN_PW = crypto.randomBytes(24).toString("base64url");
function scramVerifier(pw) {
  const salt = crypto.randomBytes(16), salted = crypto.pbkdf2Sync(pw, salt, 4096, 32, "sha256");
  const hmac = (k, t) => crypto.createHmac("sha256", k).update(t).digest();
  const stored = crypto.createHash("sha256").update(hmac(salted, "Client Key")).digest();
  return `SCRAM-SHA-256$4096:${salt.toString("base64")}$${stored.toString("base64")}:${hmac(salted, "Server Key").toString("base64")}`;
}
const DANGER_ROLES = ["pg_read_server_files", "pg_write_server_files", "pg_execute_server_program", "pg_signal_backend", "pg_read_all_data", "pg_write_all_data", "pg_maintain"];
/* the columns viewers and editors may read in the app's tables that hold secrets (any schema) */
const SECRET_SAFE = {
  vl_users: ["id", "username", "name", "role", "must_change", "disabled", "failed", "locked_until", "last_failed_at", "created_at", "created_by", "last_login", "prev_login", "pw_changed_at"],
  vl_sessions: ["user_id", "created_at", "last_seen"],
  vl_approvals: ["id", "workspace", "finding_id", "triage_run_id", "title", "severity", "risk_score", "ssvc_decision", "asset_ref", "ai_reasoning", "approver_email", "secondary_approver_email", "requested_by", "status", "decision_reason", "rejection_disposition", "decided_by", "decided_at", "token_expires_at", "reminder_sent_at", "escalated_at", "escalation_count", "created_at"],
};
/* in any other table (a copy of vl_users under another name, say), columns named like these stay hidden too */
const SECRET_NAME = "^(pw_hash|pw|password.*|passwd|.*_token_hash|totp.*|.*secret.*)$";
const sqlArr = (a) => "array[" + a.map((x) => "'" + x + "'").join(", ") + "]";
/* DB2 hole (admin SQL): a table's defaults, CHECKs, generated columns, index expressions, triggers, views and domain
   rules run with the rights of whoever touches it, so an admin's own SQL on an editor's table runs the editor's
   expressions as the superuser. Editors can't make functions (DB2), so what they can plant is a call to an existing
   one: they may use only pg_catalog functions that change nothing (immutable or stable, or a few volatile ones with
   no side effect), never the stable ones that read other data as the caller (table/schema/database_to_xml), and no
   sequence they can't advance themselves (vl_* ones). Lists each editor-made object that breaks this (an old one shows in Health). */
const EDITOR_UNSAFE_SQL = `with code as (
  select 'pg_attrdef'::regclass as classid, d.oid as objid, d.adrelid as rel, null::oid as typ, d.adbin::text as tree from pg_attrdef d
  union all select 'pg_constraint'::regclass, c.oid, nullif(c.conrelid, 0), nullif(c.contypid, 0), c.conbin::text from pg_constraint c where c.conbin is not null
  union all select 'pg_class'::regclass, i.indexrelid, i.indexrelid, null, coalesce(i.indexprs::text, '') || coalesce(i.indpred::text, '') from pg_index i where i.indexprs is not null or i.indpred is not null
  union all select 'pg_rewrite'::regclass, r.oid, r.ev_class, null, r.ev_action::text || coalesce(r.ev_qual::text, '') from pg_rewrite r
  union all select 'pg_type'::regclass, t.oid, null, t.oid, t.typdefaultbin::text from pg_type t where t.typdefaultbin is not null
  union all select 'pg_trigger'::regclass, g.oid, g.tgrelid, null, ':funcid ' || g.tgfoid from pg_trigger g where not g.tgisinternal
  union all select 'pg_policy'::regclass, o.oid, o.polrelid, null, coalesce(o.polqual::text, '') || coalesce(o.polwithcheck::text, '') from pg_policy o
), mine as (
  select * from code where coalesce((select relowner from pg_class where oid = code.rel), (select typowner from pg_type where oid = code.typ)) = (select oid from pg_roles where rolname = 'dbconsole_editor')
), uses as (
  /* built-in functions are not in pg_depend: read them from the stored expression */
  select classid, objid, (regexp_matches(tree, ':(?:funcid|opfuncid|aggfnoid|winfnoid) (\\d+)', 'g'))[1]::oid as fn, null::oid as seq from mine
  union all select m.classid, m.objid, null, d.refobjid from mine m join pg_depend d on d.classid = m.classid and d.objid = m.objid and d.refclassid = 'pg_class'::regclass and d.deptype = 'n'
)
select distinct pg_describe_object(u.classid, u.objid, 0) as obj, coalesce(u.fn::regprocedure::text, 'sequence ' || u.seq::regclass::text) as uses
from uses u left join pg_proc p on p.oid = u.fn left join pg_class sq on sq.oid = u.seq
where (p.oid is not null and not (p.pronamespace = 'pg_catalog'::regnamespace and p.proname !~ '_to_xml'
        and (p.provolatile <> 'v' or p.proname in ('random', 'random_normal', 'gen_random_uuid', 'uuidv4', 'uuidv7', 'nextval', 'clock_timestamp', 'timeofday'))))
  or (sq.relkind = 'S' and not has_sequence_privilege('dbconsole_editor', sq.oid, 'USAGE'))`;
/* run as the superuser in each database: functions owned by it (SECURITY DEFINER, fixed search_path, so the app's
   own DDL, as VL_DB_USER too, can fire them) and the two event triggers */
const DB_SETUP = `create schema if not exists dbconsole;
revoke all on schema dbconsole from public;
create or replace function dbconsole.login_grants(rel oid) returns void language plpgsql security definer set search_path = pg_catalog as $f$
declare c record; q text; ro text; allow text[]; cols text;
begin
  select cl.relname::text as n, cl.relkind as k, ns.nspname::text as s, pg_get_userbyid(cl.relowner)::text as owner into c
    from pg_class cl join pg_namespace ns on ns.oid = cl.relnamespace where cl.oid = rel;
  if not found or c.k not in ('r', 'p', 'v', 'm', 'f', 'S') or c.s in ('information_schema', 'pg_catalog') or c.s like 'pg\\_temp%' or c.s like 'pg\\_toast%' then return; end if;
  q := format('%I.%I', c.s, c.n);
  foreach ro in array array['dbconsole_viewer', 'dbconsole_editor'] loop
    continue when ro = c.owner or not exists (select 1 from pg_roles where rolname = ro);
    if c.k = 'S' then
      execute format('revoke all on sequence %s from %I', q, ro);
      continue when c.s = 'dbconsole';
      execute format('grant select on sequence %s to %I', q, ro);
      if ro = 'dbconsole_editor' and c.n not like 'vl\\_%' then execute format('grant usage, update on sequence %s to %I', q, ro); end if;
      continue;
    end if;
    execute format('revoke all on table %s from %I', q, ro);
    continue when c.s = 'dbconsole';
    allow := case c.n ${Object.entries(SECRET_SAFE).map(([t, cols]) => `when '${t}' then ${sqlArr(cols)}`).join(" ")} end;
    if allow is null and exists (select 1 from pg_attribute where attrelid = rel and attnum > 0 and not attisdropped and attname ~* '${SECRET_NAME}') then
      select array_agg(attname::text) into allow from pg_attribute where attrelid = rel and attnum > 0 and not attisdropped and attname !~* '${SECRET_NAME}';
      allow := coalesce(allow, '{}');
    end if;
    if allow is null then
      execute format('grant select on table %s to %I', q, ro);
    else
      select string_agg(quote_ident(attname), ', ') into cols from pg_attribute where attrelid = rel and attnum > 0 and not attisdropped and attname::text = any(allow);
      if cols is not null then execute format('grant select (%s) on table %s to %I', cols, q, ro); end if;
    end if;
    if ro = 'dbconsole_editor' and c.k in ('r', 'p', 'f') and c.n not like 'vl\\_%' then
      execute format('grant insert, update, delete on table %s to %I', q, ro);
    end if;
  end loop;
end $f$;
create or replace function dbconsole.login_grants_schema(nsp oid) returns void language plpgsql security definer set search_path = pg_catalog as $f$
declare n text; owner text; ro text;
begin
  select nspname::text, pg_get_userbyid(nspowner)::text into n, owner from pg_namespace where oid = nsp;
  if not found or n in ('information_schema', 'pg_catalog') or n like 'pg\\_temp%' or n like 'pg\\_toast%' then return; end if;
  foreach ro in array array['dbconsole_viewer', 'dbconsole_editor'] loop
    continue when ro = owner or not exists (select 1 from pg_roles where rolname = ro);
    execute format('revoke all on schema %I from %I', n, ro);
    continue when n = 'dbconsole';
    execute format(case when ro = 'dbconsole_editor' then 'grant usage, create on schema %I to %I' else 'grant usage on schema %I to %I' end, n, ro);
  end loop;
end $f$;
create or replace function dbconsole.login_grants_all() returns void language plpgsql security definer set search_path = pg_catalog as $f$
declare o oid;
begin
  for o in select oid from pg_namespace loop perform dbconsole.login_grants_schema(o); end loop;
  for o in select oid from pg_class where relkind in ('r', 'p', 'v', 'm', 'f', 'S') loop perform dbconsole.login_grants(o); end loop;
end $f$;
create or replace function dbconsole.on_ddl_end() returns event_trigger language plpgsql security definer set search_path = pg_catalog as $f$
declare r record; n text; s text; k "char";
begin
  for r in select * from pg_event_trigger_ddl_commands() loop
    if r.classid = 'pg_class'::regclass then
      select cl.relname::text, ns.nspname::text, cl.relkind into n, s, k from pg_class cl join pg_namespace ns on ns.oid = cl.relnamespace where cl.oid = r.objid;
      continue when not found;
      if session_user = 'dbconsole_editor' and k in ('r', 'p', 'v', 'm', 'f', 'S') and n like 'vl\\_%' then
        raise exception 'Names starting with vl_ belong to the VAPTLens app: DB Studio editors can''t use them' using errcode = '42501';
      end if;
      begin
        perform dbconsole.login_grants(r.objid);
      exception when others then
        raise warning 'DB Studio could not set its roles'' rights on %: %', r.object_identity, sqlerrm;
      end;
    elsif r.classid = 'pg_namespace'::regclass then
      begin
        perform dbconsole.login_grants_schema(r.objid);
      exception when others then
        raise warning 'DB Studio could not set its roles'' rights on %: %', r.object_identity, sqlerrm;
      end;
    end if;
  end loop;
end $f$;
create or replace function dbconsole.no_editor_functions() returns event_trigger language plpgsql set search_path = pg_catalog as $f$
begin
  if session_user = 'dbconsole_editor' then
    raise exception 'DB Studio editors can''t create functions, procedures, aggregates, operators, casts or rules: an admin can' using errcode = '42501';
  end if;
end $f$;
create or replace function dbconsole.editor_code_check() returns event_trigger language plpgsql set search_path = pg_catalog as $f$
declare bad text;
begin
  if session_user <> 'dbconsole_editor' then return; end if;
  select string_agg(x.obj || ' uses ' || x.uses, '; ') into bad from (${EDITOR_UNSAFE_SQL}) x;
  if bad is not null then
    raise exception 'DB Studio editors can use only built-in functions that change nothing (they run with the rights of whoever writes the row, an admin too): %', bad using errcode = '42501';
  end if;
end $f$;
drop event trigger if exists dbconsole_editor_code;
create event trigger dbconsole_editor_code on ddl_command_end execute function dbconsole.editor_code_check();
drop event trigger if exists dbconsole_no_editor_functions;
create event trigger dbconsole_no_editor_functions on ddl_command_start
  when tag in ('CREATE FUNCTION', 'CREATE PROCEDURE', 'CREATE AGGREGATE', 'CREATE OPERATOR', 'CREATE CAST', 'CREATE RULE')
  execute function dbconsole.no_editor_functions();
drop event trigger if exists dbconsole_login_grants;
create event trigger dbconsole_login_grants on ddl_command_end
  when tag in ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO', 'CREATE VIEW', 'CREATE MATERIALIZED VIEW', 'CREATE FOREIGN TABLE',
    'CREATE SEQUENCE', 'CREATE SCHEMA', 'ALTER TABLE', 'ALTER VIEW', 'ALTER MATERIALIZED VIEW', 'ALTER FOREIGN TABLE', 'ALTER SEQUENCE', 'ALTER SCHEMA')
  execute function dbconsole.on_ddl_end();
select dbconsole.login_grants_all();`;
const loginReady = new Map();
/* both roles, cluster-wide, once; then DB_SETUP once in each database they are used in (main or a branch) */
function ensureLogin(kind, db) {
  const key = "db|" + db;
  if (!loginReady.has(key)) {
    const p = (async () => {
      if (!loginReady.has("roles")) loginReady.set("roles", (async () => {
        const v = +(await main.query("show server_version_num")).rows[0].server_version_num;
        if (v < 140000) throw new Error("PostgreSQL 14 or later is needed");
        for (const { role, grants } of Object.values(LOGINS)) {
          await main.query(`do $$ begin if not exists (select 1 from pg_roles where rolname = '${role}') then create role ${role}; end if; end $$`);
          await main.query(`alter role ${role} with login nosuperuser nocreatedb nocreaterole noreplication inherit bypassrls connection limit -1 password '${scramVerifier(LOGIN_PW)}'`);
          // given by the DB1/DB2 build; pg_maintain (PG 17+) would let an editor LOCK vl_users and stall the app
          const old = (await main.query("select rolname from pg_roles where rolname = any($1)", [["pg_read_all_data", "pg_write_all_data", "pg_maintain"]])).rows.map((r) => r.rolname);
          await main.query(`revoke ${old.join(", ")} from ${role}`);
          const have = (await main.query("select rolname from pg_roles where rolname = any($1)", [grants])).rows.map((r) => r.rolname);
          await main.query(`grant ${have.join(", ")} to ${role}`);
          const chk = (await main.query(
            `select r.rolsuper or exists (select 1 from pg_roles x where x.rolsuper and pg_has_role(r.oid, x.oid, 'member')) as su,
                    (select string_agg(d.rolname, ', ') from pg_roles d where d.rolname = any($2::text[]) and pg_has_role(r.oid, d.oid, 'member')) as danger
               from pg_roles r where r.rolname = $1`, [role, DANGER_ROLES])).rows[0];
          if (chk.su) throw new Error(`${role} is, or is a member of, a superuser role`);
          if (chk.danger) throw new Error(`${role} is a member of ${chk.danger}`);
        }
      })());
      try {
        await loginReady.get("roles");
      } catch (e) {
        loginReady.delete("roles");
        throw e;
      }
      if (db === MAIN_DB) await ensureActivity(); // the console's tables exist before the grants are worked out
      const su = db === MAIN_DB ? main : poolFor(db, true);
      await su.query(DB_SETUP);
      await su.query(`revoke create on database "${db.replace(/"/g, '""')}" from ${LOGINS.viewer.role}, ${LOGINS.editor.role}`);
    })();
    loginReady.set(key, p);
    p.catch(() => loginReady.delete(key));
  }
  return loginReady.get(key).catch((e) => {
    console.error(`dbconsole: ${kind} database role not ready:`, e.message);
    throw bad(`Database access for ${kind}s is turned off: DB Studio could not set up its ${LOGINS[kind].role} database role (${e.message}). An admin can still work; see the server log.`, 503);
  });
}
const main = mkPool();
const branchPools = new Map(), loginPools = new Map();
/* the caller's pool: viewers and editors get their login role's pool, wrapped so the role is ready first;
   superuser = the DATABASE_URL user even for them (the console's own setup on a branch) */
function poolFor(db, superuser) {
  db = db || MAIN_DB;
  const r = me().role, kind = !superuser && (r === "viewer" || r === "editor") ? r : null;
  if (!kind) {
    if (db === MAIN_DB) return main;
    if (!branchPools.has(db)) branchPools.set(db, mkPool(db));
    return branchPools.get(db);
  }
  const key = kind + "|" + db;
  if (!loginPools.has(key)) {
    const p = mkPool(db === MAIN_DB ? null : db, kind);
    const run = (f) => async (...a) => {
      await ensureLogin(kind, db);
      try {
        return await f(...a);
      } catch (e) {
        if (e.code !== "28P01") throw e;
        loginReady.delete("roles"); // another DB Studio set a new password: set ours again
        loginReady.delete("db|" + db);
        await ensureLogin(kind, db);
        return f(...a);
      }
    };
    loginPools.set(key, { raw: p, connect: run(() => p.connect()), query: run((...a) => p.query(...a)) });
  }
  return loginPools.get(key);
}
const pool = new Proxy({}, {
  get(_, k) {
    const p = poolFor(als.getStore()?.session?.db);
    if (k !== "connect" && k !== "query" && p.raw) throw new Error("pool." + String(k) + " is not available for a login role");
    const v = p[k];
    return typeof v === "function" ? v.bind(p) : v;
  },
});
/* every value comes back as Postgres prints it: lossless for int8/numeric/timestamps, and it round-trips through edits */
const RAW = { getTypeParser: () => (v) => v };

/* ---------- activity log: every sign-in, write, query, cancel and backup made through the console ----------
   Kept in the database itself (schema "dbconsole"), so it survives restarts. It is separate from VAPTLens's own
   hash-chained audit: edits made here never reach that chain. */
let actReady = null;
function ensureActivity() {
  return (actReady ??= main
    .query(
      `create schema if not exists dbconsole;
       create table if not exists dbconsole.activity (
         id bigserial primary key, at timestamptz not null default now(), ip text, action text not null,
         target text, detail text, ok boolean not null, error text);
       alter table dbconsole.activity add column if not exists username text;
       create table if not exists dbconsole.users (
         username text primary key, pw text, role text not null check (role in ('viewer', 'editor', 'admin')),
         totp text, created_at timestamptz not null default now(), last_login timestamptz);
       create table if not exists dbconsole.settings (key text primary key, value text not null);
       create table if not exists dbconsole.migrations (
         id bigserial primary key, at timestamptz not null default now(), username text, database text,
         source text not null, label text, sql text not null);
       create table if not exists dbconsole.queries (
         id bigserial primary key, owner text not null, name text not null, folder text not null default '',
         description text not null default '', sql text not null, shared boolean not null default false,
         created_at timestamptz default now(), updated_at timestamptz default now());
       create index if not exists queries_owner on dbconsole.queries (owner);
       create table if not exists dbconsole.history (
         id bigserial primary key, at timestamptz default now(), username text, database text, sql text,
         ok boolean, ms numeric, rows bigint, error text);
       create index if not exists history_user on dbconsole.history (username, id);
       create table if not exists dbconsole.metrics (
         at timestamptz not null default now(), database text not null, connections int, active int, xact_commit bigint,
         xact_rollback bigint, blks_hit bigint, blks_read bigint, tup_returned bigint, tup_inserted bigint, tup_updated bigint,
         tup_deleted bigint, db_size bigint, longest_query_s numeric, waiting_locks int);
       create index if not exists metrics_at on dbconsole.metrics (database, at);
       create table if not exists dbconsole.prefs (
         username text not null, key text not null, value jsonb not null, updated_at timestamptz not null default now(),
         primary key (username, key));
       create table if not exists dbconsole.sessions (
         id text primary key, username text not null, db text, pwfp text not null default '',
         expires_at timestamptz not null, last_seen timestamptz not null);
       insert into dbconsole.users (username, role) values ('admin', 'admin') on conflict do nothing`,
    )
    .catch((e) => {
      actReady = null; // retry next time (database down, or no CREATE right)
      throw e;
    }));
}
async function logAct(ip, action, target, detail, ok, error) {
  try {
    await ensureActivity();
    await main.query("insert into dbconsole.activity (ip, action, target, detail, ok, error, username) values ($1,$2,$3,$4,$5,$6,$7)", [
      ip, action, target || null, detail ? String(detail).slice(0, 4000) : null, ok, error ? String(error).slice(0, 1000) : null, me().user || null,
    ]);
  } catch (e) {
    console.error(`dbconsole activity (not stored: ${e.message}):`, JSON.stringify({ ip, action, target, detail, ok, error }));
  }
}
/* SQL safe to store (activity, history, migrations): password literals become '***'. redact() (ddl.mjs) covers
   '…' and E'…'; text typed in the SQL editor may also use $tag$…$tag$ or U&'…' */
const redactSql = (sql) =>
  redact(String(sql ?? "").replace(/\bpassword(?=[eE]?'|[uU]&'|\$)/gi, "PASSWORD ").replace(/\bpassword\s+(?:U&'(?:[^']|'')*'(?:\s*uescape\s*'[^']*')?|(\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$)[^]*?\1)/gi, "PASSWORD '***'"));
const tbl = (b) => (b && b.schema && b.name ? b.schema + "." + b.name : "");
/* route -> [action, target, detail] for the activity log; reads are not logged, except SQL (it may write) */
const LOGGED = {
  "/api/insert": (b) => ["insert", tbl(b), "columns: " + Object.keys(b.values || {}).join(", ")],
  "/api/update": (b) => ["update", tbl(b), "row " + JSON.stringify(b.pk) + ", set: " + Object.keys(b.values || {}).join(", ")],
  "/api/delete": (b) => ["delete", tbl(b), (Array.isArray(b.pks) ? b.pks.length : 0) + " row(s): " + JSON.stringify(b.pks).slice(0, 500)],
  "/api/sql": (b) => ["sql", "", redactSql(b.sql)],
  "/api/cancel": (b) => ["cancel", "pid " + b.pid, ""],
  "/api/terminate": (b) => ["terminate", "pid " + b.pid, ""],
  "/api/maintenance": (b, r) => ["maintenance", tbl(b) || "database", (r && r.sql) || b.action],
  "/api/ddl": (b, r) => (b.dryRun ? null : ["ddl", tbl(b), (r && r.sql) || b.op]), // previews aren't logged
  "/api/reorder": (b) => (b.dryRun ? null : ["ddl", tbl(b), "reorder"]),
  "/api/diff/apply": (b, r) => (b.dryRun ? null : ["ddl", b.to ? dbLabel({ db: b.to.db, schema: b.to.schema }) : "", (r && r.sql) || "schema diff apply"]),
  "/api/migrations": (b) => (b.action === "delete" ? ["migrations", "", `deleted ${Array.isArray(b.ids) ? b.ids.length : 0} migration(s)`] : null),
  "/api/import": (b) => ["import", tbl(b), (Array.isArray(b.rows) ? b.rows.length : 0) + " row(s) into " + (b.columns || []).join(", ")],
  "/api/batch": (b, r) => (b.dryRun ? null : ["batch", tbl(b), (r && r.sql ? r.sql.join(";\n") : JSON.stringify(b.ops)).slice(0, 4000)]),
  "/api/tx": (b) => ["tx", "", b.action],
  "/api/mock": (b) => (b.dryRun ? null : ["mock", tbl(b), `${Number(b.count) || 0} row(s), seed ${JSON.stringify(b.seed ?? 1)}` + (b.columns && Object.keys(b.columns).length ? ", generators: " + JSON.stringify(b.columns).slice(0, 2000) : "")]),
  "/api/copytable": (b) => ["copytable", b.to ? [b.to.database || b.to.db || MAIN_DB, b.to.schema, b.to.name].join(".") : "", `from ${b.from ? [b.from.database || b.from.db || MAIN_DB, b.from.schema, b.from.name].join(".") : "?"}, ${b.mode}${b.withData ? ", with data" : ""}${b.withIndexes === false ? ", no indexes" : ""}`],
  "/api/truncate": (b) => ["truncate", tbl(b), "truncate" + (b.restartIdentity ? ", restart identity" : "") + (b.cascade ? ", cascade" : "")],
  "/api/users": (b) => ["users", b.username, (b.action || "unknown") + (b.role ? " → " + b.role : "")],
  "/api/settings": (b) => ["settings", "", JSON.stringify(b)],
  "/api/me/password": () => ["password", "", "changed own password"],
  "/api/me/totp": (b) => (b.action === "setup" ? null : ["2fa", "", b.action]),
  "/api/branches": (b) => (!b.action || b.action === "use" ? null : ["branch", b.name, b.action]),
  "/api/backups": (b) => (b.action === "schedule" ? ["settings", "", `backups every ${b.hours} h, keep ${b.keep}`] : b.action === "delete" ? ["backup", b.name, "deleted"] : null),
};

/* ---------- auth: console accounts ----------
   dbconsole.users holds the accounts. The built-in "admin" row has no stored password: it signs in with
   DBCONSOLE_PASSWORD. Others get scrypt hashes. Roles: viewer (read-only), editor (data + schema), admin (+ users, settings).
   Sessions are kept in memory and written through to dbconsole.sessions (keyed by a SHA-256 of the cookie, never
   the cookie itself), so a restart keeps people signed in. Open transactions, running queries and 2FA setup stay
   in memory only: a restart still rolls back a transaction. */
const sessions = new Map(); // sha256(token) -> { user, role, exp, last, db?, tx?, totpSetup? }
const sessKey = (token) => (token ? sha(token).toString("hex") : "");
/* the built-in admin signs in with DBCONSOLE_PASSWORD: a different password after a restart ends its old sessions */
const pwFp = (user) => (user === "admin" ? sha("dbc-session:" + PASSWORD).toString("hex").slice(0, 16) : "");
function saveSession(key, s) {
  s.saved = s.last;
  ensureActivity()
    .then(() => main.query(
      `insert into dbconsole.sessions (id, username, db, pwfp, expires_at, last_seen) values ($1, $2, $3, $4, to_timestamp($5 / 1000.0), to_timestamp($6 / 1000.0))
       on conflict (id) do update set db = excluded.db, last_seen = excluded.last_seen`,
      [key, s.user, s.db || null, pwFp(s.user), s.exp, s.last]))
    .catch(() => {}); // the in-memory session still works; it just won't survive a restart
}
function forgetSession(key) {
  ensureActivity().then(() => main.query("delete from dbconsole.sessions where id = $1", [key])).catch(() => {});
}
/* at startup: bring back unexpired sessions; the role comes from dbconsole.users, so edits made meanwhile count */
export async function loadSessions() {
  try {
    await ensureActivity();
    await main.query("delete from dbconsole.sessions where expires_at < now() or last_seen < now() - make_interval(secs => $1)", [IDLE_MS / 1000]);
    const r = await main.query(
      `select s.id, s.username, s.db, s.pwfp, extract(epoch from s.expires_at) * 1000 as exp, extract(epoch from s.last_seen) * 1000 as last, u.role
       from dbconsole.sessions s join dbconsole.users u on u.username = s.username`);
    for (const x of r.rows) {
      if (x.pwfp !== pwFp(x.username)) { forgetSession(x.id); continue; }
      const last = Number(x.last);
      sessions.set(x.id, { user: x.username, role: x.role, exp: Number(x.exp), last, saved: last, db: x.db || null });
    }
    await main.query("delete from dbconsole.sessions s where not exists (select 1 from dbconsole.users u where u.username = s.username)");
  } catch {} // no database yet: everyone signs in again, as before
}
const failures = new Map(); // ip -> { n, until }
const pwHash = sha(PASSWORD);
function sha(s) {
  return crypto.createHash("sha256").update(String(s)).digest();
}
const scrypt = (pw, salt) => new Promise((ok, no) => crypto.scrypt(String(pw), salt, 32, { N: 16384 }, (e, k) => (e ? no(e) : ok(k))));
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  return "s1$" + salt.toString("base64") + "$" + (await scrypt(pw, salt)).toString("base64");
}
async function checkPw(stored, pw) {
  if (stored == null) return crypto.timingSafeEqual(sha(pw || ""), pwHash); // built-in admin
  const [, salt, h] = String(stored).split("$");
  const k = await scrypt(pw || "", Buffer.from(salt, "base64"));
  return crypto.timingSafeEqual(k, Buffer.from(h, "base64"));
}
const DUMMY = await hashPw(crypto.randomBytes(8).toString("hex")); // unknown users cost the same time as known ones
async function getUser(name) {
  name = String(name || "").toLowerCase();
  try {
    await ensureActivity();
  } catch (e) {
    // no CREATE right (a read-only database role): only the built-in admin can sign in
    if (name === "admin") return { username: "admin", pw: null, role: "admin", totp: null };
    throw e;
  }
  return (await main.query("select username, pw, role, totp from dbconsole.users where username = $1", [name])).rows[0] || null;
}
/* TOTP (RFC 6238: SHA-1, 6 digits, 30 s), the codes every authenticator app shows */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32enc(buf) {
  let bits = 0, v = 0, out = "";
  for (const b of buf) {
    v = ((v << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) (out += B32[(v >>> (bits - 5)) & 31]), (bits -= 5);
  }
  return bits ? out + B32[(v << (5 - bits)) & 31] : out;
}
function b32dec(s) {
  let bits = 0, v = 0;
  const out = [];
  for (const ch of String(s).toUpperCase()) {
    const i = B32.indexOf(ch);
    if (i < 0) continue;
    v = ((v << 5) | i) & 0xffff;
    bits += 5;
    if (bits >= 8) out.push((v >>> (bits - 8)) & 255), (bits -= 8);
  }
  return Buffer.from(out);
}
function totpAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac("sha1", b32dec(secret)).update(msg).digest();
  const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
const usedSteps = new Map(); // user -> last accepted step: a code works once
function totpOk(user, secret, code) {
  const c = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(c)) return false;
  const now = Math.floor(Date.now() / 30e3);
  for (const step of [now - 1, now, now + 1]) {
    if (step <= (usedSteps.get(user) || 0)) continue;
    if (crypto.timingSafeEqual(Buffer.from(totpAt(secret, step)), Buffer.from(c))) return usedSteps.set(user, step), true;
  }
  return false;
}
function cookieToken(req) {
  const m = /(?:^|;\s*)dbc_session=([A-Za-z0-9_-]+)/.exec(req.headers.cookie || "");
  return m ? m[1] : null;
}
function endSession(key) {
  if (!key) return;
  const s = sessions.get(key);
  if (s?.tx) closeTx(s, "rollback");
  sessions.delete(key);
  forgetSession(key);
}
/* the caller's session, or a reason it is gone; idle sessions end after IDLE_MS */
function authed(req) {
  const t = sessKey(cookieToken(req));
  const s = t && sessions.get(t);
  if (!s) return { why: "Sign in first" };
  const now = Date.now();
  if (s.exp < now) return endSession(t), { why: "Your session ended. Sign in again." };
  if (now - s.last > IDLE_MS) return endSession(t), { why: `Signed out after ${Math.max(1, Math.round(IDLE_MS / 60e3))} minutes without activity.` };
  s.last = now;
  if (now - (s.saved || 0) > 60e3) saveSession(t, s); // last-seen to the table at most once a minute
  return { session: s, token: t };
}
function dropSessionsOf(user, except) {
  for (const [t, s] of sessions) if (s.user === user && t !== except) endSession(t);
}

/* ---------- settings (admin): safe mode ---------- */
let settingsCache = null;
async function settings() {
  if (!settingsCache) {
    const r = await ensureActivity().then(() => main.query("select key, value from dbconsole.settings")).catch(() => ({ rows: [] }));
    settingsCache = { safeMode: "off", ...Object.fromEntries(r.rows.map((x) => [x.key, x.value])) };
    try {
      settingsCache.alerts = alertSettings(JSON.parse(settingsCache.alerts || "{}"));
    } catch {
      settingsCache.alerts = { enabled: false };
    }
  }
  return settingsCache;
}
const SAFE_MODES = ["off", "warn", "password"];

/* ---------- request guards ---------- */
function hostOk(req) {
  const h = String(req.headers.host || "").toLowerCase().replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  return HOSTS.includes(h);
}
function crossSite(req) {
  const site = req.headers["sec-fetch-site"];
  if (site) return site !== "same-origin" && site !== "none";
  const origin = req.headers.origin;
  if (!origin) return false; // non-browser client (curl, healthcheck)
  try {
    return new URL(origin).host.toLowerCase() !== String(req.headers.host || "").toLowerCase();
  } catch {
    return true;
  }
}
function send(res, code, body, headers = {}) {
  const buf = Buffer.from(JSON.stringify(body));
  res.writeHead(code, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers });
  res.end(buf);
}
function readJson(req, max = MAX_BODY) {
  return readBody(req, max).then((buf) => {
    let v;
    try {
      v = buf.length ? JSON.parse(buf.toString("utf8")) : {};
    } catch {
      throw Object.assign(new Error("Invalid JSON"), { status: 400 });
    }
    /* every route reads its body as an object: null, a string, a number or a list was a TypeError and a 500 */
    if (v === null || typeof v !== "object" || Array.isArray(v)) throw Object.assign(new Error("The request body has to be a JSON object."), { status: 400 });
    return v;
  });
}
function readBody(req, max) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > max) reject(Object.assign(new Error("Request too large"), { status: 413 })), req.destroy();
      else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}
const bad = (msg, status = 400) => Object.assign(new Error(msg), { status });

/* ---------- catalog ---------- */
export const qi = (s) => '"' + String(s).replace(/"/g, '""') + '"';

async function listTables() {
  const r = await pool.query(`
    select n.nspname as schema, c.relname as name, c.relkind as kind, case when c.reltuples < 0 then null else c.reltuples::bigint::text end as est
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r','p','v','m','f')
      and n.nspname not in ('pg_catalog','information_schema') and n.nspname not like 'pg_toast%' and n.nspname not like 'pg_temp%'
    order by 1, 2`);
  return r.rows;
}

/* resolves schema+name to a real relation; every identifier we interpolate comes from here */
/* every column the caller may read: "*" unless some are hidden from its role (tableMeta) */
const selectList = (meta) => (meta.hidden?.length ? meta.columns.map((c) => qi(c.name)).join(", ") || "null as hidden" : "*");
async function tableMeta(schema, name) {
  if (typeof schema !== "string" || typeof name !== "string") throw bad("schema and name are required");
  const t = await pool.query(
    `select c.oid, c.relkind as kind, pg_size_pretty(pg_total_relation_size(c.oid)) as size, case when c.reltuples < 0 then null else c.reltuples::bigint::text end as est,
            obj_description(c.oid, 'pg_class') as comment, c.relispartition as "isPart"
     from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','p','v','m','f')`,
    [schema, name],
  );
  if (!t.rows.length) throw bad("Table not found", 404);
  const { oid, kind, size, est, comment, isPart } = t.rows[0];
  const [cols, pk, idx, cons, fks, parts] = await Promise.all([
    pool.query(
      `select a.attname as name, format_type(a.atttypid, a.atttypmod) as type, not a.attnotnull as nullable,
              case when a.attgenerated = '' then pg_get_expr(d.adbin, d.adrelid) end as "default", a.attidentity <> '' as identity, a.attgenerated <> '' as generated,
              col_description(a.attrelid, a.attnum) as comment,
              case a.attidentity when 'a' then 'always' when 'd' then 'by default' end as "identityKind",
              case when a.attgenerated = 's' then pg_get_expr(d.adbin, d.adrelid) end as "generatedExpr",
              has_column_privilege(a.attrelid, a.attnum, 'SELECT') as readable
       from pg_attribute a left join pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
       where a.attrelid = $1 and a.attnum > 0 and not a.attisdropped order by a.attnum`,
      [oid],
    ),
    pool.query(
      `select a.attname as name from pg_index i join pg_attribute a on a.attrelid = i.indrelid and a.attnum = any(i.indkey)
       where i.indrelid = $1 and i.indisprimary order by array_position(i.indkey::int2[], a.attnum)`,
      [oid],
    ),
    pool.query(
      `select c.relname as name, pg_get_indexdef(i.indexrelid) as def, i.indisunique as unique, i.indisprimary as primary
       from pg_index i join pg_class c on c.oid = i.indexrelid where i.indrelid = $1 order by i.indisprimary desc, c.relname`,
      [oid],
    ),
    pool.query(`select conname as name, contype as type, pg_get_constraintdef(oid) as def from pg_constraint where conrelid = $1 order by contype, conname`, [oid]),
    pool.query(
      `select c.conname as name, rn.nspname as "refSchema", rc.relname as "refTable",
              array(select a.attname::text from unnest(c.conkey) with ordinality k(n, i) join pg_attribute a on a.attrelid = c.conrelid and a.attnum = k.n order by k.i) as columns,
              array(select a.attname::text from unnest(c.confkey) with ordinality k(n, i) join pg_attribute a on a.attrelid = c.confrelid and a.attnum = k.n order by k.i) as "refColumns"
       from pg_constraint c join pg_class rc on rc.oid = c.confrelid join pg_namespace rn on rn.oid = rc.relnamespace
       where c.conrelid = $1 and c.contype = 'f' order by c.conname`,
      [oid],
    ),
    /* partitions of this table (when partitioned) and its parent (when it is one); bound without "FOR VALUES " */
    pool.query(
      `select 'child' as rel, n.nspname as schema, c.relname as name, regexp_replace(pg_get_expr(c.relpartbound, c.oid), '^FOR VALUES ', '') as bound
       from pg_inherits i join pg_class c on c.oid = i.inhrelid join pg_namespace n on n.oid = c.relnamespace where i.inhparent = $1 and c.relispartition
       union all
       select 'parent', n.nspname, p.relname, regexp_replace(pg_get_expr(c.relpartbound, c.oid), '^FOR VALUES ', '')
       from pg_inherits i join pg_class p on p.oid = i.inhparent join pg_namespace n on n.oid = p.relnamespace join pg_class c on c.oid = i.inhrelid where i.inhrelid = $1 and c.relispartition
       order by 1, 2, 3`,
      [oid],
    ),
  ]);
  /* DB4: columns the caller's database role can't read (secrets, for viewers and editors) are left out and named in
     `hidden`; a key with a hidden column is no key for them (the grid is read-only there anyway) */
  const hidden = cols.rows.filter((c) => !c.readable).map((c) => c.name);
  cols.rows = cols.rows.filter((c) => c.readable).map(({ readable, ...c }) => c);
  const primaryKey = pk.rows.map((r) => r.name).some((k) => hidden.includes(k)) ? [] : pk.rows.map((r) => r.name);
  let partitioning = null;
  if (kind === "p") {
    const def = (await pool.query("select pg_get_partkeydef($1) as d", [oid])).rows[0].d || ""; // "RANGE (created)"
    const m = /^(\w+)\s*\((.*)\)$/s.exec(def);
    partitioning = { strategy: (m ? m[1] : def).toLowerCase(), key: m ? m[2] : "", partitions: parts.rows.filter((r) => r.rel === "child").map(({ schema, name, bound }) => ({ schema, name, bound })) };
  }
  const parent = isPart && parts.rows.find((r) => r.rel === "parent");
  return {
    schema, name, kind, size, est,
    columns: cols.rows.map((c) => ({ ...c, pk: primaryKey.includes(c.name) })),
    hidden,
    primaryKey,
    indexes: idx.rows,
    constraints: cons.rows,
    foreignKeys: fks.rows,
    editable: !ro() && (kind === "r" || kind === "p") && primaryKey.length > 0,
    comment,
    partitioning,
    partitionOf: parent ? { schema: parent.schema, name: parent.name, bound: parent.bound } : null,
  };
}

const OPS = {
  "=": "=", "!=": "<>", ">": ">", ">=": ">=", "<": "<", "<=": "<=", like: "like", ilike: "ilike", "not like": "not like", "not ilike": "not ilike",
  in: "in", "not in": "not in", between: "between", "is null": "is null", "is not null": "is not null", "is empty": "is empty", "is not empty": "is not empty",
  "json path": "json path", sql: "sql",
};
const MAX_IN = 1000;
/* "in" values: a JSON array string, else comma-separated */
function inList(v) {
  const s = v == null ? "" : String(v).trim();
  let list = null;
  if (s.startsWith("[")) {
    try {
      const a = JSON.parse(s);
      if (Array.isArray(a)) list = a.map((x) => (x == null ? "" : typeof x === "object" ? JSON.stringify(x) : String(x)));
    } catch {}
  }
  list ??= s.split(",").map((x) => x.trim());
  list = list.filter((x) => x !== "");
  if (!list.length) throw bad("“in” needs at least one value");
  if (list.length > MAX_IN) throw bad(`“in” takes at most ${MAX_IN} values`);
  return list;
}
/* one condition. Every column is checked against meta, every value is a parameter; `refMetas` holds the referenced
   tables of foreign-key filters (resolved beforehand by refsFor) */
function cond(meta, f, params, refMetas) {
  if (!f || typeof f !== "object") throw bad("Bad filter");
  const op = OPS[f.op];
  if (!op) throw bad("Unknown operator: " + f.op);
  if (op === "sql") {
    if (f.ref) throw bad("An SQL condition can't go through a foreign key");
    const text = typeof f.value === "string" ? f.value.trim() : "";
    if (!text) throw bad("Write an SQL condition");
    return `(${text}\n)`; // raw on purpose: rows() runs it read-only, one statement (see sqlMode)
  }
  const col = meta.columns.find((c) => c.name === f.col);
  if (!col) throw bad("Unknown column in filter: " + f.col);
  if (f.ref) {
    const fk = meta.foreignKeys.find((k) => k.columns.length === 1 && k.columns[0] === f.col && k.refSchema + "." + k.refTable === f.ref.table);
    if (!fk) throw bad(`${f.col} is not a single-column foreign key to ${f.ref.table}`);
    const rm = refMetas.get(f.ref.table);
    if (!rm.columns.some((c) => c.name === f.ref.col)) throw bad(`Unknown column in ${f.ref.table}: ${f.ref.col}`);
    const inner = cond(rm, { col: f.ref.col, op: f.op, value: f.value, value2: f.value2 }, params, refMetas);
    return `${qi(f.col)} in (select ${qi(fk.refColumns[0])} from ${qi(rm.schema)}.${qi(rm.name)} where ${inner})`;
  }
  const c = qi(f.col);
  const p = (v) => (params.push(v == null ? "" : String(v)), "$" + params.length);
  const json = /^jsonb?$/.test(col.type);
  const empty = json ? `${c}::jsonb in ('{}'::jsonb, '[]'::jsonb)` : `${c}::text = ''`;
  switch (op) {
    case "is null":
    case "is not null":
      return `${c} ${op}`;
    case "is empty":
      return `(${empty})`;
    case "is not empty":
      return `(${c} is not null and not (${empty}))`;
    /* like/ilike work on any type through its text form; the rest compare in the column's own type */
    case "like":
    case "ilike":
    case "not like":
    case "not ilike":
      return `${c}::text ${op} ${p(f.value)}`;
    case "in":
    case "not in":
      return `${c} ${op} (${inList(f.value).map(p).join(", ")})`;
    case "between":
      return `${c} between ${p(f.value)} and ${p(f.value2)}`;
    case "json path":
      return `jsonb_path_exists(${c}::jsonb, ${p(f.value)}::jsonpath)`;
    default:
      return `${c} ${op} ${p(f.value)}`;
  }
}
/* the filter expression: `groups` (OR of AND-groups) wins over `filters` (one AND group) */
const groupsOf = (body) => {
  const g = Array.isArray(body.groups) ? body.groups.filter((x) => Array.isArray(x) && x.length) : [];
  if (g.length) return g;
  return Array.isArray(body.filters) && body.filters.length ? [body.filters] : [];
};
/* tableMeta of every table a foreign-key filter goes through */
async function refsFor(groups) {
  const refMetas = new Map();
  for (const f of groups.flat())
    if (f && f.ref && !refMetas.has(f.ref.table)) {
      if (typeof f.ref.table !== "string" || typeof f.ref.col !== "string") throw bad("Foreign-key filter: ref needs table and col");
      refMetas.set(f.ref.table, null);
    }
  for (const t of refMetas.keys()) {
    const i = t.indexOf(".");
    refMetas.set(t, await tableMeta(t.slice(0, i), t.slice(i + 1)).catch(() => { throw bad("Unknown table in foreign-key filter: " + t); }));
  }
  return refMetas;
}
export function buildWhere(meta, groups, params, refMetas = new Map()) {
  if (!Array.isArray(groups) || !groups.length) return "";
  if (!Array.isArray(groups[0])) groups = [groups]; // a plain filter list is one AND group
  const ors = groups.map((g) => g.map((f) => cond(meta, f, params, refMetas)).join(" and "));
  return " where " + (ors.length === 1 ? ors[0] : "(" + ors.map((x) => "(" + x + ")").join(" or ") + ")"); // outer parens: the search is ANDed after it
}

/* search box: case-insensitive substring over every column's text form (first 50 columns) */
export function searchClause(meta, q, params) {
  if (typeof q !== "string" || !q.trim()) return "";
  params.push("%" + q.trim().replace(/[\\%_]/g, "\\$&") + "%");
  return "(" + meta.columns.slice(0, 50).map((c) => `${qi(c.name)}::text ilike $${params.length}`).join(" or ") + ")";
}

const ESTIMATE_ABOVE = 200000;
async function rows(body) {
  const meta = await tableMeta(body.schema, body.name);
  const groups = groupsOf(body);
  const params = [];
  let where = buildWhere(meta, groups, params, await refsFor(groups));
  const search = searchClause(meta, body.q, params);
  if (search) where = where ? where + " and " + search : " where " + search;
  const names = new Set(meta.columns.map((c) => c.name));
  const sort = (Array.isArray(body.sort) ? body.sort : body.sort && body.sort.col ? [body.sort] : []).filter((s) => s && s.col);
  if (sort.length > 5) throw bad("Sort by at most 5 columns");
  for (const s of sort) if (!names.has(s.col)) throw bad("Unknown sort column: " + s.col);
  /* the primary key breaks ties, so paging stays stable */
  const keys = [...sort.map((s) => `${qi(s.col)} ${s.dir === "desc" ? "desc" : "asc"} nulls last`), ...meta.primaryKey.filter((k) => !sort.some((s) => s.col === k)).map(qi)];
  const order = keys.length ? " order by " + keys.join(", ") : "";
  const limit = Math.min(Math.max(1, Number(body.limit) || 50), MAX_ROWS);
  const offset = Math.max(0, Number(body.offset) || 0);
  const from = `${qi(meta.schema)}.${qi(meta.name)}`;
  const dataQ = { text: `select ${selectList(meta)} from ${from}${where}${order} limit ${limit} offset ${offset}`, values: params, types: RAW, queryMode: "extended" };
  const countQ = { text: `select count(*)::text as n from ${from}${where}`, values: params, queryMode: "extended" };
  const estimate = body.count !== "exact" && !where && meta.est != null && Number(meta.est) > ESTIMATE_ABOVE;
  const total = (count) => (estimate ? { total: Number(meta.est), estimated: true } : { total: Number(count.rows[0].n), estimated: false });
  if (!groups.flat().some((f) => f && f.op === "sql")) {
    const [data, count] = await Promise.all([pool.query(dataQ), estimate ? null : pool.query(countQ)]);
    return { rows: data.rows, ...total(count), limit, offset };
  }
  /* raw SQL conditions: read-only transaction, one statement per query (extended protocol), 10 s, rolled back */
  for (const f of groups.flat()) if (f && f.op === "sql") viewerGuard(f.value);
  const client = await pool.connect();
  try {
    await client.query("begin read only");
    await client.query("set local statement_timeout = '10s'");
    const data = await client.query(dataQ);
    const count = estimate ? null : await client.query(countQ);
    return { rows: data.rows, ...total(count), limit, offset };
  } catch (e) {
    const err = oneStatement(e, "An SQL condition");
    err.extra = { code: e.code, detail: e.detail, hint: e.hint };
    throw err;
  } finally {
    await client.query("rollback").catch(() => {});
    client.release();
  }
}

function assignments(meta, values, params) {
  const byName = new Map(meta.columns.map((c) => [c.name, c]));
  const keys = Object.keys(values || {});
  for (const k of keys) {
    const c = byName.get(k);
    if (!c) throw bad("Unknown column: " + k);
    if (c.generated) throw bad("Column is generated: " + k);
  }
  return keys.map((k) => {
    const v = values[k];
    params.push(v == null ? null : typeof v === "object" ? JSON.stringify(v) : String(v));
    return { col: qi(k), ref: "$" + params.length };
  });
}
function pkWhere(meta, pk, params) {
  if (!pk || typeof pk !== "object") throw bad("Missing primary key");
  return meta.primaryKey
    .map((k) => {
      if (!(k in pk)) throw bad("Missing primary key column: " + k);
      params.push(pk[k] == null ? null : String(pk[k]));
      return `${qi(k)} = $${params.length}`;
    })
    .join(" and ");
}
/* viewers (and read-only mode): refuse SQL with side effects a read-only transaction still allows (sqlguard) */
function viewerGuard(sql) {
  if (!ro()) return;
  const name = sideEffectCall(String(sql ?? ""));
  if (name) throw bad(/^[A-Z]/.test(name) ? `Viewers can't run ${name}` : `Viewers can't call ${name}`, 403);
}
const roWhy = (what) => (READ_ONLY ? "Read-only mode: " : "Your account is a viewer: ") + what;
async function writable(body) {
  if (ro()) throw bad(roWhy("writes are disabled"), 403);
  const meta = await tableMeta(body.schema, body.name);
  if (!meta.editable) throw bad(meta.primaryKey.length ? "This relation can't be edited" : "Table has no primary key, so rows can't be edited safely", 409);
  return meta;
}
/* DB2 (still open after it): a row change runs the table's defaults, CHECKs, rules and trigger code with the rights
   of whoever makes it, so an admin (the DATABASE_URL superuser) editing a table an editor made could run what the
   editor put there (lo_export into a default) as superuser. A change to a table a non-superuser owns runs as that
   owner instead, for the rest of the transaction: its code can do no more than its owner could. Call after BEGIN. */
async function asTableOwner(client, schema, name) {
  const r = await client.query(
    `select r.rolname::text as owner, r.rolsuper, current_setting('is_superuser') = 'on' as su
     from pg_class c join pg_roles r on r.oid = c.relowner where c.oid = (quote_ident($1) || '.' || quote_ident($2))::regclass`,
    [schema, name],
  );
  const x = r.rows[0];
  if (x && x.su && !x.rolsuper) await client.query("set local role " + qi(x.owner));
  return x ? x.owner : null;
}
/* Row changes, one transaction: [{kind: "insert", values} | {kind: "update", pk, values} | {kind: "delete", pk}].
   Returns the new rows, the SQL (with values inlined, for review) and `undo`: the inverse operations, newest first.
   dryRun runs everything and rolls back, so the review shows exactly what Commit will do. */
const pkOf = (meta, row) => Object.fromEntries(meta.primaryKey.map((k) => [k, row[k]]));
async function batch(body) {
  const meta = await writable(body);
  const ops = body.ops;
  if (!Array.isArray(ops) || !ops.length) throw bad("No changes to apply");
  if (ops.length > 1000) throw bad("Apply at most 1000 changes at a time");
  const from = `${qi(meta.schema)}.${qi(meta.name)}`;
  const identityAlways = meta.columns.some((c) => c.identity);
  const client = await pool.connect();
  const sql = [], rows = [], undo = [];
  const show = (text, params) => text.replace(/\$(\d+)/g, (_, i) => (params[i - 1] == null ? "null" : client.escapeLiteral(String(params[i - 1]))));
  try {
    await client.query("begin");
    await asTableOwner(client, meta.schema, meta.name);
    for (const [i, op] of ops.entries()) {
      const params = [];
      try {
        if (op.kind === "insert") {
          const set = assignments(meta, op.values, params);
          const over = identityAlways && set.length ? " overriding system value" : ""; // undo of a delete puts identity values back
          const text = set.length
            ? `insert into ${from} (${set.map((x) => x.col).join(", ")})${over} values (${set.map((x) => x.ref).join(", ")}) returning *`
            : `insert into ${from} default values returning *`;
          const r = await client.query({ text, values: params, types: RAW });
          sql.push(show(text.replace(/ returning \*$/, ""), params));
          rows.push(r.rows[0]);
          undo.unshift({ kind: "delete", pk: pkOf(meta, r.rows[0]) });
        } else if (op.kind === "update") {
          const set = assignments(meta, op.values, params);
          if (!set.length) throw bad("Nothing to update");
          const where = pkWhere(meta, op.pk, params);
          const wp = [];
          const old = await client.query({ text: `select * from ${from} where ${pkWhere(meta, op.pk, wp)} for update`, values: wp, types: RAW });
          if (old.rowCount !== 1) throw bad("Row not found (changed or deleted elsewhere?)", 409);
          const text = `update ${from} set ${set.map((x) => `${x.col} = ${x.ref}`).join(", ")} where ${where} returning *`;
          const r = await client.query({ text, values: params, types: RAW });
          sql.push(show(text.replace(/ returning \*$/, ""), params));
          rows.push(r.rows[0]);
          const before = Object.fromEntries(Object.keys(op.values).map((k) => [k, old.rows[0][k]]));
          undo.unshift({ kind: "update", pk: pkOf(meta, r.rows[0]), values: before });
        } else if (op.kind === "delete") {
          const text = `delete from ${from} where ${pkWhere(meta, op.pk, params)} returning *`;
          const r = await client.query({ text, values: params, types: RAW });
          if (r.rowCount !== 1) throw bad("Row not found (changed or deleted elsewhere?)", 409);
          sql.push(show(text.replace(/ returning \*$/, ""), params));
          const values = Object.fromEntries(meta.columns.filter((c) => !c.generated).map((c) => [c.name, r.rows[0][c.name]]));
          undo.unshift({ kind: "insert", values });
        } else throw bad("Unknown change: " + op.kind);
      } catch (e) {
        if (ops.length > 1) e.message = `Change ${i + 1} of ${ops.length}: ${e.message}`;
        throw e;
      }
    }
    await client.query(body.dryRun ? "rollback" : "commit");
    return { sql, rows, undo, applied: !body.dryRun };
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}
/* the single-row routes stay for API clients; the page uses batch */
const insertRow = async (body) => {
  const r = await batch({ ...body, ops: [{ kind: "insert", values: body.values }] });
  return { row: r.rows[0], undo: r.undo };
};
const updateRow = async (body) => {
  const r = await batch({ ...body, ops: [{ kind: "update", pk: body.pk, values: body.values }] });
  return { row: r.rows[0], undo: r.undo };
};
async function deleteRows(body) {
  if (!Array.isArray(body.pks) || !body.pks.length) throw bad("No rows selected");
  const r = await batch({ ...body, ops: body.pks.map((pk) => ({ kind: "delete", pk })) });
  return { deleted: r.sql.length, undo: r.undo };
}

/* server-side clean-up of imported text before it is bound (Phase 8): coerce {trim, emptyAsNull, booleans, numbers, decimalComma, dates} */
const BOOL_WORDS = { true: "true", t: "true", yes: "true", y: "true", on: "true", 1: "true", false: "false", f: "false", no: "false", n: "false", off: "false", 0: "false" };
const DATE_ORDERS = ["auto", "dmy", "mdy", "ymd"];
const year4 = (y) => (y.length === 4 ? y : y.length <= 2 ? String(Number(y) < 70 ? 2000 + Number(y) : 1900 + Number(y)) : null);
/* "31/12/2024 10:00" → "2024-12-31 10:00" in the order given; "auto" only rewrites when the order is unambiguous */
function coerceDate(v, order) {
  const m = /^(\d{1,4})[./-](\d{1,2})[./-](\d{1,4})(.*)$/.exec(v);
  if (!m) return v;
  let [, a, b, c, rest] = m;
  let o = order;
  if (o === "auto") {
    if (a.length === 4) o = "ymd";
    else if (Number(a) > 12 && Number(b) <= 12) o = "dmy";
    else if (Number(b) > 12 && Number(a) <= 12) o = "mdy";
    else return v; // 03/04/2024: Postgres reads it with its DateStyle
  }
  const [y, mo, d] = o === "ymd" ? [a, b, c] : o === "dmy" ? [c, b, a] : [c, a, b];
  const yy = year4(y);
  if (!yy || Number(mo) < 1 || Number(mo) > 12 || Number(d) < 1 || Number(d) > 31) return v;
  return `${yy}-${mo.padStart(2, "0")}-${d.padStart(2, "0")}${rest}`;
}
function coercer(coerce, types) {
  if (coerce == null) return null;
  if (typeof coerce !== "object") throw bad("coerce: an object of options");
  const c = coerce;
  if (c.dates != null && !DATE_ORDERS.includes(c.dates)) throw bad("coerce.dates: auto, dmy, mdy or ymd");
  const kind = types.map((t) => {
    const base = String(t).replace(/\(.*$/, "").trim();
    if (base.endsWith("[]")) return "";
    if (base === "boolean") return "bool";
    if (/^(smallint|integer|bigint|numeric|real|double precision|money)$/.test(base)) return "num";
    if (base === "date" || base.startsWith("timestamp")) return "date";
    return "";
  });
  return (v, j) => {
    if (v == null) return null;
    v = String(v);
    if (c.trim) v = v.trim();
    if (c.emptyAsNull && v.trim() === "") return null;
    const k = kind[j];
    if (k === "bool" && c.booleans) return BOOL_WORDS[v.trim().toLowerCase()] ?? v;
    /* decimalComma: European numbers, "1,5" → 1.5 and "1.234,5" → 1234.5 (dots are thousands separators) */
    if (k === "num" && c.decimalComma && /^\s*[+-]?(\d{1,3}(\.\d{3})+|\d+)(,\d+)?\s*$/.test(v)) return v.trim().replace(/\./g, "").replace(",", ".");
    if (k === "num" && c.numbers && /^\s*[+-]?\d{1,3}(,\d{3})+(\.\d+)?\s*$/.test(v)) return v.replace(/,/g, "").trim();
    if (k === "date" && c.dates) return coerceDate(v.trim(), c.dates);
    return v;
  };
}
/* the unique indexes (and primary key) of a table, as column lists: what ON CONFLICT may target */
async function uniqueKeys(schema, name, client = pool) {
  const r = await client.query(
    `select array(select a.attname::text from unnest(i.indkey) with ordinality k(n, o) join pg_attribute a on a.attrelid = i.indrelid and a.attnum = k.n order by k.o) as cols
     from pg_index i where i.indrelid = (quote_ident($1) || '.' || quote_ident($2))::regclass and i.indisunique and i.indpred is null and not (0 = any(i.indkey))`,
    [schema, name],
  );
  return r.rows.map((x) => x.cols);
}

/* CSV import (parsed in the browser): one transaction, all or nothing. A failing batch is retried row by row
   under a savepoint only to name the row that broke it; then everything rolls back.
   Phase 8: onConflict {target, action: nothing|update, update?} upserts; coerce cleans values first. */
async function importRows(body) {
  const t0 = Date.now();
  const meta = await writable(body);
  const cols = body.columns;
  if (!Array.isArray(cols) || !cols.length) throw bad("Choose at least one column");
  const byName = new Map(meta.columns.map((c) => [c.name, c]));
  for (const c of cols) {
    if (!byName.has(c)) throw bad("Unknown column: " + c);
    if (byName.get(c).generated) throw bad("Column is generated: " + c);
  }
  if (new Set(cols).size !== cols.length) throw bad("A column is mapped twice");
  const data = body.rows;
  if (!Array.isArray(data) || !data.length) throw bad("No rows to import");
  if (data.length > MAX_ROWS) throw bad(`Import at most ${MAX_ROWS} rows at a time`);
  for (const r of data) if (!Array.isArray(r) || r.length !== cols.length) throw bad("Every row needs one value per column");
  const fix = coercer(body.coerce, cols.map((c) => byName.get(c).type));

  let conflict = "";
  const oc = body.onConflict;
  if (oc != null) {
    if (typeof oc !== "object" || !Array.isArray(oc.target) || !oc.target.length) throw bad("onConflict.target: the key columns");
    if (oc.action !== "nothing" && oc.action !== "update") throw bad("onConflict.action: nothing or update");
    const target = oc.target.map(String);
    for (const c of target) if (!cols.includes(c)) throw bad(`onConflict.target: ${c} is not an imported column`);
    const keys = await uniqueKeys(meta.schema, meta.name);
    if (!keys.some((k) => k.length === target.length && k.every((c) => target.includes(c)))) throw bad("onConflict.target must be the primary key or a unique index: " + target.join(", "));
    let upd = oc.update == null ? cols.filter((c) => !target.includes(c)) : oc.update;
    if (!Array.isArray(upd) || !upd.every((c) => cols.includes(c) && !target.includes(c))) throw bad("onConflict.update: imported columns that aren't part of the target");
    conflict = ` on conflict (${target.map(qi).join(", ")}) ` + (oc.action === "update" && upd.length ? "do update set " + upd.map((c) => `${qi(c)} = excluded.${qi(c)}`).join(", ") : "do nothing");
  }
  const into = `insert into ${qi(meta.schema)}.${qi(meta.name)} (${cols.map(qi).join(", ")}) values `;
  const tail = conflict + " returning (xmax = 0) as ins"; // xmax 0: a new row; else updated in place
  const per = Math.max(1, Math.min(500, Math.floor(60000 / cols.length))); // stays under Postgres's 65,535 parameters
  const val = fix || ((v) => (v == null ? null : String(v)));
  let inserted = 0, updated = 0;
  const count = (r) => r.rows.forEach((x) => (x.ins ? inserted++ : updated++));
  const client = await pool.connect();
  try {
    await client.query("begin");
    await asTableOwner(client, meta.schema, meta.name);
    for (let start = 0; start < data.length; start += per) {
      const batch = data.slice(start, start + per);
      const params = [];
      const tuples = batch.map((r) => "(" + r.map((v, j) => (params.push(val(v, j)), "$" + params.length)).join(", ") + ")");
      await client.query("savepoint batch");
      try {
        count(await client.query(into + tuples.join(", ") + tail, params));
      } catch (e) {
        await client.query("rollback to savepoint batch");
        for (let i = 0; i < batch.length; i++) {
          try {
            await client.query("savepoint one");
            await client.query(into + "(" + batch[i].map((_, j) => "$" + (j + 1)).join(", ") + ")" + tail, batch[i].map((v, j) => val(v, j)));
            await client.query("release savepoint one");
          } catch (rowErr) {
            const err = bad(`Row ${start + i + 1}: ${rowErr.message}`);
            err.extra = { row: start + i + 1, detail: rowErr.detail };
            throw err;
          }
        }
        throw e; // the batch failed but no single row did: report the batch error
      }
    }
    await client.query("commit");
    const out = { inserted, imported: inserted, ms: Date.now() - t0 }; // imported: the old name, for older pages
    if (oc) Object.assign(out, oc.action === "update" ? { updated } : {}, { skipped: data.length - inserted - updated });
    return out;
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

/* protected tables: names in DBCONSOLE_PROTECTED, bare (any schema) or schema-qualified */
const isProtected = (schema, name) => PROTECTED.find((p) => p === name || p === schema + "." + name);
const PROT_MSG = (hit) => `${hit} is protected: DB Studio won’t drop, rename, move or empty it (DBCONSOLE_PROTECTED)`;
/* the columns of the protected tables that exist: checked before and after a DDL transaction, so a cascade
   (drop type/function/view/sequence … cascade) can't quietly take a protected table or one of its columns */
const protSnapshot = async (client) =>
  (await client.query(
    `select n.nspname || '.' || c.relname || '.' || a.attname as c
     from pg_class c join pg_namespace n on n.oid = c.relnamespace join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
     where c.relkind in ('r','p') and (c.relname = any($1) or n.nspname || '.' || c.relname = any($1))`,
    [PROTECTED],
  )).rows.map((r) => r.c);
/* which named object each op removes, renames or moves (comments and creates are allowed) */
async function ddlProtected(op) {
  const s = op.schema;
  let hit = "";
  if (/^(drop_table|rename_table|drop_column|rename_column|drop_view|drop_type)$/.test(op.op)) hit = isProtected(s, op.name);
  else if (op.op === "drop_sequence") hit = isProtected(s, op.sequence ?? op.name);
  else if (op.op === "drop_function") hit = isProtected(s, op.function);
  else if (op.op === "detach_partition") hit = isProtected(s, op.name) || isProtected(s, op.partition);
  else if (op.op === "duplicate_table") hit = isProtected(s, op.to);
  else if (op.op === "drop_schema" || op.op === "rename_schema") {
    hit = PROTECTED.find((p) => p.startsWith(s + "."));
    if (!hit) {
      const r = await pool.query(`select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relkind in ('r','p') and c.relname = any($2) limit 1`, [s, PROTECTED]);
      if (r.rows.length) hit = isProtected(s, r.rows[0].relname);
    }
  }
  if (hit) throw bad(PROT_MSG(hit), 403);
}

/* schema editing: statements from ddl.mjs, in one transaction; a preview (dryRun) runs them too and rolls back,
   so Postgres checks types, defaults and dependencies before anything is applied. CREATE INDEX CONCURRENTLY can't
   run in a transaction: it goes alone, untried in a preview, outside a transaction when applied. */
async function ddl(body) {
  if (ro()) throw bad(roWhy("schema changes are disabled"), 403);
  const ops = Array.isArray(body.ops) ? body.ops : [body]; // several ops (an edited column) apply together or not at all
  if (!ops.length || ops.length > 20) throw bad("Send 1 to 20 operations");
  for (const op of ops) {
    await ddlProtected(op || {});
    /* copying rows into a duplicate: generated columns can't be inserted into, so name the others */
    if (op.op === "duplicate_table" && op.withData && !(Array.isArray(op.columns) && op.columns.length)) {
      const meta = await tableMeta(op.schema, op.name);
      if (meta.columns.some((c) => c.generated)) op.columns = meta.columns.filter((c) => !c.generated).map((c) => c.name);
    }
  }
  const concurrent = ops.some((op) => op.op === "create_index" && op.concurrently);
  if (concurrent && ops.length > 1) throw bad("Building an index concurrently runs outside a transaction: send it on its own");
  let stmts;
  try {
    stmts = ops.flatMap((op) => [].concat(buildDdl(op)));
  } catch (e) {
    if (e instanceof DdlError) throw bad(e.message);
    throw e;
  }
  const sql = redactSql(stmts.join(";\n")); // what is shown, logged and recorded; stmts run as built
  if (concurrent && body.dryRun) return { sql, applied: false, untested: true };
  const client = await pool.connect();
  if (concurrent) {
    try {
      await client.query("set lock_timeout = '5s'");
      await client.query("set statement_timeout = '30min'");
      await client.query({ text: stmts[0], queryMode: "extended" });
      return { sql, applied: true };
    } catch (e) {
      const err = bad(e.message);
      err.extra = { detail: e.detail, hint: "A failed concurrent build can leave an INVALID index behind: drop it and try again.", sql };
      throw err;
    } finally {
      await client.query("reset lock_timeout; reset statement_timeout").catch(() => {});
      client.release();
    }
  }
  try {
    await client.query("begin");
    await client.query("set local lock_timeout = '5s'");
    const before = await protSnapshot(client);
    try {
      for (const text of stmts) await client.query({ text, queryMode: "extended" }); // extended protocol: one statement, nothing stacked
    } catch (e) {
      const err = bad(e.message);
      err.extra = { detail: e.detail, hint: e.hint, sql };
      throw err;
    }
    const after = new Set(await protSnapshot(client));
    if (!before.every((c) => after.has(c))) throw bad("This change would drop or alter a protected table (DBCONSOLE_PROTECTED), for example through cascade: nothing was changed", 403);
    await client.query(body.dryRun ? "rollback" : "commit");
    return { sql, applied: !body.dryRun };
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

/* EXPLAIN one statement. Always inside a transaction that is rolled back, so ANALYZE of an
   insert/update/delete runs it for timing but keeps nothing. */
/* Postgres' wording for a second statement on the one-statement (extended) protocol */
const oneStatement = (e, what) =>
  bad(/multiple commands into a prepared statement/.test(e.message) ? `${what} takes one statement at a time. Select the statement you want (or remove the others) and try again.` : e.message);

async function explain(body) {
  const sql = typeof body.sql === "string" ? body.sql.trim().replace(/;\s*$/, "") : "";
  if (!sql) throw bad("Write a query first");
  if (/^explain\b/i.test(sql)) throw bad("Leave out EXPLAIN: the button adds it");
  viewerGuard(sql);
  const client = await pool.connect();
  try {
    await client.query(ro() ? "begin read only" : "begin");
    await client.query("set local statement_timeout = '60s'");
    const opts = body.analyze ? "format json, analyze, buffers" : "format json";
    try {
      const r = await client.query({ text: `explain (${opts}) ${sql}`, queryMode: "extended" }); // one statement only
      const plan = r.rows[0]["QUERY PLAN"];
      return { plan: typeof plan === "string" ? JSON.parse(plan)[0] : plan[0], analyze: !!body.analyze };
    } catch (e) {
      const err = oneStatement(e, "Explain");
      err.extra = { position: e.position ? Number(e.position) - `explain (${opts}) `.length : undefined, detail: e.detail, hint: e.hint };
      throw err;
    }
  } finally {
    await client.query("rollback").catch(() => {});
    client.release();
  }
}

/* every table with its columns and foreign keys: diagram + SQL autocomplete */
async function schema() {
  const [cols, fks] = await Promise.all([
    pool.query(
      `select n.nspname as schema, c.relname as name, c.relkind as kind, a.attname as col, format_type(a.atttypid, a.atttypmod) as type,
              coalesce(a.attnum = any(i.indkey), false) as pk
       from pg_class c join pg_namespace n on n.oid = c.relnamespace
       join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
       left join pg_index i on i.indrelid = c.oid and i.indisprimary
       where c.relkind in ('r', 'p', 'v', 'm', 'f') and ${userSchema("n.nspname")}
       order by n.nspname, c.relname, a.attnum`,
    ),
    pool.query(
      `select n.nspname as schema, c.relname as name, rn.nspname as "refSchema", rc.relname as "refTable",
              array(select a.attname::text from unnest(k.conkey) with ordinality x(n, i) join pg_attribute a on a.attrelid = k.conrelid and a.attnum = x.n order by x.i) as columns,
              array(select a.attname::text from unnest(k.confkey) with ordinality x(n, i) join pg_attribute a on a.attrelid = k.confrelid and a.attnum = x.n order by x.i) as "refColumns"
       from pg_constraint k join pg_class c on c.oid = k.conrelid join pg_namespace n on n.oid = c.relnamespace
       join pg_class rc on rc.oid = k.confrelid join pg_namespace rn on rn.oid = rc.relnamespace
       where k.contype = 'f' and ${userSchema("n.nspname")}`,
    ),
  ]);
  const tables = new Map();
  for (const r of cols.rows) {
    const key = r.schema + "." + r.name;
    if (!tables.has(key)) tables.set(key, { schema: r.schema, name: r.name, kind: r.kind, columns: [] });
    tables.get(key).columns.push({ name: r.col, type: r.type, pk: r.pk });
  }
  return { tables: [...tables.values()], foreignKeys: fks.rows };
}

/* SQL runner. Writable mode: simple protocol (several statements, last result shown). Autocommit by default; with a
   transaction open (POST /api/tx begin) statements run on the session's own connection until commit/rollback.
   Read-only mode: one statement only (extended protocol), inside BEGIN READ ONLY.
   ponytail: read-only mode is a transaction guard; for a hard guarantee point DATABASE_URL at a role with SELECT grants only */
const MAX_TX = 2; // pool has 5 connections: open transactions may hold at most 2
const TX_IDLE_MS = 10 * 60e3;
function txState(s) {
  return s?.tx ? { open: true, failed: !!s.tx.failed, since: s.tx.since } : { open: false };
}
async function closeTx(s, how) {
  const tx = s.tx;
  if (!tx) return;
  s.tx = null;
  clearTimeout(tx.timer);
  try {
    await tx.client.query(how === "commit" ? "commit" : "rollback");
  } finally {
    tx.client.release();
  }
}
function touchTx(s) {
  clearTimeout(s.tx.timer);
  s.tx.timer = setTimeout(() => closeTx(s, "rollback").catch(() => {}), TX_IDLE_MS); // an abandoned transaction must not hold locks
}
async function tx(body) {
  const s = me().session;
  if (body.action === "begin") {
    if (s.tx) throw bad("A transaction is already open");
    if ([...sessions.values()].filter((x) => x.tx).length >= MAX_TX) throw bad("Too many open transactions in DB Studio; commit or roll one back first", 409);
    const client = await pool.connect();
    await client.query(ro() ? "begin read only" : "begin");
    s.tx = { client, since: Date.now(), failed: false };
    touchTx(s);
  } else if (body.action === "commit" || body.action === "rollback") {
    if (!s.tx) throw bad("No transaction is open");
    const failed = s.tx.failed, ddlRun = s.tx.ddl;
    await closeTx(s, failed ? "rollback" : body.action);
    if (failed && body.action === "commit") throw bad("The transaction had an error, so Postgres rolled it back instead of committing", 409);
    if (body.action === "commit" && ddlRun?.length) await recordMigration("sql", "transaction: " + firstLine(redactSql(ddlRun[0])) + (ddlRun.length > 1 ? ` (+${ddlRun.length - 1} more)` : ""), redactSql(ddlRun.join(";\n") + ";"));
  } else throw bad("action must be begin, commit or rollback");
  return { tx: txState(s) };
}
const RUN_ID = /^[A-Za-z0-9_-]{1,40}$/;
/* params for a one-statement run: at most 100, each a string or null */
function sqlParams(body, sql) {
  if (body.params == null) return null;
  const p = body.params;
  if (!Array.isArray(p) || p.length > 100 || !p.every((v) => v === null || typeof v === "string")) throw bad("params: at most 100 values, each a string or null");
  if (statements(sql).length !== 1) throw bad("Parameters work with one statement at a time. Select the statement you want and try again.");
  return p;
}
async function runSql(body) {
  const sql = typeof body.sql === "string" ? body.sql.trim() : "";
  if (!sql) throw bad("Enter a query");
  viewerGuard(sql);
  const params = sqlParams(body, sql);
  const runId = body.runId == null ? null : String(body.runId);
  if (runId != null && !RUN_ID.test(runId)) throw bad("runId: 1–40 letters, digits, _ or -");
  const secs = Math.min(600, Math.max(1, Number(body.timeout) || 30));
  const s = me().session;
  const inTx = !!s?.tx;
  const runs = (s.runs ??= new Map()); // runId → { pid, cancelled }: what /api/sql/cancel may stop
  const run = runId && { pid: null, cancelled: false };
  if (run) runs.set(runId, run);
  let client = null;
  const t0 = process.hrtime.bigint();
  const elapsed = () => Math.round((Number(process.hrtime.bigint() - t0) / 1e6) * 10) / 10;
  try {
    client = inTx ? s.tx.client : await pool.connect();
    if (inTx) touchTx(s);
    if (run) {
      run.pid = client.processID; // the backend's pid, from the connection handshake
      if (run.cancelled) throw Object.assign(new Error("canceling statement due to user request"), { code: "57014" });
    }
    let r;
    await client.query(`select set_config('statement_timeout', '${secs}s', ${inTx})`); // local to the open transaction, else reset below
    const q = params ? { text: sql, values: params, types: RAW } : { text: sql, types: RAW };
    if (ro() && !inTx) {
      await client.query("begin read only");
      r = await client.query({ ...q, queryMode: "extended" }); // extended protocol refuses a second statement
    } else {
      r = await client.query(q);
    }
    const ms = elapsed();
    if (inTx) try { s.tx.ddl = (s.tx.ddl || []).concat(ddlOf(sql) || []); } catch {} // a migration once committed; never fails the statement
    const list = Array.isArray(r) ? r : [r];
    const texts = statements(sql).map((st) => sql.slice(st.from, st.to));
    let budget = MAX_ROWS; // across all results
    const results = list.map((x, i) => {
      const all = x.rows || [];
      const rows = all.slice(0, budget);
      budget -= rows.length;
      return { command: x.command, rowCount: x.rowCount, fields: (x.fields || []).map((f) => f.name), rows, capped: all.length > rows.length, sql: texts[i] ?? (list.length === 1 ? sql : "") };
    });
    const last = results[results.length - 1];
    recordHistory(sql, true, ms, last.rowCount ?? last.rows.length, null);
    return { ...last, sql: undefined, statements: list.length, ms, results, tx: txState(s) };
  } catch (e) {
    if (inTx) s.tx.failed = true; // Postgres ignores everything until ROLLBACK now
    const cancelled = e.code === "57014" && run?.cancelled;
    const err = cancelled ? bad("Cancelled") : ro() && !inTx ? oneStatement(e, "Read-only mode") : e.code === "57014" ? bad(`Stopped after ${secs} s (statement timeout). Raise the timeout to let it run longer.`) : bad(e.message);
    err.extra = { position: e.position ? Number(e.position) : undefined, code: e.code, detail: e.detail, hint: e.hint, tx: txState(s), ...(cancelled ? { cancelled: true } : {}) };
    recordHistory(sql, false, elapsed(), null, err.message);
    throw err;
  } finally {
    if (run) runs.delete(runId); // before the connection goes back to the pool: a late cancel must not hit someone else's query
    if (!inTx && client) {
      await client.query("rollback").catch(() => {});
      await client.query("reset statement_timeout").catch(() => {});
      client.release();
    }
  }
}
/* POST /api/sql/cancel {runId}: stops a run of the caller's own session (inside a transaction too) */
async function cancelRun(body) {
  const run = me().session.runs?.get(String(body.runId));
  if (!run) return { cancelled: false }; // already finished
  run.cancelled = true;
  if (run.pid) await main.query("select pg_cancel_backend($1)", [run.pid]);
  return { cancelled: true };
}

/* ---------- SQL history: every /api/sql run, in dbconsole.history (main) ----------
   Fire and forget: recording never fails or holds up the run. Each user keeps at most HIST_KEEP rows; the oldest
   are pruned every 100th insert. */
const HIST_KEEP = 5000;
let histInserts = 0;
function recordHistory(sql, ok, ms, rows, error) {
  const user = me().user || null, database = me().session?.db || MAIN_DB;
  const prune = ++histInserts % 100 === 0;
  (async () => {
    await ensureActivity();
    await main.query("insert into dbconsole.history (username, database, sql, ok, ms, rows, error) values ($1, $2, $3, $4, $5, $6, $7)", [
      user, database, redactSql(sql).slice(0, 20000), ok, ms, rows == null ? null : String(rows), error ? String(error).slice(0, 1000) : null,
    ]);
    if (prune)
      await main.query(`delete from dbconsole.history where username = $1 and id <= (select id from dbconsole.history where username = $1 order by id desc offset ${HIST_KEEP} limit 1)`, [user]);
  })().catch((e) => console.error(`dbconsole history (not stored: ${e.message})`));
}
async function history(_b, ctx) {
  const sp = ctx.url.searchParams;
  const where = [], params = [];
  const add = (cond, v) => (params.push(v), where.push(cond.replaceAll("?", "$" + params.length)));
  if (!(sp.get("all") === "1" && me().role === "admin")) add("username = ?", me().user);
  if (sp.get("q")) add("strpos(lower(sql), lower(?)) > 0", sp.get("q"));
  for (const [k, op] of [["from", ">="], ["to", "<="]]) {
    const v = sp.get(k);
    if (!v) continue;
    if (Number.isNaN(Date.parse(v))) throw bad(`${k}: an ISO date`);
    add(`at ${op} ?::timestamptz`, v);
  }
  if (sp.get("ok") === "1" || sp.get("ok") === "0") add("ok = ?", sp.get("ok") === "1");
  if (sp.get("minMs")) {
    if (!Number.isFinite(Number(sp.get("minMs")))) throw bad("minMs: a number");
    add("ms >= ?::numeric", sp.get("minMs"));
  }
  if (sp.get("before")) {
    if (!/^\d+$/.test(sp.get("before"))) throw bad("before: a history id");
    add("id < ?::bigint", sp.get("before"));
  }
  const limit = Math.min(Math.max(1, Number(sp.get("limit")) || 50), 200);
  await ensureActivity();
  const r = await main.query(
    `select id::text, at, username, database, sql, ok, ms::float8 as ms, rows::float8 as rows, error from dbconsole.history
     ${where.length ? "where " + where.join(" and ") : ""} order by id desc limit ${limit}`, params);
  return { rows: r.rows };
}
async function historyAction(body) {
  await ensureActivity();
  if (body.action === "clear") return { deleted: (await main.query("delete from dbconsole.history where username = $1", [me().user])).rowCount };
  if (body.action !== "delete") throw bad("action: delete or clear");
  const ids = body.ids;
  if (!Array.isArray(ids) || !ids.length || ids.length > 10000 || !ids.every((i) => /^\d+$/.test(String(i)))) throw bad("ids: the history ids to delete");
  return { deleted: (await main.query("delete from dbconsole.history where username = $1 and id = any($2::bigint[])", [me().user, ids.map(String)])).rowCount };
}

/* ---------- saved queries, in dbconsole.queries (main): own + shared ones ---------- */
const MAX_QUERIES = 2000;
function queryFields(b) {
  const str = (k, max, need) => {
    const v = b[k] == null ? "" : b[k];
    if (typeof v !== "string" || v.length > max || (need && !v.trim())) throw bad(`${k}: ${need ? "required, " : ""}text up to ${max} characters`);
    return k === "sql" ? v : v.trim();
  };
  return { name: str("name", 120, true), folder: str("folder", 120), description: str("description", 2000), sql: str("sql", 200000, true) };
}
const Q_COLS = "id::text, owner, name, folder, description, sql, shared, created_at, updated_at";
async function queries() {
  await ensureActivity();
  const r = await main.query(`select ${Q_COLS}, owner = $1 as mine from dbconsole.queries where owner = $1 or shared order by folder, name, id`, [me().user]);
  return { rows: r.rows };
}
async function queriesAction(body) {
  await ensureActivity();
  const user = me().user, admin = me().role === "admin";
  const count = async () => Number((await main.query("select count(*) n from dbconsole.queries where owner = $1", [user])).rows[0].n);
  if (body.action === "save") {
    const f = queryFields(body);
    const shared = body.shared === true;
    if (shared && me().role === "viewer") throw bad("Viewers can save private queries only", 403);
    if (body.id != null) {
      if (!/^\d+$/.test(String(body.id))) throw bad("id: a saved query id");
      const r = await main.query(
        `update dbconsole.queries set name = $3, folder = $4, description = $5, sql = $6, shared = $7, updated_at = now()
         where id = $1 and owner = $2 returning ${Q_COLS}, true as mine`, [String(body.id), user, f.name, f.folder, f.description, f.sql, shared]);
      if (!r.rowCount) throw bad("Saved query not found (you can edit your own only)", 404);
      return { row: r.rows[0] };
    }
    if ((await count()) >= MAX_QUERIES) throw bad(`At most ${MAX_QUERIES} saved queries per user`, 409);
    const r = await main.query(`insert into dbconsole.queries (owner, name, folder, description, sql, shared) values ($1, $2, $3, $4, $5, $6) returning ${Q_COLS}, true as mine`,
      [user, f.name, f.folder, f.description, f.sql, shared]);
    return { row: r.rows[0] };
  }
  if (body.action === "delete") {
    if (!/^\d+$/.test(String(body.id))) throw bad("id: a saved query id");
    const r = await main.query(`delete from dbconsole.queries where id = $1 and (owner = $2 or $3)`, [String(body.id), user, admin]);
    if (!r.rowCount) throw bad("Saved query not found (you can delete your own only)", 404);
    return { deleted: 1 };
  }
  if (body.action === "import") {
    const items = body.items;
    if (!Array.isArray(items) || !items.length || items.length > 500) throw bad("items: 1–500 saved queries");
    const rows = items.map((it) => queryFields(it || {}));
    if ((await count()) + rows.length > MAX_QUERIES) throw bad(`At most ${MAX_QUERIES} saved queries per user`, 409);
    const r = await main.query(
      `insert into dbconsole.queries (owner, name, folder, description, sql)
       select $1, name, folder, description, sql from jsonb_to_recordset($2::jsonb) as x(name text, folder text, description text, sql text)`, [user, JSON.stringify(rows)]);
    return { imported: r.rowCount };
  }
  throw bad("action: save, delete or import");
}

/* ---------- streamed export: POST /api/sql/export {sql, params?, format: csv|json}, every row (no MAX_ROWS) ----------
   One statement, always in a read-only transaction (refuses writes even for admins), through a cursor fetched 5000 rows
   at a time, written as they come. A closed connection stops the fetching and rolls back. */
/* same rule as csvCell in src/app/lib/save.ts: formula-looking cells get a leading ' (numbers stay numbers) */
function csvCell(v) {
  v = (v == null ? "" : String(v)).replace(/\0/g, "");
  const trimmed = v.trimStart();
  if (!/^[+\-]?\d+(\.\d+)?$/.test(trimmed) && (/^[=+\-@|%]/.test(trimmed) || /^[=+\-@\t\r\n|%]/.test(v))) v = "'" + trimmed;
  return /[",\r\n\t;]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
}
async function sqlExport(req, res, ip) {
  const body = await readJson(req);
  const sql = typeof body.sql === "string" ? body.sql.trim().replace(/;\s*$/, "") : "";
  if (!sql) throw bad("Enter a query");
  if (statements(sql).length !== 1) throw bad("Export takes one statement at a time");
  viewerGuard(sql);
  if (classify(sql).write) throw bad("Export is read-only: it runs queries that return rows (SELECT, VALUES, TABLE, WITH … SELECT)", 403);
  const format = body.format === "json" ? "json" : body.format === "csv" ? "csv" : null;
  if (!format) throw bad("format: csv or json");
  const params = body.params == null ? [] : sqlParams(body, sql);
  let gone = false;
  res.on("close", () => (gone = true));
  const client = await pool.connect();
  let n = 0;
  try {
    await client.query("begin read only");
    await client.query("set local statement_timeout = '600s'");
    const DECLARE = "declare c no scroll cursor for ";
    try {
      await client.query({ text: DECLARE + sql, values: params, types: RAW });
    } catch (e) {
      if (e.position) e.position = Math.max(1, Number(e.position) - DECLARE.length);
      throw e;
    }
    const fetch = () => client.query({ text: "fetch 5000 from c", rowMode: "array", types: RAW });
    let r = await fetch(); // errors before the first row still answer as JSON
    const fields = r.fields.map((f) => f.name);
    res.writeHead(200, { ...SEC, "content-type": format === "csv" ? "text/csv; charset=utf-8" : "application/json; charset=utf-8",
      "content-disposition": `attachment; filename="query-${stampNow()}.${format}"`, "cache-control": "no-store" });
    const write = (text) => res.write(text) || new Promise((ok) => {
      const go = () => (res.off("drain", go), res.off("close", go), ok());
      res.on("drain", go).on("close", go);
    });
    if (format === "csv") await write(fields.map(csvCell).join(",") + "\r\n");
    else await write("[");
    while (!gone && r.rows.length) {
      const chunk = format === "csv"
        ? r.rows.map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n"
        : r.rows.map((row, i) => (n + i ? "," : "") + JSON.stringify(Object.fromEntries(fields.map((f, j) => [f, row[j]])))).join("\n");
      n += r.rows.length;
      await write(chunk);
      if (r.rows.length < 5000 || gone) break;
      r = await fetch();
    }
    if (!gone) res.end(format === "json" ? "]\n" : "");
    logAct(ip, "export", "", `${format}, ${n} row(s)${gone ? ", stopped: client went away" : ""}: ${sql}`, !gone);
  } catch (e) {
    logAct(ip, "export", "", sql, false, e.message);
    if (res.headersSent) return res.destroy(); // mid-stream: cut the download so it can't pass for complete
    throw e.status ? e : Object.assign(bad(e.message), { extra: { code: e.code, position: e.position ? Number(e.position) : undefined } });
  } finally {
    await client.query("rollback").catch(() => {});
    client.release();
  }
}

/* ---------- safety gate: safe mode, destructive statements, protected tables ----------
   Runs before any write. Protected tables are refused outright (403). Otherwise, if safe mode is on or a statement
   is destructive, the call is answered 428 with what needs confirming; the page asks, then resends with
   confirmed: true (and reauth: password in "password" mode). For DML-only SQL it dry-runs the statements in a
   rolled-back transaction to say how many rows each would change. */
const WRITE_ROUTES = new Set(["/api/mock", "/api/copytable", "/api/batch", "/api/insert", "/api/update", "/api/delete", "/api/import", "/api/ddl", "/api/truncate", "/api/reorder", "/api/diff/apply", "/api/maintenance"]);
const SECURITY_MSG = "Only admins can change roles, privileges, row security and extensions";
async function gate(pathname, body) {
  /* security DDL (roles, grants, policies, extensions) is admin-only, previews too */
  if (pathname === "/api/ddl" && me().role !== "admin" && (Array.isArray(body.ops) ? body.ops : [body]).some((o) => ADMIN_OPS.has(o?.op))) throw bad(SECURITY_MSG, 403);
  const isTruncate = pathname === "/api/truncate";
  if (ro() || (body.dryRun && !isTruncate && pathname !== "/api/copytable")) return; // copytable has no dry run // read-only callers are refused by the route itself; dry runs change nothing
  let writes = WRITE_ROUTES.has(pathname) || (pathname === "/api/branches" && body.action === "drop");
  const destructive = [];
  let dml = [];
  let affected = null;
  const plan = isTruncate ? await truncatePlan(body) : null; // refuses protected tables (403) before anything is asked
  if (plan) destructive.push({ sql: plan.sql, why: "empties a table" });
  if (pathname === "/api/maintenance") {
    const m = maintPlan(body); // 400/403 before anything is asked
    if (m.lock) destructive.push({ sql: m.sql, why: m.lock });
  }
  if (pathname === "/api/copytable") {
    const cp = await copyPlan(body); // 400/403 (protected target) before anything is asked
    if (body.mode === "replace") destructive.push({ sql: `truncate ${cp.to.rel}` + (cp.to.database ? ` -- in ${cp.to.database}` : ""), why: "empties a table" });
  }
  if (pathname === "/api/mock") {
    const hit = isProtected(body.schema, body.name);
    if (hit) throw bad(`${hit} is protected: DB Studio won’t fill it with mock data (DBCONSOLE_PROTECTED)`, 403);
  }
  if (pathname === "/api/diff/apply") {
    const dp = await diffPlan(body); // 409 on a stale script, 403 on a protected table, before anything is asked
    plans.set(body, dp);
    for (const st of dp.picked) if (st.destructive) destructive.push({ sql: st.sql.slice(0, 400), why: st.note || "destructive" });
  }
  if (pathname === "/api/sql") {
    const sql = String(body.sql || "");
    for (const st of statements(sql)) {
      const text = sql.slice(st.from, st.to);
      const c = classify(text);
      const hit = protectedHit(text, PROTECTED);
      if (hit) throw bad(`${hit} is protected: DB Studio won’t drop, truncate, rename or empty it (DBCONSOLE_PROTECTED lists protected tables).`, 403);
      if (c.write) writes = true;
      if (c.destructive) destructive.push({ sql: text.slice(0, 400), why: c.destructive });
      dml.push(c.dml ? text : null);
    }
  }
  if (!writes) return;
  const mode = (await settings()).safeMode;
  const mustAsk = mode !== "off" || destructive.length > 0;
  if (!mustAsk) return;
  const needPw = mode === "password";
  if (body.confirmed) {
    if (!needPw) return;
    if (body.reauth != null) {
      const u = await getUser(me().user);
      if (u && (await checkPw(u.pw, body.reauth))) return;
      throw Object.assign(bad("Wrong password", 428), { extra: { confirm: { mode, password: true, destructive, wrongPassword: true } } });
    }
  }
  if (pathname === "/api/sql" && dml.length && dml.every(Boolean) && !me().session?.tx) affected = await dryRun(dml);
  if (plan) {
    affected = [];
    for (const t of plan.tables) {
      const n = (await pool.query(`select count(*)::text as n from ${qi(t.schema)}.${qi(t.name)}`)).rows[0].n;
      affected.push({ sql: t.name === plan.meta.name && t.schema === plan.meta.schema ? plan.sql : `cascade: ${qi(t.schema)}.${qi(t.name)}`, rows: Number(n) });
    }
  }
  throw Object.assign(bad("Confirm this change", 428), { extra: { confirm: { mode, password: needPw, destructive, affected } } });
}
async function dryRun(list) {
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("set local statement_timeout = '10s'");
    const out = [];
    for (const text of list) out.push({ sql: text.slice(0, 400), rows: (await client.query(text)).rowCount });
    return out;
  } catch {
    return null; // the real run will report the error
  } finally {
    await client.query("rollback").catch(() => {});
    client.release();
  }
}

/* ---------- accounts and settings ---------- */
const USERNAME = /^[a-z0-9][a-z0-9_.-]{1,31}$/;
async function listUsers() {
  await ensureActivity();
  const r = await main.query("select username, role, totp is not null as totp, pw is null as builtin, created_at, last_login from dbconsole.users order by builtin desc, username");
  return { users: r.rows };
}
async function users(body) {
  const name = String(body.username || "").toLowerCase();
  const u = await getUser(name);
  const touchable = () => {
    if (!u) throw bad("No such user", 404);
    if (u.pw == null) throw bad("The built-in admin is managed through DBCONSOLE_PASSWORD");
  };
  if (body.action === "create") {
    if (!USERNAME.test(name)) throw bad("Username: 2–32 characters, lower-case letters, digits, . _ -");
    if (u) throw bad("That username is taken");
    if (!ROLES.includes(body.role)) throw bad("Pick a role");
    if (String(body.password || "").length < 10) throw bad("Password: at least 10 characters");
    await main.query("insert into dbconsole.users (username, pw, role) values ($1, $2, $3)", [name, await hashPw(body.password), body.role]);
  } else if (body.action === "role") {
    touchable();
    if (!ROLES.includes(body.role)) throw bad("Pick a role");
    await main.query("update dbconsole.users set role = $2 where username = $1", [name, body.role]);
    for (const s of sessions.values()) if (s.user === name) s.role = body.role; // stored role is read from dbconsole.users
  } else if (body.action === "password") {
    touchable();
    if (String(body.password || "").length < 10) throw bad("Password: at least 10 characters");
    await main.query("update dbconsole.users set pw = $2 where username = $1", [name, await hashPw(body.password)]);
    dropSessionsOf(name);
  } else if (body.action === "reset2fa") {
    if (!u) throw bad("No such user", 404);
    await main.query("update dbconsole.users set totp = null where username = $1", [name]);
  } else if (body.action === "delete") {
    touchable();
    if (name === me().user) throw bad("You can’t delete your own account");
    await main.query("delete from dbconsole.users where username = $1", [name]);
    dropSessionsOf(name);
  } else throw bad("Unknown action");
  return listUsers();
}
async function saveSettings(body) {
  await ensureActivity();
  if (body.safeMode != null) {
    if (!SAFE_MODES.includes(body.safeMode)) throw bad("Safe mode: off, warn or password");
    await main.query("insert into dbconsole.settings (key, value) values ('safeMode', $1) on conflict (key) do update set value = $1", [body.safeMode]);
  }
  if (body.alerts != null) {
    await main.query("insert into dbconsole.settings (key, value) values ('alerts', $1) on conflict (key) do update set value = $1", [JSON.stringify(alertSettings(body.alerts))]);
    alertCache = null;
  }
  settingsCache = null;
  return settings();
}
async function myPassword(body) {
  const u = await getUser(me().user);
  if (!u) throw bad("Account not found", 404);
  if (u.pw == null) throw bad("The built-in admin’s password is DBCONSOLE_PASSWORD; change it in .env and restart DB Studio");
  if (!(await checkPw(u.pw, body.current))) throw bad("Current password is wrong", 403);
  if (String(body.next || "").length < 10) throw bad("New password: at least 10 characters");
  await main.query("update dbconsole.users set pw = $2 where username = $1", [u.username, await hashPw(body.next)]);
  dropSessionsOf(u.username, me().token); // other devices sign in again
  return { ok: true };
}
async function myTotp(body) {
  const s = me().session;
  const u = await getUser(me().user);
  if (body.action === "setup") {
    s.totpSetup = b32enc(crypto.randomBytes(20));
    const label = encodeURIComponent("DB Studio:" + u.username);
    return { secret: s.totpSetup, uri: `otpauth://totp/${label}?secret=${s.totpSetup}&issuer=DB%20Studio&digits=6&period=30` };
  }
  if (body.action === "enable") {
    if (!s.totpSetup) throw bad("Start the setup again");
    if (!totpOk(u.username, s.totpSetup, body.code)) throw bad("That code doesn’t match. Check the time on your phone and try the next code.");
    await main.query("update dbconsole.users set totp = $2 where username = $1", [u.username, s.totpSetup]);
    s.totpSetup = null;
    return { totp: true };
  }
  if (body.action === "disable") {
    if (!u.totp) return { totp: false };
    if (!totpOk(u.username, u.totp, body.code)) throw bad("That code doesn’t match", 403);
    await main.query("update dbconsole.users set totp = null where username = $1", [u.username]);
    return { totp: false };
  }
  throw bad("Unknown action");
}

/* ---------- database health ---------- */
async function overview() {
  /* one connection, one query at a time: "running queries" excludes this backend, so the overview never lists itself */
  const client = await pool.connect();
  try {
    return await overviewOn(client);
  } finally {
    client.release();
  }
}
async function overviewOn(client) {
  let last = Promise.resolve();
  const q = (text, values) => (last = last.catch(() => {}).then(() => client.query({ text, values }))).then((r) => r.rows); // one at a time on this client
  const [[db], conns, [cache], tables, running, locks, [hasStmts]] = await Promise.all([
    q(`select current_database() as name, pg_size_pretty(pg_database_size(current_database())) as size, pg_database_size(current_database())::float8 as size_bytes, version() as version,
              pg_postmaster_start_time() as started, (select setting::int from pg_settings where name = 'max_connections') as max_connections`),
    q(`select coalesce(state, 'background') as state, count(*)::int as n from pg_stat_activity where datname = current_database() group by 1 order by 2 desc`),
    q(`select case when blks_hit + blks_read = 0 then null else round(100.0 * blks_hit / (blks_hit + blks_read), 2) end as hit_pct,
              xact_commit::text as commits, xact_rollback::text as rollbacks, deadlocks::text as deadlocks
       from pg_stat_database where datname = current_database()`),
    q(`select s.schemaname as schema, s.relname as name, pg_size_pretty(pg_total_relation_size(s.relid)) as size,
              pg_total_relation_size(s.relid)::text as bytes, s.n_live_tup::text as live, s.n_dead_tup::text as dead,
              greatest(s.last_vacuum, s.last_autovacuum) as vacuumed, greatest(s.last_analyze, s.last_autoanalyze) as analyzed
       from pg_stat_user_tables s order by pg_total_relation_size(s.relid) desc limit 15`),
    q(`select pid, usename as "user", application_name as app, state, wait_event_type as wait,
              extract(epoch from now() - query_start)::float as secs, left(query, 1000) as query
       from pg_stat_activity
       where datname = current_database() and pid <> pg_backend_pid() and state is not null and state <> 'idle'
       order by query_start nulls last limit 50`),
    q(`select l.pid, l.locktype, l.mode, l.relation::regclass::text as relation, pg_blocking_pids(l.pid) as blocked_by,
              extract(epoch from now() - a.query_start)::float as secs, left(a.query, 500) as query
       from pg_locks l join pg_stat_activity a on a.pid = l.pid where not l.granted limit 50`),
    q(`select exists (select 1 from pg_extension where extname = 'pg_stat_statements') as yes`),
  ]);
  let slow = { available: false, hint: "Enable pg_stat_statements (shared_preload_libraries + CREATE EXTENSION pg_stat_statements) to see slow queries." };
  if (hasStmts.yes) {
    try {
      slow = {
        available: true,
        rows: await q(`select left(query, 1000) as query, calls::text as calls, round(total_exec_time::numeric, 1)::float as total_ms,
                              round(mean_exec_time::numeric, 2)::float as mean_ms, rows::text as rows
                       from pg_stat_statements where dbid = (select oid from pg_database where datname = current_database())
                       order by total_exec_time desc limit 15`),
      };
    } catch (e) {
      slow = { available: false, hint: "pg_stat_statements is installed but can't be read: " + e.message };
    }
  }
  return { db, connections: conns, cache, tables, running, locks, slow };
}

async function cancelQuery(body) {
  if (ro()) throw bad(roWhy("cancelling queries is disabled"), 403);
  const pid = Number(body.pid);
  if (!Number.isInteger(pid) || pid <= 0) throw bad("Invalid pid");
  const r = await pool.query("select pg_cancel_backend(pid) as ok from pg_stat_activity where pid = $1 and datname = current_database()", [pid]);
  if (!r.rows.length) throw bad("No such query (it may have finished)", 404);
  if (!r.rows[0].ok) throw bad("Postgres refused to cancel it (needs the same role or pg_signal_backend)", 409);
  return { ok: true };
}

const userSchema = (col) => `${col} not in ('pg_catalog', 'information_schema') and ${col} !~ '^pg_(toast|temp)'`;
async function objects() {
  const q = (text) => pool.query(text).then((r) => r.rows);
  const notExt = (cls, oid) => `not exists (select 1 from pg_depend d where d.classid = '${cls}'::regclass and d.objid = ${oid} and d.deptype = 'e')`;
  const [roles, extensions, available, functions, triggers, views, enums, schemas, sequences, domains, composites] = await Promise.all([
    q(`select rolname as name, rolname = current_user as self, rolsuper as superuser, rolcanlogin as login, rolinherit as inherit, rolcreatedb as createdb, rolcreaterole as createrole,
              rolreplication as replication, rolbypassrls as bypassrls, rolconnlimit as connlimit, rolvaliduntil::text as valid_until,
              array(select b.rolname::text from pg_auth_members m join pg_roles b on b.oid = m.roleid where m.member = r.oid order by 1) as member_of
       from pg_roles r where rolname !~ '^pg_' order by rolname`),
    q(`select e.extname as name, e.extversion as version, x.default_version, n.nspname as schema, x.comment
       from pg_extension e join pg_namespace n on n.oid = e.extnamespace left join pg_available_extensions x on x.name = e.extname order by 1`),
    q(`select name, default_version as version, comment from pg_available_extensions where installed_version is null order by name`),
    q(`select n.nspname as schema, p.proname as name, pg_get_function_identity_arguments(p.oid) as args,
              case p.prokind when 'p' then 'procedure' when 'a' then 'aggregate' when 'w' then 'window' else pg_get_function_result(p.oid) end as returns,
              l.lanname as language, case when p.prokind in ('f','p') then pg_get_functiondef(p.oid) end as def,
              case p.prokind when 'p' then 'procedure' when 'a' then 'aggregate' when 'w' then 'window' else 'function' end as kind,
              obj_description(p.oid, 'pg_proc') as comment
       from pg_proc p join pg_namespace n on n.oid = p.pronamespace join pg_language l on l.oid = p.prolang
       where ${userSchema("n.nspname")} and ${notExt("pg_proc", "p.oid")} order by 1, 2`),
    q(`select n.nspname as schema, c.relname as "table", t.tgname as name, t.tgenabled <> 'D' as enabled, pg_get_triggerdef(t.oid, true) as def,
              obj_description(t.oid, 'pg_trigger') as comment
       from pg_trigger t join pg_class c on c.oid = t.tgrelid join pg_namespace n on n.oid = c.relnamespace
       where not t.tgisinternal and ${userSchema("n.nspname")} order by 1, 2, 3`),
    q(`select n.nspname as schema, c.relname as name, case c.relkind when 'm' then 'materialized' else 'view' end as kind, pg_get_viewdef(c.oid, true) as def,
              obj_description(c.oid, 'pg_class') as comment
       from pg_class c join pg_namespace n on n.oid = c.relnamespace
       where c.relkind in ('v','m') and ${userSchema("n.nspname")} and ${notExt("pg_class", "c.oid")} order by 1, 2`),
    q(`select n.nspname as schema, t.typname as name, array_agg(e.enumlabel::text order by e.enumsortorder) as labels,
              obj_description(t.oid, 'pg_type') as comment
       from pg_type t join pg_enum e on e.enumtypid = t.oid join pg_namespace n on n.oid = t.typnamespace
       where ${userSchema("n.nspname")} group by 1, 2, t.oid order by 1, 2`),
    q(`select n.nspname as name, pg_get_userbyid(n.nspowner) as owner, obj_description(n.oid, 'pg_namespace') as comment,
              (select count(*)::int from pg_class c where c.relnamespace = n.oid and c.relkind in ('r','p')) as tables
       from pg_namespace n where ${userSchema("n.nspname")} and ${notExt("pg_namespace", "n.oid")} order by 1`),
    q(`select s.schemaname as schema, s.sequencename as name, s.last_value::text, s.increment_by::text as increment, s.start_value::text as start,
              (select c.relname || '.' || a.attname from pg_depend d join pg_class c on c.oid = d.refobjid join pg_attribute a on a.attrelid = d.refobjid and a.attnum = d.refobjsubid
               where d.classid = 'pg_class'::regclass and d.objid = sc.oid and d.refclassid = 'pg_class'::regclass and d.deptype in ('a','i') limit 1) as "ownedBy",
              obj_description(sc.oid, 'pg_class') as comment
       from pg_sequences s join pg_namespace n on n.nspname = s.schemaname join pg_class sc on sc.relnamespace = n.oid and sc.relname = s.sequencename
       where ${userSchema("s.schemaname")} order by 1, 2`),
    q(`select n.nspname as schema, t.typname as name, format_type(t.typbasetype, t.typtypmod) as type, t.typnotnull as "notNull", t.typdefault as "default",
              array(select pg_get_constraintdef(c.oid) from pg_constraint c where c.contypid = t.oid and c.contype = 'c' order by c.conname) as checks,
              obj_description(t.oid, 'pg_type') as comment
       from pg_type t join pg_namespace n on n.oid = t.typnamespace
       where t.typtype = 'd' and ${userSchema("n.nspname")} and ${notExt("pg_type", "t.oid")} order by 1, 2`),
    q(`select n.nspname as schema, t.typname as name,
              coalesce((select json_agg(json_build_object('name', a.attname, 'type', format_type(a.atttypid, a.atttypmod)) order by a.attnum)
                        from pg_attribute a where a.attrelid = t.typrelid and a.attnum > 0 and not a.attisdropped), '[]') as fields,
              obj_description(t.oid, 'pg_type') as comment
       from pg_type t join pg_namespace n on n.oid = t.typnamespace join pg_class c on c.oid = t.typrelid
       where t.typtype = 'c' and c.relkind = 'c' and ${userSchema("n.nspname")} and ${notExt("pg_type", "t.oid")} order by 1, 2`),
  ]);
  return { roles, extensions, available, functions, triggers, views, enums, schemas, sequences, domains, composites };
}

/* ---------- Phase 4: definitions, dependencies, rename impact, column reorder ---------- */
/* a SQL string literal (comments in generated scripts); E'' only when there is a backslash */
const lit = (s) => (/\\/.test(s) ? "E'" + s.replace(/\\/g, "\\\\").replace(/'/g, "''") + "'" : "'" + String(s).replace(/'/g, "''") + "'");
const RELKINDS = { table: ["r", "p", "f"], view: ["v"], "materialized view": ["m"], index: ["i", "I"], sequence: ["S"] };
const DEF_KINDS = [...Object.keys(RELKINDS), "function", "procedure", "trigger", "type", "enum", "domain", "schema"];

/* {kind, schema, name, args?, table?} → {cls, oid, kind}: every lookup by name is a parameter */
async function resolveObj(b, client = pool) {
  const kind = b.kind;
  if (!DEF_KINDS.includes(kind)) throw bad("kind is one of: " + DEF_KINDS.join(", "));
  const schema = b.schema, name = kind === "schema" ? (b.name ?? b.schema) : b.name;
  if (typeof name !== "string" || (kind !== "schema" && typeof schema !== "string")) throw bad("schema and name are required");
  let r, cls;
  if (RELKINDS[kind]) {
    cls = "pg_class";
    r = await client.query(`select c.oid from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and c.relkind = any($3)`, [schema, name, RELKINDS[kind]]);
  } else if (kind === "function" || kind === "procedure") {
    cls = "pg_proc";
    r = await client.query(
      `select p.oid from pg_proc p join pg_namespace n on n.oid = p.pronamespace
       where n.nspname = $1 and p.proname = $2 and (p.prokind = 'p') = $3 and ($4::text is null or pg_get_function_identity_arguments(p.oid) = $4)`,
      [schema, name, kind === "procedure", typeof b.args === "string" ? b.args : null],
    );
    if (r.rows.length > 1) throw bad(`Several ${kind}s are called ${name}: pass args`);
  } else if (kind === "trigger") {
    cls = "pg_trigger";
    r = await client.query(
      `select t.oid from pg_trigger t join pg_class c on c.oid = t.tgrelid join pg_namespace n on n.oid = c.relnamespace
       where n.nspname = $1 and t.tgname = $2 and not t.tgisinternal and ($3::text is null or c.relname = $3)`,
      [schema, name, typeof b.table === "string" ? b.table : null],
    );
    if (r.rows.length > 1) throw bad(`Several tables have a trigger called ${name}: pass table`);
  } else if (kind === "schema") {
    cls = "pg_namespace";
    r = await client.query(`select oid from pg_namespace where nspname = $1`, [name]);
  } else {
    cls = "pg_type";
    const tt = { enum: ["e"], domain: ["d"], type: ["e", "d", "c", "r", "m", "b"] }[kind];
    r = await client.query(
      `select t.oid from pg_type t join pg_namespace n on n.oid = t.typnamespace left join pg_class c on c.oid = t.typrelid
       where n.nspname = $1 and t.typname = $2 and t.typtype = any($3) and (t.typtype <> 'c' or c.relkind = 'c')`,
      [schema, name, tt],
    );
  }
  if (!r.rows.length) throw bad(`${kind} not found`, 404);
  return { cls, oid: r.rows[0].oid, kind };
}

/* everything needed to write a table out again: columns (in attnum order), constraints, indexes, comments, grants */
async function tableParts(client, oid) {
  const out = [];
  for (const text of [
    `select n.nspname as schema, c.relname as name, c.relpersistence as persistence, c.reloptions as options, pg_get_userbyid(c.relowner) as owner,
              current_user as me, ts.spcname as tablespace, obj_description(c.oid, 'pg_class') as comment, pg_get_partkeydef(c.oid) as partkey,
              case when c.relispartition then (select quote_ident(pn.nspname) || '.' || quote_ident(pc.relname) || ' ' || pg_get_expr(c.relpartbound, c.oid)
                from pg_inherits i join pg_class pc on pc.oid = i.inhparent join pg_namespace pn on pn.oid = pc.relnamespace where i.inhrelid = c.oid) end as "partOf"
       from pg_class c join pg_namespace n on n.oid = c.relnamespace left join pg_tablespace ts on ts.oid = c.reltablespace where c.oid = $1`,
    `select a.attname as name, format_type(a.atttypid, a.atttypmod) as type, a.attnotnull as notnull, a.attidentity as identity, a.attgenerated as generated,
              pg_get_expr(d.adbin, d.adrelid) as expr, col_description(a.attrelid, a.attnum) as comment,
              case when a.attcollation <> 0 and a.attcollation <> ty.typcollation then quote_ident(cn.nspname) || '.' || quote_ident(co.collname) end as "collate",
              case when a.attidentity <> '' then pg_get_serial_sequence(quote_ident(n.nspname) || '.' || quote_ident(c.relname), a.attname) end as seq,
              s.seqstart::text as start, s.seqincrement::text as inc, s.seqmin::text as min, s.seqmax::text as max, s.seqcache::text as cache, s.seqcycle as cycle
       from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace join pg_type ty on ty.oid = a.atttypid
       left join pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
       left join pg_collation co on co.oid = a.attcollation left join pg_namespace cn on cn.oid = co.collnamespace
       left join pg_sequence s on a.attidentity <> '' and s.seqrelid = pg_get_serial_sequence(quote_ident(n.nspname) || '.' || quote_ident(c.relname), a.attname)::regclass
       where a.attrelid = $1 and a.attnum > 0 and not a.attisdropped order by a.attnum`,
    `select conname as name, contype as type, pg_get_constraintdef(oid) as def, obj_description(oid, 'pg_constraint') as comment
       from pg_constraint where conrelid = $1 and contype in ('p','u','x','c','f') order by array_position(array['p','u','x','c','f']::"char"[], contype), conname`,
    `select ic.relname as name, pg_get_indexdef(i.indexrelid) as def, obj_description(i.indexrelid, 'pg_class') as comment,
              exists (select 1 from pg_constraint k where k.conindid = i.indexrelid and k.conrelid = i.indrelid) as constraint
       from pg_index i join pg_class ic on ic.oid = i.indexrelid where i.indrelid = $1 order by ic.relname`,
    `select quote_ident(sn.nspname) || '.' || quote_ident(s.relname) as seq, a.attname as column
       from pg_depend d join pg_class s on s.oid = d.objid and s.relkind = 'S' join pg_namespace sn on sn.oid = s.relnamespace
       join pg_attribute a on a.attrelid = d.refobjid and a.attnum = d.refobjsubid
       where d.classid = 'pg_class'::regclass and d.refclassid = 'pg_class'::regclass and d.refobjid = $1 and d.deptype = 'a'`,
    `select x.privilege_type as priv, x.is_grantable as grantable, null as column, case when x.grantee = 0 then 'public' else quote_ident(pg_get_userbyid(x.grantee)) end as grantee
       from pg_class c, aclexplode(c.relacl) x where c.oid = $1 and x.grantee <> c.relowner
       union all
       select x.privilege_type, x.is_grantable, a.attname, case when x.grantee = 0 then 'public' else quote_ident(pg_get_userbyid(x.grantee)) end
       from pg_attribute a, aclexplode(a.attacl) x where a.attrelid = $1 and a.attnum > 0 and not a.attisdropped`,
  ])
    out.push((await client.query(text, [oid])).rows);
  const [[t], columns, constraints, indexes, owned, grants] = out;
  return { ...t, columns, constraints, indexes, owned, grants };
}
function columnSql(c) {
  let d = qi(c.name) + " " + c.type + (c.collate ? " collate " + c.collate : "");
  if (c.generated) d += ` generated always as (${c.expr}) ${c.generated === "v" ? "virtual" : "stored"}`;
  else if (c.identity)
    d += ` generated ${c.identity === "a" ? "always" : "by default"} as identity (start with ${c.start} increment by ${c.inc} minvalue ${c.min} maxvalue ${c.max} cache ${c.cache}${c.cycle ? " cycle" : ""})`;
  else if (c.expr != null) d += " default " + c.expr;
  if (c.notnull && !c.identity) d += " not null";
  return d;
}
const createTableSql = (p, rel, cols) =>
  (p.partOf ? `create table ${rel} partition of ${p.partOf}` : `create ${p.persistence === "u" ? "unlogged " : ""}table ${rel} (\n  ${cols.map(columnSql).join(",\n  ")}\n)`) +
  (p.partkey ? ` partition by ${p.partkey}` : "") +
  (p.options ? ` with (${p.options.join(", ")})` : "") + (p.tablespace ? " tablespace " + qi(p.tablespace) : "");
/* constraints, indexes, comments and grants of a table that already has its name (captured text runs verbatim) */
function tableExtrasSql(p, rel) {
  const out = [];
  for (const k of p.constraints) out.push(`alter table ${rel} add constraint ${qi(k.name)} ${k.def}`);
  for (const i of p.indexes) if (!i.constraint) out.push(i.def);
  if (p.comment != null) out.push(`comment on table ${rel} is ${lit(p.comment)}`);
  for (const c of p.columns) if (c.comment != null) out.push(`comment on column ${rel}.${qi(c.name)} is ${lit(c.comment)}`);
  for (const k of p.constraints) if (k.comment != null) out.push(`comment on constraint ${qi(k.name)} on ${rel} is ${lit(k.comment)}`);
  for (const i of p.indexes) if (i.comment != null) out.push(`comment on index ${qi(p.schema)}.${qi(i.name)} is ${lit(i.comment)}`);
  for (const g of p.grants) out.push(`grant ${g.priv}${g.column ? ` (${qi(g.column)})` : ""} on ${rel} to ${g.grantee}${g.grantable ? " with grant option" : ""}`);
  return out;
}

/* pg_dump --schema-only for one table, without the SET/comment preamble (owner and privileges left out) */
const pgDumpTable = (schema, name) => pgDumpText(["--schema-only", "--no-owner", "--no-privileges", `--table=${qi(schema)}.${qi(name)}`], me().session?.db);
function pgDumpText(args, database) {
  return new Promise((ok, no) => {
    execFile("pg_dump", args, { env: pgEnv(database), maxBuffer: 64 << 20, timeout: 60000 }, (e, out) => (e ? no(e) : ok(out)));
  }).then((out) =>
    out.split("\n").filter((l) => !/^(SET |SELECT pg_catalog\.set_config|--|\\)/.test(l)).join("\n").replace(/\n{3,}/g, "\n\n").trim() + "\n",
  );
}

/* POST /api/definition → { sql, source: "pg_dump" | "catalog" } */
async function definition(b) {
  const o = await resolveObj(b);
  const q = (text) => pool.query(text, [o.oid]).then((r) => r.rows[0]);
  const id = await q(`select type, identity from pg_identify_object('${o.cls}'::regclass, $1::oid, 0)`);
  let sql;
  let source = "catalog";
  if (o.kind === "table") {
    try {
      sql = await pgDumpTable(b.schema, b.name);
      source = "pg_dump";
    } catch {
      /* pg_dump missing, or older than the server: build it from the catalog */
      const client = await pool.connect();
      try {
        const p = await tableParts(client, o.oid);
        const rel = qi(p.schema) + "." + qi(p.name);
        sql = [createTableSql(p, rel, p.columns), ...p.owned.map((s) => `alter sequence ${s.seq} owned by ${rel}.${qi(s.column)}`), ...tableExtrasSql(p, rel)].join(";\n\n") + ";\n";
      } finally {
        client.release();
      }
    }
    return { sql, source };
  }
  if (o.kind === "view" || o.kind === "materialized view") {
    const r = await q(`select pg_get_viewdef($1::oid, true) as d`);
    sql = `create ${o.kind === "view" ? "or replace view" : "materialized view"} ${id.identity} as\n${r.d.trim().replace(/;$/, "")}`;
  } else if (o.kind === "function" || o.kind === "procedure") sql = (await q(`select pg_get_functiondef($1::oid) as d`)).d.trim();
  else if (o.kind === "trigger") {
    const r = await q(`select pg_get_triggerdef(t.oid, true) as d, t.tgenabled = 'D' as off, quote_ident(n.nspname) || '.' || quote_ident(c.relname) as rel, quote_ident(t.tgname) as t
                       from pg_trigger t join pg_class c on c.oid = t.tgrelid join pg_namespace n on n.oid = c.relnamespace where t.oid = $1`);
    sql = r.d + (r.off ? `;\nalter table ${r.rel} disable trigger ${r.t}` : "");
  } else if (o.kind === "index") sql = (await q(`select pg_get_indexdef($1::oid) as d`)).d;
  else if (o.kind === "sequence") {
    const r = await q(`select format_type(seqtypid, null) as type, seqincrement as inc, seqmin as min, seqmax as max, seqstart as start, seqcache as cache, seqcycle as cycle,
                         (select quote_ident(n.nspname) || '.' || quote_ident(c.relname) || '.' || quote_ident(a.attname) from pg_depend d join pg_class c on c.oid = d.refobjid
                          join pg_namespace n on n.oid = c.relnamespace join pg_attribute a on a.attrelid = d.refobjid and a.attnum = d.refobjsubid
                          where d.classid = 'pg_class'::regclass and d.objid = $1 and d.refclassid = 'pg_class'::regclass and d.deptype in ('a','i') limit 1) as owned
                       from pg_sequence where seqrelid = $1`);
    sql = `create sequence ${id.identity} as ${r.type} increment by ${r.inc} minvalue ${r.min} maxvalue ${r.max} start with ${r.start} cache ${r.cache}${r.cycle ? " cycle" : " no cycle"}` +
      (r.owned ? `;\nalter sequence ${id.identity} owned by ${r.owned}` : "");
  } else if (o.kind === "schema") sql = `create schema ${id.identity} authorization ${qi((await q(`select pg_get_userbyid(nspowner) as o from pg_namespace where oid = $1`)).o)}`;
  else {
    const t = await q(`select typtype, format_type(typbasetype, typtypmod) as base, typnotnull, typdefault, typrelid from pg_type where oid = $1`);
    if (t.typtype === "e") {
      const r = await q(`select array_agg(enumlabel::text order by enumsortorder) as l from pg_enum where enumtypid = $1`);
      sql = `create type ${id.identity} as enum (${(r.l || []).map(lit).join(", ")})`;
    } else if (t.typtype === "d") {
      const r = await q(`select array(select 'constraint ' || quote_ident(conname) || ' ' || pg_get_constraintdef(oid) from pg_constraint where contypid = $1 order by conname) as c`);
      sql = `create domain ${id.identity} as ${t.base}${t.typdefault != null ? " default " + t.typdefault : ""}${t.typnotnull ? " not null" : ""}${r.c.map((c) => "\n  " + c).join("")}`;
    } else if (t.typtype === "c") {
      const r = await q(`select array(select quote_ident(attname) || ' ' || format_type(atttypid, atttypmod) from pg_attribute a join pg_type t on t.typrelid = a.attrelid
                          where t.oid = $1 and a.attnum > 0 and not a.attisdropped order by a.attnum) as f`);
      sql = `create type ${id.identity} as (\n  ${r.f.join(",\n  ")}\n)`;
    } else if (t.typtype === "r") {
      const r = await q(`select format_type(rngsubtype, null) as s from pg_range where rngtypid = $1`);
      sql = `create type ${id.identity} as range (subtype = ${r.s})`;
    } else throw bad("No definition for this kind of type");
  }
  const c = await q(`select obj_description($1::oid, '${o.cls}') as c`);
  if (c.c != null) sql += `;\n\ncomment on ${id.type === "composite type" ? "type" : id.type} ${id.identity} is ${lit(c.c)}`;
  return { sql: sql + ";\n", source };
}

/* dependency rows (classid, objid, objsubid) → DepItem: a view's rule becomes the view, a constraint or default
   becomes its table (named in detail), columns collapse to their table */
const DESCRIBE = `
  m as (
    select case when x.c in ('pg_rewrite'::regclass, 'pg_attrdef'::regclass) or (x.c = 'pg_constraint'::regclass and k.conrelid <> 0) then 'pg_class'::regclass::oid else x.c end as c,
           case when x.c = 'pg_rewrite'::regclass then r.ev_class when x.c = 'pg_attrdef'::regclass then ad.adrelid when x.c = 'pg_constraint'::regclass and k.conrelid <> 0 then k.conrelid else x.o end as o,
           coalesce(x.why, case
             when x.c = 'pg_constraint'::regclass then case k.contype when 'f' then 'foreign key ' when 'c' then 'check ' when 'u' then 'unique ' when 'p' then 'primary key ' else 'constraint ' end || k.conname
             when x.c = 'pg_attrdef'::regclass then 'default or generated column ' || (select attname from pg_attribute where attrelid = ad.adrelid and attnum = ad.adnum)
             when x.c = 'pg_class'::regclass and x.s > 0 then 'column ' || (select attname from pg_attribute where attrelid = x.o and attnum = x.s) end) as detail
    from x left join pg_rewrite r on x.c = 'pg_rewrite'::regclass and r.oid = x.o
    left join pg_constraint k on x.c = 'pg_constraint'::regclass and k.oid = x.o
    left join pg_attrdef ad on x.c = 'pg_attrdef'::regclass and ad.oid = x.o
  )
  select distinct
    case when m.c = 'pg_class'::regclass then case cl.relkind when 'r' then 'table' when 'p' then 'table' when 'v' then 'view' when 'm' then 'materialized view'
                                             when 'S' then 'sequence' when 'i' then 'index' when 'I' then 'index' when 'f' then 'foreign table' else 'relation' end
         when m.c = 'pg_proc'::regclass then case pr.prokind when 'p' then 'procedure' else 'function' end
         when m.c = 'pg_trigger'::regclass then 'trigger'
         when m.c = 'pg_policy'::regclass then 'policy'
         when m.c = 'pg_type'::regclass then case ty.typtype when 'e' then 'enum' when 'd' then 'domain' else 'type' end
         else io.type end as kind,
    coalesce(ns.nspname, io.schema) as schema,
    coalesce(cl.relname, pr.proname, tg.tgname, po.polname, ty.typname, io.name, io.identity)::text as name,
    coalesce(m.detail, case when m.c = 'pg_proc'::regclass then '(' || pg_get_function_identity_arguments(pr.oid) || ')'
                            when m.c = 'pg_trigger'::regclass then 'on ' || tc.relname when m.c = 'pg_policy'::regclass then 'on ' || pc.relname end) as detail
  from m cross join lateral pg_identify_object(m.c, m.o, 0) io
  left join pg_class cl on m.c = 'pg_class'::regclass and cl.oid = m.o
  left join pg_proc pr on m.c = 'pg_proc'::regclass and pr.oid = m.o
  left join pg_trigger tg on m.c = 'pg_trigger'::regclass and tg.oid = m.o left join pg_class tc on tc.oid = tg.tgrelid
  left join pg_policy po on m.c = 'pg_policy'::regclass and po.oid = m.o left join pg_class pc on pc.oid = po.polrelid
  left join pg_type ty on m.c = 'pg_type'::regclass and ty.oid = m.o
  left join pg_namespace ns on ns.oid = coalesce(cl.relnamespace, pr.pronamespace, tc.relnamespace, pc.relnamespace, ty.typnamespace)
  where m.o is not null and m.c <> 'pg_namespace'::regclass and (coalesce(ns.nspname, io.schema) is null or ${userSchema("coalesce(ns.nspname, io.schema)")})
  order by 1, 2, 3, 4 limit 500`;
/* the object plus what is part of it (its rule, rowtype, constraints, indexes, defaults, identity sequences) */
const OWN = `with recursive own(c, o) as (
    select $1::regclass::oid, $2::oid
    union
    select d.classid, d.objid from pg_depend d join own on d.refclassid = own.c and d.refobjid = own.o
    where d.deptype = 'i' or (d.deptype = 'a' and (d.classid in ('pg_constraint'::regclass, 'pg_attrdef'::regclass)
                              or (d.classid = 'pg_class'::regclass and (select relkind from pg_class where oid = d.objid) in ('i','I'))))
  )`;
const notOwn = (c, o) => `not exists (select 1 from own where own.c = ${c} and own.o = ${o})`;
/* functions whose source mentions every one of the names as a word (a text match, not a real dependency) */
async function mentions(names, exceptOid) {
  const re = names.map((n) => "\\m" + n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\M");
  const r = await pool.query(
    `select case p.prokind when 'p' then 'procedure' else 'function' end as kind, n.nspname as schema, p.proname as name, 'mentions the name in its source' as detail
     from pg_proc p join pg_namespace n on n.oid = p.pronamespace join pg_language l on l.oid = p.prolang
     where ${userSchema("n.nspname")} and l.lanname not in ('c', 'internal') and p.oid <> $2
       and not exists (select 1 from pg_depend d where d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e')
       and (select bool_and(p.prosrc ~* x) from unnest($1::text[]) x) order by 2, 3 limit 200`,
    [re, exceptOid || 0],
  );
  return r.rows;
}
const uniq = (items) => [...new Map(items.map(({ detail, ...i }) => [JSON.stringify([i.kind, i.schema, i.name, detail ?? null]), detail == null ? i : { ...i, detail }])).values()];

/* POST /api/deps → { dependsOn, dependents } */
async function deps(b) {
  const o = await resolveObj(b);
  const args = [o.cls, o.oid];
  const [on, by] = await Promise.all([
    pool.query(`${OWN}, x(c, o, s, why) as (
        select d.refclassid, coalesce(ix.indrelid, d.refobjid), case when ix.indrelid is null then d.refobjsubid else 0 end, -- an index needed (by a FK) counts as its table
               case when k.contype = 'f' then 'foreign key ' || k.conname end
        from own join pg_depend d on d.classid = own.c and d.objid = own.o
        left join pg_index ix on d.refclassid = 'pg_class'::regclass and ix.indexrelid = d.refobjid
        left join pg_constraint k on own.c = 'pg_constraint'::regclass and k.oid = own.o
        where d.deptype in ('n','a') and ${notOwn("d.refclassid", "d.refobjid")}), ${DESCRIBE}`, args),
    pool.query(`${OWN}, x(c, o, s, why) as (
        select d.classid, d.objid, d.objsubid, null::text from own join pg_depend d on d.refclassid = own.c and d.refobjid = own.o
        where d.deptype in ('n','a') and ${notOwn("d.classid", "d.objid")}), ${DESCRIBE}`, args),
  ]);
  const name = o.kind === "schema" ? (b.name ?? b.schema) : b.name;
  const text = o.kind === "schema" ? [] : await mentions([name], o.cls === "pg_proc" ? o.oid : 0);
  const self = (i) => o.cls === "pg_class" && i.schema === b.schema && i.name === b.name && !i.detail;
  return { dependsOn: uniq(on.rows).filter((i) => !self(i)), dependents: uniq([...by.rows.filter((i) => !self(i)), ...text]) };
}

/* POST /api/impact {schema, name, column?, to} → what a rename carries along (follows) and what refers to the
   old name by text and will break (breaks: function bodies, found by a text match) */
async function impact(b) {
  if (typeof b.schema !== "string" || typeof b.name !== "string") throw bad("schema and name are required");
  const t = await pool.query(
    `select c.oid, a.attnum from pg_class c join pg_namespace n on n.oid = c.relnamespace
     left join pg_attribute a on a.attrelid = c.oid and a.attname = $3 and a.attnum > 0 and not a.attisdropped
     where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','p','v','m','f')`,
    [b.schema, b.name, typeof b.column === "string" ? b.column : null],
  );
  if (!t.rows.length) throw bad("Table not found", 404);
  const { oid, attnum } = t.rows[0];
  if (b.column != null && attnum == null) throw bad("Column not found", 404);
  const f = await pool.query(
    `with x(c, o, s, why) as (
       select distinct d.classid, d.objid, 0, null::text from pg_depend d
       where d.refclassid = 'pg_class'::regclass and d.refobjid = $1 and ($2::int is null or d.refobjsubid = $2) and d.deptype in ('n','a')
         and not (d.classid = 'pg_class'::regclass and d.objid = $1)
         and not (d.classid = 'pg_rewrite'::regclass and (select ev_class from pg_rewrite where oid = d.objid) = $1)), ${DESCRIBE}`,
    [oid, attnum ?? null],
  );
  const breaks = await mentions(b.column != null ? [b.name, b.column] : [b.name], 0);
  return { follows: uniq(f.rows), breaks };
}

/* POST /api/reorder {schema, name, columns, dryRun}: rebuild the table with its columns in a new order, in one
   transaction. Refused when anything outside the table depends on it (it would have to be dropped). */
async function reorder(body) {
  if (ro()) throw bad(roWhy("schema changes are disabled"), 403);
  const meta = await tableMeta(body.schema, body.name);
  const hit = isProtected(meta.schema, meta.name);
  if (hit) throw bad(PROT_MSG(hit), 403);
  if (meta.kind !== "r") throw bad("Only plain tables can have their columns reordered");
  const have = meta.columns.map((c) => c.name), want = body.columns;
  if (!Array.isArray(want) || want.length !== have.length || new Set(want).size !== want.length || !want.every((n) => have.includes(n)))
    throw bad("Send every column of the table exactly once, in the new order");
  if (want.every((n, i) => n === have[i])) throw bad("The columns are already in this order");
  const tmpName = meta.name.slice(0, 63 - "_reorder_tmp".length) + "_reorder_tmp";
  const rel = qi(meta.schema) + "." + qi(meta.name), tmp = qi(meta.schema) + "." + qi(tmpName);
  const script = [];
  const client = await pool.connect();
  const run = async (text) => {
    script.push(text);
    try {
      return await client.query({ text, queryMode: "extended" });
    } catch (e) {
      throw Object.assign(bad(e.message), { extra: { detail: e.detail, hint: e.hint, sql: script.join(";\n") } });
    }
  };
  try {
    await client.query("begin");
    await client.query("set local lock_timeout = '5s'");
    await client.query("set local statement_timeout = '10min'");
    await run(`lock table ${rel} in access exclusive mode`); // nobody writes between the copy and the drop
    const oid = (await client.query("select $1::regclass::oid as oid", [rel])).rows[0].oid;
    const why = (await client.query(
      `select array_remove(array[
         case when exists (select 1 from pg_depend d join pg_rewrite r on r.oid = d.objid where d.classid = 'pg_rewrite'::regclass and d.refclassid = 'pg_class'::regclass and d.refobjid = c.oid and r.ev_class <> c.oid) then 'views or materialized views read it' end,
         case when exists (select 1 from pg_constraint k where k.confrelid = c.oid and k.contype = 'f') then 'foreign keys point at it' end,
         case when exists (select 1 from pg_trigger t where t.tgrelid = c.oid and not t.tgisinternal) then 'it has triggers' end,
         case when c.relrowsecurity or exists (select 1 from pg_policy p where p.polrelid = c.oid) then 'it has row-level security' end,
         case when c.relispartition or exists (select 1 from pg_inherits i where i.inhrelid = c.oid or i.inhparent = c.oid) then 'it is part of a partition or inheritance tree' end,
         case when exists (select 1 from pg_publication_tables p where p.schemaname = n.nspname and p.tablename = c.relname) then 'it is in a publication' end,
         case when exists (select 1 from pg_rewrite r where r.ev_class = c.oid) then 'it has rules' end,
         case when exists (select 1 from pg_statistic_ext s where s.stxrelid = c.oid) then 'it has extended statistics' end,
         case when exists (select 1 from pg_depend d where d.refclassid = 'pg_type'::regclass and d.refobjid = c.reltype and d.deptype = 'n') then 'other objects use its row type' end
       ], null) as why from pg_class c join pg_namespace n on n.oid = c.relnamespace where c.oid = $1`,
      [oid],
    )).rows[0].why;
    if (why.length) throw bad(`Can't reorder the columns of ${meta.name}: ${why.join(", ")}. Recreating the table would mean dropping those first.`);
    const p = await tableParts(client, oid);
    if (p.columns.length !== want.length || !p.columns.every((c) => want.includes(c.name))) throw bad("The table's columns changed meanwhile: reload and try again", 409);
    const byName = new Map(p.columns.map((c) => [c.name, c]));
    const cols = want.map((n) => byName.get(n));
    await run(createTableSql(p, tmp, cols));
    const copy = cols.filter((c) => !c.generated).map((c) => qi(c.name)).join(", ");
    const n = Number((await client.query(`select count(*) as n from ${rel}`)).rows[0].n);
    const ins = await run(`insert into ${tmp} (${copy}) overriding system value select ${copy} from ${rel}`);
    if (ins.rowCount !== n) throw bad(`Copied ${ins.rowCount} of ${n} rows: nothing was changed`);
    const idents = [];
    for (const c of cols.filter((c) => c.identity && c.seq)) {
      const old = (await client.query(`select last_value::text as v, is_called from ${c.seq}`)).rows[0]; // c.seq comes quoted from pg_get_serial_sequence
      const neu = (await client.query("select pg_get_serial_sequence($1, $2) as s", [tmp, c.name])).rows[0].s;
      await run(`select setval(${lit(neu)}, ${old.v}, ${old.is_called})`);
      idents.push({ neu, oldName: (await client.query("select relname from pg_class where oid = $1::regclass", [c.seq])).rows[0].relname });
    }
    for (const s of p.owned) await run(`alter sequence ${s.seq} owned by ${tmp}.${qi(s.column)}`); // serial sequences live on
    await run(`drop table ${rel}`); // no cascade: anything still depending on it stops the whole change
    await run(`alter table ${tmp} rename to ${qi(meta.name)}`);
    for (const s of idents) await run(`alter sequence ${s.neu} rename to ${qi(s.oldName)}`); // the identity sequence gets its old name back
    if (p.owner !== p.me) await run(`alter table ${rel} owner to ${qi(p.owner)}`);
    for (const text of tableExtrasSql(p, rel)) await run(text);
    await client.query(body.dryRun ? "rollback" : "commit");
    return { sql: script.join(";\n") + ";", applied: !body.dryRun };
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

/* activity filters (Phase 8): user, action, from/to (ISO), q (substring of target or detail), before (id).
   Admins see everyone's rows; other accounts only their own, in the list, the export and the facets alike. */
function activityFilter(sp) {
  const where = [], params = [];
  const add = (cond, v) => (params.push(v), where.push(cond.replaceAll("?", "$" + params.length)));
  if (me().role !== "admin") add("username = ?", me().user);
  if (sp.get("user")) add("username = ?", sp.get("user"));
  if (sp.get("action")) add("action = ?", sp.get("action"));
  for (const [k, op] of [["from", ">="], ["to", "<="]]) {
    const v = sp.get(k);
    if (!v) continue;
    if (Number.isNaN(Date.parse(v))) throw bad(`${k}: an ISO date or time`);
    add(`at ${op} ?::timestamptz`, v);
  }
  if (sp.get("q")) add("(target ilike ? escape '\\' or detail ilike ? escape '\\')", "%" + sp.get("q").replace(/[\\%_]/g, "\\$&") + "%");
  const before = sp.get("before");
  if (before) {
    if (!/^\d+$/.test(before)) throw bad("before: an activity id");
    add("id < ?::bigint", before);
  }
  return { where: where.length ? "where " + where.join(" and ") : "", params };
}
const ACT_COLS = "id::text, at, ip, username, action, target, detail, ok, error";
async function activity(_b, ctx) {
  const sp = ctx.url.searchParams;
  const limit = Math.min(Math.max(1, Number(sp.get("limit")) || 50), 500);
  const f = activityFilter(sp);
  try {
    await ensureActivity();
  } catch (e) {
    return { available: false, error: e.message, rows: [] };
  }
  const r = await main.query(`select ${ACT_COLS} from dbconsole.activity a ${f.where} order by a.id desc limit ${limit}`, f.params);
  return { available: true, rows: r.rows };
}
async function activityFacets() {
  await ensureActivity();
  const mine = me().role === "admin" ? "" : "where username = $1";
  const p = mine ? [me().user] : [];
  const [u, a] = await Promise.all([
    main.query(`select distinct username from dbconsole.activity ${mine} order by 1`, p),
    main.query(`select distinct action from dbconsole.activity ${mine} order by 1`, p),
  ]);
  return { users: u.rows.map((x) => x.username).filter((x) => x != null), actions: a.rows.map((x) => x.action) };
}
/* GET /api/activity/export?format=csv|json&<filters>: every matching row, newest first, streamed through a cursor */
async function activityExport(req, res, ip, url) {
  const sp = url.searchParams;
  const format = sp.get("format") === "json" ? "json" : sp.get("format") === "csv" ? "csv" : null;
  if (!format) throw bad("format: csv or json");
  const f = activityFilter(sp);
  await ensureActivity();
  let gone = false;
  res.on("close", () => (gone = true));
  const client = await main.connect();
  let n = 0;
  try {
    await client.query("begin read only");
    await client.query({ text: `declare c no scroll cursor for select ${ACT_COLS} from dbconsole.activity ${f.where} order by id desc`, values: f.params, types: RAW });
    const fetch = () => client.query({ text: "fetch 5000 from c", rowMode: "array", types: RAW });
    let r = await fetch();
    const fields = r.fields.map((x) => x.name);
    res.writeHead(200, { ...SEC, "content-type": format === "csv" ? "text/csv; charset=utf-8" : "application/json; charset=utf-8",
      "content-disposition": `attachment; filename="activity-${stampNow()}.${format}"`, "cache-control": "no-store" });
    const write = (text) => res.write(text) || new Promise((ok) => {
      const go = () => (res.off("drain", go), res.off("close", go), ok());
      res.on("drain", go).on("close", go);
    });
    await write(format === "csv" ? fields.map(csvCell).join(",") + "\r\n" : "[");
    while (!gone && r.rows.length) {
      const chunk = format === "csv"
        ? r.rows.map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n"
        : r.rows.map((row, i) => (n + i ? "," : "") + JSON.stringify(Object.fromEntries(fields.map((k, j) => [k, k === "ok" ? row[j] === "t" : row[j]])))).join("\n");
      n += r.rows.length;
      await write(chunk);
      if (r.rows.length < 5000 || gone) break;
      r = await fetch();
    }
    if (!gone) res.end(format === "json" ? "]\n" : "");
  } catch (e) {
    if (res.headersSent) return res.destroy();
    throw e;
  } finally {
    await client.query("rollback").catch(() => {});
    client.release();
  }
  await logAct(ip, "export", "activity", `${format}, ${n} row(s)${gone ? ", stopped: client went away" : ""}`, !gone);
}

/* plain-SQL dump through pg_dump (needs the client tools: the Docker image has them). Credentials go in through PG*
   environment variables, never the command line, so they don't show up in the process list. */
function pgEnv(database) {
  const u = new URL(process.env.DATABASE_URL);
  const env = { ...process.env, PGHOST: u.hostname, PGPORT: u.port || "5432", PGUSER: decodeURIComponent(u.username), PGPASSWORD: decodeURIComponent(u.password), PGDATABASE: database || MAIN_DB };
  const ssl = u.searchParams.get("sslmode");
  if (ssl) env.PGSSLMODE = ssl;
  delete env.DATABASE_URL;
  return env;
}
const stampNow = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
const quoteTable = (t) => {
  const [schema, ...rest] = String(t).split(".");
  const name = rest.join(".");
  if (!schema || !name) throw bad("Tables are schema.name");
  return `"${schema.replace(/"/g, '""')}"."${name.replace(/"/g, '""')}"`;
};
/* pg_dump arguments for the download options: format plain|custom, scope all|schema|data, tables, clean, inserts */
function dumpArgs(sp) {
  const format = sp.get("format") === "custom" ? "custom" : "plain";
  const scope = sp.get("scope") || "all";
  if (!["all", "schema", "data"].includes(scope)) throw bad("scope: all, schema or data");
  const args = ["--format=" + format, "--no-owner", "--no-privileges"];
  if (scope === "schema") args.push("--schema-only");
  if (scope === "data") args.push("--data-only");
  if (sp.get("clean") === "1" && scope !== "data") args.push("--clean", "--if-exists");
  if (sp.get("inserts") === "1" && format === "plain") args.push("--column-inserts", "--rows-per-insert=500");
  const tables = (sp.get("tables") || "").split(",").map((t) => t.trim()).filter(Boolean);
  if (tables.length > 200) throw bad("At most 200 tables");
  for (const t of tables) args.push("--table=" + quoteTable(t));
  return { args, format, tables, scope };
}
/* plain-SQL or custom-format dump through pg_dump (the Docker image has the client tools). Credentials go in through
   PG* environment variables, never the command line, so they don't show up in the process list. */
function backup(req, res, ip, url) {
  let opts;
  try {
    opts = dumpArgs(url.searchParams);
  } catch (e) {
    return send(res, e.status || 400, { error: e.message }, SEC);
  }
  const db = me().session?.db || MAIN_DB;
  const env = pgEnv(db);
  const what = opts.tables.length === 1 ? opts.tables[0] : db;
  const file = `${what}-${opts.scope === "all" ? "" : opts.scope + "-"}${stampNow()}.${opts.format === "custom" ? "dump" : "sql"}`;
  const child = spawn("pg_dump", opts.args, { env, stdio: ["ignore", "pipe", "pipe"] });
  let started = false;
  let finished = false; // 'error' and 'close' can both fire: answer once
  let err = "";
  const detail = opts.args.filter((a) => a !== "--no-owner" && a !== "--no-privileges").join(" ");
  child.stderr.on("data", (d) => (err += d).length > 4000 && (err = err.slice(-4000)));
  child.stdout.on("data", (chunk) => {
    if (!started) {
      started = true;
      res.writeHead(200, { ...SEC, "content-type": opts.format === "custom" ? "application/octet-stream" : "application/sql; charset=utf-8", "content-disposition": `attachment; filename="${file.replace(/[^\w.-]/g, "_")}"`, "cache-control": "no-store" });
    }
    if (!res.write(chunk)) {
      child.stdout.pause();
      res.once("drain", () => child.stdout.resume());
    }
  });
  child.on("error", (e) => {
    if (finished) return;
    finished = true;
    const missing = e.code === "ENOENT";
    logAct(ip, "backup", file, detail, false, missing ? "pg_dump not installed" : e.message);
    if (!started) send(res, missing ? 501 : 500, { error: missing ? "pg_dump isn't installed where DB Studio runs. The Docker image includes it; locally, install the PostgreSQL client tools." : e.message }, SEC);
  });
  child.on("close", (code) => {
    if (finished) return;
    finished = true;
    if (code === 0) {
      // logged before the download ends, so the activity log has it when the file arrives
      Promise.resolve(logAct(ip, "backup", file, detail, true)).catch(() => {}).then(() => (started ? res.end() : send(res, 200, { error: "Empty dump" }, SEC)));
    } else {
      logAct(ip, "backup", file, detail, false, err.trim() || "pg_dump exited " + code);
      if (!started) send(res, 500, { error: err.trim() || "pg_dump failed" }, SEC);
      else res.destroy(); // the browser marks the download as failed instead of saving a truncated file
    }
  });
  req.on("close", () => !res.writableEnded && child.kill());
}

/* run a client tool, feeding `input` (a stream) to stdin; resolves with stderr, rejects with a readable message */
function runTool(cmd, args, env, input) {
  return new Promise((ok, no) => {
    const child = spawn(cmd, args, { env, stdio: [input ? "pipe" : "ignore", "ignore", "pipe"] });
    let err = "";
    child.stderr.on("data", (d) => (err += d).length > 8000 && (err = err.slice(-8000)));
    child.on("error", (e) => no(bad(e.code === "ENOENT" ? `${cmd} isn't installed where DB Studio runs (the Docker image has it)` : e.message, 501)));
    child.on("close", (code) => (code === 0 ? ok(err) : no(bad(cleanToolError(err) || `${cmd} exited ${code}`))));
    if (input) {
      input.on("error", () => child.kill());
      child.stdin.on("error", () => {}); // tool exited early: its stderr says why
      input.pipe(child.stdin);
    }
  });
}
/* Load SQL into a database with psql, one transaction, stopping at the first error. Custom-format input is turned
   into SQL by pg_restore first. A newer pg_dump writes settings an older server doesn't know (pg_dump 17+:
   SET transaction_timeout); those header lines are dropped on the way in. */
const NEWER_SETTINGS = /^SET transaction_timeout = 0;\n/gm;
function headerFilter() {
  let seen = 0;
  return new Transform({
    transform(chunk, _enc, done) {
      if (seen > 65536) return done(null, chunk);
      seen += chunk.length;
      done(null, Buffer.from(chunk.toString("utf8").replace(NEWER_SETTINGS, "")));
    },
  });
}
async function loadSql(database, input, { custom = false, clean = false } = {}) {
  let src = input;
  let restoring = null;
  if (custom) {
    const pr = spawn("pg_restore", ["--no-owner", "--no-privileges", ...(clean ? ["--clean", "--if-exists"] : []), "-f", "-"], { stdio: ["pipe", "pipe", "pipe"] });
    let err = "";
    pr.stderr.on("data", (d) => (err += d));
    pr.stdin.on("error", () => {});
    input.on("error", () => pr.kill());
    input.pipe(pr.stdin);
    restoring = new Promise((ok, no) => pr.on("close", (c) => (c === 0 ? ok() : no(bad(cleanToolError(err) || "Not a pg_dump custom-format file")))).on("error", (e) => no(bad(e.code === "ENOENT" ? "pg_restore isn't installed where DB Studio runs" : e.message, 501))));
    src = pr.stdout;
  }
  const loading = runTool("psql", ["-q", "-X", "-v", "ON_ERROR_STOP=1", "--single-transaction"], pgEnv(database), src.pipe(headerFilter()));
  const [out] = await Promise.all([loading, restoring]);
  return out;
}
const cleanToolError = (err) => err.split("\n").filter((l) => /error|fatal/i.test(l)).slice(0, 5).join("\n").trim() || err.trim().split("\n").slice(-3).join("\n");

/* ---------- branches: a full copy of the database to try something on, then throw away ----------
   Copied with pg_dump | psql (CREATE DATABASE … TEMPLATE would need every other connection to the source closed).
   Marked with a database comment, so only databases DB Studio made can be listed, opened or dropped here. */
const BRANCH_MARK = "DB Studio branch";
const BRANCH_NAME = /^[a-z][a-z0-9_]{0,40}$/;
async function listBranches() {
  const r = await main.query(
    `select datname as name, pg_database_size(oid)::text as bytes, shobj_description(oid, 'pg_database') as note
     from pg_database where shobj_description(oid, 'pg_database') like $1 order by datname`,
    [BRANCH_MARK + "%"],
  );
  return { main: MAIN_DB, current: me().session?.db || MAIN_DB, branches: r.rows };
}
async function isBranch(name) {
  return (await main.query("select 1 from pg_database where datname = $1 and shobj_description(oid, 'pg_database') like $2", [name, BRANCH_MARK + "%"])).rowCount === 1;
}
async function makeDatabase(name, note) {
  if (!BRANCH_NAME.test(name)) throw bad("Name: lower-case letters, digits and _, starting with a letter");
  if ((await main.query("select 1 from pg_database where datname = $1", [name])).rowCount) throw bad(`A database named ${name} already exists`);
  try {
    await main.query(`create database ${qi(name)}`);
  } catch (e) {
    throw bad(e.code === "42501" ? "The database role in DATABASE_URL may not create databases (needs CREATEDB)" : e.message, 403);
  }
  await main.query(`comment on database ${qi(name)} is ${"'" + note.replace(/'/g, "''") + "'"}`);
}
async function dropDatabase(name) {
  if (name === MAIN_DB || !(await isBranch(name))) throw bad("Only branches made by DB Studio can be dropped", 403); // last line of defence
  for (const [t, s] of sessions) if (s.db === name) { if (s.tx) await closeTx(s, "rollback"); s.db = null; saveSession(t, s); }
  const p = branchPools.get(name);
  if (p) {
    branchPools.delete(name);
    await p.end().catch(() => {});
  }
  for (const k of Object.keys(LOGINS)) {
    const lp = loginPools.get(k + "|" + name);
    loginPools.delete(k + "|" + name);
    loginReady.delete("db|" + name);
    if (lp) await lp.raw.end().catch(() => {});
  }
  await main.query("select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()", [name]);
  await main.query(`drop database if exists ${qi(name)}`);
}
async function branches(body) {
  const s = me().session;
  if (body.action !== "use" && me().role !== "admin") throw bad("Only admins can create or drop branches", 403);
  const name = String(body.name || "");
  if (body.action === "use") {
    if (name && name !== MAIN_DB && !(await isBranch(name))) throw bad("No such branch", 404);
    if (s.tx) await closeTx(s, "rollback");
    s.db = name && name !== MAIN_DB ? name : null;
    saveSession(me().token, s);
    return listBranches();
  }
  if (READ_ONLY) throw bad("Read-only mode: branches are disabled", 403);
  if (body.action === "create") {
    const from = s.db || MAIN_DB;
    await makeDatabase(name, `${BRANCH_MARK} of ${from}, made by ${s.user} at ${new Date().toISOString()}`);
    try {
      const dump = spawn("pg_dump", ["--format=plain", "--no-owner", "--no-privileges"], { env: pgEnv(from), stdio: ["ignore", "pipe", "pipe"] });
      let derr = "";
      dump.stderr.on("data", (d) => (derr += d));
      const dumped = new Promise((ok, no) => dump.on("close", (c) => (c === 0 ? ok() : no(bad(cleanToolError(derr) || "pg_dump failed")))).on("error", (e) => no(bad(e.message, 501))));
      await Promise.all([dumped, loadSql(name, dump.stdout)]);
    } catch (e) {
      await dropDatabase(name).catch(() => {});
      throw e;
    }
    return listBranches();
  }
  if (body.action === "drop") {
    if (!(await isBranch(name))) throw bad("Only branches made by DB Studio can be dropped here", 403);
    await dropDatabase(name);
    return listBranches();
  }
  throw bad("action: use, create or drop");
}

/* ---------- restore: a .sql (plain) or .dump (custom) file, into the open database or a new one ----------
   Always asks for the person's own password (header x-dbc-password), whatever the safe mode. Both formats load
   through psql in one transaction that stops at the first error (loadSql). */
async function restore(req, res, ip, url) {
  const sp = url.searchParams;
  const s = me().session;
  const u = await getUser(s.user);
  const pw = req.headers["x-dbc-password"];
  if (!pw || !u || !(await checkPw(u.pw, decodeURIComponent(String(pw))))) return send(res, 403, { error: "Wrong password" }, SEC);
  if (READ_ONLY) return send(res, 403, { error: "Read-only mode: restore is disabled" }, SEC);
  const file = sp.get("file");
  const format = sp.get("format") === "custom" || (file && file.endsWith(".dump")) ? "custom" : "plain";
  const target = sp.get("target") === "new" ? String(sp.get("name") || "") : s.db || MAIN_DB;
  let input = req;
  if (file) {
    const fp = backupPath(file);
    input = fs.createReadStream(fp);
    req.resume();
  }
  const label = (file || "upload") + " → " + target + (sp.get("clean") === "1" ? " (clean)" : "");
  let created = false; // only a database this request made may be dropped on failure
  try {
    if (sp.get("target") === "new") {
      await makeDatabase(target, `${BRANCH_MARK} restored from ${file || "an upload"} by ${s.user} at ${new Date().toISOString()}`);
      created = true;
    }
    const out = await loadSql(target, input, { custom: format === "custom", clean: sp.get("clean") === "1" });
    await logAct(ip, "restore", target, label, true);
    loginReady.delete("db|" + target); // the dump may have replaced DB Studio's rights and triggers there: set them again on next use
    actReady = null; // a restore can replace the console's own tables
    settingsCache = null;
    return send(res, 200, { ok: true, target, warnings: out.trim().split("\n").filter(Boolean).slice(0, 20) }, SEC);
  } catch (e) {
    if (created) await dropDatabase(target).catch(() => {});
    await logAct(ip, "restore", target, label, false, e.message);
    return send(res, e.status || 400, { error: e.message }, SEC);
  }
}

/* ---------- scheduled backups: custom-format dumps of the main database into DBCONSOLE_BACKUP_DIR ----------
   Schedule and retention live in dbconsole.settings (backupHours: 0 = off, backupKeep). A one-minute tick checks
   whether the newest file is older than the interval. ponytail: one process, one scheduler; two DB Studio
   instances on the same folder would both run it */
const BACKUP_DIR = process.env.DBCONSOLE_BACKUP_DIR || "";
const BACKUP_FILE = /^[a-z0-9_.-]+-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}\.dump$/i;
function backupPath(name) {
  if (!BACKUP_DIR) throw bad("Scheduled backups aren't set up (DBCONSOLE_BACKUP_DIR)", 404);
  if (!BACKUP_FILE.test(name || "")) throw bad("No such backup", 404);
  const fp = path.join(BACKUP_DIR, name);
  if (!fs.existsSync(fp)) throw bad("No such backup", 404);
  return fp;
}
function backupFiles() {
  if (!BACKUP_DIR || !fs.existsSync(BACKUP_DIR)) return [];
  return fs.readdirSync(BACKUP_DIR).filter((f) => BACKUP_FILE.test(f)).map((name) => {
    const st = fs.statSync(path.join(BACKUP_DIR, name));
    return { name, bytes: st.size, at: st.mtime.toISOString() };
  }).sort((a, b) => (a.at < b.at ? 1 : -1));
}
let backupRunning = null;
async function runBackup(why) {
  if (backupRunning) return backupRunning;
  backupRunning = (async () => {
    const name = `${MAIN_DB}-${stampNow()}.dump`;
    const fp = path.join(BACKUP_DIR, name);
    try {
      fs.mkdirSync(BACKUP_DIR, { recursive: true });
      await runTool("pg_dump", ["--format=custom", "--no-owner", "--no-privileges", "--file=" + fp + ".part"], pgEnv(MAIN_DB));
      fs.renameSync(fp + ".part", fp);
      const keep = Math.max(1, Number((await settings()).backupKeep) || 7);
      for (const old of backupFiles().slice(keep)) fs.rmSync(path.join(BACKUP_DIR, old.name), { force: true });
      await logAct("scheduler", "backup", name, why, true);
      return name;
    } catch (e) {
      fs.rmSync(fp + ".part", { force: true });
      await logAct("scheduler", "backup", name, why, false, e.message);
      throw e;
    } finally {
      backupRunning = null;
    }
  })();
  return backupRunning;
}
async function backupTick() {
  const hours = Number((await settings()).backupHours) || 0;
  if (!BACKUP_DIR || !hours || backupRunning) return;
  const last = backupFiles()[0];
  if (!last || Date.now() - Date.parse(last.at) >= hours * 3600e3) await runBackup("every " + hours + " h").catch((e) => console.error("dbconsole scheduled backup:", e.message));
}
async function backups(body) {
  const set = await settings();
  const info = () => ({
    configured: !!BACKUP_DIR,
    dir: BACKUP_DIR,
    hours: Number(set.backupHours) || 0,
    keep: Number(set.backupKeep) || 7,
    running: !!backupRunning,
    files: backupFiles(),
  });
  if (!body || !body.action) return info();
  if (me().role !== "admin") throw bad("Only admins can do this", 403);
  if (!BACKUP_DIR) throw bad("Set DBCONSOLE_BACKUP_DIR to keep backups on the server (the Docker setup does)", 409);
  if (body.action === "run") {
    await runBackup("by " + me().user);
  } else if (body.action === "delete") {
    fs.rmSync(backupPath(body.name));
  } else if (body.action === "schedule") {
    const hours = Number(body.hours), keep = Number(body.keep);
    if (![0, 1, 6, 12, 24, 168].includes(hours)) throw bad("Every: off, 1, 6, 12, 24 or 168 hours");
    if (!Number.isInteger(keep) || keep < 1 || keep > 365) throw bad("Keep: 1 to 365 backups");
    for (const [k, v] of [["backupHours", hours], ["backupKeep", keep]])
      await main.query("insert into dbconsole.settings (key, value) values ($1, $2) on conflict (key) do update set value = $2", [k, String(v)]);
    settingsCache = null;
    Object.assign(set, await settings());
  } else throw bad("action: run, delete or schedule");
  return info();
}
function backupDownload(req, res, ip, url) {
  let fp;
  try {
    fp = backupPath(url.searchParams.get("name"));
  } catch (e) {
    return send(res, e.status || 400, { error: e.message }, SEC);
  }
  const name = path.basename(fp);
  res.writeHead(200, { ...SEC, "content-type": "application/octet-stream", "content-length": fs.statSync(fp).size, "content-disposition": `attachment; filename="${name}"`, "cache-control": "no-store" });
  fs.createReadStream(fp).pipe(res);
  logAct(ip, "backup", name, "downloaded", true);
}

/* ---------- point-in-time recovery: read-only status of WAL archiving ---------- */
async function wal() {
  const q = async (sql) => {
    try {
      return (await pool.query(sql)).rows;
    } catch (e) {
      return { error: e.message };
    }
  };
  const settingRows = await q(
    `select name, setting, unit from pg_settings where name in ('wal_level', 'archive_mode', 'archive_command', 'archive_library', 'archive_timeout', 'max_wal_senders', 'summarize_wal')`,
  );
  const st = Array.isArray(settingRows) ? Object.fromEntries(settingRows.map((r) => [r.name, r.setting + (r.unit && r.setting !== "0" ? " " + r.unit : "")])) : {};
  const archiver = await q(`select archived_count::text, last_archived_wal, last_archived_time, failed_count::text, last_failed_wal, last_failed_time, stats_reset from pg_stat_archiver`);
  const lsn = await q(`select pg_current_wal_lsn()::text as lsn, pg_walfile_name(pg_current_wal_lsn()) as file`);
  const slots = await q(`select slot_name, slot_type, active, restart_lsn::text from pg_replication_slots`);
  const archiving = st.archive_mode && st.archive_mode !== "off" && ((st.archive_command && st.archive_command !== "(disabled)" && st.archive_command !== "") || st.archive_library);
  const a = Array.isArray(archiver) ? archiver[0] : null;
  return {
    settings: st,
    archiver: a,
    current: Array.isArray(lsn) ? lsn[0] : null,
    slots: Array.isArray(slots) ? slots : [],
    verdict: !archiving ? "off" : a && Number(a.failed_count) > 0 && (!a.last_archived_time || a.last_failed_time > a.last_archived_time) ? "failing" : "on",
  };
}

/* columns whose every value is NULL or '' (one scan; big tables on a 5 % sample) */
async function emptyCols(body) {
  const meta = await tableMeta(body.schema, body.name);
  if (!meta.columns.length) return { empty: [], sampled: false };
  const sampled = meta.kind !== "v" && meta.kind !== "f" && meta.est != null && Number(meta.est) > 100000;
  const counts = meta.columns.map((c, i) => `count(nullif(${qi(c.name)}::text, '')) as c${i}`).join(", ");
  const r = await pool.query(`select count(*) as n, ${counts} from ${qi(meta.schema)}.${qi(meta.name)}${sampled ? " tablesample system (5)" : ""}`);
  const row = r.rows[0];
  if (Number(row.n) === 0) return { empty: [], sampled }; // no rows: nothing to call empty
  return { empty: meta.columns.filter((_, i) => Number(row["c" + i]) === 0).map((c) => c.name), sampled };
}

/* rows elsewhere that point at one row of this table, per foreign key; counts stop at 1001 ("1000+") */
async function referencing(body) {
  const meta = await tableMeta(body.schema, body.name);
  if (!meta.primaryKey.length) throw bad("Table has no primary key");
  const from = `${qi(meta.schema)}.${qi(meta.name)}`;
  const wp = [];
  const row = (await pool.query({ text: `select ${selectList(meta)} from ${from} where ${pkWhere(meta, body.pk, wp)}`, values: wp, types: RAW })).rows[0];
  if (!row) throw bad("Row not found", 404);
  const fks = await pool.query(
    `select n.nspname as schema, c.relname as name, k.conname as "fkName",
            array(select a.attname::text from unnest(k.conkey) with ordinality x(n, i) join pg_attribute a on a.attrelid = k.conrelid and a.attnum = x.n order by x.i) as columns,
            array(select a.attname::text from unnest(k.confkey) with ordinality x(n, i) join pg_attribute a on a.attrelid = k.confrelid and a.attnum = x.n order by x.i) as "refColumns"
     from pg_constraint k join pg_class c on c.oid = k.conrelid join pg_namespace n on n.oid = c.relnamespace
     where k.contype = 'f' and k.confrelid = $1::regclass order by 1, 2, 3`,
    [from],
  );
  const refs = [];
  for (const fk of fks.rows) {
    const values = fk.refColumns.map((c) => row[c]);
    if (values.some((v) => v == null)) continue; // a NULL key matches nothing
    const where = fk.columns.map((c, i) => `${qi(c)} = $${i + 1}`).join(" and ");
    const n = await pool.query({ text: `select count(*)::int as n from (select 1 from ${qi(fk.schema)}.${qi(fk.name)} where ${where} limit 1001) x`, values });
    refs.push({ ...fk, count: n.rows[0].n, filters: fk.columns.map((col, i) => ({ col, op: "=", value: values[i] })) });
  }
  return { refs };
}

/* TRUNCATE: the gate has already checked protected tables and the confirmation */
async function truncatePlan(body) {
  if (body.dryRun) throw bad("Emptying a table has no preview"); // a "preview" resent with confirmed: true must not empty it
  const meta = await tableMeta(body.schema, body.name);
  if (meta.kind !== "r" && meta.kind !== "p") throw bad("Only tables can be emptied");
  const from = `${qi(meta.schema)}.${qi(meta.name)}`;
  const sql = `truncate table ${from}${body.restartIdentity ? " restart identity" : ""}${body.cascade ? " cascade" : ""}`;
  /* with cascade, every table that references it (transitively) is emptied too */
  const tables = body.cascade
    ? (await pool.query(
        `with recursive t(oid) as (select $1::regclass::oid union select k.conrelid from pg_constraint k join t on k.confrelid = t.oid where k.contype = 'f')
         select n.nspname as schema, c.relname as name from t join pg_class c on c.oid = t.oid join pg_namespace n on n.oid = c.relnamespace`,
        [from],
      )).rows
    : [{ schema: meta.schema, name: meta.name }];
  for (const t of tables) {
    const hit = PROTECTED.find((p) => p === t.name || p === t.schema + "." + t.name);
    if (hit) throw bad(`${hit} is protected: DB Studio won’t drop, truncate, rename or empty it (DBCONSOLE_PROTECTED lists protected tables).`, 403);
  }
  return { meta, sql, tables };
}
async function truncateTable(body) {
  if (ro()) throw bad(roWhy("writes are disabled"), 403);
  const { sql } = await truncatePlan(body);
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("set local lock_timeout = '5s'");
    await client.query(sql);
    await client.query("commit");
    return { ok: true };
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e.status ? e : bad(e.message);
  } finally {
    client.release();
  }
}

/* sidebar search: names of tables, views, columns, functions, indexes, constraints, triggers, enums, sequences */
async function search(_b, ctx) {
  const q = String(ctx.url.searchParams.get("q") || "").trim();
  if (q.length < 2) return { results: [] };
  const like = "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
  const r = await pool.query(
    `select kind, schema, name, "table", detail from (
       select case c.relkind when 'v' then 'view' when 'm' then 'matview' when 'S' then 'sequence' else 'table' end as kind,
              n.nspname as schema, c.relname as name, null as "table", null as detail
       from pg_class c join pg_namespace n on n.oid = c.relnamespace
       where c.relkind in ('r','p','f','v','m','S') and c.relname ilike $1 and ${userSchema("n.nspname")}
       union all
       select 'column', n.nspname, a.attname, c.relname, format_type(a.atttypid, a.atttypmod)
       from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
       where c.relkind in ('r','p','f','v','m') and a.attnum > 0 and not a.attisdropped and a.attname ilike $1 and ${userSchema("n.nspname")}
       union all
       select 'function', n.nspname, p.proname, null, pg_get_function_identity_arguments(p.oid)
       from pg_proc p join pg_namespace n on n.oid = p.pronamespace
       where p.proname ilike $1 and ${userSchema("n.nspname")}
         and not exists (select 1 from pg_depend d where d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e')
       union all
       select 'index', n.nspname, ic.relname, tc.relname, null
       from pg_index i join pg_class ic on ic.oid = i.indexrelid join pg_class tc on tc.oid = i.indrelid join pg_namespace n on n.oid = ic.relnamespace
       where ic.relname ilike $1 and ${userSchema("n.nspname")}
       union all
       select 'constraint', n.nspname, k.conname, c.relname, null
       from pg_constraint k join pg_class c on c.oid = k.conrelid join pg_namespace n on n.oid = c.relnamespace
       where k.conname ilike $1 and ${userSchema("n.nspname")}
       union all
       select 'trigger', n.nspname, t.tgname, c.relname, null
       from pg_trigger t join pg_class c on c.oid = t.tgrelid join pg_namespace n on n.oid = c.relnamespace
       where not t.tgisinternal and t.tgname ilike $1 and ${userSchema("n.nspname")}
       union all
       select 'enum', n.nspname, t.typname, null, (select string_agg(e.enumlabel, ', ' order by e.enumsortorder) from pg_enum e where e.enumtypid = t.oid)
       from pg_type t join pg_namespace n on n.oid = t.typnamespace
       where t.typtype = 'e' and t.typname ilike $1 and ${userSchema("n.nspname")}
     ) h
     order by lower(name) = lower($2) desc, kind not in ('table', 'view', 'matview'), schema, name, "table" nulls first
     limit 60`,
    [like, q],
  );
  return { results: r.rows.map((x) => Object.fromEntries(Object.entries(x).filter(([, v]) => v != null))) };
}

/* ---------- Phase 5: schema diff, migration history, data compare, schema export ---------- */

/* only main or a DB Studio branch can be read or changed through these routes */
async function dbPool(db) {
  if (db != null && typeof db !== "string") throw bad("db must be a database name");
  if (db && db !== MAIN_DB && !(await isBranch(db))) throw bad(`No such database: ${db} is neither ${MAIN_DB} nor a DB Studio branch`, 404);
  return poolFor(db);
}
const dbLabel = (side) => (side.db || MAIN_DB) + "." + side.schema;
/* not created by an extension (classid: the catalog the object lives in) */
const notExt = (cls, oid) => `not exists (select 1 from pg_depend e where e.classid = '${cls}'::regclass and e.objid = ${oid} and e.deptype = 'e')`;

/* the catalog of one schema in the snapshot format of docs/dbconsole-phase5-contract.md. search_path is emptied
   for the read, so every pg_get_*def and format_type qualifies the names it prints ("public".t, not t).
   ponytail: partitions (relispartition) and foreign tables are left out; the diff treats partitioned parents as tables */
async function snapshot(db, schema) {
  if (typeof schema !== "string" || !schema) throw bad("schema is required");
  const client = await (await dbPool(db)).connect();
  try {
    await client.query("begin read only");
    await client.query("set local search_path = ''");
    const q = async (text) => (await client.query(text, [schema])).rows;
    const ns = await q(`select oid from pg_namespace where nspname = $1`);
    if (!ns.length) throw bad(`Schema ${schema} not found in ${db || MAIN_DB}`, 404);
    const rel = `c.relnamespace = (select oid from pg_namespace where nspname = $1) and ${notExt("pg_class", "c.oid")}`;
    const snap = { schema, tables: {}, views: {}, functions: {}, enums: {}, domains: {}, sequences: {}, extensions: [] };
    for (const t of await q(`select c.relname as name, c.relkind as kind, obj_description(c.oid, 'pg_class') as comment
                             from pg_class c where ${rel} and c.relkind in ('r','p') and not c.relispartition order by c.relname`))
      snap.tables[t.name] = { kind: t.kind === "p" ? "partitioned" : "table", comment: t.comment, columns: [], constraints: [], indexes: [], triggers: [] };
    const tableIn = `c.relkind in ('r','p') and not c.relispartition and ${rel}`;
    for (const r of await q(`select c.relname as t, a.attname as name, format_type(a.atttypid, a.atttypmod) as type, not a.attnotnull as nullable,
                                    case when a.attgenerated = '' then pg_get_expr(d.adbin, d.adrelid) end as "default",
                                    case a.attidentity when 'a' then 'always' when 'd' then 'by default' end as identity,
                                    case when a.attgenerated <> '' then pg_get_expr(d.adbin, d.adrelid) end as generated,
                                    col_description(a.attrelid, a.attnum) as comment
                             from pg_attribute a join pg_class c on c.oid = a.attrelid left join pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
                             where ${tableIn} and a.attnum > 0 and not a.attisdropped order by c.relname, a.attnum`)) {
      const { t, ...col } = r;
      snap.tables[t]?.columns.push(col);
    }
    for (const r of await q(`select c.relname as t, k.conname as name, k.contype as type, pg_get_constraintdef(k.oid) as def
                             from pg_constraint k join pg_class c on c.oid = k.conrelid
                             where ${tableIn} and k.contype in ('p','u','f','c','x') and k.conislocal order by c.relname, k.conname`))
      snap.tables[r.t]?.constraints.push({ name: r.name, type: r.type, def: r.def });
    for (const r of await q(`select c.relname as t, ic.relname as name, pg_get_indexdef(i.indexrelid) as def,
                                    exists (select 1 from pg_constraint k where k.conindid = i.indexrelid and k.conrelid = i.indrelid) as constraint
                             from pg_index i join pg_class c on c.oid = i.indrelid join pg_class ic on ic.oid = i.indexrelid
                             where ${tableIn} order by c.relname, ic.relname`))
      snap.tables[r.t]?.indexes.push({ name: r.name, def: r.def, constraint: r.constraint });
    for (const r of await q(`select c.relname as t, tg.tgname as name, pg_get_triggerdef(tg.oid) as def, tg.tgenabled <> 'D' as enabled
                             from pg_trigger tg join pg_class c on c.oid = tg.tgrelid
                             where ${tableIn} and not tg.tgisinternal and tg.tgparentid = 0 order by c.relname, tg.tgname`))
      snap.tables[r.t]?.triggers.push({ name: r.name, def: r.def, enabled: r.enabled });
    for (const r of await q(`select c.relname as name, case c.relkind when 'v' then 'view' else 'materialized view' end as kind,
                                    pg_get_viewdef(c.oid, true) as def, obj_description(c.oid, 'pg_class') as comment
                             from pg_class c where ${rel} and c.relkind in ('v','m') order by c.relname`))
      snap.views[r.name] = { kind: r.kind, def: r.def, comment: r.comment };
    for (const r of await q(`select p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' as key, case p.prokind when 'p' then 'procedure' else 'function' end as kind,
                                    pg_get_functiondef(p.oid) as def, obj_description(p.oid, 'pg_proc') as comment
                             from pg_proc p where p.pronamespace = (select oid from pg_namespace where nspname = $1) and p.prokind in ('f','p')
                               and ${notExt("pg_proc", "p.oid")} order by 1`))
      snap.functions[r.key] = { kind: r.kind, def: r.def, comment: r.comment };
    const typeIn = (tt) => `t.typnamespace = (select oid from pg_namespace where nspname = $1) and t.typtype = '${tt}' and ${notExt("pg_type", "t.oid")}`;
    for (const r of await q(`select t.typname as name, array(select enumlabel::text from pg_enum where enumtypid = t.oid order by enumsortorder) as labels,
                                    obj_description(t.oid, 'pg_type') as comment
                             from pg_type t where ${typeIn("e")} order by t.typname`))
      snap.enums[r.name] = { labels: r.labels, comment: r.comment };
    for (const r of await q(`select t.typname as name, format_type(t.typbasetype, t.typtypmod) as base, t.typnotnull as notnull, t.typdefault as dflt,
                                    case when t.typcollation <> 0 and t.typcollation <> bt.typcollation then (select quote_ident(cn.nspname) || '.' || quote_ident(co.collname)
                                      from pg_collation co join pg_namespace cn on cn.oid = co.collnamespace where co.oid = t.typcollation) end as coll,
                                    array(select 'constraint ' || quote_ident(conname) || ' ' || pg_get_constraintdef(oid) from pg_constraint where contypid = t.oid order by conname) as checks,
                                    obj_description(t.oid, 'pg_type') as comment
                             from pg_type t join pg_type bt on bt.oid = t.typbasetype where ${typeIn("d")} order by t.typname`))
      snap.domains[r.name] = {
        def: `create domain ${qi(schema)}.${qi(r.name)} as ${r.base}${r.coll ? " collate " + r.coll : ""}${r.dflt != null ? " default " + r.dflt : ""}${r.notnull ? " not null" : ""}${r.checks.map((c) => " " + c).join("")}`,
        comment: r.comment,
      };
    /* identity sequences belong to their column (deptype 'i'): left out */
    for (const r of await q(`select c.relname as name, format_type(s.seqtypid, null) as type, s.seqincrement as inc, s.seqmin as min, s.seqmax as max, s.seqstart as start,
                                    s.seqcache as cache, s.seqcycle as cycle,
                                    (select tc.relname || '.' || a.attname from pg_depend d join pg_class tc on tc.oid = d.refobjid
                                       join pg_attribute a on a.attrelid = d.refobjid and a.attnum = d.refobjsubid
                                     where d.classid = 'pg_class'::regclass and d.objid = c.oid and d.refclassid = 'pg_class'::regclass and d.deptype = 'a' limit 1) as "ownedBy"
                             from pg_class c join pg_sequence s on s.seqrelid = c.oid where ${rel} and c.relkind = 'S'
                               and not exists (select 1 from pg_depend d where d.classid = 'pg_class'::regclass and d.objid = c.oid and d.deptype = 'i') order by c.relname`))
      snap.sequences[r.name] = {
        def: `create sequence ${qi(schema)}.${qi(r.name)} as ${r.type} increment by ${r.inc} minvalue ${r.min} maxvalue ${r.max} start with ${r.start} cache ${r.cache}${r.cycle ? " cycle" : " no cycle"}`,
        ownedBy: r.ownedBy,
      };
    snap.extensions = (await client.query("select extname from pg_extension where extname <> 'plpgsql' order by 1")).rows.map((r) => r.extname);
    return snap;
  } finally {
    await client.query("rollback").catch(() => {});
    client.release();
  }
}
const emptySnapshot = (schema) => ({ schema, tables: {}, views: {}, functions: {}, enums: {}, domains: {}, sequences: {}, extensions: [] });
const sha256 = (s) => crypto.createHash("sha256").update(String(s), "utf8").digest("hex");
const side = (s, what) => {
  if (!s || typeof s !== "object" || typeof s.schema !== "string" || !s.schema) throw bad(`${what}: {db?, schema} is required`);
  return { db: s.db || null, schema: s.schema };
};
/* POST /api/diff: statements that make `to` (the target) look like `from` (the source) */
async function diff(body) {
  const from = side(body.from, "from"), to = side(body.to, "to");
  const [a, b] = await Promise.all([snapshot(from.db, from.schema), snapshot(to.db, to.schema)]);
  const r = diffSchemas(a, b, { targetSchema: to.schema });
  const script = scriptOf(r);
  return { statements: r.statements, warnings: r.warnings, script, hash: sha256(script), fromLabel: dbLabel(from), toLabel: dbLabel(to) };
}
/* protected tables: no statement of a diff may drop or alter one (bare names match any schema, like DBCONSOLE_PROTECTED) */
function protectedTouch(sql) {
  const hit = protectedHit(sql, PROTECTED);
  if (hit) return hit;
  const { keyword, masked } = classify(sql);
  if (!/^(alter|drop|truncate)$/.test(keyword)) return "";
  return PROTECTED.find((full) => {
    const name = full.includes(".") ? full.split(".").pop() : full;
    return new RegExp(`(^|[\\s,.(])(?:"${name}"|${name})($|[\\s,;)])`).test(masked);
  }) || "";
}
/* the diff recomputed on the server: the client only says which statements (pick) of the script it reviewed (expect) */
async function diffPlan(body) {
  const d = await diff(body);
  if (typeof body.expect !== "string" || body.expect.toLowerCase() !== d.hash) throw bad("The schemas changed since you looked: compare again", 409);
  const pick = body.pick == null ? d.statements.map((_, i) => i) : body.pick;
  if (!Array.isArray(pick) || !pick.every((i) => Number.isInteger(i) && i >= 0 && i < d.statements.length)) throw bad("pick: indexes of the statements to apply");
  const picked = [...new Set(pick)].sort((x, y) => x - y).map((i) => d.statements[i]);
  if (!picked.length) throw bad("Nothing to apply: the schemas are identical, or no statement was picked");
  for (const s of picked) {
    const hit = protectedTouch(s.sql);
    if (hit) throw bad(PROT_MSG(hit) + ": statement refused: " + s.sql.slice(0, 200), 403);
  }
  return { ...d, picked, all: picked.length === d.statements.length };
}
const plans = new WeakMap(); // request body → plan worked out by the gate, so the handler doesn't diff twice
async function diffApply(body) {
  if (ro()) throw bad(roWhy("schema changes are disabled"), 403);
  const plan = plans.get(body) || (await diffPlan(body));
  const to = side(body.to, "to");
  const client = await (await dbPool(to.db)).connect();
  const sql = plan.picked.map((s) => s.sql.replace(/;\s*$/, "")).join(";\n\n") + ";";
  try {
    await client.query("begin");
    await client.query("set local lock_timeout = '5s'");
    await client.query("set local statement_timeout = '10min'");
    const before = await protSnapshot(client);
    for (const [i, s] of plan.picked.entries()) {
      try {
        await client.query({ text: s.sql, queryMode: "extended" }); // one statement each
      } catch (e) {
        throw Object.assign(bad(`Statement ${i + 1} of ${plan.picked.length} failed: ${e.message}`), { extra: { detail: e.detail, hint: e.hint, sql: s.sql } });
      }
    }
    const after = new Set(await protSnapshot(client));
    if (!before.every((c) => after.has(c))) throw bad("This change would drop or alter a protected table (DBCONSOLE_PROTECTED), for example through cascade: nothing was changed", 403);
    await client.query(body.dryRun ? "rollback" : "commit");
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  const label = `${plan.fromLabel} → ${plan.toLabel}` + (plan.all ? "" : ` (${plan.picked.length} of ${plan.statements.length} statements)`);
  return { applied: !body.dryRun, statements: plan.picked.length, sql, label, database: to.db || MAIN_DB };
}

/* ---------- migration history: every schema change made through the console, in dbconsole.migrations (main) ---------- */
const DDL_KEYWORDS = new Set(["create", "alter", "drop", "comment", "grant", "revoke"]);
/* the schema-changing statements of a SQL text (truncate and data changes are not migrations), or null */
function ddlOf(sql) {
  const text = String(sql || "");
  const out = statements(text).map((s) => text.slice(s.from, s.to)).filter((t) => DDL_KEYWORDS.has(classify(t).keyword));
  return out.length ? out : null;
}
const firstLine = (s) => String(s).replace(/\s+/g, " ").trim().slice(0, 120);
/* never throws: a history that can't be written must not fail the change that was just made */
async function recordMigration(source, label, sql, database) {
  try {
    await ensureActivity();
    await main.query("insert into dbconsole.migrations (username, database, source, label, sql) values ($1, $2, $3, $4, $5)", [
      me().user || null, database || me().session?.db || MAIN_DB, source, label ? String(label).slice(0, 500) : null, String(sql),
    ]);
  } catch (e) {
    console.error(`dbconsole migration (not stored: ${e.message}):`, source, label);
  }
}
/* route → [source, label, sql, database?] for a successful call that changed the schema */
const RECORDED = {
  "/api/ddl": (b, r) => {
    if (!r.applied) return null;
    const ops = Array.isArray(b.ops) ? b.ops : [b];
    return ["ddl", [...new Set(ops.map((o) => o?.op))].join(", ") + (tbl(ops[0]) ? " · " + tbl(ops[0]) : ops[0]?.schema ? " · " + ops[0].schema : ""), r.sql];
  },
  "/api/reorder": (b, r) => (r.applied ? ["reorder", "reorder columns · " + tbl(b), r.sql] : null),
  "/api/diff/apply": (b, r) => (r.applied ? ["diff", r.label, r.sql, r.database] : null),
  "/api/copytable": (b, r) => (r.sql ? ["copytable", r.label, r.sql, r.database] : null),
  "/api/sql": (b, r) => {
    if (r.tx?.open) return null; // inside a transaction: recorded on commit (tx)
    const list = ddlOf(b.sql);
    return list && ["sql", firstLine(redactSql(list[0])) + (list.length > 1 ? ` (+${list.length - 1} more)` : ""), redactSql(list.join(";\n") + ";")];
  },
};
function migrationFilter(sp) {
  const where = [], params = [];
  const add = (cond, v) => (params.push(v), where.push(cond.replace("?", "$" + params.length)));
  if (sp.get("database")) add("database = ?", sp.get("database"));
  for (const [k, op] of [["from", ">="], ["to", "<="], ["before", "<"]]) {
    const v = sp.get(k);
    if (!v) continue;
    if (/^\d+$/.test(v)) add(`id ${op} ?::bigint`, v);
    else if (k !== "before" && !Number.isNaN(Date.parse(v))) add(`at ${op} ?::timestamptz`, v);
    else throw bad(`${k}: a migration id${k === "before" ? "" : " or a date"}`);
  }
  return { where: where.length ? "where " + where.join(" and ") : "", params };
}
async function migrations(_b, ctx) {
  const sp = ctx.url.searchParams;
  const limit = Math.min(Math.max(1, Number(sp.get("limit")) || 50), 500);
  try {
    await ensureActivity();
  } catch (e) {
    return { available: false, error: e.message, rows: [] };
  }
  const f = migrationFilter(sp);
  const r = await main.query(`select id::text, at, username, database, source, label, sql from dbconsole.migrations m ${f.where} order by m.id desc limit ${limit}`, f.params);
  return { available: true, rows: r.rows };
}
async function migrationsAction(body) {
  if (body.action !== "delete") throw bad("action: delete");
  const ids = body.ids;
  if (!Array.isArray(ids) || !ids.length || ids.length > 10000 || !ids.every((i) => /^\d+$/.test(String(i)))) throw bad("ids: the migration ids to delete");
  await ensureActivity();
  const r = await main.query("delete from dbconsole.migrations where id = any($1::bigint[])", [ids.map(String)]);
  return { deleted: r.rowCount };
}
/* GET /api/migrations/export?from&to&database: the history as one .sql file, oldest first */
async function migrationsExport(res, url) {
  await ensureActivity();
  const f = migrationFilter(url.searchParams);
  const r = await main.query(`select id, to_char(at at time zone 'UTC', 'YYYY-MM-DD HH24:MI') as at, username, database, source, label, sql
                              from dbconsole.migrations ${f.where} order by id limit 10000`, f.params);
  const one = (m) => `-- migration ${String(m.id).padStart(4, "0")} · ${m.at} UTC · ${m.username || "?"} · ${m.source}${m.label ? " · " + firstLine(m.label) : ""}` +
    `\n-- database: ${m.database}\n${m.sql.trim().replace(/;?$/, ";")}\n`;
  const text = `-- DB Studio migration history, exported ${new Date().toISOString()} (${r.rows.length} migration${r.rows.length === 1 ? "" : "s"})\n\n` + r.rows.map(one).join("\n");
  res.writeHead(200, { ...SEC, "content-type": "application/sql; charset=utf-8", "content-disposition": `attachment; filename="migrations-${stampNow()}.sql"`, "cache-control": "no-store" });
  res.end(text);
}

/* ---------- data compare: two tables or two queries, matched on key columns ----------
   Each side runs in a read-only transaction on the one-statement (extended) protocol; values come back as text. */
const CMP_ROWS = 50000;
/* both sides read in key order, so past CMP_ROWS a truncated compare covers the same key range on each side */
const orderBy = (key) => (key?.length ? "order by " + key.map(qi).join(", ") : "");
async function compareSide(s, what, key) {
  if (!s || typeof s !== "object") throw bad(`${what}: {db?, sql} or {db?, schema, name}`);
  const client = await (await dbPool(s.db)).connect();
  try {
    await client.query("begin read only");
    await client.query("set local statement_timeout = '30s'");
    let text, pk = null;
    if (typeof s.sql === "string" && s.sql.trim()) {
      if (statements(s.sql).length > 1) throw bad(`${what}: Compare takes one statement per side`);
      viewerGuard(s.sql);
      text = `select * from (${s.sql.trim().replace(/;\s*$/, "")}\n) as q ${orderBy(key)} limit ${CMP_ROWS + 1}`;
    } else if (typeof s.schema === "string" && typeof s.name === "string") {
      const t = await client.query(
        `select c.oid, array(select a.attname::text from pg_index i join unnest(i.indkey) with ordinality k(n, o) on true
                             join pg_attribute a on a.attrelid = i.indrelid and a.attnum = k.n where i.indrelid = c.oid and i.indisprimary order by k.o) as pk
         from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','p','v','m','f')`,
        [s.schema, s.name],
      );
      if (!t.rows.length) throw bad(`${what}: table ${s.schema}.${s.name} not found in ${s.db || MAIN_DB}`, 404);
      pk = t.rows[0].pk.length ? t.rows[0].pk : null;
      text = `select * from ${qi(s.schema)}.${qi(s.name)} ${orderBy(key || pk)} limit ${CMP_ROWS + 1}`;
    } else throw bad(`${what}: {db?, sql} or {db?, schema, name}`);
    let r;
    try {
      r = await client.query({ text, rowMode: "array", types: RAW, queryMode: "extended" });
    } catch (e) {
      const err = oneStatement(e, "Compare");
      err.message = `${what}: ${err.message}`;
      err.extra = { side: what, detail: e.detail, hint: e.hint };
      throw err;
    }
    const columns = r.fields.map((f) => f.name);
    const dup = columns.find((c, i) => columns.indexOf(c) !== i);
    if (dup) throw bad(`${what}: column ${dup} appears twice: give the columns unique names (as …)`);
    return { columns, rows: r.rows.slice(0, CMP_ROWS), truncated: r.rows.length > CMP_ROWS, pk };
  } finally {
    await client.query("rollback").catch(() => {});
    client.release();
  }
}
async function compare(body) {
  const cap = Math.min(500, Math.max(1, Number(body.limit) || 500));
  const want = Array.isArray(body.key) && body.key.length && body.key.every((k) => typeof k === "string") ? body.key : null;
  const L = await compareSide(body.left, "left", want);
  const R = await compareSide(body.right, "right", want);
  let key = Array.isArray(body.key) && body.key.length ? body.key : L.pk && R.pk ? L.pk : null;
  if (!key) throw bad("Pick the key columns that identify a row on both sides");
  if (!key.every((k) => typeof k === "string" && L.columns.includes(k) && R.columns.includes(k))) throw bad("Key columns must exist on both sides: " + key.filter((k) => !L.columns.includes(k) || !R.columns.includes(k)).join(", "));
  const columns = L.columns.filter((c) => R.columns.includes(c));
  const obj = (cols, row) => Object.fromEntries(cols.map((c, i) => [c, row[i]]));
  const index = (S, what) => {
    const ki = key.map((k) => S.columns.indexOf(k));
    const m = new Map();
    for (const row of S.rows) {
      const k = JSON.stringify(ki.map((i) => row[i]));
      if (m.has(k)) throw bad(`The key (${key.join(", ")}) isn't unique on the ${what} side: ${k}. Pick columns that identify one row.`);
      m.set(k, row);
    }
    return m;
  };
  const lm = index(L, "left"), rm = index(R, "right");
  const li = columns.map((c) => L.columns.indexOf(c)), ri = columns.map((c) => R.columns.indexOf(c));
  const onlyLeft = [], onlyRight = [], changed = [];
  const counts = { same: 0, changed: 0, onlyLeft: 0, onlyRight: 0 };
  for (const [k, lrow] of lm) {
    const rrow = rm.get(k);
    if (!rrow) {
      if (counts.onlyLeft++ < cap) onlyLeft.push(obj(L.columns, lrow));
      continue;
    }
    const cols = columns.filter((_, j) => lrow[li[j]] !== rrow[ri[j]]);
    if (!cols.length) counts.same++;
    else if (counts.changed++ < cap) changed.push({ key: Object.fromEntries(key.map((c) => [c, lrow[L.columns.indexOf(c)]])), left: obj(L.columns, lrow), right: obj(R.columns, rrow), cols });
  }
  for (const [k, rrow] of rm) if (!lm.has(k) && counts.onlyRight++ < cap) onlyRight.push(obj(R.columns, rrow));
  return {
    columns, key, onlyLeft, onlyRight, changed, same: counts.same, counts,
    columnsOnlyLeft: L.columns.filter((c) => !R.columns.includes(c)), columnsOnlyRight: R.columns.filter((c) => !L.columns.includes(c)),
    truncated: L.truncated || R.truncated, capped: counts.changed > cap || counts.onlyLeft > cap || counts.onlyRight > cap,
  };
}

/* GET /api/schema-sql?schema=&db=: the whole schema's DDL, from pg_dump, else built from the catalog by the diff
   engine (the snapshot diffed against an empty schema is a full create script) */
async function schemaSql(res, url) {
  const schema = url.searchParams.get("schema") || "";
  const db = url.searchParams.get("db") || null;
  const snap = await snapshot(db, schema); // checks db and schema, and is the fallback
  let sql, source = "pg_dump";
  try {
    sql = await pgDumpText(["--schema-only", "--no-owner", "--no-privileges", `--schema=${qi(schema)}`], db || MAIN_DB);
  } catch {
    sql = scriptOf(diffSchemas(snap, emptySnapshot(schema), { targetSchema: schema }));
    source = "catalog";
  }
  const file = `${db || MAIN_DB}-${schema}-schema-${stampNow()}.sql`.replace(/[^\w.-]/g, "_");
  res.writeHead(200, { ...SEC, "content-type": "application/sql; charset=utf-8", "content-disposition": `attachment; filename="${file}"`, "cache-control": "no-store", "x-dbc-source": source });
  res.end(sql);
}

/* ---------- Phase 7: monitoring & security ---------- */

/* 75 maintenance: VACUUM / ANALYZE / REINDEX on a table, or the whole database (admins). Pure: validated SQL plus what
   it locks (the gate asks to confirm those), so the gate and the handler build the same statement. */
function maintPlan(b) {
  const action = b.action;
  if (!["vacuum", "analyze", "reindex"].includes(action)) throw bad("action: vacuum, analyze or reindex");
  const whole = b.name == null || b.name === "";
  if (!whole && (typeof b.schema !== "string" || !b.schema || typeof b.name !== "string")) throw bad("schema and name: the table (leave both out for the whole database)");
  if (whole && me().role !== "admin") throw bad("Only admins can run maintenance on the whole database", 403);
  if (action === "vacuum" && b.full && me().role !== "admin") throw bad("Only admins can run VACUUM FULL", 403);
  const target = whole ? "" : ` ${qi(b.schema)}.${qi(b.name)}`;
  const opts = (list) => (list.length ? ` (${list.join(", ")})` : "");
  let sql, lock = "";
  if (action === "vacuum") {
    sql = "VACUUM" + opts([b.full && "FULL", b.analyze && "ANALYZE", b.verbose && "VERBOSE"].filter(Boolean)) + target;
    if (b.full) lock = `rewrites ${whole ? "every table" : "the table"} and locks ${whole ? "each one" : "it"} (no reads or writes) until done`;
  } else if (action === "analyze") sql = "ANALYZE" + opts(b.verbose ? ["VERBOSE"] : []) + target;
  else {
    sql = "REINDEX" + opts(b.verbose ? ["VERBOSE"] : []) + (whole ? " DATABASE" : " TABLE") + (b.concurrently ? " CONCURRENTLY" : "") + (whole ? " " + qi(me().session?.db || MAIN_DB) : target);
    lock = b.concurrently ? "rebuilds indexes without blocking writes, but takes longer and needs extra space" : `rebuilds indexes and blocks writes to ${whole ? "each table" : "the table"} (and reads that use them) until done`;
  }
  return { sql, lock };
}
async function maintenance(body) {
  if (ro()) throw bad(roWhy("maintenance is disabled"), 403);
  const { sql } = maintPlan(body);
  /* the statement is built here from a table name (no SQL from the caller), and Postgres runs VACUUM, ANALYZE and
     REINDEX as the table's owner, so it keeps the DATABASE_URL user: editors can maintain every table (PG 16 has no
     pg_maintain) without any of its rights reaching their own SQL */
  const client = await poolFor(me().session?.db, true).connect();
  const notices = [];
  const onNotice = (n) => notices.length < 2000 && notices.push(n.message);
  client.on("notice", onNotice);
  const t0 = Date.now();
  try {
    await client.query("set statement_timeout = '30min'");
    await client.query(sql); // VACUUM and REINDEX … CONCURRENTLY can't run in a transaction: none is open here
    return { ok: true, ms: Date.now() - t0, notices, sql };
  } catch (e) {
    const err = bad(e.message);
    err.extra = { sql, notices };
    throw err;
  } finally {
    client.off("notice", onNotice);
    await client.query("reset statement_timeout").catch(() => {});
    client.release();
  }
}

/* 76 advisor: one catalog query per check; a failing check becomes an info item, the route never fails */
const advSchema = (col) => `${userSchema(col)} and ${col} <> 'dbconsole'`;
const notExtRel = (oid) => `not exists (select 1 from pg_depend e where e.classid = 'pg_class'::regclass and e.objid = ${oid} and e.deptype = 'e')`;
const fq = (s, n) => `${qi(s)}.${qi(n)}`;
const ADVISOR = [
  ["editorcode", "Editor-made objects that would run other code as you",
    EDITOR_UNSAFE_SQL,
    (r) => ({ id: `editorcode:${r.obj}:${r.uses}`, level: "warning", category: "security", title: `${r.obj} uses ${r.uses}`,
      detail: "A DB Studio editor made this before such calls were refused. It runs with the rights of whoever writes the row, so an admin's own SQL on this table would run it as the superuser. Check it, then change or drop it." })],
  ["nopk", "Tables without a primary key",
    `select n.nspname as s, c.relname as t from pg_class c join pg_namespace n on n.oid = c.relnamespace
     where c.relkind in ('r', 'p') and not c.relispartition and ${advSchema("n.nspname")} and ${notExtRel("c.oid")}
       and not exists (select 1 from pg_constraint k where k.conrelid = c.oid and k.contype = 'p') order by 1, 2`,
    (r) => ({ id: `nopk:${r.s}.${r.t}`, level: "warning", category: "schema", title: `${r.s}.${r.t} has no primary key`,
      detail: "Rows can't be told apart reliably: editing, logical replication and many tools need a primary key.", object: { schema: r.s, name: r.t, kind: "table" },
      fix: `ALTER TABLE ${fq(r.s, r.t)} ADD PRIMARY KEY (/* column */);`, doc: "https://www.postgresql.org/docs/current/ddl-constraints.html#DDL-CONSTRAINTS-PRIMARY-KEYS" })],
  ["fkindex", "Foreign keys without an index",
    `select n.nspname as s, c.relname as t, k.conname as fk,
            array(select a.attname::text from unnest(k.conkey) with ordinality u(n, o) join pg_attribute a on a.attrelid = k.conrelid and a.attnum = u.n order by u.o) as cols
     from pg_constraint k join pg_class c on c.oid = k.conrelid join pg_namespace n on n.oid = c.relnamespace
     where k.contype = 'f' and ${advSchema("n.nspname")}
       and not exists (select 1 from pg_index i where i.indrelid = k.conrelid and i.indpred is null
         and (string_to_array(i.indkey::text, ' ')::int2[])[1:cardinality(k.conkey)] @> k.conkey
         and (string_to_array(i.indkey::text, ' ')::int2[])[1:cardinality(k.conkey)] <@ k.conkey) order by 1, 2, 3`,
    (r) => ({ id: `fkindex:${r.s}.${r.t}.${r.fk}`, level: "warning", category: "performance", title: `Foreign key ${r.fk} on ${r.s}.${r.t} has no index`,
      detail: `Deleting or updating a referenced row scans ${r.s}.${r.t} on (${r.cols.join(", ")}), and joins on it can't use an index.`, object: { schema: r.s, name: r.t, kind: "table" },
      fix: `CREATE INDEX CONCURRENTLY ON ${fq(r.s, r.t)} (${r.cols.map(qi).join(", ")});` })],
  ["unused", "Unused indexes",
    `select s.schemaname as s, s.relname as t, s.indexrelname as i, pg_size_pretty(pg_relation_size(s.indexrelid)) as size,
            (select stats_reset from pg_stat_database where datname = current_database()) as since
     from pg_stat_user_indexes s join pg_index x on x.indexrelid = s.indexrelid
     where s.idx_scan = 0 and not x.indisunique and not x.indisprimary and not x.indisexclusion and ${advSchema("s.schemaname")}
       /* Postgres reads small tables sequentially, so an index under 1 MB showing 0 scans says the table is small, not
          that the index is useless (it starts paying off as rows arrive), and it costs next to nothing to keep */
       and pg_relation_size(s.indexrelid) >= 1048576
     order by pg_relation_size(s.indexrelid) desc`,
    (r) => ({ id: `unused:${r.s}.${r.i}`, level: "info", category: "performance", title: `Index ${r.s}.${r.i} is never used`,
      detail: `No scans on ${r.s}.${r.t} used it ${r.since ? "since statistics were reset (" + new Date(r.since).toISOString() + ")" : "since statistics began"}; it costs ${r.size} and slows every write. Check replicas and rare reports before dropping it.`,
      object: { schema: r.s, name: r.i, kind: "index" }, fix: `DROP INDEX CONCURRENTLY ${fq(r.s, r.i)};` })],
  ["dupindex", "Duplicate or overlapping indexes",
    `select n.nspname as s, t.relname as t, ia.relname as a, ib.relname as b, a.indkey::text = b.indkey::text as same
     from pg_index a join pg_index b on b.indrelid = a.indrelid and b.indexrelid <> a.indexrelid
       join pg_class ia on ia.oid = a.indexrelid join pg_class ib on ib.oid = b.indexrelid
       join pg_class t on t.oid = a.indrelid join pg_namespace n on n.oid = t.relnamespace
     where ia.relam = ib.relam and a.indexprs is null and b.indexprs is null and a.indpred is null and b.indpred is null
       and not a.indisunique and not a.indisprimary and ${advSchema("n.nspname")}
       and ((a.indkey::text = b.indkey::text and (b.indisunique or a.indexrelid > b.indexrelid)) or b.indkey::text like a.indkey::text || ' %')
     order by 1, 2, 3`,
    (r) => ({ id: `dupindex:${r.s}.${r.a}`, level: "warning", category: "performance", title: `Index ${r.s}.${r.a} is covered by ${r.b}`,
      detail: r.same ? `${r.a} and ${r.b} index the same columns of ${r.s}.${r.t}.` : `${r.b} starts with every column of ${r.a}, so it serves the same lookups on ${r.s}.${r.t}.`,
      object: { schema: r.s, name: r.a, kind: "index" }, fix: `DROP INDEX CONCURRENTLY ${fq(r.s, r.a)};` })],
  ["bloat", "Dead tuples",
    `select schemaname as s, relname as t, n_dead_tup::float8 as dead, n_live_tup::float8 as live from pg_stat_user_tables
     where n_dead_tup > 10000 and n_dead_tup > 0.2 * (n_live_tup + n_dead_tup) and ${advSchema("schemaname")} order by n_dead_tup desc`,
    (r) => ({ id: `bloat:${r.s}.${r.t}`, level: "warning", category: "performance", title: `${r.s}.${r.t} is ${Math.round((100 * r.dead) / (r.dead + r.live))}% dead rows`,
      detail: `${r.dead} dead vs ${r.live} live rows: scans read the dead ones too. Autovacuum may be falling behind for this table.`,
      object: { schema: r.s, name: r.t, kind: "table" }, fix: `VACUUM (ANALYZE) ${fq(r.s, r.t)};` })],
  ["nevervac", "Never vacuumed or analyzed",
    `select schemaname as s, relname as t from pg_stat_user_tables
     where last_vacuum is null and last_autovacuum is null and last_analyze is null and last_autoanalyze is null
       and (n_live_tup > 0 or n_mod_since_analyze > 0) and ${advSchema("schemaname")} order by 1, 2`,
    (r) => ({ id: `nevervac:${r.s}.${r.t}`, level: "info", category: "performance", title: `${r.s}.${r.t} has never been vacuumed or analyzed`,
      detail: "Without statistics the planner guesses row counts, which can pick slow plans.", object: { schema: r.s, name: r.t, kind: "table" }, fix: `ANALYZE ${fq(r.s, r.t)};` })],
  ["seqmax", "Sequences near their maximum",
    `select schemaname as s, sequencename as q, data_type::text as type, last_value::text as last, max_value::text as max,
            round(100 * case when increment_by > 0 then (last_value::numeric - min_value) else (max_value::numeric - last_value) end / nullif(max_value::numeric - min_value, 0), 1)::float8 as pct
     from pg_sequences where last_value is not null and ${advSchema("schemaname")}
       and case when increment_by > 0 then (last_value::numeric - min_value) else (max_value::numeric - last_value) end > 0.8 * (max_value::numeric - min_value)`,
    (r) => ({ id: `seqmax:${r.s}.${r.q}`, level: r.pct > 95 ? "error" : "warning", category: "schema", title: `Sequence ${r.s}.${r.q} is ${r.pct}% used`,
      detail: `At ${r.last} of ${r.max} (${r.type}); inserts fail once it runs out.`, object: { schema: r.s, name: r.q, kind: "sequence" },
      ...(r.type !== "bigint" ? { fix: `-- change the column that uses it to bigint first\nALTER SEQUENCE ${fq(r.s, r.q)} AS bigint;` } : {}) })],
  ["rlsoff", "Row security off in public",
    `select coalesce(array_agg(c.relname::text order by c.relname), '{}') as names from pg_class c join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public' and c.relkind in ('r', 'p') and not c.relrowsecurity and ${notExtRel("c.oid")}`,
    (r) => r.names.length ? { id: "rlsoff:public", level: "info", category: "security", title: `Row-level security is off on ${r.names.length} table(s) in public`,
      detail: `Anyone granted access to these tables sees every row: ${r.names.slice(0, 20).join(", ")}${r.names.length > 20 ? ", …" : ""}. That is fine unless the schema is exposed to clients (for example through an API layer).`,
      doc: "https://www.postgresql.org/docs/current/ddl-rowsecurity.html" } : null],
  ["rlsnopolicy", "Row security without policies",
    `select n.nspname as s, c.relname as t from pg_class c join pg_namespace n on n.oid = c.relnamespace
     where c.relrowsecurity and ${advSchema("n.nspname")} and not exists (select 1 from pg_policy p where p.polrelid = c.oid) order by 1, 2`,
    (r) => ({ id: `rlsnopolicy:${r.s}.${r.t}`, level: "warning", category: "security", title: `${r.s}.${r.t} has row security on but no policies`,
      detail: "Everyone except the owner and roles with BYPASSRLS sees no rows and can't change any.", object: { schema: r.s, name: r.t, kind: "table" },
      doc: "https://www.postgresql.org/docs/current/ddl-rowsecurity.html" })],
  ["secdef", "SECURITY DEFINER without search_path",
    `select n.nspname as s, p.proname as f, pg_get_function_identity_arguments(p.oid) as args, r.rolname as owner, r.rolsuper as su
     from pg_proc p join pg_namespace n on n.oid = p.pronamespace join pg_roles r on r.oid = p.proowner
     where p.prosecdef and ${advSchema("n.nspname")}
       and not exists (select 1 from unnest(coalesce(p.proconfig, '{}')) c where c like 'search_path=%') order by 1, 2`,
    (r) => ({ id: `secdef:${r.s}.${r.f}(${r.args})`, level: "warning", category: "security", title: `${r.s}.${r.f}(${r.args}) runs as ${r.owner} without a fixed search_path`,
      detail: `A SECURITY DEFINER function runs with its owner's rights${r.su ? " (a superuser)" : ""}; a caller can put look-alike objects earlier on the search_path and have them run with those rights.`,
      object: { schema: r.s, name: r.f, kind: "function" }, fix: `ALTER FUNCTION ${fq(r.s, r.f)}(${r.args}) SET search_path = pg_catalog, pg_temp;`,
      doc: "https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY" })],
  ["superlogin", "Superusers without password expiry",
    `select rolname as r from pg_roles where rolsuper and rolcanlogin and rolvaliduntil is null order by 1`,
    (r) => ({ id: `superlogin:${r.r}`, level: "info", category: "security", title: `Superuser ${r.r} can log in and its password never expires`,
      detail: "Prefer a non-superuser role for applications and day-to-day work; keep superuser logins few.", fix: `ALTER ROLE ${qi(r.r)} VALID UNTIL '${new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10)}';` })],
  ["pgss", "pg_stat_statements",
    `select not exists (select 1 from pg_extension where extname = 'pg_stat_statements') as missing`,
    (r) => r.missing ? { id: "pgss", level: "info", category: "performance", title: "pg_stat_statements is not installed",
      detail: "It records the time spent per query, which shows what to optimise. Add it to shared_preload_libraries (needs a restart), then create the extension.",
      fix: "CREATE EXTENSION pg_stat_statements;", doc: "https://www.postgresql.org/docs/current/pgstatstatements.html" } : null],
];
async function advisor() {
  const lists = await Promise.all(ADVISOR.map(async ([key, title, sql, item]) => {
    try {
      return (await pool.query(sql)).rows.map(item).filter(Boolean);
    } catch (e) {
      return [{ id: "failed:" + key, level: "info", category: "schema", title: `Check “${title}” could not run`, detail: e.message }];
    }
  }));
  const items = lists.flat();
  /* an index already reported as covered by another isn't listed again as unused: one finding, one fix */
  const covered = new Set(items.filter((x) => x.id.startsWith("dupindex:")).map((x) => x.id.slice("dupindex:".length)));
  return { items: items.filter((x) => !(x.id.startsWith("unused:") && covered.has(x.id.slice("unused:".length)))) };
}

/* 77 metrics: a sample of main every 30 s into dbconsole.metrics (main), kept 7 days */
const SAMPLE = `select current_database() as database,
  (select count(*) from pg_stat_activity where datname = current_database())::int as connections,
  (select count(*) from pg_stat_activity where datname = current_database() and state = 'active' and pid <> pg_backend_pid())::int as active,
  d.xact_commit, d.xact_rollback, d.blks_hit, d.blks_read, d.tup_returned, d.tup_inserted, d.tup_updated, d.tup_deleted,
  pg_database_size(current_database()) as db_size,
  coalesce((select max(extract(epoch from now() - query_start)) from pg_stat_activity
            where datname = current_database() and state = 'active' and pid <> pg_backend_pid()), 0)::numeric(12, 1) as longest_query_s,
  (select count(*) from pg_locks where not granted)::int as waiting_locks
  from pg_stat_database d where d.datname = current_database()`;
const METRIC_COLS = "database, connections, active, xact_commit, xact_rollback, blks_hit, blks_read, tup_returned, tup_inserted, tup_updated, tup_deleted, db_size, longest_query_s, waiting_locks";
let lastPurge = 0, lastSampleError = "";
export async function sampleMetrics() {
  try {
    await ensureActivity();
    await main.query(`insert into dbconsole.metrics (${METRIC_COLS}) ${SAMPLE}`);
    if (Date.now() - lastPurge > 3600e3) {
      lastPurge = Date.now();
      await main.query("delete from dbconsole.metrics where at < now() - interval '7 days'");
    }
    lastSampleError = "";
    return true;
  } catch (e) {
    if (e.message !== lastSampleError) console.error("dbconsole metrics (sample not stored):", e.message); // once per distinct error
    lastSampleError = e.message;
    return false;
  }
}
const RANGES = { "1h": "1 hour", "6h": "6 hours", "24h": "24 hours", "7d": "7 days" };
const MAX_POINTS = 360;
async function metrics(_b, ctx) {
  const range = RANGES[ctx.url.searchParams.get("range") || "1h"];
  if (!range) throw bad("range: 1h, 6h, 24h or 7d");
  await ensureActivity();
  const r = await main.query(
    `select extract(epoch from at)::float8 as t, at, ${METRIC_COLS.replace("database, ", "")} from dbconsole.metrics
     where database = $1 and at > now() - interval '${range}' order by at`, [MAIN_DB]);
  /* downsample first: rates between the kept samples are averages over the skipped ones */
  const step = Math.ceil(r.rows.length / MAX_POINTS) || 1;
  const kept = r.rows.filter((_, i) => i % step === 0 || i === r.rows.length - 1);
  const n = (v) => (v == null ? null : Number(v));
  const points = kept.map((x, i) => {
    const p = i ? kept[i - 1] : null, dt = p ? x.t - p.t : 0;
    const d = (k) => (p && dt > 0 && Number(x[k]) >= Number(p[k]) ? (Number(x[k]) - Number(p[k])) : null); // counter reset → null
    const rate = (k) => (d(k) == null ? null : Math.round((d(k) / dt) * 100) / 100);
    const hit = d("blks_hit"), read = d("blks_read");
    return {
      at: x.at, connections: x.connections, active: x.active,
      tps: { commit: rate("xact_commit"), rollback: rate("xact_rollback") },
      cacheHit: hit == null || read == null || hit + read === 0 ? null : Math.round((10000 * hit) / (hit + read)) / 100,
      dbSize: n(x.db_size), longestQuery: n(x.longest_query_s), waitingLocks: x.waiting_locks,
      rowsPerSec: { read: rate("tup_returned"), inserted: rate("tup_inserted"), updated: rate("tup_updated"), deleted: rate("tup_deleted") },
    };
  });
  return { points, interval: 30 };
}

/* 78 server logs (admin): the newest 2 MB of a file from pg_ls_logdir(), parsed per format */
const LOG_TAIL = 2 * 1024 * 1024;
const LOG_LEVELS = ["DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "LOG", "FATAL", "PANIC"];
function csvRows(text) {
  const rows = [];
  let row = [], f = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') (f += '"'), i++;
      else if (c === '"') q = false;
      else f += c;
    } else if (c === '"') q = true;
    else if (c === ",") row.push(f), (f = "");
    else if (c === "\n") row.push(f), rows.push(row), (row = []), (f = "");
    else if (c !== "\r") f += c;
  }
  return rows;
}
export function parseLog(text, format) {
  if (format === "csvlog")
    return csvRows(text).filter((r) => r.length > 13).map((r) => ({ at: r[0], level: r[11], pid: Number(r[3]) || undefined, text: r[13] + (r[14] ? "\nDETAIL: " + r[14] : "") + (r[15] ? "\nHINT: " + r[15] : "") + (r[19] ? "\nSTATEMENT: " + r[19] : "") }));
  if (format === "jsonlog")
    return text.split("\n").flatMap((l) => {
      try {
        const j = JSON.parse(l);
        return [{ at: j.timestamp, level: j.error_severity, pid: j.pid, text: j.message + (j.detail ? "\nDETAIL: " + j.detail : "") + (j.statement ? "\nSTATEMENT: " + j.statement : "") }];
      } catch {
        return [];
      }
    });
  const out = [];
  const HEAD = /^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?: ?[A-Z]{2,5}|[+-]\d\d(?::?\d\d)?)?)?(?:[^[\n]*\[(\d+)\])?[^\n]*?\b(DEBUG\d?|INFO|NOTICE|WARNING|ERROR|LOG|FATAL|PANIC|DETAIL|HINT|STATEMENT|CONTEXT|QUERY|LOCATION):\s{1,2}(.*)$/;
  for (const line of text.split("\n")) {
    if (!line) continue;
    const m = HEAD.exec(line);
    const prev = out[out.length - 1];
    if (m && LOG_LEVELS.includes(m[3].replace(/\d$/, ""))) out.push({ at: m[1] || undefined, level: m[3].replace(/\d$/, ""), pid: m[2] ? Number(m[2]) : undefined, text: m[4] });
    else if (prev) prev.text += "\n" + (m ? m[3] + ": " + m[4] : line.replace(/^\t/, "")); // DETAIL/STATEMENT/continuation lines
  }
  return out;
}
async function logs(_b, ctx) {
  const sp = ctx.url.searchParams;
  const st = (await main.query(`select current_setting('logging_collector') as collector, current_setting('log_directory') as dir,
      (select rolsuper from pg_roles where rolname = current_user) as su,
      pg_has_role(current_user, 'pg_read_server_files', 'member') as rf, pg_has_role(current_user, 'pg_monitor', 'member') as mon`)).rows[0];
  if (st.collector !== "on") return { available: false, reason: "logging_collector is off, so Postgres doesn't write log files the console can read. Set logging_collector = on (needs a restart)." };
  if (!st.su && !(st.rf && st.mon)) return { available: false, reason: "The console's database role can't read the server log. Grant it pg_monitor and pg_read_server_files (or use a superuser)." };
  let files;
  try {
    files = (await main.query("select name, size::float8 as size, modification from pg_ls_logdir() order by modification desc, name desc")).rows;
  } catch (e) {
    return { available: false, reason: "Listing the log directory failed: " + e.message };
  }
  if (!files.length) return { available: true, files, file: null, lines: [] };
  const want = sp.get("file");
  const f = want ? files.find((x) => x.name === want) : files[0];
  if (!f) throw bad("No such log file", 404);
  const offset = Math.max(0, f.size - LOG_TAIL);
  const r = await main.query("select pg_read_binary_file($1, $2, $3) as data", [st.dir.replace(/\/$/, "") + "/" + f.name, offset, LOG_TAIL]);
  let text = Buffer.from(r.rows[0].data).toString("utf8"); // pg returns bytea as a Buffer
  if (offset) text = text.slice(text.indexOf("\n") + 1); // the first line is cut
  const format = /\.csv$/.test(f.name) ? "csvlog" : /\.json$/.test(f.name) ? "jsonlog" : "stderr";
  const level = (sp.get("level") || "").toUpperCase(), q = (sp.get("q") || "").toLowerCase();
  const limit = Math.min(2000, Math.max(1, Number(sp.get("limit")) || 2000));
  const lines = parseLog(text, format).filter((l) => (!level || l.level === level) && (!q || l.text.toLowerCase().includes(q))).reverse().slice(0, limit);
  return { available: true, files, file: f.name, format, lines };
}

/* 79 autovacuum settings of one table */
async function autovacuum(_b, ctx) {
  const sp = ctx.url.searchParams;
  const r = await pool.query(
    `select c.reloptions, t.reloptions as toast, s.last_vacuum, s.last_autovacuum, s.last_analyze, s.last_autoanalyze,
            s.n_dead_tup::float8, s.n_live_tup::float8, s.vacuum_count::float8, s.autovacuum_count::float8,
            s.analyze_count::float8, s.autoanalyze_count::float8, s.n_mod_since_analyze::float8
     from pg_class c join pg_namespace n on n.oid = c.relnamespace left join pg_class t on t.oid = c.reltoastrelid
       left join pg_stat_all_tables s on s.relid = c.oid
     where n.nspname = $1 and c.relname = $2 and c.relkind in ('r', 'p', 'm')`, [sp.get("schema") || "", sp.get("name") || ""]);
  if (!r.rows.length) throw bad("Table not found", 404);
  const { reloptions, toast, ...stats } = r.rows[0];
  const kv = (list, prefix = "") => (list || []).map((o) => [prefix + o.slice(0, o.indexOf("=")), o.slice(o.indexOf("=") + 1)]);
  const defaults = (await pool.query("select name, setting from pg_settings where name like 'autovacuum%' or name in ('vacuum_freeze_min_age', 'vacuum_freeze_table_age') order by name")).rows;
  return { options: Object.fromEntries([...kv(reloptions), ...kv(toast, "toast.")]), defaults: Object.fromEntries(defaults.map((d) => [d.name, d.setting])), stats };
}

/* 80 statistics views */
const STATS = {
  indexes: `select s.schemaname, s.relname, s.indexrelname, s.idx_scan::float8, s.idx_tup_read::float8, s.idx_tup_fetch::float8,
              pg_relation_size(s.indexrelid)::float8 as size_bytes, pg_size_pretty(pg_relation_size(s.indexrelid)) as size,
              x.indisunique as unique, x.indisprimary as primary, pg_get_indexdef(s.indexrelid) as definition
            from pg_stat_user_indexes s join pg_index x on x.indexrelid = s.indexrelid order by 1, 2, 3`,
  tables: `select schemaname, relname, seq_scan::float8, seq_tup_read::float8, idx_scan::float8, idx_tup_fetch::float8,
             n_tup_ins::float8, n_tup_upd::float8, n_tup_del::float8, n_tup_hot_upd::float8, n_live_tup::float8, n_dead_tup::float8,
             n_mod_since_analyze::float8, last_vacuum, last_autovacuum, last_analyze, last_autoanalyze,
             pg_total_relation_size(relid)::float8 as size_bytes, pg_size_pretty(pg_total_relation_size(relid)) as size
           from pg_stat_user_tables order by 1, 2`,
  io: `select schemaname, relname, heap_blks_read::float8, heap_blks_hit::float8, idx_blks_read::float8, idx_blks_hit::float8,
         toast_blks_read::float8, toast_blks_hit::float8, tidx_blks_read::float8, tidx_blks_hit::float8,
         round(100.0 * (heap_blks_hit + coalesce(idx_blks_hit, 0)) / nullif(heap_blks_hit + heap_blks_read + coalesce(idx_blks_hit, 0) + coalesce(idx_blks_read, 0), 0), 2)::float8 as hit_ratio
       from pg_statio_user_tables order by 1, 2`,
};
async function stats(_b, ctx) {
  const kind = ctx.url.searchParams.get("kind") || "tables";
  if (!STATS[kind]) throw bad("kind: indexes, tables or io");
  const [rows, reset] = await Promise.all([pool.query(STATS[kind]), pool.query("select stats_reset from pg_stat_database where datname = current_database()")]);
  return { kind, rows: rows.rows, statsReset: reset.rows[0]?.stats_reset ?? null };
}

/* 81 server settings, read-only */
async function pgSettings() {
  const r = await pool.query(`select name, setting, unit, category, short_desc, context, source, pending_restart, boot_val, reset_val,
                                     min_val, max_val, enumvals from pg_settings order by category, name`);
  return { rows: r.rows };
}

/* 82 replication: works on a single server (empty lists) */
async function replication() {
  const q = (sql) => pool.query(sql).then((r) => r.rows, () => null);
  const standby = (await pool.query("select pg_is_in_recovery() as r")).rows[0].r;
  const [wal] = (await q(standby
    ? `select pg_last_wal_receive_lsn()::text as receive_lsn, pg_last_wal_replay_lsn()::text as replay_lsn,
              extract(epoch from now() - pg_last_xact_replay_timestamp())::float8 as replay_lag_s`
    : "select pg_current_wal_lsn()::text as current_lsn")) || [{}];
  const here = standby ? "pg_last_wal_receive_lsn()" : "pg_current_wal_lsn()";
  const [replicas, slots, subs, pubs] = await Promise.all([
    q(`select pid, usename, application_name, client_addr::text, state, sync_state, sent_lsn::text, write_lsn::text, flush_lsn::text,
              replay_lsn::text, extract(epoch from write_lag)::float8 as write_lag_s, extract(epoch from flush_lag)::float8 as flush_lag_s,
              extract(epoch from replay_lag)::float8 as replay_lag_s,
              ${standby ? "null::float8" : "pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::float8"} as lag_bytes, backend_start
       from pg_stat_replication order by application_name`),
    q(`select slot_name, plugin, slot_type, database, active, active_pid, wal_status, restart_lsn::text, confirmed_flush_lsn::text,
              pg_wal_lsn_diff(${here}, restart_lsn)::float8 as retained_bytes
       from pg_replication_slots order by slot_name`),
    q("select count(*)::int as n from pg_subscription"),
    q("select count(*)::int as n from pg_publication"),
  ]);
  return { role: standby ? "standby" : "primary", wal, replicas: replicas || [], slots: slots || [], subscriptions: subs?.[0]?.n ?? null, publications: pubs?.[0]?.n ?? null };
}

/* 83 terminate a backend (admin): never one of the console's own connections */
async function terminate(body) {
  if (ro()) throw bad(roWhy("terminating sessions is disabled"), 403);
  const pid = Number(body.pid);
  if (!Number.isInteger(pid) || pid <= 0) throw bad("Invalid pid");
  if (OWN_PIDS.has(pid)) throw bad("That is DB Studio's own connection");
  const r = await pool.query("select pg_terminate_backend(pid) as ok from pg_stat_activity where pid = $1 and datname = current_database()", [pid]);
  if (!r.rows.length) throw bad("No such session (it may have ended)", 404);
  if (!r.rows[0].ok) throw bad("Postgres refused to terminate it (needs the same role or pg_signal_backend)", 409);
  return { ok: true };
}

/* 84 alerts: thresholds in settings.alerts, checked against the current state (cached 15 s) */
const ALERT_KEYS = ["dbSizeMb", "connectionsPct", "longQueryS", "waitingLocks", "cacheHitPct", "replicationLagS", "deadTuplesPct"];
function alertSettings(v) {
  if (v == null || typeof v !== "object" || Array.isArray(v)) throw bad("alerts: an object");
  const out = { enabled: !!v.enabled };
  for (const k of ALERT_KEYS) {
    if (v[k] == null || v[k] === "") continue;
    const n = Number(v[k]);
    if (!Number.isFinite(n) || n < 0 || (/Pct$/.test(k) && n > 100)) throw bad(`alerts.${k}: a number ≥ 0${/Pct$/.test(k) ? " and ≤ 100" : ""}`);
    out[k] = n;
  }
  return out;
}
let alertCache = null;
const alertSince = new Map(); // id → when it was first seen (in this process)
async function alerts() {
  if (alertCache && Date.now() - alertCache.at < 15e3) return alertCache.out;
  const a = (await settings()).alerts;
  const found = [];
  if (a.enabled) {
    const one = (sql) => main.query(sql).then((r) => r.rows[0], () => null);
    const [now, conns, hit, lag, dead] = await Promise.all([
      one(SAMPLE),
      a.connectionsPct != null ? one("select count(*)::int as n, current_setting('max_connections')::int as max from pg_stat_activity") : null,
      a.cacheHitPct != null ? ensureActivity().then(() => main.query("select blks_hit::float8 as h, blks_read::float8 as r from dbconsole.metrics where database = $1 order by at desc limit 2", [MAIN_DB])).then((r) => r.rows, () => []) : null,
      a.replicationLagS != null ? one(`select case when pg_is_in_recovery() then extract(epoch from now() - pg_last_xact_replay_timestamp())
                                       else (select max(extract(epoch from replay_lag)) from pg_stat_replication) end::float8 as s`) : null,
      a.deadTuplesPct != null ? one(`select schemaname as s, relname as t, round(100.0 * n_dead_tup / (n_live_tup + n_dead_tup), 1)::float8 as pct from pg_stat_user_tables
                                     where n_dead_tup > 1000 and 100.0 * n_dead_tup / (n_live_tup + n_dead_tup) > ${Number(a.deadTuplesPct)} order by 3 desc limit 1`) : null,
    ]);
    const add = (id, level, title, detail, href) => found.push({ id, level, title, detail, href });
    if (now && a.dbSizeMb != null && Number(now.db_size) / 1048576 > a.dbSizeMb)
      add("dbSize", "warning", "Database is large", `${now.database} is ${Math.round(Number(now.db_size) / 1048576)} MB (alert above ${a.dbSizeMb} MB)`, "#/monitor/charts");
    if (conns && (100 * conns.n) / conns.max > a.connectionsPct)
      add("connections", (100 * conns.n) / conns.max >= 95 ? "error" : "warning", "Many connections", `${conns.n} of ${conns.max} connections in use (alert above ${a.connectionsPct}%)`, "#/db");
    if (now && a.longQueryS != null && Number(now.longest_query_s) > a.longQueryS)
      add("longQuery", "warning", "Long-running query", `A query has been running for ${Math.round(Number(now.longest_query_s))} s (alert above ${a.longQueryS} s)`, "#/db");
    if (now && a.waitingLocks != null && now.waiting_locks > a.waitingLocks)
      add("waitingLocks", "warning", "Sessions waiting on locks", `${now.waiting_locks} lock request(s) waiting (alert above ${a.waitingLocks})`, "#/db");
    if (hit?.length === 2) {
      const h = hit[0].h - hit[1].h, r = hit[0].r - hit[1].r;
      if (h >= 0 && r >= 0 && h + r > 0 && (100 * h) / (h + r) < a.cacheHitPct)
        add("cacheHit", "warning", "Low cache hit ratio", `${Math.round((1000 * h) / (h + r)) / 10}% of reads came from memory over the last sample (alert below ${a.cacheHitPct}%)`, "#/monitor/charts");
    }
    if (lag?.s != null && lag.s > a.replicationLagS)
      add("replicationLag", "warning", "Replication lag", `Replicas are ${Math.round(lag.s)} s behind (alert above ${a.replicationLagS} s)`, "#/monitor/server");
    if (dead) add("deadTuples", "warning", "Many dead rows", `${dead.s}.${dead.t} is ${dead.pct}% dead rows (alert above ${a.deadTuplesPct}%)`, "#/health/advisor");
  }
  for (const id of [...alertSince.keys()]) if (!found.some((f) => f.id === id)) alertSince.delete(id);
  const out = { enabled: !!a.enabled, alerts: found.map((f) => (alertSince.has(f.id) || alertSince.set(f.id, new Date().toISOString()), { ...f, since: alertSince.get(f.id) })) };
  alertCache = { at: Date.now(), out };
  return out;
}

/* 88 privileges from the ACLs (aclexplode; a NULL acl means the owner's defaults, PUBLIC is grantee 0) */
async function privileges(_b, ctx) {
  const sp = ctx.url.searchParams;
  const schema = sp.get("schema") || "", name = sp.get("name");
  const who = (col) => `coalesce((select rolname from pg_roles where oid = ${col}), 'PUBLIC')`;
  if (!name) {
    const r = await pool.query(
      `select ${who("a.grantee")} as role, bool_or(a.privilege_type = 'USAGE') as usage, bool_or(a.privilege_type = 'CREATE') as create
       from pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a where n.nspname = $1 group by 1 order by 1`, [schema]);
    if (!r.rows.length && !(await pool.query("select 1 from pg_namespace where nspname = $1", [schema])).rows.length) throw bad("Schema not found", 404);
    return { schema: r.rows };
  }
  const c = await pool.query(
    `select c.oid, pg_get_userbyid(c.relowner) as owner, c.relkind from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2`, [schema, name]);
  if (!c.rows.length) throw bad("Table not found", 404);
  const { oid, owner, relkind } = c.rows[0];
  const [table, columns] = await Promise.all([
    pool.query(`select ${who("a.grantee")} as grantee, ${who("a.grantor")} as grantor, a.privilege_type as privilege, a.is_grantable as grantable
                from pg_class c, aclexplode(coalesce(c.relacl, acldefault(case when c.relkind = 'S' then 's' else 'r' end::"char", c.relowner))) a where c.oid = $1 order by 1, 3`, [oid]),
    pool.query(`select t.attname as column, ${who("a.grantee")} as grantee, ${who("a.grantor")} as grantor, a.privilege_type as privilege, a.is_grantable as grantable
                from pg_attribute t, aclexplode(t.attacl) a where t.attrelid = $1 and t.attnum > 0 and not t.attisdropped and t.attacl is not null order by t.attnum, 2, 4`, [oid]),
  ]);
  return { owner, kind: relkind, table: table.rows, columns: columns.rows };
}

/* row security per table, and the policies (user schemas) */
async function rls() {
  const [t, p] = await Promise.all([
    pool.query(`select n.nspname as schema, c.relname as name, c.relrowsecurity as rls, c.relforcerowsecurity as force
                from pg_class c join pg_namespace n on n.oid = c.relnamespace
                where c.relkind in ('r', 'p') and ${advSchema("n.nspname")} and ${notExtRel("c.oid")} order by 1, 2`),
    pool.query(`select schemaname as schema, tablename as table, policyname as name, permissive = 'PERMISSIVE' as permissive,
                       roles::text[] as roles, cmd as command, qual as using, with_check as check
                from pg_policies where ${advSchema("schemaname")} order by 1, 2, 3`),
  ]);
  return { tables: t.rows, policies: p.rows };
}

/* 90 how to connect: from DATABASE_URL, never the password */
async function conninfo() {
  const u = new URL(process.env.DATABASE_URL);
  const host = decodeURIComponent(u.hostname) || "localhost", port = Number(u.port) || 5432;
  const user = decodeURIComponent(u.username), database = me().session?.db || MAIN_DB;
  const sslMode = u.searchParams.get("sslmode");
  const [r] = (await pool.query("select current_setting('server_version') as v, s.ssl, s.version, s.cipher from pg_stat_ssl s where s.pid = pg_backend_pid()")).rows;
  const dsn = `postgres://${encodeURIComponent(user)}@${host.includes(":") ? "[" + host + "]" : host}:${port}/${encodeURIComponent(database)}${sslMode ? "?sslmode=" + encodeURIComponent(sslMode) : ""}`;
  return { host, port, database, user, serverVersion: r?.v ?? null, ssl: { in_use: !!r?.ssl, version: r?.version ?? null, cipher: r?.cipher ?? null }, sslMode, dsn, psql: `psql "${dsn}"` };
}

/* ---------- static: the React page built by `npm run build:dbconsole` (dbconsole/vite.config.ts) ---------- */
const DIST = process.env.DBCONSOLE_DIST || path.join(HERE, "dist");
const PAGE_FILE = path.join(DIST, "dbconsole", "index.html");
if (!fs.existsSync(PAGE_FILE)) fail(`UI not built: ${PAGE_FILE} is missing. Run: npm run build:dbconsole`);
const PAGE = fs.readFileSync(PAGE_FILE, "utf8");
const TYPES = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".png": "image/png" };
/* only files under dist/assets, by exact resolved path: no traversal, no directory listing */
function asset(res, pathname) {
  const file = path.resolve(DIST, "." + decodeURIComponent(pathname));
  if (!file.startsWith(path.join(DIST, "assets") + path.sep) || !TYPES[path.extname(file)] || !fs.existsSync(file)) return false;
  res.writeHead(200, { ...SEC, "content-type": TYPES[path.extname(file)], "cache-control": "public, max-age=31536000, immutable" });
  fs.createReadStream(file).pipe(res);
  return true;
}
const SEC = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
};
/* a fresh nonce per page load lets the SQL editor (CodeMirror) add its own <style> tags; nothing else inline is allowed */
function page(res) {
  const nonce = crypto.randomBytes(16).toString("base64");
  res.writeHead(200, {
    ...SEC,
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": `default-src 'none'; script-src 'self'; style-src 'self' 'nonce-${nonce}'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
  });
  res.end(PAGE.replace("<head>", `<head>\n    <meta name="csp-nonce" content="${nonce}" />`));
}

/* ---------- routes ---------- */
/* ---------- Phase 8: mock data, SQL import, copy table, preferences ---------- */

/* POST /api/mock {schema, name, count, seed?, columns?: {[col]: generator | {pick} }, dryRun?}
   dryRun → {preview: the first 20 rows, columns: [{name, type, nullable, generator, inferred, needsGenerator?}], generators};
   else inserts every row in one transaction, 1000 per statement, values bound → {inserted, ms} */
const MOCK_MAX = 100000;
async function mock(body) {
  const t0 = Date.now();
  if (ro()) throw bad(roWhy("writes are disabled"), 403);
  const count = Number(body.count);
  if (!Number.isInteger(count) || count < 1 || count > MOCK_MAX) throw bad(`count: 1 to ${MOCK_MAX}`);
  const meta = await tableMeta(body.schema, body.name);
  if (meta.kind !== "r" && meta.kind !== "p") throw bad("Mock data goes into tables only");
  const hit = isProtected(meta.schema, meta.name);
  if (hit) throw bad(`${hit} is protected: DB Studio won’t fill it with mock data (DBCONSOLE_PROTECTED)`, 403);
  const over = body.columns ?? {};
  if (typeof over !== "object" || Array.isArray(over)) throw bad("columns: {column: generator}");
  const byName = new Map(meta.columns.map((c) => [c.name, c]));
  const fkCols = new Set(meta.foreignKeys.flatMap((f) => f.columns));
  for (const [k, g] of Object.entries(over)) {
    const c = byName.get(k);
    if (!c) throw bad("Unknown column: " + k);
    const ok = typeof g === "string" ? GENERATORS.some((x) => x.id === g) || (g === "fk" && fkCols.has(k))
      : g && Array.isArray(g.pick) && g.pick.length > 0 && g.pick.length <= 1000 && g.pick.every((v) => typeof v === "string" || v === null);
    if (!ok) throw bad(`${k}: unknown generator`);
    if (g !== "default" && (c.generated || c.identityKind === "always")) throw bad(`${k} is ${c.generated ? "generated" : "an identity column (always)"}: leave it to the default`);
  }
  const rel = `${qi(meta.schema)}.${qi(meta.name)}`;
  const [enums, uniques] = await Promise.all([
    pool.query(
      `select a.attname as name, array_agg(e.enumlabel::text order by e.enumsortorder) as labels
       from pg_attribute a join pg_type t on t.oid = a.atttypid join pg_enum e on e.enumtypid = case when t.typelem <> 0 then t.typelem else t.oid end
       where a.attrelid = $1::regclass and a.attnum > 0 and not a.attisdropped group by a.attname`, [rel]),
    uniqueKeys(meta.schema, meta.name),
  ]);
  const enumOf = new Map(enums.rows.map((r) => [r.name, r.labels]));
  const uniq = new Set(uniques.filter((k) => k.length === 1).map((k) => k[0]));
  const cols = meta.columns.map((c) => ({ name: c.name, type: c.type, nullable: c.nullable, default: c.default, identity: c.identity, generated: c.generated,
    enumValues: enumOf.get(c.name), unique: uniq.has(c.name), generator: over[c.name] }));
  const col = new Map(cols.map((c) => [c.name, c]));
  /* foreign keys: up to 1000 distinct existing keys (sorted, so a seed gives the same rows again) */
  for (const f of meta.foreignKeys) {
    const mine = f.columns.map((n) => col.get(n));
    if (mine.every((c) => c.generator != null && c.generator !== "fk")) continue;
    const r = await pool.query({ text: `select distinct ${f.refColumns.map(qi).join(", ")} from ${qi(f.refSchema)}.${qi(f.refTable)} where ${f.refColumns.map((x) => qi(x) + " is not null").join(" and ")} order by ${f.refColumns.map((_, i) => i + 1).join(", ")} limit 1000`, rowMode: "array", types: RAW });
    const multi = f.columns.length > 1;
    mine.forEach((c, i) => {
      c.fk = multi ? { key: f.name, pos: i, values: r.rows } : { values: r.rows.map((x) => x[0]) };
      if (!r.rows.length && !c.nullable && (c.generator == null || c.generator === "fk") && inferGenerator(c) === "fk")
        throw bad(`${c.name} references ${f.refSchema}.${f.refTable}, which has no rows: add rows there first, or choose a generator for ${c.name}`);
    });
  }
  /* unique integer columns count up from the largest existing value */
  for (const c of cols) {
    if (!c.unique || !/^(smallint|integer|bigint|numeric)/.test(c.type) || (c.generator ?? inferGenerator(c)) !== "int") continue;
    c.after = (await pool.query(`select coalesce(max(${qi(c.name)}), 0)::text as m from ${rel}`)).rows[0].m;
  }
  const info = cols.map((c) => {
    const g = c.generator ?? inferGenerator(c);
    return { name: c.name, type: c.type, nullable: c.nullable, generator: c.generated ? "default" : g === "unknown" ? null : g, inferred: c.generator == null,
      ...(g === "unknown" && !c.nullable ? { needsGenerator: true } : {}) };
  });
  const gen = (n) => {
    try {
      return generateRows(body.dryRun ? cols.map((c) => (info.find((i) => i.name === c.name).needsGenerator ? { ...c, generator: "null" } : c)) : cols, n, { seed: body.seed ?? 1, nulls: body.nulls !== false });
    } catch (e) {
      throw bad(e.message);
    }
  };
  if (body.dryRun) return { preview: gen(Math.min(20, count)), columns: info, generators: GENERATORS };
  const data = gen(count);
  const names = Object.keys(data[0]);
  const client = await pool.connect();
  try {
    await client.query("begin");
    await client.query("set local statement_timeout = '10min'");
    await asTableOwner(client, meta.schema, meta.name);
    if (!names.length) {
      /* every column comes from its default: VALUES (DEFAULT), … on the first column */
      const first = qi(meta.columns[0].name);
      for (let i = 0; i < count; i += 1000) await client.query(`insert into ${rel} (${first}) values ${Array.from({ length: Math.min(1000, count - i) }, () => "(default)").join(", ")}`);
    } else {
      const per = Math.min(1000, Math.floor(60000 / names.length));
      for (let i = 0; i < count; i += per) {
        const params = [];
        const tuples = data.slice(i, i + per).map((row) => "(" + names.map((n) => (params.push(row[n]), "$" + params.length)).join(", ") + ")");
        try {
          await client.query(`insert into ${rel} (${names.map(qi).join(", ")}) values ${tuples.join(", ")}`, params);
        } catch (e) {
          throw Object.assign(bad(`Rows ${i + 1}–${Math.min(count, i + per)}: ${e.message}`), { extra: { detail: e.detail, hint: e.hint } });
        }
      }
    }
    await client.query("commit");
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  return { inserted: count, ms: Date.now() - t0 };
}

/* POST /api/import/sql: a SQL script (raw body, application/sql (text/plain is refused: it needs no CORS preflight), or JSON {sql}), max 20 MB, run in one
   transaction on the session's database. Same checks as /api/sql (gate: protected tables, destructive confirm, safe
   mode; editors and admins only), redacted in the logs, DDL recorded as a migration. COPY … FROM stdin and psql
   meta-commands (pg_dump files) are refused: Backups → Restore loads those. Raw bodies confirm with ?confirmed=1 and,
   in password safe mode, the header x-dbc-password. */
const MAX_SQL_IMPORT = 20 * 1024 * 1024;
async function importSql(req, res, ip, url) {
  const t0 = Date.now();
  const json = /^application\/json\b/i.test(req.headers["content-type"] || "");
  const raw = await readBody(req, MAX_SQL_IMPORT);
  let body;
  if (json) {
    let b;
    try {
      b = JSON.parse(raw.toString("utf8") || "{}");
    } catch {
      throw bad("Invalid JSON");
    }
    body = { sql: b?.sql, confirmed: b?.confirmed === true, reauth: b?.reauth }; // only these: no dryRun to slip past the gate
  } else {
    const pw = req.headers["x-dbc-password"];
    body = { sql: raw.toString("utf8"), confirmed: url.searchParams.get("confirmed") === "1", reauth: pw == null ? undefined : decodeURIComponent(String(pw)) };
  }
  const sql = typeof body.sql === "string" ? body.sql.replace(/^﻿/, "").trim() : "";
  const label = () => redactSql(sql).slice(0, 4000);
  try {
    if (ro()) throw bad(roWhy("writes are disabled"), 403);
    if (!sql) throw bad("The file has no SQL in it");
    const list = statements(sql).map((st) => sql.slice(st.from, st.to)).filter((t) => t.trim());
    for (const text of list) {
      const { keyword, masked } = classify(text);
      if (keyword === "copy" && /\bfrom\s+stdin\b/i.test(masked)) throw bad("COPY … FROM stdin can't run here: this looks like a pg_dump file. Load it with Backups → Restore.");
    }
    if (/^\s*\\[a-zA-Z.]/m.test(sql.replace(/'(?:[^']|'')*'|\$([A-Za-z_]\w*)?\$[^]*?\$\1\$/g, ""))) throw bad("psql commands (\\connect, \\. …) can't run here: this looks like a pg_dump file. Load it with Backups → Restore.");
    await gate("/api/sql", body);
    const client = await pool.connect();
    try {
      await client.query("begin");
      await client.query("set local statement_timeout = '10min'");
      const before = await protSnapshot(client);
      for (const [i, text] of list.entries()) {
        try {
          await client.query({ text, queryMode: "extended" }); // one statement each
        } catch (e) {
          throw Object.assign(bad(`Statement ${i + 1} of ${list.length} failed: ${e.message}`), { extra: { statement: i + 1, sql: redactSql(text).slice(0, 400), detail: e.detail, hint: e.hint, position: e.position ? Number(e.position) : undefined } });
        }
      }
      const after = new Set(await protSnapshot(client));
      if (!before.every((c) => after.has(c))) throw bad("This script would drop or alter a protected table (DBCONSOLE_PROTECTED), for example through cascade: nothing was changed", 403);
      await client.query("commit");
    } catch (e) {
      await client.query("rollback").catch(() => {});
      throw e;
    } finally {
      client.release();
    }
    await logAct(ip, "import", "", `sql script, ${list.length} statement(s): ${label()}`, true);
    const ddl = ddlOf(sql);
    if (ddl) await recordMigration("import", firstLine(redactSql(ddl[0])) + (ddl.length > 1 ? ` (+${ddl.length - 1} more)` : ""), redactSql(ddl.join(";\n") + ";"));
    return send(res, 200, { statements: list.length, ms: Date.now() - t0 }, SEC);
  } catch (e) {
    if (e.status !== 428) await logAct(ip, "import", "", `sql script: ${label()}`, false, e.message);
    throw e;
  }
}

/* POST /api/copytable {from: {database?, schema, name}, to: {database?, schema, name}, mode: create|append|replace,
   withData, withIndexes?} → {rows, ms, sql}. Databases: main or DB Studio branches. Same database: CREATE TABLE … (LIKE …
   INCLUDING ALL) + INSERT … SELECT. Across databases: DDL built from the source catalog (serial columns become identity
   columns, foreign keys and grants are left out, like LIKE does), rows streamed through a cursor 5000 at a time, all
   in one transaction on the target. Identity/serial sequences on the target move up to the copied max. */
const copySide = (s, what) => {
  if (!s || typeof s !== "object" || typeof s.schema !== "string" || !s.schema || typeof s.name !== "string" || !s.name || s.name.length > 63) throw bad(`${what}: {database?, schema, name}`);
  const database = s.database ?? s.db ?? null;
  return { database: database && database !== MAIN_DB ? String(database) : null, schema: s.schema, name: s.name, rel: `${qi(s.schema)}.${qi(s.name)}` };
};
const sideLabel = (s) => `${s.database || MAIN_DB}.${s.schema}.${s.name}`;
async function copyPlan(body) {
  const from = copySide(body.from, "from"), to = copySide(body.to, "to");
  if (!["create", "append", "replace"].includes(body.mode)) throw bad("mode: create, append or replace");
  if (from.database === to.database && from.schema === to.schema && from.name === to.name) throw bad("Source and target are the same table");
  const hit = isProtected(to.schema, to.name);
  if (hit) throw bad(PROT_MSG(hit), 403);
  return { from, to };
}
/* CREATE statements for the user-defined types (enums, domains, composites, ranges) a table's columns use that the
   target database lacks, dependencies first (a domain over an enum, a composite holding a domain). `src` runs with
   search_path '' so format_type prints qualified names. Extension and built-in types are left alone. */
async function missingTypesDdl(src, dst, relOid) {
  const out = [], seen = new Set();
  const one = async (sql, args) => (await src.query(sql, args)).rows[0];
  const visit = async (oid) => {
    if (!oid || seen.has(oid)) return;
    seen.add(oid);
    const t = await one(`select t.typtype, t.typelem, t.typcategory, t.typbasetype, t.typrelid, t.typnotnull, t.typdefault, n.nspname::text as nsp,
                           format_type(t.oid, null) as q, format_type(t.typbasetype, t.typtypmod) as base,
                           exists (select 1 from pg_depend d where d.classid = 'pg_type'::regclass and d.objid = t.oid and d.deptype = 'e') as ext
                         from pg_type t join pg_namespace n on n.oid = t.typnamespace where t.oid = $1`, [oid]);
    if (!t) return;
    if (t.typcategory === "A" && Number(t.typelem)) return visit(Number(t.typelem));
    if (t.ext || ["pg_catalog", "information_schema"].includes(t.nsp) || !"edcr".includes(t.typtype)) return;
    let sql;
    if (t.typtype === "e") {
      const r = await one(`select array_agg(enumlabel::text order by enumsortorder) as l from pg_enum where enumtypid = $1`, [oid]);
      sql = `create type ${t.q} as enum (${(r.l || []).map(lit).join(", ")})`;
    } else if (t.typtype === "d") {
      await visit(Number(t.typbasetype));
      const r = await one(`select array(select 'constraint ' || quote_ident(conname) || ' ' || pg_get_constraintdef(oid) from pg_constraint where contypid = $1 order by conname) as c`, [oid]);
      sql = `create domain ${t.q} as ${t.base}${t.typdefault != null ? " default " + t.typdefault : ""}${t.typnotnull ? " not null" : ""}${r.c.map((c) => " " + c).join("")}`;
    } else if (t.typtype === "c") {
      const r = await src.query(`select atttypid::int as t, quote_ident(attname) || ' ' || format_type(atttypid, atttypmod) as f from pg_attribute where attrelid = $1 and attnum > 0 and not attisdropped order by attnum`, [t.typrelid]);
      for (const a of r.rows) await visit(a.t);
      sql = `create type ${t.q} as (${r.rows.map((a) => a.f).join(", ")})`;
    } else {
      const r = await one(`select rngsubtype::int as s, format_type(rngsubtype, null) as f from pg_range where rngtypid = $1`, [oid]);
      await visit(r.s);
      sql = `create type ${t.q} as range (subtype = ${r.f})`;
    }
    if ((await dst.query(`select to_regtype($1) is not null as ok`, [t.q])).rows[0].ok) return;
    // only when missing: CREATE SCHEMA IF NOT EXISTS still needs CREATE on the database, which editors don't have
    if (!(await dst.query("select 1 from pg_namespace where nspname = $1", [t.nsp])).rowCount) out.push(`create schema ${qi(t.nsp)}`);
    out.push(sql);
  };
  for (const c of (await src.query(`select atttypid::int as t from pg_attribute where attrelid = $1 and attnum > 0 and not attisdropped order by attnum`, [relOid])).rows) await visit(c.t);
  return [...new Set(out)];
}
async function copyTable(body) {
  const t0 = Date.now();
  if (ro()) throw bad(roWhy("writes are disabled"), 403);
  const { from, to } = await copyPlan(body);
  const srcPool = await dbPool(from.database), dstPool = await dbPool(to.database);
  const same = srcPool === dstPool;
  const withIdx = body.withIndexes !== false;
  const dst = await dstPool.connect();
  const src = same ? dst : await srcPool.connect();
  const ddl = [];
  let rows = 0;
  try {
    const relOf = async (c, s) => (await c.query(`select c.oid, c.relkind from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','p','v','m','f')`, [s.schema, s.name])).rows[0];
    if (!same) await src.query("begin read only");
    await dst.query("begin");
    await dst.query("set local statement_timeout = '10min'");
    await dst.query("set local lock_timeout = '5s'");
    const s = await relOf(src, from);
    if (!s) throw bad(`Not found: ${sideLabel(from)}`, 404);
    const exists = await relOf(dst, to);
    if (body.mode === "create" && exists) throw bad(`${sideLabel(to)} already exists: choose another name, or append / replace`, 409);
    if (body.mode !== "create" && (!exists || !["r", "p"].includes(exists.relkind))) throw bad(`${sideLabel(to)} isn't a table: create it first (mode create)`, 404);
    if (body.mode === "create") {
      if (same) ddl.push(`create table ${to.rel} (like ${from.rel} including all${withIdx ? "" : " excluding indexes"})`);
      else {
        await src.query("set local search_path = ''"); // every name the catalog prints comes qualified
        const p = await tableParts(src, s.oid);
        const ownedCols = new Set(p.owned.map((o) => o.column));
        const cols = p.columns.map((c) => (ownedCols.has(c.name) && !c.identity && /^nextval\(/.test(c.expr || "")
          ? { ...c, expr: null, identity: "d", start: "1", inc: "1", min: "1", max: /^bigint/.test(c.type) ? "9223372036854775807" : /^smallint/.test(c.type) ? "32767" : "2147483647", cache: "1", cycle: false }
          : c));
        const srcQ = (await src.query("select quote_ident($1) || '.' || quote_ident($2) as q", [from.schema, from.name])).rows[0].q;
        const rename = (n) => (n.startsWith(from.name) ? to.name + n.slice(from.name.length) : to.name + "_" + n).slice(0, 63);
        ddl.push(...(await missingTypesDdl(src, dst, s.oid)));
        ddl.push(createTableSql({ ...p, partkey: null, partOf: null, tablespace: null }, to.rel, cols));
        for (const k of p.constraints) if (k.type !== "f" && (withIdx || k.type === "c")) ddl.push(`alter table ${to.rel} add constraint ${qi(rename(k.name))} ${k.def}`);
        if (withIdx)
          for (const i of p.indexes) {
            if (i.constraint) continue;
            const def = i.def.replace(/^(CREATE (?:UNIQUE )?INDEX )(\S+|"(?:[^"]|"")+")( ON (?:ONLY )?)/, (_, a, _n, b) => a + qi(rename(i.name)) + b).replace(` ON ${srcQ} `, ` ON ${to.rel} `).replace(` ON ONLY ${srcQ} `, ` ON ${to.rel} `);
            ddl.push(def);
          }
        if (p.comment != null) ddl.push(`comment on table ${to.rel} is ${lit(p.comment)}`);
        for (const c of p.columns) if (c.comment != null) ddl.push(`comment on column ${to.rel}.${qi(c.name)} is ${lit(c.comment)}`);
      }
      for (const [i, text] of ddl.entries()) {
        try {
          await dst.query({ text, queryMode: "extended" });
        } catch (e) {
          throw Object.assign(bad(`Creating ${sideLabel(to)} failed (statement ${i + 1}): ${e.message}`), { extra: { sql: text, detail: e.detail, hint: e.hint } });
        }
      }
    }
    /* the rows go in as the target's owner when that isn't a superuser; a new copy of a table a non-superuser owns
       (its CHECKs and defaults came along) is given to that owner first (DB2 hole) */
    const srcOwner = (await src.query("select r.rolname::text as o, r.rolsuper as su from pg_class c join pg_roles r on r.oid = c.relowner where c.oid = $1", [s.oid])).rows[0];
    if (body.mode === "create" && srcOwner && !srcOwner.su && (await dst.query("select 1 from pg_roles where rolname = $1", [srcOwner.o])).rowCount)
      await dst.query(`alter table ${to.rel} owner to ${qi(srcOwner.o)}`);
    await asTableOwner(dst, to.schema, to.name);
    if (body.mode === "replace") await dst.query(`truncate ${to.rel}`);
    if (body.withData || body.mode !== "create") {
      /* the columns both tables have, minus the target's generated ones */
      const colsOf = async (c, oid) => (await c.query(`select attname::text as name, attgenerated <> '' as gen, attidentity = 'a' as always from pg_attribute where attrelid = $1 and attnum > 0 and not attisdropped order by attnum`, [oid])).rows;
      const tOid = (await relOf(dst, to)).oid;
      const srcCols = new Set((await colsOf(src, s.oid)).map((c) => c.name));
      const tCols = (await colsOf(dst, tOid)).filter((c) => !c.gen && srcCols.has(c.name));
      if (!tCols.length) throw bad("The tables have no columns in common");
      const list = tCols.map((c) => qi(c.name)).join(", ");
      const over = tCols.some((c) => c.always) ? " overriding system value" : "";
      if (same) rows = (await dst.query(`insert into ${to.rel} (${list})${over} select ${list} from ${from.rel}`)).rowCount;
      else {
        await src.query({ text: `declare c no scroll cursor for select ${list} from ${from.rel}`, types: RAW });
        const per = Math.max(1, Math.min(5000, Math.floor(60000 / tCols.length)));
        for (;;) {
          const r = await src.query({ text: "fetch 5000 from c", rowMode: "array", types: RAW });
          for (let i = 0; i < r.rows.length; i += per) {
            const params = [];
            const tuples = r.rows.slice(i, i + per).map((row) => "(" + row.map((v) => (params.push(v), "$" + params.length)).join(", ") + ")");
            rows += (await dst.query(`insert into ${to.rel} (${list})${over} values ${tuples.join(", ")}`, params)).rowCount;
          }
          if (r.rows.length < 5000) break;
        }
      }
      /* sequences behind serial/identity columns: never below the copied values (and never moved down) */
      await dst.query(
        `select setval(q.seq, q.m) from (
           select s.seq, (xpath('/row/m/text()', query_to_xml(format('select max(%I) as m from %s', a.attname, $1::regclass), false, true, '')))[1]::text::bigint as m
           from pg_attribute a, lateral (select pg_get_serial_sequence($1, a.attname)::regclass as seq) s
           where a.attrelid = $1::regclass and a.attnum > 0 and not a.attisdropped and s.seq is not null) q
         where q.m is not null and q.m > coalesce(pg_sequence_last_value(q.seq), 0)`,
        [to.rel],
      );
    }
    await dst.query("commit");
  } catch (e) {
    await dst.query("rollback").catch(() => {});
    throw e;
  } finally {
    if (!same) {
      await src.query("rollback").catch(() => {});
      src.release();
    }
    dst.release();
  }
  const sql = ddl.length ? ddl.join(";\n") + ";" : "";
  return { rows, ms: Date.now() - t0, sql, label: `copy ${sideLabel(from)} → ${sideLabel(to)}`, database: to.database || MAIN_DB };
}

/* ---------- per-user preferences (dbconsole.prefs in main): GET → {prefs}, POST {set, remove?} → {prefs} ---------- */
const PREF_KEY = /^dbc-[a-z0-9-]{1,60}$/;
const PREF_MAX = 256 * 1024, PREF_KEYS = 200;
async function getPrefs() {
  await ensureActivity();
  const r = await main.query("select key, value from dbconsole.prefs where username = $1 order by key", [me().user]);
  return { prefs: Object.fromEntries(r.rows.map((x) => [x.key, x.value])) };
}
async function setPrefs(body) {
  const set = body.set ?? {}, remove = body.remove ?? [];
  if (typeof set !== "object" || Array.isArray(set) || set === null) throw bad("set: {key: value}");
  if (!Array.isArray(remove) || !remove.every((k) => typeof k === "string")) throw bad("remove: a list of keys");
  const entries = Object.entries(set);
  for (const [k, v] of [...entries, ...remove.map((k) => [k, null])]) {
    if (!PREF_KEY.test(k)) throw bad(`Bad key ${JSON.stringify(k).slice(0, 80)}: dbc- then lower-case letters, digits and -, at most 64 characters`);
    if (v === undefined) throw bad(`${k}: a JSON value`);
  }
  for (const [k, v] of entries) if (Buffer.byteLength(JSON.stringify(v)) > PREF_MAX) throw bad(`${k}: at most 256 KB`, 413);
  await ensureActivity();
  const user = me().user;
  const client = await main.connect();
  try {
    await client.query("begin");
    await client.query("select pg_advisory_xact_lock(hashtext('dbconsole.prefs'), hashtext($1))", [user]); // two tabs saving at once: one count
    if (remove.length) await client.query("delete from dbconsole.prefs where username = $1 and key = any($2)", [user, remove]);
    for (const [k, v] of entries)
      await client.query(`insert into dbconsole.prefs (username, key, value) values ($1, $2, $3::jsonb)
                          on conflict (username, key) do update set value = excluded.value, updated_at = now()`, [user, k, JSON.stringify(v)]);
    const n = Number((await client.query("select count(*) n from dbconsole.prefs where username = $1", [user])).rows[0].n);
    if (n > PREF_KEYS) throw bad(`At most ${PREF_KEYS} preferences per account`);
    await client.query("commit");
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  return getPrefs();
}

async function sessionInfo() {
  const s = me().session;
  const u = await getUser(s.user);
  return {
    readOnly: ro(),
    envReadOnly: READ_ONLY,
    user: { name: s.user, role: s.role, totp: !!u?.totp, builtin: u?.pw == null },
    safeMode: (await settings()).safeMode,
    protected: PROTECTED,
    idleMinutes: Math.round(IDLE_MS / 60e3),
    tx: txState(s),
    branch: s.db || null,
    mainDb: MAIN_DB,
    database: (await pool.query("select current_database() as db, current_user as usr, split_part(version(), ' ', 2) as ver")).rows[0],
  };
}
/* method + path -> [handler, lowest role allowed]; write routes also refuse viewers inside the handler (ro()) */
const ROUTES = {
  "GET /api/session": [sessionInfo, "viewer"],
  "GET /api/tables": [async () => ({ tables: await listTables() }), "viewer"],
  "POST /api/meta": [(b) => tableMeta(b.schema, b.name), "viewer"],
  "POST /api/rows": [rows, "viewer"],
  "POST /api/emptycols": [emptyCols, "viewer"],
  "POST /api/referencing": [referencing, "viewer"],
  "POST /api/truncate": [truncateTable, "editor"],
  "GET /api/search": [search, "viewer"],
  "POST /api/batch": [batch, "editor"],
  "POST /api/insert": [insertRow, "editor"],
  "POST /api/update": [updateRow, "editor"],
  "POST /api/delete": [deleteRows, "editor"],
  "POST /api/sql": [runSql, "viewer"],
  "POST /api/sql/cancel": [cancelRun, "viewer"],
  "GET /api/queries": [queries, "viewer"],
  "POST /api/queries": [queriesAction, "viewer"],
  "GET /api/history": [history, "viewer"],
  "POST /api/history": [historyAction, "viewer"],
  "POST /api/tx": [tx, "viewer"],
  "GET /api/overview": [overview, "viewer"],
  "GET /api/objects": [objects, "viewer"],
  "GET /api/activity": [activity, "viewer"],
  "GET /api/activity/facets": [activityFacets, "viewer"],
  "POST /api/mock": [mock, "editor"],
  "POST /api/copytable": [copyTable, "editor"],
  "GET /api/prefs": [getPrefs, "viewer"],
  "POST /api/prefs": [setPrefs, "viewer"],
  "POST /api/cancel": [cancelQuery, "editor"],
  "POST /api/import": [importRows, "editor"],
  "POST /api/ddl": [ddl, "editor"],
  "POST /api/reorder": [reorder, "editor"],
  "POST /api/definition": [definition, "viewer"],
  "POST /api/deps": [deps, "viewer"],
  "POST /api/impact": [impact, "viewer"],
  "GET /api/schema": [schema, "viewer"],
  "POST /api/explain": [explain, "viewer"],
  "POST /api/diff": [diff, "viewer"],
  "POST /api/diff/apply": [diffApply, "admin"],
  "GET /api/migrations": [migrations, "viewer"],
  "POST /api/migrations": [migrationsAction, "admin"],
  "POST /api/compare": [compare, "viewer"],
  "GET /api/users": [listUsers, "admin"],
  "GET /api/branches": [listBranches, "viewer"],
  "POST /api/branches": [branches, "viewer"],
  "GET /api/backups": [() => backups(null), "viewer"],
  "POST /api/backups": [backups, "admin"],
  "GET /api/wal": [wal, "viewer"],
  "POST /api/users": [users, "admin"],
  "GET /api/settings": [settings, "viewer"],
  "POST /api/settings": [saveSettings, "admin"],
  "POST /api/me/password": [myPassword, "viewer"],
  "POST /api/me/totp": [myTotp, "viewer"],
  "POST /api/maintenance": [maintenance, "editor"],
  "GET /api/advisor": [advisor, "viewer"],
  "GET /api/metrics": [metrics, "viewer"],
  "GET /api/logs": [logs, "admin"],
  "GET /api/autovacuum": [autovacuum, "viewer"],
  "GET /api/stats": [stats, "viewer"],
  "GET /api/pgsettings": [pgSettings, "viewer"],
  "GET /api/replication": [replication, "viewer"],
  "POST /api/terminate": [terminate, "admin"],
  "GET /api/alerts": [alerts, "viewer"],
  "GET /api/privileges": [privileges, "viewer"],
  "GET /api/rls": [rls, "viewer"],
  "GET /api/conninfo": [conninfo, "viewer"],
};
const rank = (r) => ROLES.indexOf(r);

async function login(req, res, ip) {
  const f = failures.get(ip);
  if (f && f.until > Date.now()) return send(res, 429, { error: `Too many attempts. Try again in ${Math.ceil((f.until - Date.now()) / 1000)}s.` }, SEC);
  const body = await readJson(req);
  const name = String(body.username || "admin").trim().toLowerCase();
  const u = await getUser(name);
  const pwOk = await checkPw(u ? u.pw : DUMMY, body.password);
  const fail = async (why, extra = {}) => {
    const n = (f ? f.n : 0) + 1;
    failures.set(ip, { n, until: n >= 5 ? Date.now() + 60e3 * 2 ** Math.min(n - 5, 5) : 0 });
    await als.run({ user: name }, () => logAct(ip, "login", "", "", false, why));
    return send(res, 401, { error: why === "wrong code" ? "That code doesn’t match" : "Wrong username or password", ...extra }, SEC);
  };
  if (!u || !pwOk) return fail("wrong password");
  if (u.totp) {
    if (!body.code) return send(res, 401, { error: "Enter the 6-digit code from your authenticator app", totp: true }, SEC);
    if (!totpOk(u.username, u.totp, body.code)) return fail("wrong code", { totp: true });
  }
  failures.delete(ip);
  await als.run({ user: u.username }, () => logAct(ip, "login", "", "", true));
  await main.query("update dbconsole.users set last_login = now() where username = $1", [u.username]).catch(() => {});
  const token = crypto.randomBytes(32).toString("base64url");
  const sess = { user: u.username, role: u.role, exp: Date.now() + SESSION_MS, last: Date.now() };
  sessions.set(sessKey(token), sess);
  saveSession(sessKey(token), sess);
  const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
  return send(res, 200, { ok: true }, { ...SEC, "set-cookie": `dbc_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}${secure}` });
}

export const closePools = () => Promise.all([main.end(), ...[...branchPools.values()].map((p) => p.end()), ...[...loginPools.values()].map((p) => p.raw.end())]);
export const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://x");
  try {
    if (url.pathname === "/healthz") return send(res, 200, { ok: true });
    if (!hostOk(req)) return send(res, 421, { error: "Unknown host; add it to DBCONSOLE_HOSTS" });

    if (req.method === "GET" && url.pathname === "/") return page(res);
    if (req.method === "GET" && url.pathname.startsWith("/assets/") && asset(res, url.pathname)) return;
    if (!url.pathname.startsWith("/api/")) return send(res, 404, { error: "Not found" }, SEC);

    if (crossSite(req)) return send(res, 403, { error: "Cross-site requests are not allowed" }, SEC);
    const ctype = req.headers["content-type"] || "";
    const isRaw = (url.pathname === "/api/restore" && /^application\/(octet-stream|sql)\b/i.test(ctype)) || (url.pathname === "/api/import/sql" && /^application\/sql\b/i.test(ctype));
    if (req.method === "POST" && !isRaw && !/^application\/json\b/i.test(req.headers["content-type"] || "")) return send(res, 415, { error: "Send JSON" }, SEC);

    const ip = req.socket.remoteAddress || "?";
    if (req.method === "POST" && url.pathname === "/api/login") return await login(req, res, ip);
    if (req.method === "POST" && url.pathname === "/api/logout") {
      endSession(sessKey(cookieToken(req)));
      return send(res, 200, { ok: true }, { ...SEC, "set-cookie": "dbc_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" });
    }

    const auth = authed(req);
    if (!auth.session) return send(res, 401, { error: auth.why }, SEC);
    const ctx = { user: auth.session.user, role: auth.session.role, session: auth.session, token: auth.token };
    return await als.run(ctx, async () => {
      /* a dump is made by the superuser and holds every row, password hashes and session ids included (DB4) */
      if (req.method === "GET" && (url.pathname === "/api/backup" || url.pathname === "/api/backups/file") && ctx.role !== "admin")
        return send(res, 403, { error: "Only admins can download backups: they hold every row, password hashes included" }, SEC);
      if (req.method === "GET" && url.pathname === "/api/backup") return backup(req, res, ip, url);
      if (req.method === "GET" && url.pathname === "/api/backups/file") return backupDownload(req, res, ip, url);
      if (req.method === "GET" && url.pathname === "/api/migrations/export") return await migrationsExport(res, url);
      if (req.method === "GET" && url.pathname === "/api/schema-sql") return await schemaSql(res, url);
      if (req.method === "POST" && url.pathname === "/api/sql/export") return await sqlExport(req, res, ip);
      if (req.method === "GET" && url.pathname === "/api/activity/export") return await activityExport(req, res, ip, url);
      if (req.method === "POST" && url.pathname === "/api/import/sql") {
        if (rank(ctx.role) < rank("editor")) return send(res, 403, { error: "Your account is a viewer: changes are disabled" }, SEC);
        return await importSql(req, res, ip, url);
      }
      if (req.method === "POST" && url.pathname === "/api/restore") {
        if (ctx.role !== "admin") return send(res, 403, { error: "Only admins can restore" }, SEC);
        return await restore(req, res, ip, url);
      }
      const route = ROUTES[req.method + " " + url.pathname];
      if (!route) return send(res, 404, { error: "Not found" }, SEC);
      const [handler, minRole] = route;
      if (rank(ctx.role) < rank(minRole)) return send(res, 403, { error: minRole === "admin" ? "Only admins can do this" : "Your account is a viewer: changes are disabled" }, SEC);
      const body = req.method === "POST" ? await readJson(req, url.pathname === "/api/import" ? MAX_IMPORT_BODY : MAX_BODY) : {};
      /* changes only: a GET of a logged path (the user list, settings, branches, backups, migrations) is a read */
      const log = req.method === "POST" ? LOGGED[url.pathname] : null;
      let out;
      try {
        await gate(url.pathname, body);
        out = await handler(body, { url, ip });
      } catch (e) {
        const entry = e.status !== 428 && log && log(body, e.extra); // waiting for a confirmation isn't an attempt
        if (entry) await logAct(ip, ...entry, false, e.message);
        throw e;
      }
      const entry = log && log(body, out);
      if (entry) await logAct(ip, ...entry, true);
      try {
        const mig = RECORDED[url.pathname]?.(body, out);
        if (mig) await recordMigration(...mig);
      } catch (e) {
        console.error("dbconsole migration (not recorded):", e.message); // the change itself succeeded
      }
      return send(res, 200, out, SEC);
    });
  } catch (e) {
    const status = e.status || (e.code && /^(22|23|42)/.test(e.code) ? 400 : 500);
    if (status === 500) console.error("dbconsole:", e);
    return send(res, status, { error: status === 500 && !e.code ? "Server error" : e.message, ...(e.extra || {}) }, SEC);
  }
});

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (BACKUP_DIR) setInterval(() => backupTick().catch(() => {}), 60e3).unref();
  sampleMetrics(); // never throws
  setInterval(sampleMetrics, 30e3).unref();
  await loadSessions();
  server.listen(PORT, HOST, () => {
    if (GENERATED)
      console.log(`\n  ========================================================\n  DB Studio password: ${PASSWORD}\n  (generated at startup; set DBCONSOLE_PASSWORD to choose your own)\n  ========================================================\n`);
    console.log(`dbconsole: http://${HOST === "0.0.0.0" ? "localhost" : HOST}:${PORT}${READ_ONLY ? " (read-only)" : ""}`);
  });
  for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => server.close(() => closePools().then(() => process.exit(0))));
}

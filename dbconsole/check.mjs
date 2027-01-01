/* DB Studio self-check against a live Postgres: DATABASE_URL=postgres://… node dbconsole/check.mjs
   Starts the console twice (writable, then read-only) on spare ports and drives the API like the page does. */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { fileURLToPath } from "node:url";
import pg from "pg";

if (!process.env.DATABASE_URL) throw new Error("set DATABASE_URL");
const SERVER = fileURLToPath(new URL("./server.mjs", import.meta.url));
const PW = "check-password-123";
const T = "dbc_check_" + process.pid;
const MAIN = decodeURIComponent(new URL(process.env.DATABASE_URL).pathname.slice(1)) || "postgres";

const db = new pg.Client(process.env.DATABASE_URL);
await db.connect();
await db.query(`drop table if exists ${T}_new, ${T}_child, ${T}, ${T}_nopk`);
await db.query(`create table ${T} (id serial primary key, name text not null, score int, meta jsonb, created timestamptz default now())`);
await db.query(`create table ${T}_nopk (x int)`);
await db.query(`create table ${T}_child (id serial primary key, parent int references ${T}(id), note text)`);
await db.query(`insert into ${T} (name, score, meta) values ('alice', 10, '{"a":1}'), ('bob', 20, null), ('=cmd|calc', 30, null)`);

async function start(port, extra = {}) {
  const p = spawn(process.execPath, [SERVER], { env: { ...process.env, DBCONSOLE_PORT: String(port), DBCONSOLE_PASSWORD: PW, ...extra }, stdio: ["ignore", "pipe", "inherit"] });
  await new Promise((ok, no) => { p.stdout.on("data", (d) => /dbconsole:/.test(d) && ok()); p.on("exit", (c) => no(new Error("server exited " + c))); });
  let last = "";
  const client = () => {
  let cookie = "";
  return async (path, body, headers = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), cookie, ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const sc = res.headers.get("set-cookie");
    if (sc) cookie = last = sc.split(";")[0];
    const text = await res.text();
    let json; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, body: json, headers: res.headers };
  };
  };
  const call = client();
  return { p, call, client, cookie: () => last };
}

// no DBCONSOLE_PASSWORD: it generates one, prints it, and that password signs in
{
  const g = spawn(process.execPath, [SERVER], { env: { ...process.env, DBCONSOLE_PORT: "5193", DBCONSOLE_PASSWORD: "" }, stdio: ["ignore", "pipe", "inherit"] });
  let out = "";
  await new Promise((ok, no) => { g.stdout.on("data", (d) => { out += d; if (/dbconsole:/.test(out)) ok(); }); g.on("exit", (c) => no(new Error("server exited " + c))); });
  const gen = /DB Studio password: (\S+)/.exec(out)?.[1];
  assert.ok(gen && gen.length >= 16, "generated password printed");
  const login = (password) => fetch("http://127.0.0.1:5193/api/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ password }) }).then((r) => r.status);
  assert.equal(await login(gen), 200, "generated password signs in");
  assert.equal(await login("wrong-password"), 401, "other passwords still refused");
  g.kill();
}

// sign-ins survive a restart (dbconsole.sessions), stored as a hash; a new DBCONSOLE_PASSWORD or sign-out ends them
{
  const exitOf = (p) => new Promise((ok) => (p.exitCode !== null ? ok() : p.on("exit", ok)));
  let S = await start(5191);
  assert.equal((await S.call("/api/login", { password: PW })).status, 200, "login before restart");
  const tok = S.cookie().split("=")[1];
  await new Promise((r) => setTimeout(r, 300)); // the row is written in the background
  const rows = (await db.query("select id from dbconsole.sessions where username = 'admin'")).rows.map((r) => r.id);
  assert.ok(rows.includes(crypto.createHash("sha256").update(tok).digest("hex")), "session stored by its hash");
  assert.ok(!rows.includes(tok), "the cookie itself is not stored");
  S.p.kill(); await exitOf(S.p);
  S = await start(5191);
  const again = S.client();
  assert.equal((await again("/api/tables", undefined, { cookie: "dbc_session=" + tok })).status, 200, "still signed in after a restart");
  S.p.kill(); await exitOf(S.p);
  S = await start(5191, { DBCONSOLE_PASSWORD: PW + "-changed" });
  assert.equal((await S.client()("/api/tables", undefined, { cookie: "dbc_session=" + tok })).status, 401, "a new admin password ends old sessions");
  S.p.kill(); await exitOf(S.p);
  S = await start(5191);
  assert.equal((await S.client()("/api/tables", undefined, { cookie: "dbc_session=" + tok })).status, 401, "…and they stay ended");
  assert.equal((await S.call("/api/login", { password: PW })).status, 200, "login");
  const tok2 = S.cookie().split("=")[1];
  await S.call("/api/logout", {});
  await new Promise((r) => setTimeout(r, 300));
  assert.equal((await db.query("select count(*)::int n from dbconsole.sessions where id = $1", [crypto.createHash("sha256").update(tok2).digest("hex")])).rows[0].n, 0, "sign-out deletes the row");
  S.p.kill(); await exitOf(S.p);
}

const A = await start(5191);
try {
  const { call } = A;
  /* guards */
  assert.equal((await call("/healthz")).status, 200);
  assert.equal((await call("/api/tables")).status, 401, "unauthenticated");
  assert.equal((await call("/api/login", { password: "nope" })).status, 401, "wrong password");
  assert.equal((await call("/api/login", { password: PW }, { "sec-fetch-site": "cross-site" })).status, 403, "cross-site refused");
  const rebind = await new Promise((ok) => http.get({ host: "127.0.0.1", port: 5191, path: "/api/session", headers: { host: "evil.example:5191" } }, (res) => ok(res.statusCode)));
  assert.equal(rebind, 421, "unknown host refused (DNS rebinding)");
  const form = await fetch("http://127.0.0.1:5191/api/login", { method: "POST", headers: { "content-type": "text/plain" }, body: "{}" });
  assert.equal(form.status, 415, "non-JSON refused");
  assert.equal((await call("/api/login", { password: PW })).status, 200, "login");

  /* built page + assets */
  const page = await call("/");
  const csp = page.headers.get("content-security-policy");
  assert.match(csp, /script-src 'self'; style-src 'self' 'nonce-[A-Za-z0-9+/=]{24}';/, "styles: self + a nonce, scripts: self only");
  const nonce = /'nonce-([^']+)'/.exec(csp)[1];
  assert.ok(page.body.includes(`<meta name="csp-nonce" content="${nonce}"`), "page carries the same nonce for the editor");
  assert.notEqual(/'nonce-([^']+)'/.exec((await call("/")).headers.get("content-security-policy"))[1], nonce, "a new nonce per load");
  const js = /src="(\/assets\/[^"]+\.js)"/.exec(page.body)[1];
  assert.equal((await call(js)).status, 200, "bundle served");
  assert.equal((await call("/assets/../server.mjs")).status, 404, "no traversal out of assets");
  assert.equal((await call("/assets/%2e%2e/server.mjs")).status, 404, "no encoded traversal");

  /* catalog */
  const s = await call("/api/session");
  assert.equal(s.body.readOnly, false);
  const tables = (await call("/api/tables")).body.tables;
  assert.ok(tables.some((t) => t.name === T), "table listed");
  const meta = (await call("/api/meta", { schema: "public", name: T })).body;
  assert.deepEqual(meta.primaryKey, ["id"]);
  assert.equal(meta.editable, true);
  assert.equal(meta.columns.find((c) => c.name === "meta").type, "jsonb");
  assert.ok(meta.indexes.length >= 1 && meta.constraints.some((c) => c.type === "p"));
  assert.equal((await call("/api/meta", { schema: "public", name: T + "_nopk" })).body.editable, false, "no PK → read-only");
  assert.equal((await call("/api/meta", { schema: "public", name: "nope\"; drop table x;--" })).status, 404);

  /* rows: paging, sort, filters */
  let r = (await call("/api/rows", { schema: "public", name: T, limit: 2 })).body;
  assert.equal(r.total, 3); assert.equal(r.rows.length, 2); assert.equal(r.rows[0].name, "alice");
  r = (await call("/api/rows", { schema: "public", name: T, sort: { col: "score", dir: "desc" } })).body;
  assert.equal(r.rows[0].score, "30", "values come back as text");
  r = (await call("/api/rows", { schema: "public", name: T, filters: [{ col: "score", op: ">=", value: "20" }] })).body;
  assert.equal(r.total, 2);
  r = (await call("/api/rows", { schema: "public", name: T, filters: [{ col: "name", op: "ilike", value: "AL%" }, { col: "meta", op: "is not null" }] })).body;
  assert.equal(r.total, 1);
  assert.equal((await call("/api/rows", { schema: "public", name: T, filters: [{ col: "id; drop", op: "=", value: 1 }] })).status, 400, "unknown filter column");
  /* a JSON body that isn't an object is a 400, not a TypeError and a 500 (signed in, and the sign-in itself) */
  for (const b of [null, "x", 7, [], true]) {
    assert.equal((await call("/api/rows", b)).status, 400, "body " + JSON.stringify(b));
    assert.equal((await A.client()("/api/login", b)).status, 400, "login body " + JSON.stringify(b));
  }
  assert.equal((await call("/api/rows", { schema: "public", name: T, sort: { col: "x\"y" } })).status, 400, "unknown sort column");
  assert.equal((await call("/api/rows", { schema: "public", name: T, filters: [{ col: "score", op: "=", value: "abc" }] })).status, 400, "bad value → 400 with message");

  /* CRUD */
  const ins = await call("/api/insert", { schema: "public", name: T, values: { name: "carol", score: "40", meta: '{"b":2}' } });
  assert.equal(ins.status, 200); const id = ins.body.row.id; assert.ok(ins.body.row.created, "default applied");
  const up = await call("/api/update", { schema: "public", name: T, pk: { id }, values: { score: null, name: "carol2" } });
  assert.equal(up.body.row.score, null); assert.equal(up.body.row.name, "carol2");
  assert.equal((await call("/api/update", { schema: "public", name: T, pk: { id: "999999" }, values: { name: "x" } })).status, 409, "missing row");
  assert.equal((await call("/api/update", { schema: "public", name: T, pk: { id }, values: { nope: 1 } })).status, 400, "unknown column");
  assert.equal((await call("/api/insert", { schema: "public", name: T + "_nopk", values: { x: 1 } })).status, 409, "no-PK table refuses writes");
  assert.equal((await call("/api/delete", { schema: "public", name: T, pks: [{ id }, { id: "999999" }] })).status, 409, "a missing row fails the whole delete");
  assert.equal((await db.query(`select count(*)::int n from ${T} where id = $1`, [id])).rows[0].n, 1, "…and keeps the other row");
  assert.equal((await call("/api/delete", { schema: "public", name: T, pks: [{ id }] })).body.deleted, 1);

  /* SQL */
  let q = (await call("/api/sql", { sql: `select count(*) as n from ${T}; select name from ${T} order by id` })).body;
  assert.deepEqual(q.fields, ["name"]); assert.equal(q.statements, 2); assert.equal(q.rows.length, 3);
  q = await call("/api/sql", { sql: "select * from no_such_table" });
  assert.equal(q.status, 400); assert.equal(q.body.position, 15, "error position");
  q = (await call("/api/sql", { sql: `update ${T} set score = score + 1 where name = 'bob'` })).body;
  assert.equal(q.command, "UPDATE"); assert.equal(q.rowCount, 1);
  q = (await call("/api/sql", { sql: "begin; select 1" })).body; // an unfinished BEGIN must not leak into the pool
  assert.equal((await call("/api/sql", { sql: "select count(*)::int as open from pg_stat_activity where application_name = 'vaptlens-dbconsole' and state = 'idle in transaction'" })).body.rows[0].open, "0");

  /* foreign keys, search, import */
  const fk = (await call("/api/meta", { schema: "public", name: T + "_child" })).body.foreignKeys;
  assert.deepEqual(fk.map((f) => [f.columns, f.refTable, f.refColumns]), [[["parent"], T, ["id"]]], "foreign key metadata");
  assert.equal((await call("/api/rows", { schema: "public", name: T, q: "ALI" })).body.total, 1, "search is case-insensitive over all columns");
  assert.equal((await call("/api/rows", { schema: "public", name: T, q: "_" })).body.total, 0, "search escapes LIKE wildcards");
  assert.equal((await call("/api/rows", { schema: "public", name: T, q: "20", filters: [{ col: "name", op: "=", value: "bob" }] })).body.total, 1, "search AND filters");
  let im = await call("/api/import", { schema: "public", name: T + "_child", columns: ["parent", "note"], rows: [["1", "a"], [null, ""]] });
  assert.equal(im.body.inserted, 2); assert.equal(im.body.imported, 2, "old name kept");
  im = await call("/api/import", { schema: "public", name: T + "_child", columns: ["parent", "note"], rows: [["1", "b"], ["999999", "orphan"]] });
  assert.equal(im.status, 400); assert.equal(im.body.row, 2, "error names the failing row");
  assert.equal((await db.query(`select count(*)::int n from ${T}_child`)).rows[0].n, 2, "a failed import keeps nothing");
  assert.equal((await call("/api/import", { schema: "public", name: T + "_child", columns: ["nope"], rows: [["1"]] })).status, 400, "unknown import column");
  assert.equal((await call("/api/import", { schema: "public", name: T + "_child", columns: ["note", "note"], rows: [["1", "2"]] })).status, 400, "column mapped twice");

  /* schema editing */
  const N = T + "_new", base = { schema: "public", name: N };
  const create = { op: "create_table", ...base, columns: [{ name: "id", type: "bigint", identity: true, pk: true }, { name: "v", type: "text" }] };
  let dd = await call("/api/ddl", { ...create, dryRun: true });
  assert.equal(dd.status, 200); assert.match(dd.body.sql, /create table "public"/);
  assert.equal((await db.query("select to_regclass($1) r", ["public." + N])).rows[0].r, null, "preview changes nothing");
  assert.equal((await call("/api/ddl", create)).body.applied, true);
  dd = await call("/api/ddl", { ...base, ops: [
    { op: "alter_type", ...base, column: "v", type: "varchar(40)" },
    { op: "set_default", ...base, column: "v", default: "'x'" },
    { op: "rename_column", ...base, column: "v", to: "label" },
  ] });
  assert.equal(dd.status, 200, "several ops in one transaction");
  const nm = (await call("/api/meta", base)).body.columns.find((c) => c.name === "label");
  assert.equal(nm.type, "character varying(40)"); assert.equal(nm.default, "'x'::character varying");
  dd = await call("/api/ddl", { ...base, ops: [{ op: "rename_column", ...base, column: "label", to: "lbl" }, { op: "add_column", ...base, column: { name: "d", type: "nosuchtype" } }] });
  assert.equal(dd.status, 400); assert.match(dd.body.error, /nosuchtype/);
  assert.ok((await call("/api/meta", base)).body.columns.some((c) => c.name === "label"), "a failed batch rolls back every op");
  assert.equal((await call("/api/ddl", { op: "set_default", ...base, column: "label", default: "1) , add column evil int, alter column label set default (2" })).status, 400, "default can't add ALTER actions");
  assert.equal((await call("/api/ddl", { op: "rename_table", ...base, to: 'x"; drop table y' })).status, 400, "bad identifier");
  assert.equal((await call("/api/ddl", { op: "drop_table", schema: "public", name: T, dryRun: true })).status, 400, "drop refused while others depend on it");
  assert.equal((await call("/api/ddl", { op: "add_fk", ...base, columns: ["label"], refSchema: "public", refTable: T, refColumns: ["id"] })).status, 400, "text → integer FK refused by Postgres");
  const sc = (await call("/api/schema")).body;
  assert.ok(sc.tables.some((t) => t.name === N && t.columns.some((c) => c.name === "id" && c.pk)), "schema lists tables with PKs");
  assert.ok(sc.foreignKeys.some((f) => f.name === T + "_child" && f.refTable === T), "schema lists foreign keys");
  assert.equal((await call("/api/ddl", { op: "drop_table", ...base })).body.applied, true);

  /* EXPLAIN */
  let ex = await call("/api/explain", { sql: `select * from ${T} where score > 5` });
  assert.equal(ex.status, 200); assert.ok(ex.body.plan.Plan["Node Type"], "plan tree"); assert.equal(ex.body.plan.Plan["Actual Rows"], undefined, "estimate only");
  ex = await call("/api/explain", { sql: `delete from ${T}_child`, analyze: true });
  assert.equal(ex.body.plan.Plan.Plans[0]["Actual Rows"], 2, "ANALYZE ran the delete");
  assert.equal((await db.query(`select count(*)::int n from ${T}_child`)).rows[0].n, 2, "…and rolled it back");
  const two = await call("/api/explain", { sql: `select 1; delete from ${T}_child`, analyze: true });
  assert.equal(two.status, 400, "one statement only");
  assert.match(two.body.error, /one statement at a time/, "plain-language error for stacked statements");
  ex = await call("/api/explain", { sql: "select nope from " + T });
  assert.equal(ex.status, 400); assert.equal(ex.body.position, 8, "error position relative to the query");

  /* database health */
  const ov = await call("/api/overview");
  assert.equal(ov.status, 200);
  assert.ok(ov.body.db.name && ov.body.db.size && Array.isArray(ov.body.connections) && Array.isArray(ov.body.tables), "overview shape");
  assert.equal(typeof ov.body.slow.available, "boolean");
  const ob = (await call("/api/objects")).body;
  assert.ok(ob.roles.length >= 1 && Array.isArray(ob.functions) && Array.isArray(ob.enums) && Array.isArray(ob.available), "objects shape");
  assert.ok(ob.roles.every((r) => Array.isArray(r.member_of)), "role memberships are arrays");

  /* cancel a running query */
  const sleeper = new pg.Client(process.env.DATABASE_URL);
  await sleeper.connect();
  const pid = (await sleeper.query("select pg_backend_pid() as pid")).rows[0].pid;
  const sleeping = sleeper.query("select pg_sleep(30)").then(() => "finished", (e) => e.code);
  await new Promise((ok) => setTimeout(ok, 300));
  assert.ok((await call("/api/overview")).body.running.some((r) => r.pid === pid), "sleeping query listed as running");
  assert.equal((await call("/api/cancel", { pid })).status, 200, "cancel");
  assert.equal(await sleeping, "57014", "query was cancelled");
  await sleeper.end();
  assert.equal((await call("/api/cancel", { pid: 999999 })).status, 404, "unknown pid");

  /* backup: a real dump where pg_dump exists (Docker image), else a clear 501 */
  const hasPgDump = await new Promise((ok) => spawn("pg_dump", ["--version"]).on("error", () => ok(false)).on("close", (c) => ok(c === 0)));
  const dump = await call("/api/backup");
  if (hasPgDump) {
    assert.equal(dump.status, 200);
    assert.match(dump.headers.get("content-disposition"), /attachment; filename=".+\.sql"/);
    assert.match(dump.body, new RegExp("CREATE TABLE public\\." + T));
  } else assert.equal(dump.status, 501, "no pg_dump → 501 with a message");

  /* activity log: sign-ins, writes, queries, failures */
  const act = (await call("/api/activity?limit=200")).body;
  assert.equal(act.available, true);
  const has = (fn) => act.rows.some(fn);
  assert.ok(has((r) => r.action === "login" && !r.ok), "failed login logged");
  assert.ok(has((r) => r.action === "login" && r.ok), "login logged");
  assert.ok(has((r) => r.action === "insert" && r.ok && r.target === "public." + T), "insert logged");
  assert.ok(has((r) => r.action === "update" && !r.ok && /Unknown column/.test(r.error)), "failed update logged with its error");
  assert.ok(has((r) => r.action === "sql" && !r.ok && /no_such_table/.test(r.detail)), "failed SQL logged");
  assert.ok(has((r) => r.action === "cancel" && r.ok), "cancel logged");
  assert.ok(has((r) => r.action === "backup"), "backup attempt logged");
  assert.ok(has((r) => r.action === "import" && r.ok) && has((r) => r.action === "import" && !r.ok), "imports logged");
  assert.ok(has((r) => r.action === "ddl" && r.ok && /^drop table/.test(r.detail)), "DDL logged with its SQL");
  assert.ok(!has((r) => r.action === "ddl" && /create table/.test(r.detail) && r.ok === false), "previews aren't logged");
  /* reads aren't changes: opening Settings (the user list, settings, branches, backups, migrations) logs nothing */
  const nAct = async () => (await call("/api/activity?limit=1")).body.rows[0].id; /* the newest row */
  const before = await nAct();
  for (let i = 0; i < 3; i++) for (const r of ["/api/users", "/api/settings", "/api/branches", "/api/backups", "/api/migrations"]) await call(r);
  assert.equal(await nAct(), before, "GETs of logged paths write no activity rows");
  /* a user change with no action is logged as "unknown", not "undefined" */
  await call("/api/users", { username: "nobody-x", role: "viewer" });
  const ur = (await call("/api/activity?action=users&limit=1")).body.rows[0];
  assert.ok(ur && ur.target === "nobody-x" && /^unknown → viewer/.test(ur.detail) && !/undefined/.test(ur.detail), "no action → unknown: " + JSON.stringify(ur));
  const onlySql = (await call("/api/activity?action=sql&limit=5")).body.rows;
  assert.ok(onlySql.length && onlySql.every((r) => r.action === "sql"), "filter by action");
  const older = (await call("/api/activity?limit=2&before=" + onlySql[0].id)).body.rows;
  assert.ok(older.every((r) => Number(r.id) < Number(onlySql[0].id)), "paging with before");

  /* logout */
  await call("/api/logout", {});
  assert.equal((await call("/api/tables")).status, 401, "logged out");
} catch (e) {
  await db.query(`drop table if exists ${T}_new, ${T}_child, ${T}, ${T}_nopk`); await db.end();
  throw e;
} finally {
  A.p.kill();
}

const B = await start(5192, { DBCONSOLE_READONLY: "1" });
try {
  const { call } = B;
  await call("/api/login", { password: PW });
  assert.equal((await call("/api/session")).body.readOnly, true);
  assert.equal((await call("/api/meta", { schema: "public", name: T })).body.editable, false);
  assert.equal((await call("/api/insert", { schema: "public", name: T, values: { name: "x" } })).status, 403);
  assert.equal((await call("/api/delete", { schema: "public", name: T, pks: [{ id: "1" }] })).status, 403);
  assert.equal((await call("/api/sql", { sql: `select count(*) from ${T}` })).status, 200, "reads allowed");
  assert.equal((await call("/api/sql", { sql: `delete from ${T}` })).status, 400, "write refused in read-only transaction");
  assert.equal((await call("/api/sql", { sql: `commit; delete from ${T}` })).body.error, "Viewers can't run COMMIT", "COMMIT refused before it runs");
  assert.equal((await call("/api/sql", { sql: `select 1; delete from ${T}` })).status, 400, "second statement refused");
  assert.equal((await call("/api/cancel", { pid: 1 })).status, 403, "cancel refused in read-only");
  assert.equal((await call("/api/import", { schema: "public", name: T, columns: ["name"], rows: [["x"]] })).status, 403, "import refused in read-only");
  assert.equal((await call("/api/ddl", { op: "drop_table", schema: "public", name: T, dryRun: true })).status, 403, "DDL refused in read-only, even a preview");
  assert.equal((await call("/api/explain", { sql: `delete from ${T}`, analyze: true })).status, 400, "EXPLAIN ANALYZE of a write refused in read-only");
  assert.equal((await call("/api/explain", { sql: `select * from ${T}`, analyze: true })).status, 200, "EXPLAIN ANALYZE of a read allowed");
  assert.equal((await call("/api/overview")).status, 200, "overview allowed in read-only");
  assert.equal((await call("/api/activity")).status, 200, "activity allowed in read-only");
  assert.equal((await db.query(`select count(*)::int n from ${T}`)).rows[0].n, 3, "nothing deleted");
  for (let i = 0; i < 5; i++) await call("/api/login", { password: "bad" });
  assert.equal((await call("/api/login", { password: PW })).status, 429, "lockout after 5 failures");
} finally {
  B.p.kill();
  await db.query(`drop table if exists ${T}_new, ${T}_child, ${T}, ${T}_nopk`);
}

/* Phase 1 safety: accounts and roles, 2FA, safe mode, destructive guard, protected tables, transactions, timeout, undo, idle sign-out */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function totp(secret, offset = 0) {
  let bits = 0, v = 0; const key = [];
  for (const ch of secret) { v = ((v << 5) | B32.indexOf(ch)) & 0xffff; bits += 5; if (bits >= 8) key.push((v >>> (bits - 8)) & 255), (bits -= 8); }
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30e3) + offset));
  const h = crypto.createHmac("sha1", Buffer.from(key)).update(msg).digest(); const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
await db.query(`create table ${T} (id int generated always as identity primary key, name text not null, n int)`);
await db.query(`insert into ${T} (name, n) values ('a', 1), ('b', 2), ('c', 3)`);
await db.query(`create table ${T}_keep (id int primary key)`);
const C = await start(5194, { DBCONSOLE_PROTECTED: `${T}_keep,dbconsole.users`, DBCONSOLE_IDLE_MINUTES: "0.05" });
try {
  const admin = C.call;
  assert.equal((await admin("/api/login", { username: "admin", password: PW })).status, 200, "built-in admin signs in");
  let s = (await admin("/api/session")).body;
  assert.deepEqual([s.user.name, s.user.role, s.user.builtin, s.safeMode], ["admin", "admin", true, "off"]);

  /* destructive guard: 428 with what it would do, then runs once confirmed */
  let r = await admin("/api/sql", { sql: `select 1; delete from ${T}` });
  assert.equal(r.status, 428, "DELETE without WHERE needs confirming");
  assert.equal(r.body.confirm.destructive[0].why, "deletes every row");
  assert.equal(r.body.confirm.affected, null, "a script with a SELECT isn't dry-run");
  r = await admin("/api/sql", { sql: `update ${T} set n = n + 1` });
  assert.equal(r.status, 428); assert.deepEqual(r.body.confirm.affected.map((a) => a.rows), [3], "dry run counts the rows");
  assert.equal((await db.query(`select sum(n)::int s from ${T}`)).rows[0].s, 6, "the dry run kept nothing");
  assert.equal((await admin("/api/sql", { sql: `update ${T} set n = n + 1`, confirmed: true })).status, 200);
  assert.equal((await db.query(`select sum(n)::int s from ${T}`)).rows[0].s, 9);
  assert.equal((await admin("/api/sql", { sql: `update ${T} set n = 1 where id = 1` })).status, 200, "a targeted UPDATE runs straight away");

  /* protected tables: refused even when confirmed, in SQL and DDL */
  assert.equal((await admin("/api/sql", { sql: `drop table ${T}_keep`, confirmed: true })).status, 403, "protected table can't be dropped");
  assert.equal((await admin("/api/sql", { sql: `truncate public."${T}_keep"`, confirmed: true })).status, 403);
  assert.equal((await admin("/api/ddl", { op: "drop_table", schema: "public", name: T + "_keep" })).status, 403, "…nor through the structure editor");
  assert.equal((await admin("/api/sql", { sql: "delete from dbconsole.users", confirmed: true })).status, 403);
  assert.equal((await db.query(`select to_regclass('${T}_keep') is not null as ok`)).rows[0].ok, true);

  /* batch: review (dry run) then commit, with undo that restores identity values */
  const ops = [{ kind: "update", pk: { id: "2" }, values: { name: "B" } }, { kind: "delete", pk: { id: "3" } }, { kind: "insert", values: { name: "d" } }];
  r = await admin("/api/batch", { schema: "public", name: T, ops, dryRun: true });
  assert.equal(r.status, 200); assert.equal(r.body.applied, false); assert.equal(r.body.sql.length, 3);
  assert.match(r.body.sql[0], /^update "public"\."[^"]+" set "name" = 'B' where "id" = '2'$/, "review SQL has values inlined");
  assert.equal((await db.query(`select count(*)::int n from ${T}`)).rows[0].n, 3, "review changed nothing");
  r = await admin("/api/batch", { schema: "public", name: T, ops });
  assert.equal(r.body.applied, true); const undo = r.body.undo;
  assert.deepEqual(undo.map((u) => u.kind), ["delete", "insert", "update"], "undo is the inverse, newest first");
  assert.equal((await admin("/api/batch", { schema: "public", name: T, ops: [{ kind: "update", pk: { id: "1" }, values: { name: "x" } }, { kind: "update", pk: { id: "999" }, values: { name: "y" } }] })).status, 409, "one bad change fails the batch");
  assert.equal((await db.query(`select name from ${T} where id = 1`)).rows[0].name, "a", "…and rolls back the others");
  assert.equal((await admin("/api/batch", { schema: "public", name: T, ops: undo })).status, 200, "undo applies");
  assert.deepEqual((await db.query(`select id, name, n from ${T} order by id`)).rows, [{ id: 1, name: "a", n: 1 }, { id: 2, name: "b", n: 3 }, { id: 3, name: "c", n: 4 }], "undo restored the rows, identity value included");

  /* transactions: statements stay open until commit/rollback; a failed one can't be committed */
  assert.equal((await admin("/api/tx", { action: "begin" })).body.tx.open, true);
  r = await admin("/api/sql", { sql: `update ${T} set name = 'tx' where id = 1` });
  assert.equal(r.body.tx.open, true);
  assert.equal((await db.query(`select name from ${T} where id = 1`)).rows[0].name, "a", "not visible before commit");
  await admin("/api/tx", { action: "rollback" });
  assert.equal((await db.query(`select name from ${T} where id = 1`)).rows[0].name, "a", "rolled back");
  await admin("/api/tx", { action: "begin" });
  await admin("/api/sql", { sql: `update ${T} set name = 'tx' where id = 1` });
  assert.equal((await admin("/api/tx", { action: "commit" })).status, 200);
  assert.equal((await db.query(`select name from ${T} where id = 1`)).rows[0].name, "tx", "committed");
  await admin("/api/tx", { action: "begin" });
  await admin("/api/sql", { sql: "select 1/0" });
  r = await admin("/api/tx", { action: "commit" });
  assert.equal(r.status, 409, "a failed transaction is rolled back, not committed"); assert.equal(r.body.error.includes("rolled it back"), true);
  assert.equal((await admin("/api/session")).body.tx.open, false);

  /* statement timeout */
  r = await admin("/api/sql", { sql: "select pg_sleep(3)", timeout: 1 });
  assert.equal(r.status, 400); assert.match(r.body.error, /Stopped after 1 s/);
  assert.equal((await admin("/api/sql", { sql: "show statement_timeout" })).body.rows[0].statement_timeout, "30s", "default timeout restored on the pooled connection");

  /* accounts and roles */
  assert.equal((await admin("/api/users", { action: "create", username: "Vera", role: "viewer", password: "short" })).status, 400, "short password refused");
  assert.equal((await admin("/api/users", { action: "create", username: "vera", role: "viewer", password: "viewer-pass-1" })).status, 200);
  assert.equal((await admin("/api/users", { action: "create", username: "ed", role: "editor", password: "editor-pass-1" })).status, 200);
  assert.equal((await admin("/api/users", { action: "delete", username: "admin" })).status, 400, "built-in admin can't be deleted");
  const vera = C.client(), ed = C.client();
  assert.equal((await vera("/api/login", { username: "vera", password: "wrong-password" })).status, 401);
  assert.equal((await vera("/api/login", { username: "nobody", password: "viewer-pass-1" })).status, 401);
  assert.equal((await vera("/api/login", { username: "VERA", password: "viewer-pass-1" })).status, 200, "username is case-insensitive");
  assert.equal((await vera("/api/session")).body.readOnly, true, "a viewer is read-only");
  assert.equal((await vera("/api/sql", { sql: `select count(*) from ${T}` })).status, 200, "viewer reads");
  assert.equal((await vera("/api/sql", { sql: `update ${T} set n = 0 where id = 1` })).status, 400, "viewer SQL runs read-only");
  assert.equal((await vera("/api/batch", { schema: "public", name: T, ops: [{ kind: "delete", pk: { id: "1" } }] })).status, 403, "viewer can't change rows");
  assert.equal((await vera("/api/ddl", { op: "drop_table", schema: "public", name: T, dryRun: true })).status, 403);
  assert.equal((await vera("/api/users")).status, 403, "viewer can't list users");
  await ed("/api/login", { username: "ed", password: "editor-pass-1" });
  assert.equal((await ed("/api/batch", { schema: "public", name: T, ops: [{ kind: "update", pk: { id: "1" }, values: { n: "5" } }] })).status, 200, "editor edits");
  assert.equal((await ed("/api/settings", { safeMode: "off" })).status, 403, "editor can't change settings");
  assert.equal((await ed("/api/users", { action: "role", username: "ed", role: "admin" })).status, 403, "editor can't promote itself");
  assert.equal((await admin("/api/users", { action: "role", username: "vera", role: "editor" })).status, 200);
  assert.equal((await vera("/api/session")).body.readOnly, false, "role change applies to open sessions");
  const act = (await admin("/api/activity?action=batch")).body.rows;
  assert.equal(act[0].username, "ed", "activity names the account");

  /* safe mode */
  assert.equal((await admin("/api/settings", { safeMode: "warn" })).body.safeMode, "warn");
  r = await ed("/api/batch", { schema: "public", name: T, ops: [{ kind: "update", pk: { id: "1" }, values: { n: "6" } }] });
  assert.equal(r.status, 428, "safe mode: every write asks"); assert.equal(r.body.confirm.password, false);
  assert.equal((await ed("/api/sql", { sql: `select * from ${T}` })).status, 200, "reads don't ask");
  assert.equal((await ed("/api/batch", { schema: "public", name: T, ops: [{ kind: "update", pk: { id: "1" }, values: { n: "6" } }], confirmed: true })).status, 200);
  await admin("/api/settings", { safeMode: "password" });
  const w = { schema: "public", name: T, ops: [{ kind: "update", pk: { id: "1" }, values: { n: "7" } }], confirmed: true };
  r = await ed("/api/batch", w);
  assert.equal(r.status, 428); assert.equal(r.body.confirm.password, true, "password mode: confirming isn't enough");
  r = await ed("/api/batch", { ...w, reauth: "wrong-password" });
  assert.equal(r.status, 428); assert.equal(r.body.confirm.wrongPassword, true);
  assert.equal((await ed("/api/batch", { ...w, reauth: "editor-pass-1" })).status, 200, "own password confirms");
  await admin("/api/settings", { safeMode: "off" });

  /* own password; other sessions of that user end */
  const ed2 = C.client();
  await ed2("/api/login", { username: "ed", password: "editor-pass-1" });
  assert.equal((await ed("/api/me/password", { current: "nope", next: "editor-pass-2" })).status, 403);
  assert.equal((await ed("/api/me/password", { current: "editor-pass-1", next: "editor-pass-2" })).status, 200);
  assert.equal((await ed("/api/session")).status, 200, "this session stays");
  assert.equal((await ed2("/api/session")).status, 401, "other sessions end");

  /* 2FA */
  const setup = (await ed("/api/me/totp", { action: "setup" })).body;
  assert.match(setup.secret, /^[A-Z2-7]{32}$/); assert.ok(setup.uri.startsWith("otpauth://totp/DB%20Studio%3Aed?secret="));
  assert.equal((await ed("/api/me/totp", { action: "enable", code: "000000" })).status, 400, "wrong code doesn't enable");
  assert.equal((await ed("/api/me/totp", { action: "enable", code: totp(setup.secret) })).body.totp, true);
  const ed3 = C.client();
  r = await ed3("/api/login", { username: "ed", password: "editor-pass-2" });
  assert.equal(r.status, 401); assert.equal(r.body.totp, true, "password alone asks for the code");
  assert.equal((await ed3("/api/login", { username: "ed", password: "editor-pass-2", code: "123456" })).status, 401);
  assert.equal((await ed3("/api/login", { username: "ed", password: "editor-pass-2", code: totp(setup.secret, 1) })).status, 200, "code signs in");
  assert.equal((await admin("/api/users", { action: "reset2fa", username: "ed" })).status, 200, "admin can reset a lost authenticator");

  /* idle sign-out (DBCONSOLE_IDLE_MINUTES=0.05 → 3 s) */
  await new Promise((ok) => setTimeout(ok, 3300));
  r = await vera("/api/session");
  assert.equal(r.status, 401); assert.match(r.body.error, /without activity/);
} finally {
  C.p.kill();
  await db.query(`drop table if exists ${T}, ${T}_keep`);
  await db.query("delete from dbconsole.users where username in ('vera', 'ed')").catch(() => {}); // only what the check made
  await db.query("delete from dbconsole.settings where key = 'safeMode'").catch(() => {});
}

/* Phase 3: filter operators, OR groups, foreign-key filters, multi-sort, estimated counts, read-only SQL conditions,
   empty columns, referencing rows, truncate, global search */
{
  const P = T + "_p3", PC = P + "_child", PK = P + "_keep";
  const EVIL = "x'); drop table " + PC + "; --";
  await db.query(`create table ${P} (id serial primary key, name text, score int, meta jsonb, blank text, nul int)`);
  await db.query(`create table ${PC} (id serial primary key, parent int references ${P}(id), note text)`);
  await db.query(`create table ${PK} (id int primary key, parent int references ${P}(id))`);
  await db.query(`insert into ${P} (name, score, meta, blank) values ('alice', 10, '{"a":1}', ''), ('bob', 20, '{}', null), ('carol', 30, '[]', ''), ($1, null, '{"a":{"b":2}}', null)`, [EVIL]);
  await db.query(`insert into ${PC} (parent, note) values (1, 'a1'), (1, 'a2'), (2, 'b1')`);
  await db.query(`create function ${P}_wipe() returns boolean language sql as 'delete from ${PC}; select true'`);
  const E = await start(5196, { DBCONSOLE_PROTECTED: PK });
  try {
    const admin = E.call;
    await admin("/api/login", { password: PW });
    const base = { schema: "public", name: P };
    const rowsOf = (extra) => admin("/api/rows", { ...base, ...extra });
    const n = async (f) => (await rowsOf({ filters: [f] })).body.total;
    const st = async (extra) => (await rowsOf(extra)).status;

    /* every operator */
    assert.equal(await n({ col: "name", op: "=", value: "alice" }), 1);
    assert.equal(await n({ col: "name", op: "!=", value: "alice" }), 3);
    assert.equal(await n({ col: "score", op: ">", value: "10" }), 2);
    assert.equal(await n({ col: "score", op: ">=", value: "10" }), 3);
    assert.equal(await n({ col: "score", op: "<", value: "20" }), 1);
    assert.equal(await n({ col: "score", op: "<=", value: "20" }), 2);
    assert.equal(await n({ col: "name", op: "like", value: "a%" }), 1);
    assert.equal(await n({ col: "name", op: "ilike", value: "A%" }), 1);
    assert.equal(await n({ col: "name", op: "not like", value: "a%" }), 3);
    assert.equal(await n({ col: "name", op: "not ilike", value: "A%" }), 3);
    assert.equal(await n({ col: "name", op: "in", value: '["alice","bob"]' }), 2, "in: JSON array");
    assert.equal(await n({ col: "name", op: "in", value: " alice , bob" }), 2, "in: comma list, trimmed");
    assert.equal(await n({ col: "name", op: "not in", value: "alice,bob" }), 2);
    assert.equal(await n({ col: "score", op: "in", value: "10,30" }), 2, "in: values cast to the column type");
    assert.equal(await n({ col: "name", op: "in", value: JSON.stringify([EVIL]) }), 1, "in: injection is just a value");
    assert.equal(await n({ col: "name", op: "=", value: EVIL }), 1, "=: injection is just a value");
    assert.equal(await n({ col: "name", op: "like", value: EVIL }), 1);
    assert.equal(await st({ filters: [{ col: "name", op: "in", value: "" }] }), 400, "in: empty list refused");
    assert.equal(await st({ filters: [{ col: "name", op: "in", value: Array.from({ length: 1001 }, (_, i) => i).join(",") }] }), 400, "in: at most 1000");
    assert.equal(await n({ col: "score", op: "between", value: "10", value2: "20" }), 2, "between is inclusive");
    assert.equal(await st({ filters: [{ col: "score", op: "between", value: "10" }] }), 400, "between needs value2");
    assert.equal(await n({ col: "score", op: "is null" }), 1);
    assert.equal(await n({ col: "score", op: "is not null" }), 3);
    assert.equal(await n({ col: "blank", op: "is empty" }), 2, "is empty: ''");
    assert.equal(await n({ col: "blank", op: "is not empty" }), 0, "is not empty skips NULL and ''");
    assert.equal(await n({ col: "meta", op: "is empty" }), 2, "is empty: {} and [] for jsonb");
    assert.equal(await n({ col: "meta", op: "is not empty" }), 2);
    assert.equal(await n({ col: "meta", op: "json path", value: "$.a.b" }), 1, "json path");
    assert.equal(await st({ filters: [{ col: "meta", op: "json path", value: "$$$ nope" }] }), 400, "bad json path → 400");
    assert.equal(await n({ col: "", op: "sql", value: "score > 15 and name <> 'zed'" }), 2, "sql condition");
    assert.equal(await n({ col: "", op: "sql", value: "score > 15 -- trailing comment" }), 2, "a line comment can't swallow the rest");
    assert.equal(await st({ filters: [{ col: "name", op: "nope", value: "x" }] }), 400, "unknown operator");
    assert.equal((await db.query("select to_regclass($1) is not null as ok", [PC])).rows[0].ok, true, "nothing was injected");

    /* sql conditions run read-only, one statement */
    const count = async () => (await db.query(`select count(*)::int n from ${PC}`)).rows[0].n;
    let r = await rowsOf({ filters: [{ op: "sql", value: `${P}_wipe()` }] });
    assert.equal(r.status, 400, "a writing function fails"); assert.match(r.body.error, /read-only/);
    r = await rowsOf({ filters: [{ op: "sql", value: `exists (with d as (delete from ${PC} returning 1) select 1 from d)` }] });
    assert.equal(r.status, 400, "a data-modifying CTE fails");
    r = await rowsOf({ filters: [{ op: "sql", value: `set_config('transaction_read_only', 'off', false) = 'off' and ${P}_wipe()` }] });
    assert.equal(r.status, 400, "can't switch the transaction to read-write");
    r = await rowsOf({ filters: [{ op: "sql", value: `true; delete from ${PC}` }] });
    assert.equal(r.status, 400, "a second statement is refused");
    r = await rowsOf({ filters: [{ op: "sql", value: `false) or (select ${P}_wipe()` }] });
    assert.equal(r.status, 400, "breaking out of the parentheses still runs read-only");
    assert.equal(await count(), 3, "sql conditions changed nothing");
    assert.equal((await rowsOf({ filters: [{ op: "sql", value: "pg_sleep(0) is not null" }] })).body.total, 4);
    assert.equal((await admin("/api/sql", { sql: "select count(*)::int as open from pg_stat_activity where application_name = 'vaptlens-dbconsole' and state like 'idle in transaction%'" })).body.rows[0].open, "0", "the read-only transaction was closed");

    /* OR groups; groups win over filters; search ANDs with the whole expression */
    assert.equal((await rowsOf({ groups: [[{ col: "name", op: "=", value: "alice" }], [{ col: "score", op: ">=", value: "30" }]] })).body.total, 2, "(a) or (b)");
    assert.equal((await rowsOf({ groups: [[{ col: "score", op: ">=", value: "10" }, { col: "score", op: "<=", value: "20" }], [{ col: "name", op: "=", value: "carol" }]] })).body.total, 3, "(a and b) or c");
    r = (await rowsOf({ filters: [{ col: "name", op: "=", value: "bob" }], groups: [[{ col: "name", op: "=", value: "alice" }]] })).body;
    assert.deepEqual([r.total, r.rows[0].name], [1, "alice"], "groups win over filters");
    assert.equal((await rowsOf({ filters: [{ col: "name", op: "=", value: "bob" }], groups: [] })).body.total, 1, "empty groups fall back to filters");
    assert.equal((await rowsOf({ q: "bob", groups: [[{ col: "name", op: "=", value: "alice" }], [{ col: "score", op: ">=", value: "10" }]] })).body.total, 1, "search ANDs the OR expression");

    /* foreign-key filters */
    const ref = (f) => admin("/api/rows", { schema: "public", name: PC, filters: [f] });
    assert.equal((await ref({ col: "parent", op: "=", value: "alice", ref: { table: "public." + P, col: "name" } })).body.total, 2, "children of alice");
    assert.equal((await ref({ col: "parent", op: "in", value: "alice,bob", ref: { table: "public." + P, col: "name" } })).body.total, 3);
    assert.equal((await ref({ col: "parent", op: "=", value: EVIL, ref: { table: "public." + P, col: "name" } })).body.total, 0);
    assert.equal((await ref({ col: "note", op: "=", value: "x", ref: { table: "public." + P, col: "name" } })).status, 400, "not a foreign key column");
    assert.equal((await ref({ col: "parent", op: "=", value: "x", ref: { table: "public." + P, col: "nope" } })).status, 400, "unknown referenced column");
    assert.equal((await ref({ col: "parent", op: "=", value: "x", ref: { table: "public." + PK, col: "id" } })).status, 400, "wrong referenced table");
    assert.equal((await ref({ col: "parent", op: "=", value: "x", ref: { table: "nope", col: "id" } })).status, 400, "unknown table");
    assert.equal((await ref({ col: "parent", op: "sql", value: "true", ref: { table: "public." + P, col: "name" } })).status, 400, "no sql through a foreign key");

    /* multi-sort */
    r = (await admin("/api/rows", { schema: "public", name: PC, sort: [{ col: "parent", dir: "asc" }, { col: "note", dir: "desc" }] })).body;
    assert.deepEqual(r.rows.map((x) => x.note), ["a2", "a1", "b1"], "sorted by parent, then note desc");
    r = (await admin("/api/rows", { schema: "public", name: PC, sort: [{ col: "parent", dir: "desc" }, { col: "note", dir: "asc" }] })).body;
    assert.deepEqual(r.rows.map((x) => x.note), ["b1", "a1", "a2"]);
    assert.equal((await admin("/api/rows", { schema: "public", name: PC, sort: [{ col: "parent" }, { col: "nope" }] })).status, 400, "unknown sort column");
    assert.equal((await admin("/api/rows", { schema: "public", name: PC, sort: Array(6).fill({ col: "note" }) })).status, 400, "at most 5 sort keys");

    /* empty columns (before the estimate below makes it sample) */
    r = (await admin("/api/emptycols", base)).body;
    assert.deepEqual([r.empty.sort(), r.sampled], [["blank", "nul"], false]);
    assert.deepEqual((await admin("/api/emptycols", { schema: "public", name: PK })).body.empty, [], "an empty table has no empty columns");

    /* counts: exact for small tables, the planner's estimate for big unfiltered ones */
    r = (await rowsOf({})).body;
    assert.deepEqual([r.total, r.estimated], [4, false]);
    await db.query(`update pg_class set reltuples = 500000 where oid = '${P}'::regclass`); // pretend it's big (superuser)
    r = (await rowsOf({})).body;
    assert.deepEqual([r.total, r.estimated], [500000, true], "estimate above 200 000");
    assert.deepEqual([(await rowsOf({ count: "exact" })).body.total, (await rowsOf({ count: "exact" })).body.estimated], [4, false], "count: exact");
    assert.equal((await rowsOf({ q: "bob" })).body.estimated, false, "searching counts exactly");
    assert.equal((await rowsOf({ filters: [{ col: "score", op: ">", value: "0" }] })).body.total, 3, "filtering counts exactly");
    assert.equal((await admin("/api/emptycols", base)).body.sampled, true, "big tables are sampled");
    await db.query(`analyze ${P}`);

    /* referencing rows */
    r = (await admin("/api/referencing", { ...base, pk: { id: "1" } })).body.refs;
    assert.equal(r.length, 2, "both foreign keys pointing here");
    const child = r.find((x) => x.name === PC);
    assert.deepEqual([child.schema, child.columns, child.refColumns, child.count], ["public", ["parent"], ["id"], 2]);
    assert.ok(child.fkName);
    assert.deepEqual(child.filters, [{ col: "parent", op: "=", value: "1" }]);
    assert.equal((await admin("/api/rows", { schema: "public", name: PC, filters: child.filters })).body.total, 2, "filters are ready for the grid");
    assert.equal(r.find((x) => x.name === PK).count, 0);
    assert.equal((await admin("/api/referencing", { ...base, pk: { id: "999" } })).status, 404);
    assert.equal((await admin("/api/referencing", { ...base, pk: {} })).status, 400, "missing primary key");

    /* truncate: always confirmed, protected tables refused, roles */
    const tc = { schema: "public", name: PC, restartIdentity: true };
    r = await admin("/api/truncate", tc);
    assert.equal(r.status, 428, "truncate always asks");
    assert.equal(r.body.confirm.destructive[0].why, "empties a table");
    assert.deepEqual(r.body.confirm.affected, [{ sql: `truncate table "public"."${PC}" restart identity`, rows: 3 }]);
    assert.equal((await admin("/api/truncate", { ...tc, dryRun: true })).status, 400, "no dry run for truncate");
    assert.equal((await admin("/api/truncate", { ...tc, dryRun: true, confirmed: true })).status, 400, "…even when confirmed");
    assert.equal(await count(), 3, "asking changed nothing");
    assert.deepEqual((await admin("/api/truncate", { ...tc, confirmed: true })).body, { ok: true });
    assert.equal(await count(), 0, "emptied");
    assert.equal((await db.query(`insert into ${PC} (note) values ('z') returning id`)).rows[0].id, 1, "restart identity");
    assert.equal((await admin("/api/truncate", { ...base, confirmed: true })).status, 400, "referenced table needs cascade");
    assert.equal((await admin("/api/truncate", { ...base, cascade: true, confirmed: true })).status, 403, "cascade into a protected table refused");
    assert.equal((await admin("/api/truncate", { schema: "public", name: PK, confirmed: true })).status, 403, "protected table refused");
    assert.equal((await db.query(`select count(*)::int n from ${P}`)).rows[0].n, 4, "parent kept");
    await admin("/api/users", { action: "create", username: "p3v", role: "viewer", password: "viewer-pass-1" });
    const viewer = E.client();
    await viewer("/api/login", { username: "p3v", password: "viewer-pass-1" });
    assert.equal((await viewer("/api/truncate", { ...tc, confirmed: true })).status, 403, "viewer can't truncate");
    assert.equal((await viewer("/api/rows", { ...base, filters: [{ op: "sql", value: "score > 15" }] })).body.total, 2, "viewer may use sql conditions");
    assert.equal((await viewer("/api/emptycols", base)).status, 200);
    assert.equal((await viewer("/api/referencing", { ...base, pk: { id: "1" } })).status, 200);
    const act = (await admin("/api/activity?action=truncate")).body.rows;
    assert.ok(act.some((x) => x.ok && x.target === "public." + PC) && act.some((x) => !x.ok), "truncate logged");

    /* global search */
    await db.query(`create function ${P}_fn(a int) returns int language sql as 'select a'`);
    r = (await admin("/api/search?q=" + P.toUpperCase())).body.results;
    assert.deepEqual(r[0], { kind: "table", schema: "public", name: P }, "exact match first");
    assert.ok(r.some((x) => x.kind === "function" && x.name === P + "_fn" && x.detail === "a integer"), "functions with arguments");
    assert.ok(r.some((x) => x.kind === "constraint" && x.table === PC), "constraints with their table");
    assert.ok(r.some((x) => x.kind === "index" && x.table === P), "indexes with their table");
    r = (await viewer("/api/search?q=blan")).body.results;
    assert.ok(r.some((x) => x.kind === "column" && x.name === "blank" && x.table === P), "columns with their table");
    assert.deepEqual((await admin("/api/search?q=b")).body.results, [], "at least 2 characters");
    assert.ok(!(await admin("/api/search?q=pg_class")).body.results.length, "system catalogs left out");
    assert.equal((await admin("/api/search?q=" + encodeURIComponent("%_"))).status, 200, "wildcards are escaped");
  } finally {
    E.p.kill();
    await db.query(`drop table if exists ${PK}, ${PC}, ${P}`);
    await db.query(`drop function if exists ${P}_wipe(), ${P}_fn(int)`);
    await db.query("delete from dbconsole.users where username = 'p3v'").catch(() => {});
  }
  /* read-only mode: truncate refused, sql conditions allowed */
  await db.query(`create table ${P} (id int primary key, v int)`);
  await db.query(`insert into ${P} values (1, 1), (2, 2)`);
  const F = await start(5197, { DBCONSOLE_READONLY: "1" });
  try {
    await F.call("/api/login", { password: PW });
    assert.equal((await F.call("/api/truncate", { schema: "public", name: P, confirmed: true })).status, 403, "truncate refused in read-only");
    assert.equal((await F.call("/api/rows", { schema: "public", name: P, filters: [{ op: "sql", value: "v > 1" }] })).body.total, 1);
    assert.equal((await db.query(`select count(*)::int n from ${P}`)).rows[0].n, 2);
  } finally {
    F.p.kill();
    await db.query(`drop table if exists ${P}`);
  }
}

/* Phase 4: schema & DDL — new ops, meta/objects fields, definitions, dependencies, rename impact, column reorder,
   concurrent indexes, protected and read-only refusals */
{
  const S = "p4_" + process.pid, S2 = S + "_b";
  const q = (sql, v) => db.query(sql, v).then((r) => r.rows);
  await db.query(`drop schema if exists ${S}, ${S2} cascade`);
  await db.query(`create schema ${S}`);
  await db.query(`create table ${S}.ser (id serial primary key, name text not null default 'x' check (length(name) < 50), code text unique,
                  n int, g int generated always as (n * 2) stored, created date default current_date)`);
  await db.query(`create index ser_n_idx on ${S}.ser (n)`);
  await db.query(`comment on table ${S}.ser is 'serial table'; comment on column ${S}.ser.name is 'it''s the name'; comment on index ${S}.ser_n_idx is 'by n'`);
  await db.query(`comment on constraint ser_code_key on ${S}.ser is 'codes are unique'`);
  await db.query(`insert into ${S}.ser (name, code, n) select 'r' || i, 'c' || i, i from generate_series(1, 5) i`);
  await db.query(`create table ${S}.ide (id int generated always as identity (start with 100 increment by 10) primary key, v text)`);
  await db.query(`insert into ${S}.ide (v) values ('a'), ('b')`);
  await db.query(`create table ${S}.keep (id int primary key, mood text)`);
  await db.query(`create table ${S}.parted (id int, at date not null) partition by range (at)`);
  await db.query(`create table ${S}.parted_2024 partition of ${S}.parted for values from ('2024-01-01') to ('2025-01-01')`);
  try {
  const G = await start(5198, { DBCONSOLE_PROTECTED: `${S}.keep,dbconsole.users` });
  try {
    const admin = G.call;
    await admin("/api/login", { password: PW });
    const ddl = (op) => admin("/api/ddl", { schema: S, ...op });
    const both = async (op, what) => {
      const d = await ddl({ ...op, dryRun: true });
      assert.equal(d.status, 200, what + " preview: " + JSON.stringify(d.body));
      const a = await ddl(op);
      assert.equal(a.status, 200, what + ": " + JSON.stringify(a.body));
      return a.body;
    };
    const cols = async (t) => (await admin("/api/meta", { schema: S, name: t })).body.columns.map((c) => c.name);

    /* meta: comments, identity kind, generated expression, partitions */
    let m = (await admin("/api/meta", { schema: S, name: "ser" })).body;
    assert.equal(m.comment, "serial table");
    assert.equal(m.columns.find((c) => c.name === "name").comment, "it's the name");
    const g = m.columns.find((c) => c.name === "g");
    assert.equal(g.generatedExpr, "(n * 2)"); assert.equal(g.default, null, "a generated column has no default");
    m = (await admin("/api/meta", { schema: S, name: "ide" })).body;
    assert.equal(m.columns[0].identityKind, "always"); assert.equal(m.columns[1].identityKind, null);
    m = (await admin("/api/meta", { schema: S, name: "parted" })).body;
    assert.deepEqual(m.partitioning, { strategy: "range", key: "at", partitions: [{ schema: S, name: "parted_2024", bound: "FROM ('2024-01-01') TO ('2025-01-01')" }] });
    m = (await admin("/api/meta", { schema: S, name: "parted_2024" })).body;
    assert.deepEqual(m.partitionOf, { schema: S, name: "parted", bound: "FROM ('2024-01-01') TO ('2025-01-01')" }); assert.equal(m.partitioning, null);

    /* new DDL ops, each previewed then applied */
    await both({ op: "create_partition", name: "parted", partition: "parted_def", bound: "default" }, "create_partition");
    await both({ op: "detach_partition", name: "parted", partition: "parted_def" }, "detach_partition");
    assert.equal((await admin("/api/meta", { schema: S, name: "parted" })).body.partitioning.partitions.length, 1);
    await both({ op: "add_check", name: "ide", constraint: "ide_v_len", check: "length(v) < 10", notValid: true }, "add_check");
    await both({ op: "validate_constraint", name: "ide", constraint: "ide_v_len" }, "validate_constraint");
    await both({ op: "add_unique", name: "ide", columns: ["v"], constraint: "ide_v_key" }, "add_unique");
    await both({ op: "set_identity", name: "ide", column: "id", identity: "by default", had: true }, "set_identity");
    assert.equal((await admin("/api/meta", { schema: S, name: "ide" })).body.columns[0].identityKind, "by default");
    await both({ op: "add_column", name: "ide", column: { name: "dbl", type: "int", generated: "id * 2" } }, "generated column");
    await both({ op: "comment", target: "column", name: "ide", column: "v", text: "value" }, "comment");
    await both({ op: "duplicate_table", name: "ide", to: "ide_copy", withData: true }, "duplicate_table (generated column left out of the copy)");
    assert.equal((await q(`select count(*)::int n from ${S}.ide_copy`))[0].n, 2, "duplicate copied the rows");
    await both({ op: "create_enum", name: "mood", labels: ["ok", "sad"] }, "create_enum");
    await both({ op: "add_enum_value", name: "mood", value: "glad", after: "ok" }, "add_enum_value");
    await both({ op: "rename_enum_value", name: "mood", from: "sad", to: "blue" }, "rename_enum_value");
    await both({ op: "create_domain", name: "pos", type: "int", notNull: true, check: "value > 0" }, "create_domain");
    await both({ op: "create_composite", name: "pair", fields: [{ name: "a", type: "int" }, { name: "b", type: "text" }] }, "create_composite");
    await both({ op: "create_sequence", sequence: "sq", start: "5", increment: "2" }, "create_sequence");
    await both({ op: "set_sequence", sequence: "sq", value: "41", isCalled: true }, "set_sequence");
    await both({ op: "create_view", name: "ser_v", query: `select id, name from ${S}.ser where n > 1` }, "create_view");
    await both({ op: "create_view", name: "ser_m", query: `select n from ${S}.ser`, materialized: true }, "create matview");
    await both({ op: "refresh_matview", name: "ser_m" }, "refresh_matview");
    await both({ op: "create_function", definition: `create or replace function ${S}.touch() returns trigger language plpgsql as $$ begin new.v := new.v; return new; end $$` }, "create_function");
    await both({ op: "create_function", definition: `create or replace function ${S}.ser_count() returns bigint language sql as $$ select count(*) from ${S}.ser where name <> '' $$` }, "create_function sql");
    await both({ op: "create_trigger", name: "ide", trigger: "ide_touch", timing: "before", events: ["insert", "update"], forEach: "row", function: { schema: S, name: "touch" } }, "create_trigger");
    await both({ op: "enable_trigger", name: "ide", trigger: "ide_touch", enabled: false }, "enable_trigger");
    await both({ op: "comment", target: "function", name: "touch", args: "", text: "keeps v" }, "comment function");
    await both({ op: "create_schema", schema: S2 }, "create_schema");
    await both({ op: "rename_schema", schema: S2, to: S2 + "x" }, "rename_schema");
    await both({ op: "drop_schema", schema: S2 + "x" }, "drop_schema");
    assert.equal((await ddl({ op: "create_function", definition: `create function ${S}.f2() returns int language sql as $$ select 1 $$; drop table ${S}.ser` })).status, 400, "a second statement after a function is refused");
    assert.ok((await q(`select to_regclass('${S}.ser') is not null as ok`))[0].ok);

    /* concurrent index: no preview, runs alone outside a transaction */
    const ci = { op: "create_index", name: "ser", index: "ser_code_lower", columns: [{ expr: "lower(code)" }], concurrently: true };
    let r = await ddl({ ...ci, dryRun: true });
    assert.equal(r.status, 200); assert.deepEqual([r.body.applied, r.body.untested], [false, true]); assert.match(r.body.sql, /create index concurrently/);
    assert.equal((await q(`select to_regclass('${S}.ser_code_lower') is null as ok`))[0].ok, true, "untested preview ran nothing");
    assert.equal((await admin("/api/ddl", { ops: [{ ...ci, schema: S }, { op: "drop_index", schema: S, index: "ser_n_idx" }] })).status, 400, "concurrent build can't be mixed");
    r = await ddl(ci);
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.applied, true);
    assert.equal((await q(`select i.indisvalid from pg_index i where i.indexrelid = '${S}.ser_code_lower'::regclass`))[0].indisvalid, true);

    /* objects: schemas, sequences, domains, composites, comments, function kind */
    const ob = (await admin("/api/objects")).body;
    assert.ok(ob.schemas.some((s) => s.name === S && s.tables >= 4 && s.owner), "schemas");
    const sq = ob.sequences.find((s) => s.schema === S && s.name === "sq");
    assert.deepEqual([sq.last_value, sq.increment, sq.start, sq.ownedBy], ["41", "2", "5", null]);
    assert.equal(ob.sequences.find((s) => s.schema === S && s.name === "ser_id_seq").ownedBy, "ser.id");
    const dm = ob.domains.find((d) => d.schema === S && d.name === "pos");
    assert.deepEqual([dm.type, dm.notNull, dm.checks], ["integer", true, ["CHECK ((VALUE > 0))"]]);
    assert.deepEqual(ob.composites.find((c) => c.schema === S && c.name === "pair").fields, [{ name: "a", type: "integer" }, { name: "b", type: "text" }]);
    const fn = ob.functions.find((f) => f.schema === S && f.name === "touch");
    assert.deepEqual([fn.kind, fn.comment], ["function", "keeps v"]); assert.ok(fn.def);
    assert.deepEqual(ob.enums.find((e) => e.schema === S && e.name === "mood").labels, ["ok", "glad", "blue"]);
    assert.equal(ob.triggers.find((t) => t.schema === S && t.name === "ide_touch").enabled, false);
    assert.ok("comment" in ob.views[0]);

    /* definitions, every kind (tables from the catalog when pg_dump is missing) */
    const def = (b) => admin("/api/definition", { schema: S, ...b });
    r = (await def({ kind: "table", name: "ser" })).body;
    if (spawnSync("pg_dump", ["--version"]).status !== 0) assert.equal(r.source, "catalog");
    assert.match(r.sql, /create table|CREATE TABLE/); assert.match(r.sql, /GENERATED ALWAYS AS|generated always as/i); assert.match(r.sql, /it''s the name/);
    if (r.source === "catalog") {
      /* the catalog definition re-creates the table: run it in a fresh schema */
      await db.query(`create schema ${S2}`);
      await db.query(r.sql.replaceAll(`"${S}".`, `"${S2}".`).replaceAll(` ${S}.`, ` ${S2}.`).replace(/alter sequence [^;]+;/, ""));
      assert.deepEqual((await q(`select count(*)::int n from pg_constraint where conrelid = '${S2}.ser'::regclass`))[0].n, 3, "pk, unique, check re-created");
      await db.query(`drop schema ${S2} cascade`);
    }
    assert.match((await def({ kind: "table", name: "parted" })).body.sql, /partition by|PARTITION BY/i);
    assert.match((await def({ kind: "view", name: "ser_v" })).body.sql, /^create or replace view .*ser_v as\n/);
    assert.match((await def({ kind: "materialized view", name: "ser_m" })).body.sql, /^create materialized view/);
    assert.match((await def({ kind: "function", name: "touch" })).body.sql, /CREATE OR REPLACE FUNCTION[\s\S]*comment on function .*touch\(\) is 'keeps v'/);
    assert.match((await def({ kind: "trigger", name: "ide_touch", table: "ide" })).body.sql, /CREATE TRIGGER ide_touch[\s\S]*disable trigger/);
    assert.equal((await def({ kind: "trigger", name: "ide_touch", table: "ser" })).status, 404, "trigger looked up on its table");
    assert.match((await def({ kind: "index", name: "ser_n_idx" })).body.sql, /CREATE INDEX ser_n_idx/);
    assert.match((await def({ kind: "sequence", name: "ser_id_seq" })).body.sql, /create sequence .*ser_id_seq as integer[\s\S]*owned by .*ser\.id/);
    assert.match((await def({ kind: "enum", name: "mood" })).body.sql, /as enum \('ok', 'glad', 'blue'\)/);
    assert.match((await def({ kind: "domain", name: "pos" })).body.sql, /create domain .* as integer not null\n  constraint .* CHECK \(\(VALUE > 0\)\)/);
    assert.match((await def({ kind: "type", name: "pair" })).body.sql, /as \(\n  a integer,\n  b text\n\)/);
    assert.match((await def({ kind: "schema", name: S })).body.sql, /^create schema/);
    assert.equal((await def({ kind: "nope", name: "x" })).status, 400);
    assert.equal((await def({ kind: "table", name: "nope'; drop" })).status, 404);

    /* dependencies both ways */
    const dep = (b) => admin("/api/deps", { schema: S, ...b }).then((x) => x.body);
    const has = (list, kind, name, detail) => list.some((i) => i.kind === kind && i.name === name && (detail === undefined || (i.detail || "").includes(detail)));
    let d = await dep({ kind: "table", name: "ser" });
    assert.ok(has(d.dependents, "view", "ser_v") && has(d.dependents, "materialized view", "ser_m"), "views reading it");
    assert.ok(has(d.dependents, "function", "ser_count", "mentions the name"), "functions mentioning it (text match)");
    assert.ok(!has(d.dependents, "index", "ser_n_idx"), "its own index is part of it, not a dependent");
    d = await dep({ kind: "view", name: "ser_v" });
    assert.ok(has(d.dependsOn, "table", "ser"), "a view needs its table");
    d = await dep({ kind: "trigger", name: "ide_touch", table: "ide" });
    assert.ok(has(d.dependsOn, "function", "touch") && has(d.dependsOn, "table", "ide"), "a trigger needs its function and table");
    d = await dep({ kind: "function", name: "touch" });
    assert.ok(has(d.dependents, "trigger", "ide_touch", "on ide"), "function → its triggers");
    d = await dep({ kind: "sequence", name: "ser_id_seq" });
    assert.ok(has(d.dependsOn, "table", "ser") && has(d.dependents, "table", "ser", "default"), "owned sequence ↔ table");
    await db.query(`create table ${S}.kid (id int primary key, ser_id int references ${S}.ser(id), m ${S}.mood)`);
    d = await dep({ kind: "table", name: "ser" });
    assert.ok(has(d.dependents, "table", "kid", "foreign key"), "FKs pointing at it");
    d = await dep({ kind: "table", name: "kid" });
    assert.ok(has(d.dependsOn, "table", "ser", "foreign key") && has(d.dependsOn, "enum", "mood"), "referenced tables and column types");
    assert.ok(has((await dep({ kind: "enum", name: "mood" })).dependents, "table", "kid", "column m"), "type → tables using it");

    /* rename impact */
    let im = (await admin("/api/impact", { schema: S, name: "ser", column: "name", to: "label" })).body;
    assert.ok(has(im.follows, "view", "ser_v"), "views follow a column rename");
    assert.ok(!has(im.follows, "materialized view", "ser_m"), "a view that doesn't read the column isn't listed");
    assert.ok(has(im.breaks, "function", "ser_count"), "function bodies naming it break");
    im = (await admin("/api/impact", { schema: S, name: "ser", to: "ser2" })).body;
    assert.ok(has(im.follows, "index", "ser_n_idx") && has(im.follows, "table", "kid", "foreign key") && has(im.follows, "materialized view", "ser_m"), "table rename: indexes, FKs, views follow");
    assert.equal((await admin("/api/impact", { schema: S, name: "ser", column: "nope", to: "x" })).status, 404);

    /* reorder: refused while anything depends on it */
    r = await admin("/api/reorder", { schema: S, name: "ser", columns: ["id", "code", "name", "n", "g", "created"], dryRun: true });
    assert.equal(r.status, 400); assert.match(r.body.error, /views or materialized views read it, foreign keys point at it/);
    r = await admin("/api/reorder", { schema: S, name: "ide", columns: ["v", "id", "dbl"], dryRun: true });
    assert.equal(r.status, 400); assert.match(r.body.error, /triggers/);
    await both({ op: "drop_trigger", name: "ide", trigger: "ide_touch" }, "drop_trigger");
    await db.query(`drop table ${S}.kid; drop view ${S}.ser_v; drop materialized view ${S}.ser_m`);
    assert.equal((await admin("/api/reorder", { schema: S, name: "ser", columns: ["id", "name"], dryRun: true })).status, 400, "every column, once");
    assert.equal((await admin("/api/reorder", { schema: S, name: "keep", columns: ["mood", "id"] })).status, 403, "protected table");
    await db.query(`grant select (name) on ${S}.ser to public; grant select on ${S}.ser to public`);
    const snap = async (t) => ({
      rows: await q(`select * from ${S}.${t} order by id`),
      cons: await q(`select conname, pg_get_constraintdef(oid) d, obj_description(oid, 'pg_constraint') c from pg_constraint where conrelid = '${S}.${t}'::regclass order by 1`),
      idx: await q(`select c.relname, regexp_replace(pg_get_indexdef(i.indexrelid), '\\(.*', '') d, obj_description(c.oid, 'pg_class') c from pg_index i join pg_class c on c.oid = i.indexrelid where i.indrelid = '${S}.${t}'::regclass order by 1`),
      com: await q(`select obj_description('${S}.${t}'::regclass, 'pg_class') t, array(select coalesce(col_description('${S}.${t}'::regclass, attnum), '') from pg_attribute where attrelid = '${S}.${t}'::regclass and attnum > 0 and not attisdropped order by attname) c`),
      acl: await q(`select relacl::text, (select attacl::text from pg_attribute where attrelid = c.oid and attname = 'name') a from pg_class c where oid = '${S}.${t}'::regclass`),
    });
    const before = await snap("ser");
    const order = ["created", "g", "n", "code", "name", "id"];
    r = await admin("/api/reorder", { schema: S, name: "ser", columns: order, dryRun: true });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.applied, false);
    assert.match(r.body.sql, /lock table[\s\S]*create table "[^"]+"\."ser_reorder_tmp" \(\n  "created" date default CURRENT_DATE,\n  "g" integer generated always as \(\(n \* 2\)\) stored/);
    assert.deepEqual(await cols("ser"), ["id", "name", "code", "n", "g", "created"], "the preview changed nothing");
    r = await admin("/api/reorder", { schema: S, name: "ser", columns: order });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.applied, true);
    assert.deepEqual(await cols("ser"), order, "new column order");
    assert.deepEqual(await snap("ser"), before, "rows, constraints, indexes, comments and grants survive");
    const ins = (await q(`insert into ${S}.ser (code, n) values ('c6', 6) returning id, name, g`))[0];
    assert.deepEqual(ins, { id: 6, name: "x", g: 12 }, "serial continues, defaults and generated columns work");
    assert.equal((await q(`select pg_get_serial_sequence('${S}.ser', 'id') s`))[0].s, `${S}.ser_id_seq`, "serial sequence still owned by the column");
    assert.equal((await db.query(`insert into ${S}.ser (name, code) values ('dup', 'c1')`).catch((e) => e.code)), "23505", "unique still enforced");
    assert.equal((await db.query(`insert into ${S}.ser (name, code) values (repeat('x', 60), 'c9')`).catch((e) => e.code)), "23514", "check still enforced");
    assert.equal((await db.query(`insert into ${S}.ser (name, code) values (null, 'c9')`).catch((e) => e.code)), "23502", "not null still enforced");
    /* identity: kind and position */
    await db.query(`insert into ${S}.ide (v) values ('c')`); // id 120
    r = await admin("/api/reorder", { schema: S, name: "ide", columns: ["v", "dbl", "id"] });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    m = (await admin("/api/meta", { schema: S, name: "ide" })).body;
    assert.deepEqual(m.columns.map((c) => [c.name, c.identityKind, c.generatedExpr]), [["v", null, null], ["dbl", null, "(id * 2)"], ["id", "by default", null]]);
    assert.equal(m.columns[0].comment, "value");
    assert.deepEqual((await q(`insert into ${S}.ide (v) values ('d') returning id, dbl`))[0], { id: 130, dbl: 260 }, "identity continues where it was (increment kept)");
    assert.equal((await q(`select pg_get_serial_sequence('${S}.ide', 'id') s`))[0].s, `${S}.ide_id_seq`, "identity sequence keeps its name");
    assert.equal((await q(`select count(*)::int n from pg_constraint where conrelid = '${S}.ide'::regclass and conname in ('ide_v_len', 'ide_v_key', 'ide_pkey')`))[0].n, 3);
    assert.equal((await q(`select count(*)::int n from pg_class where relname like '%reorder_tmp%'`))[0].n, 0, "no temporary table left");

    /* protected tables: schema drop/rename, duplicate target, cascades */
    assert.equal((await ddl({ op: "drop_schema", cascade: true, dryRun: true })).status, 403, "schema holding a protected table");
    assert.equal((await ddl({ op: "rename_schema", to: S + "_z" })).status, 403);
    assert.equal((await ddl({ op: "duplicate_table", name: "ide", to: "keep" })).status, 403, "duplicate onto a protected name");
    assert.equal((await ddl({ op: "drop_table", name: "keep", dryRun: true })).status, 403);
    await db.query(`alter table ${S}.keep alter column mood type ${S}.mood using mood::${S}.mood`);
    r = await ddl({ op: "drop_type", name: "mood", cascade: true });
    assert.equal(r.status, 403, "a cascade that would drop a protected column"); assert.match(r.body.error, /protected/);
    assert.ok((await cols("keep")).includes("mood"), "…and the column is still there");
    assert.equal((await ddl({ op: "comment", target: "table", name: "keep", text: "fine" })).status, 200, "comments on protected tables are allowed");

    /* drops of the new object kinds */
    await both({ op: "drop_function", function: "ser_count", args: "", kind: "function" }, "drop_function");
    await both({ op: "drop_sequence", sequence: "sq" }, "drop_sequence");
    await both({ op: "drop_type", name: "pair" }, "drop_type");
    await both({ op: "drop_type", name: "pos", kind: "domain" }, "drop domain");
    await both({ op: "create_view", name: "v2", query: "select 1 as one" }, "view");
    await both({ op: "drop_view", name: "v2" }, "drop_view");

    /* viewers read definitions but can't change anything */
    await admin("/api/users", { action: "create", username: "p4view", role: "viewer", password: "viewer-pass-1" });
    const vw = G.client();
    await vw("/api/login", { username: "p4view", password: "viewer-pass-1" });
    assert.equal((await vw("/api/definition", { kind: "table", schema: S, name: "ser" })).status, 200);
    assert.equal((await vw("/api/deps", { kind: "table", schema: S, name: "ser" })).status, 200);
    assert.equal((await vw("/api/impact", { schema: S, name: "ser", to: "x" })).status, 200);
    assert.equal((await vw("/api/reorder", { schema: S, name: "ide", columns: ["id", "v", "dbl"], dryRun: true })).status, 403);
    assert.equal((await vw("/api/ddl", { op: "comment", target: "table", schema: S, name: "ide", text: "x", dryRun: true })).status, 403);

    const act = (await admin("/api/activity?action=ddl&limit=100")).body.rows;
    assert.ok(act.some((a) => a.ok && a.detail === "reorder" && a.target === S + ".ser"), "reorder logged");
  } finally {
    G.p.kill();
    await db.query("delete from dbconsole.users where username = 'p4view'").catch(() => {});
  }
  const H = await start(5199, { DBCONSOLE_READONLY: "1" });
  try {
    await H.call("/api/login", { password: PW });
    assert.equal((await H.call("/api/reorder", { schema: S, name: "ide", columns: ["id", "v", "dbl"], dryRun: true })).status, 403, "reorder refused in read-only");
    assert.equal((await H.call("/api/ddl", { op: "create_schema", schema: S2, dryRun: true })).status, 403);
    assert.equal((await H.call("/api/definition", { kind: "table", schema: S, name: "ide" })).status, 200, "definitions readable in read-only");
  } finally {
    H.p.kill();
  }
  } finally {
    await db.query(`drop schema if exists ${S}, ${S2}, ${S2}x cascade`);
    await db.query("delete from dbconsole.users where username = 'p4view'").catch(() => {});
  }
}

/* Phase 5: schema diff + apply, migration history, data compare, schema export */
{
  const SA = "dbc_p5a_" + process.pid, SB = "dbc_p5b_" + process.pid;
  const MAINDB = decodeURIComponent(new URL(process.env.DATABASE_URL).pathname.slice(1)) || "postgres";
  await db.query(`drop schema if exists ${SA}, ${SB} cascade`);
  await db.query(`create schema ${SA}; create schema ${SB}`);
  /* source (what we want) */
  await db.query(`create type ${SA}.mood as enum ('sad', 'ok', 'happy')`);
  await db.query(`create table ${SA}.people (id int primary key, name text not null, mood ${SA}.mood, email text)`);
  await db.query(`create index people_name_idx on ${SA}.people (name)`);
  await db.query(`create table ${SA}.pets (id int primary key, owner int references ${SA}.people (id), kind text)`);
  await db.query(`create view ${SA}.named as select id, name from ${SA}.people where name is not null`);
  await db.query(`create function ${SA}.twice(x int) returns int language sql immutable as 'select x * 2'`);
  await db.query(`insert into ${SA}.people values (1, 'ann', 'sad', 'a@x'), (2, 'bob', 'happy', null), (3, 'cy', 'ok', null)`);
  /* target (older) */
  await db.query(`create type ${SB}.mood as enum ('sad', 'happy')`);
  await db.query(`create table ${SB}.people (id int primary key, name text not null, mood ${SB}.mood, legacy int)`);
  await db.query(`create table ${SB}.keepme (id int)`);
  await db.query(`insert into ${SB}.people values (1, 'ann', 'sad', 7), (2, 'bo', 'happy', null)`);
  const P = await start(5200, { DBCONSOLE_PROTECTED: `${SB}.keepme,dbconsole.users` });
  try {
    const admin = P.call;
    await admin("/api/login", { password: PW });
    await admin("/api/users", { action: "create", username: "p5view", role: "viewer", password: "viewer-pass-1" });
    const vw = P.client();
    await vw("/api/login", { username: "p5view", password: "viewer-pass-1" });

    /* compare: tables by primary key */
    let r = await admin("/api/compare", { left: { schema: SA, name: "people" }, right: { schema: SB, name: "people" } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body.key, ["id"], "default key = the primary key");
    assert.deepEqual(r.body.columns, ["id", "name", "mood"], "columns compared: the common ones");
    assert.deepEqual(r.body.columnsOnlyLeft, ["email"]); assert.deepEqual(r.body.columnsOnlyRight, ["legacy"]);
    assert.equal(r.body.same, 1);
    assert.equal(r.body.changed.length, 1); assert.deepEqual(r.body.changed[0].key, { id: "2" }); assert.deepEqual(r.body.changed[0].cols, ["name"]);
    assert.equal(r.body.changed[0].left.name, "bob"); assert.equal(r.body.changed[0].right.name, "bo");
    assert.deepEqual(r.body.onlyLeft.map((x) => x.id), ["3"]); assert.deepEqual(r.body.onlyRight, []);
    assert.equal(r.body.truncated, false);
    /* compare: two queries */
    const qa = { sql: "select * from (values (1, 'a', null), (2, 'b', 'x')) v(k, x, n)" }, qb = { sql: "select * from (values (2, 'B', 'x'), (3, 'c', null)) v(k, x, n);" };
    r = await vw("/api/compare", { left: qa, right: qb, key: ["k"] });
    assert.equal(r.status, 200, "viewers compare: " + JSON.stringify(r.body));
    assert.deepEqual(r.body.changed.map((c) => [c.key.k, c.cols]), [["2", ["x"]]]);
    assert.deepEqual(r.body.onlyLeft.map((x) => x.k), ["1"]); assert.deepEqual(r.body.onlyRight.map((x) => x.k), ["3"]);
    assert.equal((await admin("/api/compare", { left: qa, right: qb })).status, 400, "queries need a key");
    assert.equal((await admin("/api/compare", { left: qa, right: qb, key: ["nope"] })).status, 400, "key must exist on both sides");
    assert.equal((await admin("/api/compare", { left: { sql: "select 1 as k union all select 1" }, right: qb, key: ["k"] })).status, 400, "duplicate keys refused");
    for (const sql of [`delete from ${SA}.people returning *`, `with d as (delete from ${SA}.people returning *) select * from d`, `select 1 as k; delete from ${SA}.people`])
      assert.equal((await admin("/api/compare", { left: { sql }, right: qb, key: ["k"] })).status, 400, "no writes inside compare: " + sql);
    assert.equal((await db.query(`select count(*)::int n from ${SA}.people`)).rows[0].n, 3, "…and nothing was deleted");
    assert.equal((await admin("/api/compare", { left: { db: "template1", sql: "select 1 as k" }, right: qb, key: ["k"] })).status, 404, "only main or a branch");

    /* diff: target SB → source SA */
    const diff = (who = admin) => who("/api/diff", { from: { schema: SA }, to: { schema: SB } });
    r = await diff(vw);
    assert.equal(r.status, 200, "viewers diff: " + JSON.stringify(r.body));
    const d = r.body;
    assert.equal(d.hash, crypto.createHash("sha256").update(d.script).digest("hex"), "hash = sha256 of the script: the value apply takes as expect");
    const has = (re, destructive) => d.statements.some((s) => re.test(s.sql) && (destructive == null || s.destructive === destructive));
    assert.ok(has(/create table .*pets/i, false), "create table");
    assert.ok(has(/add column "?email"?/i, false), "add column");
    assert.ok(has(/drop column "?legacy"?/i, true), "drop column, destructive");
    assert.ok(has(/create index .*people_name_idx/i), "index");
    assert.ok(has(/view .*named/i), "view");
    assert.ok(has(/function .*twice/i), "function");
    assert.ok(has(/add value 'ok'/i), "enum value");
    assert.ok(d.statements.every((s) => !s.sql.includes(SA)), "statements name the target schema only");
    const keepIdx = d.statements.findIndex((s) => /keepme/.test(s.sql));
    assert.ok(keepIdx >= 0 && d.statements[keepIdx].destructive, "drop of the table only the target has");
    assert.equal(d.fromLabel, MAINDB + "." + SA); assert.equal(d.toLabel, MAINDB + "." + SB);

    /* apply: admin only, the reviewed script, protected tables, destructive confirmation */
    const apply = (extra, who = admin) => who("/api/diff/apply", { from: { schema: SA }, to: { schema: SB }, expect: d.hash, ...extra });
    assert.equal((await apply({}, vw)).status, 403, "viewers can't apply");
    assert.equal((await apply({ expect: "0".repeat(64) })).status, 409, "stale script refused");
    r = await apply({});
    assert.equal(r.status, 403, "dropping a protected table refused: " + JSON.stringify(r.body)); assert.match(r.body.error, /keepme/);
    const pick = d.statements.map((_, i) => i).filter((i) => i !== keepIdx);
    assert.equal((await apply({ pick: [999] })).status, 400, "pick out of range");
    r = await apply({ pick });
    assert.equal(r.status, 428, "destructive statements ask first");
    assert.ok(r.body.confirm.destructive.some((x) => /legacy/.test(x.sql)), "the 428 lists the destructive statements");
    r = await apply({ pick, dryRun: true });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.applied, false, "dry run rolls back");
    assert.equal((await diff()).body.hash, d.hash, "…and changes nothing");
    r = await apply({ pick, confirmed: true });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.applied, true); assert.equal(r.body.statements, pick.length);
    r = (await diff()).body;
    assert.deepEqual(r.statements.map((s) => s.sql).filter((s) => !/keepme/.test(s)), [], "re-diff is empty (but for the protected table left out)");
    assert.deepEqual((await db.query(`select array_agg(enumlabel::text order by enumsortorder) l from pg_enum e join pg_type t on t.oid = e.enumtypid join pg_namespace n on n.oid = t.typnamespace where n.nspname = $1`, [SB])).rows[0].l, ["sad", "ok", "happy"]);
    assert.equal((await db.query(`select ${SB}.twice(21) as v`)).rows[0].v, 42);

    /* migration history: diff apply, ddl, sql and committed transactions; not previews, rollbacks or reads */
    assert.equal((await admin("/api/ddl", { op: "comment", target: "table", schema: SB, name: "people", text: "p5", dryRun: true })).status, 200);
    assert.equal((await admin("/api/ddl", { op: "comment", target: "table", schema: SB, name: "people", text: "p5" })).status, 200);
    assert.equal((await admin("/api/sql", { sql: `create table ${SB}.made (x int); insert into ${SB}.made values (1); select 1` })).status, 200);
    assert.equal((await admin("/api/sql", { sql: `select * from ${SB}.made` })).status, 200);
    await admin("/api/tx", { action: "begin" });
    await admin("/api/sql", { sql: `alter table ${SB}.made add column y int` });
    await admin("/api/tx", { action: "commit" });
    await admin("/api/tx", { action: "begin" });
    await admin("/api/sql", { sql: `alter table ${SB}.made add column zz_rolled int` });
    await admin("/api/tx", { action: "rollback" });
    const pruned = async () => (await db.query("select count(*)::int n from dbconsole.activity where action = 'migrations' and ok")).rows[0].n;
    const pruned0 = await pruned();
    r = await vw(`/api/migrations?limit=20`);
    assert.equal(r.status, 200, "viewers read the history");
    assert.equal(await pruned(), pruned0, "reading the history isn't logged");
    const mine = r.body.rows.filter((m) => m.sql.includes(SB));
    const bySource = (src, re) => mine.find((m) => m.source === src && re.test(m.sql));
    const md = bySource("diff", /email/);
    assert.equal(md?.database, MAINDB, "diff recorded with its database"); assert.match(md.label, new RegExp(SA + " → .*" + SB));
    assert.ok(!/keepme/.test(md.sql), "only the applied statements");
    assert.equal(mine.filter((m) => m.source === "ddl" && /comment on table/i.test(m.sql)).length, 1, "ddl recorded once (not the preview)");
    const ms = bySource("sql", /create table/);
    assert.ok(ms && !/insert/i.test(ms.sql), "sql: only the schema-changing statements");
    assert.ok(bySource("sql", /add column y/) && /^transaction/.test(bySource("sql", /add column y/).label), "committed transaction recorded");
    assert.ok(!mine.some((m) => /zz_rolled/.test(m.sql)), "rolled-back transaction not recorded");
    assert.equal(mine.length, 4);
    assert.ok(r.body.rows.every((m, i, all) => !i || BigInt(all[i - 1].id) > BigInt(m.id)), "newest first, by number");
    assert.ok(mine.every((m) => m.username === "admin" && m.at && m.id));
    /* export */
    const oldest = mine[mine.length - 1].id;
    r = await vw(`/api/migrations/export?from=${oldest}`);
    assert.equal(r.status, 200); assert.match(r.headers.get("content-disposition"), /^attachment; filename="migrations-.*\.sql"$/);
    assert.match(r.body, /^-- migration \d{4,} · \d{4}-\d\d-\d\d \d\d:\d\d UTC · admin · diff · /m);
    assert.ok(r.body.includes(`alter table ${SB}.made add column y int;`), "migration SQL in the file");
    assert.equal(r.body.match(/^-- migration /gm).length, 4, "from = the oldest of ours: our four");
    assert.equal((await vw(`/api/migrations/export?from=nope`)).status, 400);
    r = await admin(`/api/migrations?before=${mine[0].id}&limit=500`);
    assert.ok(!r.body.rows.some((m) => m.id === mine[0].id), "before pages back");
    /* prune */
    assert.equal((await vw("/api/migrations", { action: "delete", ids: [mine[0].id] })).status, 403, "viewers can't delete");
    assert.equal((await admin("/api/migrations", { action: "delete", ids: ["x"] })).status, 400);
    r = await admin("/api/migrations", { action: "delete", ids: [mine[0].id] });
    assert.equal(r.body.deleted, 1);
    assert.equal(await pruned(), pruned0 + 1, "the prune is logged once");

    /* schema export: pg_dump, or the catalog through the diff engine */
    r = await vw(`/api/schema-sql?schema=${SA}`);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.match(r.headers.get("content-disposition"), new RegExp(`filename="${MAINDB}-${SA}-schema-.*\\.sql"`));
    const src = r.headers.get("x-dbc-source");
    assert.ok(["pg_dump", "catalog"].includes(src));
    for (const re of [/create table .*people/i, /create table .*pets/i, /create type .*mood/i, /create (or replace )?view .*named/i, /function .*twice/i, /people_name_idx/, /foreign key/i])
      assert.match(r.body, re, `schema-sql (${src}) has ${re}`);
    assert.doesNotMatch(r.body, /^(SET |SELECT pg_catalog\.set_config)/m, "no dump preamble");
    if (src === "catalog") {
      /* the fallback script rebuilds the schema: load it into a fresh schema and diff → identical */
      const SC = SA + "_copy";
      await db.query(`create schema ${SC}`);
      try {
        await db.query(r.body.split(SA).join(SC));
        const back = await admin("/api/diff", { from: { schema: SA }, to: { schema: SC } });
        assert.deepEqual(back.body.statements, [], "catalog export rebuilds the same schema");
      } finally {
        await db.query(`drop schema if exists ${SC} cascade`);
      }
    }
    assert.equal((await admin(`/api/schema-sql?schema=nope_${process.pid}`)).status, 404);
    assert.equal((await admin(`/api/schema-sql?schema=${SA}&db=template1`)).status, 404, "only main or a branch");
  } finally {
    P.p.kill();
    await db.query("delete from dbconsole.users where username = 'p5view'").catch(() => {});
    await db.query("delete from dbconsole.migrations where sql like $1 or sql like $2", [`%${SA}%`, `%${SB}%`]).catch(() => {});
    await db.query(`drop schema if exists ${SA}, ${SB} cascade`);
  }
}

/* Phase 6: SQL editor API — per-statement results, parameters, cancel by runId, saved queries, server history, streamed export */
{
  const S6 = "dbc_p6_" + process.pid, TAG = "p6tag" + process.pid;
  await db.query(`drop table if exists ${S6}`);
  await db.query(`create table ${S6} (id int primary key, v text)`);
  await db.query(`insert into ${S6} values (1, 'a'), (2, 'b'), (3, 'c')`);
  const Q = await start(5201);
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  try {
    const admin = Q.call;
    await admin("/api/login", { password: PW });
    await admin("/api/users", { action: "create", username: "p6ed", role: "editor", password: "editor-pass-1" });
    await admin("/api/users", { action: "create", username: "p6view", role: "viewer", password: "viewer-pass-1" });
    const ed = Q.client(), vw = Q.client();
    assert.equal((await ed("/api/login", { username: "p6ed", password: "editor-pass-1" })).status, 200);
    assert.equal((await vw("/api/login", { username: "p6view", password: "viewer-pass-1" })).status, 200);

    /* 62: one result per statement, in order, inside a transaction */
    assert.equal((await admin("/api/tx", { action: "begin" })).status, 200);
    let r = await admin("/api/sql", { sql: `select id, v from ${S6} order by id;\nupdate ${S6} set v = v || '!' where id < 3; create temp table p6tmp (x int)` });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.results.length, 3);
    assert.deepEqual(r.body.results.map((x) => x.command), ["SELECT", "UPDATE", "CREATE"]);
    assert.deepEqual(r.body.results.map((x) => x.rowCount), [3, 2, null]);
    assert.deepEqual(r.body.results[0].fields, ["id", "v"]);
    assert.deepEqual(r.body.results[2].fields, [], "DDL has no fields");
    assert.deepEqual(r.body.results.map((x) => x.sql), [`select id, v from ${S6} order by id`, `update ${S6} set v = v || '!' where id < 3`, "create temp table p6tmp (x int)"]);
    assert.equal(r.body.command, "CREATE", "top-level fields stay the last statement's");
    assert.equal(r.body.statements, 3);
    assert.equal((await admin("/api/tx", { action: "rollback" })).status, 200);
    assert.equal((await db.query(`select count(*)::int n from ${S6} where v like '%!'`)).rows[0].n, 0, "rolled back");
    r = await admin("/api/sql", { sql: "select 1 as one" });
    assert.equal(r.body.results.length, 1); assert.equal(r.body.results[0].sql, "select 1 as one");
    r = await admin("/api/sql", { sql: "select generate_series(1, 30000) g; select generate_series(1, 30000) h" });
    assert.deepEqual(r.body.results.map((x) => [x.rows.length, x.capped]), [[30000, false], [20000, true]], "MAX_ROWS across all results");

    /* 63: parameters stay values */
    const evil = `x'); drop table ${S6}; --`;
    r = await admin("/api/sql", { sql: "select $1::text as a, $2::int + 1 as b, $3::text is null as c", params: [evil, "41", null] });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body.rows[0], { a: evil, b: "42", c: "t" });
    r = await admin("/api/sql", { sql: `insert into ${S6} values ($1, $2) returning v`, params: ["4", evil] });
    assert.equal(r.body.rows[0].v, evil);
    assert.equal((await db.query(`select count(*)::int n from ${S6}`)).rows[0].n, 4, "table still there, one row added");
    r = await vw("/api/sql", { sql: `select v from ${S6} where id = $1`, params: ["4"] });
    assert.equal(r.body.rows[0].v, evil, "viewers can use params (read-only, extended)");
    assert.equal((await admin("/api/sql", { sql: "select $1; select 2", params: ["1"] })).status, 400, "params: one statement");
    assert.equal((await admin("/api/sql", { sql: "select $1", params: [1] })).status, 400, "params: strings or null");
    assert.equal((await admin("/api/sql", { sql: "select 1", params: Array(101).fill("1") })).status, 400, "params: at most 100");
    assert.equal((await admin("/api/sql", { sql: "select 1", runId: "bad id!" })).status, 400, "runId format");

    /* 64: cancel a run by runId, only from the same session */
    let t0 = Date.now();
    let slow = admin("/api/sql", { sql: "select pg_sleep(10)", runId: "p6run1" });
    await sleep(400);
    assert.deepEqual((await ed("/api/sql/cancel", { runId: "p6run1" })).body, { cancelled: false }, "another session can't cancel it");
    assert.deepEqual((await admin("/api/sql/cancel", { runId: "p6run1" })).body, { cancelled: true });
    r = await slow;
    assert.equal(r.status, 400); assert.equal(r.body.error, "Cancelled"); assert.equal(r.body.cancelled, true); assert.equal(r.body.code, "57014");
    assert.ok(Date.now() - t0 < 3000, "cancelled quickly");
    assert.deepEqual((await admin("/api/sql/cancel", { runId: "p6run1" })).body, { cancelled: false }, "finished runs are forgotten");
    await admin("/api/tx", { action: "begin" });
    t0 = Date.now();
    slow = vw("/api/sql", { sql: "select pg_sleep(10)", runId: "p6run2" }); // viewer, outside any tx
    const slowTx = admin("/api/sql", { sql: "select pg_sleep(10)", runId: "p6run3" });
    await sleep(400);
    assert.equal((await vw("/api/sql/cancel", { runId: "p6run2" })).body.cancelled, true, "viewers cancel their own runs");
    assert.equal((await admin("/api/sql/cancel", { runId: "p6run3" })).body.cancelled, true);
    r = await slow; assert.equal(r.body.cancelled, true);
    r = await slowTx; assert.equal(r.body.cancelled, true, "inside a transaction too"); assert.equal(r.body.tx.failed, true);
    assert.ok(Date.now() - t0 < 3000);
    await admin("/api/tx", { action: "rollback" });
    r = await admin("/api/sql", { sql: "select pg_sleep(1.2)", timeout: 1 });
    assert.match(r.body.error, /statement timeout/, "a timeout is still a timeout"); assert.equal(r.body.cancelled, undefined);

    /* 65/66: saved queries */
    const save = (c, b) => c("/api/queries", { action: "save", folder: "", description: "", ...b });
    r = await save(admin, { name: "a-private", folder: "f1", sql: "select 1" });
    assert.equal(r.status, 200); assert.equal(r.body.row.mine, true); const qa = r.body.row.id;
    r = await save(ed, { name: "b-shared", sql: "select 2", shared: true, description: "team" });
    const qb = r.body.row.id; assert.equal(r.body.row.shared, true);
    r = await save(vw, { name: "c-viewer", sql: "select 3" });
    assert.equal(r.status, 200, "viewers save private queries"); const qc = r.body.row.id;
    assert.equal((await save(vw, { name: "nope", sql: "select 4", shared: true })).status, 403, "viewers can't share");
    assert.equal((await save(vw, { name: "x".repeat(121), sql: "select 1" })).status, 400, "name ≤ 120");
    assert.equal((await save(vw, { name: "x", sql: "" })).status, 400, "sql required");
    assert.equal((await save(vw, { name: "x", sql: "s".repeat(200001) })).status, 400, "sql ≤ 200 000");
    const names = async (c) => (await c("/api/queries")).body.rows.filter((q) => [qa, qb, qc].includes(q.id)).map((q) => [q.name, q.mine, q.owner]);
    assert.deepEqual(await names(admin), [["b-shared", false, "p6ed"], ["a-private", true, "admin"]], "own + shared, ordered by folder then name");
    assert.deepEqual(await names(vw), [["b-shared", false, "p6ed"], ["c-viewer", true, "p6view"]]);
    assert.equal((await save(vw, { id: qb, name: "hijack", sql: "select 9" })).status, 404, "only own queries can be edited");
    r = await save(ed, { id: qb, name: "b-renamed", folder: "team", sql: "select 22", shared: true });
    assert.equal(r.body.row.name, "b-renamed"); assert.equal(r.body.row.folder, "team");
    assert.equal((await vw("/api/queries", { action: "delete", id: qb })).status, 404, "only own queries can be deleted");
    assert.equal((await admin("/api/queries", { action: "delete", id: qb })).status, 200, "admins delete any");
    r = await vw("/api/queries", { action: "import", items: [{ name: "old one", sql: "select 5" }, { name: "old two", folder: "legacy", description: "d", sql: "select 6" }] });
    assert.deepEqual(r.body, { imported: 2 });
    assert.equal((await vw("/api/queries")).body.rows.filter((q) => q.owner === "p6view").length, 3);
    assert.equal((await vw("/api/queries", { action: "import", items: Array(501).fill({ name: "n", sql: "s" }) })).status, 400, "import ≤ 500");
    assert.equal((await vw("/api/queries", { action: "import", items: [{ name: "", sql: "s" }] })).status, 400, "import validates");
    assert.equal((await vw("/api/queries", { action: "delete", id: qc })).status, 200);
    assert.equal((await vw("/api/queries", { action: "nope" })).status, 400);

    /* 72: server history (written in the background: poll) */
    const hist = async (c, qs, want) => {
      for (let i = 0; ; i++) {
        const h = await c("/api/history?" + qs);
        if (want == null || h.body.rows?.length >= want || i > 20) return h;
        await sleep(100);
      }
    };
    for (const n of [1, 2, 3]) await vw("/api/sql", { sql: `select '${TAG}-${n}'` });
    await vw("/api/sql", { sql: `select ${TAG}_missing` });
    await vw("/api/sql", { sql: `select pg_sleep(0.3), '${TAG}-slow'` });
    await admin("/api/sql", { sql: `select '${TAG}-admin'` });
    r = await hist(vw, `q=${TAG.toUpperCase()}`, 5);
    assert.equal(r.body.rows.length, 5, "own runs, case-insensitive search");
    assert.ok(r.body.rows.every((h) => h.username === "p6view" && h.database));
    const bad = r.body.rows.find((h) => !h.ok);
    assert.match(bad.error, /does not exist/); assert.equal(bad.rows, null);
    const good = r.body.rows.find((h) => h.sql === `select '${TAG}-1'`);
    assert.equal(good.ok, true); assert.equal(good.rows, 1); assert.equal(typeof good.ms, "number");
    assert.deepEqual((await hist(vw, `q=${TAG}&ok=0`)).body.rows.map((h) => h.sql), [`select ${TAG}_missing`]);
    assert.deepEqual((await hist(vw, `q=${TAG}&minMs=250`)).body.rows.map((h) => h.sql), [`select pg_sleep(0.3), '${TAG}-slow'`]);
    const page1 = (await hist(vw, `q=${TAG}&limit=2`)).body.rows;
    const page2 = (await hist(vw, `q=${TAG}&limit=2&before=${page1[1].id}`)).body.rows;
    assert.equal(page1.length, 2); assert.equal(page2.length, 2); assert.ok(Number(page2[0].id) < Number(page1[1].id), "paging by id");
    assert.equal((await hist(vw, `q=${TAG}&from=2999-01-01`)).body.rows.length, 0);
    assert.equal((await hist(vw, `q=${TAG}&to=2999-01-01&from=2000-01-01`)).body.rows.length, 5);
    assert.equal((await vw("/api/history?from=yesterday-ish")).status, 400);
    assert.equal((await hist(admin, `q=${TAG}`, 1)).body.rows.length, 1, "admins see their own by default");
    assert.equal((await hist(admin, `q=${TAG}&all=1`, 6)).body.rows.length, 6, "admins with all=1 see everyone's");
    assert.equal((await hist(vw, `q=${TAG}&all=1`)).body.rows.length, 5, "all=1 means nothing for others");
    assert.deepEqual((await admin("/api/history", { action: "delete", ids: [good.id] })).body, { deleted: 0 }, "delete: own entries only");
    assert.deepEqual((await vw("/api/history", { action: "delete", ids: [good.id] })).body, { deleted: 1 });
    assert.ok((await vw("/api/history", { action: "clear" })).body.deleted >= 4);
    assert.equal((await hist(vw, `q=${TAG}`)).body.rows.length, 0);
    assert.equal((await hist(admin, `q=${TAG}`)).body.rows.length, 1, "clear leaves others' history");

    /* 73: streamed export */
    r = await admin("/api/sql/export", { sql: `select g, case g when 1 then '=1+2' when 2 then '-5' when 3 then '@x, "y"' else 'v' || g end as f from generate_series(1, 60000) g;`, format: "csv" });
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-disposition"), /^attachment; filename="query-[\d-]+\.csv"$/);
    const lines = r.body.split("\r\n");
    assert.equal(lines.length, 60002, "every row (more than MAX_ROWS), header, trailing newline");
    assert.deepEqual(lines.slice(0, 4), ["g,f", "1,'=1+2", "2,-5", `3,"'@x, ""y"""`], "formula-safe cells, numbers kept");
    assert.equal(lines[60000], "60000,v60000");
    r = await vw("/api/sql/export", { sql: "select 1 as a, null::text as b, $1::text as p", params: ["=x"], format: "json" });
    assert.equal(r.status, 200, "viewers export"); assert.deepEqual(r.body, [{ a: "1", b: null, p: "=x" }]);
    r = await vw("/api/sql/export", { sql: "select $1::text as p", params: ["=x"], format: "csv" });
    assert.equal(r.body, "p\r\n'=x\r\n");
    assert.deepEqual((await admin("/api/sql/export", { sql: "select 1 where false", format: "json" })).body, []);
    assert.equal((await admin("/api/sql/export", { sql: `delete from ${S6}`, format: "csv" })).status, 403, "writes refused, admins too");
    assert.equal((await admin("/api/sql/export", { sql: `with d as (delete from ${S6} returning *) select * from d`, format: "csv" })).status, 403);
    assert.equal((await admin("/api/sql/export", { sql: `select ${S6}_x()`, format: "csv" })).status, 400);
    r = await admin("/api/sql/export", { sql: `select nope from ${S6}`, format: "csv" });
    assert.equal(r.status, 400); assert.equal(r.body.position, 8, "error position points into the user's SQL");
    assert.equal((await admin("/api/sql/export", { sql: "select 1; select 2", format: "csv" })).status, 400, "one statement");
    assert.equal((await admin("/api/sql/export", { sql: "select 1", format: "xml" })).status, 400);
    assert.equal((await db.query(`select count(*)::int n from ${S6}`)).rows[0].n, 4, "nothing deleted");
    /* a client that goes away: the server stops fetching and frees the connection */
    await admin("/api/login", { password: PW });
    const ac = new AbortController();
    const res = await fetch("http://127.0.0.1:5201/api/sql/export", { method: "POST", signal: ac.signal, headers: { "content-type": "application/json", cookie: Q.cookie() },
      body: JSON.stringify({ sql: "select g, repeat('x', 200) from generate_series(1, 5000000) g", format: "csv" }) });
    assert.equal(res.status, 200);
    await res.body.getReader().read();
    ac.abort();
    let open = 1;
    for (let i = 0; i < 40 && open; i++) {
      await sleep(100);
      open = (await db.query("select count(*)::int n from pg_stat_activity where application_name = 'vaptlens-dbconsole' and state like 'idle in transaction%'")).rows[0].n;
    }
    assert.equal(open, 0, "the export's transaction was rolled back");
    const act = (await admin("/api/activity?action=export")).body.rows;
    assert.ok(act.some((a) => /stopped: client went away/.test(a.detail)), "aborted export logged");
    assert.ok(act.some((a) => a.ok && /csv, 60000 row/.test(a.detail)), "export logged");
  } finally {
    Q.p.kill();
    await db.query("delete from dbconsole.queries where owner in ('p6ed', 'p6view') or (owner = 'admin' and name = 'a-private')").catch(() => {});
    await db.query("delete from dbconsole.history where sql like $1", [`%${TAG}%`]).catch(() => {});
    await db.query("delete from dbconsole.users where username in ('p6ed', 'p6view')").catch(() => {});
    await db.query(`drop table if exists ${S6}`);
  }
}

/* Phase 7: viewer function guard, maintenance, advisor, metrics, logs, autovacuum, statistics, settings, replication,
   terminate, alerts, privileges, row security, connection info, admin-only security DDL, password redaction */
{
  const P = "dbc_p7_" + process.pid;
  await db.query(`drop table if exists ${P}_child, ${P}_parent, ${P}_nopk`);
  await db.query(`create table ${P}_parent (id int primary key, name text)`);
  await db.query(`create table ${P}_child (id int primary key, parent_id int references ${P}_parent(id), note text)`);
  await db.query(`create table ${P}_nopk (x int)`);
  await db.query(`insert into ${P}_parent select g, 'p' || g from generate_series(1, 50) g`);
  await db.query(`create index ${P}_pname on ${P}_parent (name)`);
  const W = await start(5202);
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  const other = new pg.Client(process.env.DATABASE_URL);
  try {
    const admin = W.call;
    await admin("/api/login", { password: PW });
    await admin("/api/users", { action: "create", username: "p7ed", role: "editor", password: "editor-pass-1" });
    await admin("/api/users", { action: "create", username: "p7view", role: "viewer", password: "viewer-pass-1" });
    const ed = W.client(), vw = W.client();
    assert.equal((await ed("/api/login", { username: "p7ed", password: "editor-pass-1" })).status, 200);
    assert.equal((await vw("/api/login", { username: "p7view", password: "viewer-pass-1" })).status, 200);

    /* viewer function guard: refused on every viewer SQL path, decoys pass, editors unaffected */
    let r = await vw("/api/sql", { sql: "select pg_terminate_backend(pg_backend_pid())" });
    assert.equal(r.status, 403); assert.equal(r.body.error, "Viewers can't call pg_terminate_backend");
    for (const sql of ["select 'pg_terminate_backend(1)'", "select 1 -- pg_reload_conf()", "select 1 /* set_config('a','b',false) */", 'select 1 as "pg_terminate_backend"', "select pg_sleep(0), txid_current()"])
      assert.equal((await vw("/api/sql", { sql })).status, 200, "decoy passes: " + sql);
    assert.equal((await vw("/api/sql", { sql: "SELECT PG_CATALOG.Pg_Advisory_Lock(1)" })).body.error, "Viewers can't call pg_advisory_lock");
    assert.equal((await vw("/api/sql", { sql: "copy (select 1) to '/tmp/p7.txt'" })).body.error, "Viewers can't run COPY");
    assert.equal((await vw("/api/tx", { action: "begin" })).status, 200);
    r = await vw("/api/sql", { sql: `select 1; commit; delete from ${P}_parent` });
    assert.equal(r.status, 403, "a viewer can't end its read-only transaction from SQL");
    r = await vw("/api/sql", { sql: "set standard_conforming_strings = off" });
    assert.equal(r.body.error, "Viewers can't run SET", "SET would change how the guard reads strings, and outlive the transaction");
    assert.equal((await vw("/api/tx", { action: "rollback" })).status, 200);
    assert.equal((await vw("/api/sql", { sql: "select E'\\'', pg_terminate_backend(1) --'" })).status, 403, "E-string decoy");
    assert.equal((await ed("/api/sql", { sql: "begin; set local work_mem = '8MB'; rollback" })).status, 200, "editors may SET");
    assert.equal((await vw("/api/explain", { sql: "select pg_reload_conf()" })).status, 403, "explain");
    assert.equal((await vw("/api/rows", { schema: "public", name: P + "_parent", filters: [{ op: "sql", value: "pg_cancel_backend(1) or true" }] })).status, 403, "sql condition");
    assert.equal((await vw("/api/compare", { left: { sql: "select 1 as id" }, right: { sql: "select 1 as id, set_config('x.y', '1', false)" }, key: ["id"] })).status, 403, "compare");
    assert.equal((await vw("/api/sql/export", { sql: "select pg_ls_dir('.')", format: "csv" })).status, 403, "export");
    r = await ed("/api/sql", { sql: "select pg_advisory_lock(7), pg_advisory_unlock(7)" });
    assert.equal(r.status, 200, "editors unaffected: " + JSON.stringify(r.body));

    /* 75 maintenance */
    const tbl7 = { schema: "public", name: P + "_parent" };
    r = await ed("/api/maintenance", { action: "vacuum", ...tbl7, verbose: true });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(r.body.ok && typeof r.body.ms === "number" && r.body.notices.length > 0, "VERBOSE notices collected");
    assert.equal((await ed("/api/maintenance", { action: "analyze", ...tbl7 })).status, 200);
    r = await ed("/api/maintenance", { action: "reindex", ...tbl7 });
    assert.equal(r.status, 428, "REINDEX locks: confirm first"); assert.match(r.body.confirm.destructive[0].why, /blocks writes/);
    assert.equal((await ed("/api/maintenance", { action: "reindex", ...tbl7, concurrently: true, confirmed: true })).status, 200);
    assert.equal((await ed("/api/maintenance", { action: "vacuum", ...tbl7, full: true, confirmed: true })).status, 403, "VACUUM FULL: admins");
    assert.equal((await ed("/api/maintenance", { action: "analyze" })).status, 403, "whole database: admins");
    assert.equal((await admin("/api/maintenance", { action: "analyze" })).status, 200);
    assert.equal((await admin("/api/maintenance", { action: "vacuum", ...tbl7, full: true, confirmed: true })).status, 200);
    assert.equal((await admin("/api/maintenance", { action: "shred", ...tbl7 })).status, 400);
    assert.equal((await vw("/api/maintenance", { action: "analyze", ...tbl7 })).status, 403);
    const acts = (await admin("/api/activity?action=maintenance&limit=10")).body.rows;
    assert.ok(acts.some((a) => a.ok && a.target === `public.${P}_parent` && /^VACUUM \(FULL\)/.test(a.detail)), "maintenance logged");

    /* 76 advisor */
    const items = (await vw("/api/advisor")).body.items;
    assert.ok(items.some((i) => i.id === `nopk:public.${P}_nopk` && i.object.kind === "table" && /PRIMARY KEY/.test(i.fix)), "table without a primary key");
    const fk = items.find((i) => i.id.startsWith(`fkindex:public.${P}_child.`));
    assert.ok(fk && fk.fix.includes('("parent_id")'), "unindexed foreign key");
    assert.ok(items.every((i) => ["error", "warning", "info"].includes(i.level) && i.title), "levels");
    assert.ok(!items.some((i) => i.id.startsWith("failed:")), "every check ran: " + JSON.stringify(items.filter((i) => i.id.startsWith("failed:"))));

    /* 77 metrics: the sampler, called directly, then the rates */
    const mod = await import(SERVER);
    assert.equal(await mod.sampleMetrics(), true);
    await db.query(`insert into ${P}_parent values (1000, 'x')`);
    await sleep(1100);
    assert.equal(await mod.sampleMetrics(), true);
    await mod.closePools();
    r = await vw("/api/metrics?range=1h");
    assert.equal(r.status, 200);
    const pts = r.body.points;
    assert.ok(pts.length >= 2, "samples stored");
    /* the server's own 30 s sampler may store a quiet sample after ours: take the one that saw our insert */
    const last = [...pts].reverse().find((x) => x.rowsPerSec?.inserted > 0) || pts[pts.length - 1];
    assert.ok(typeof last.tps.commit === "number" && last.tps.commit > 0 && typeof last.cacheHit === "number" && last.dbSize > 0, JSON.stringify(last));
    assert.ok(last.rowsPerSec.inserted > 0 && typeof last.waitingLocks === "number" && typeof last.connections === "number");
    assert.equal((await vw("/api/metrics?range=2y")).status, 400);

    /* 78 logs: admin only */
    assert.equal((await ed("/api/logs")).status, 403);
    r = await admin("/api/logs?limit=50");
    assert.equal(r.status, 200);
    if (r.body.available) {
      assert.ok(r.body.files.length && r.body.lines.length <= 50 && r.body.lines.every((l) => typeof l.text === "string"), "log lines");
      assert.equal((await admin("/api/logs?file=../../etc/passwd")).status, 404, "file must be one of the listed ones");
    } else assert.ok(r.body.reason);

    /* 79 autovacuum, 80 statistics, 81 settings, 82 replication */
    await db.query(`alter table ${P}_parent set (autovacuum_vacuum_scale_factor = 0.05)`);
    r = (await vw(`/api/autovacuum?schema=public&name=${P}_parent`)).body;
    assert.equal(r.options.autovacuum_vacuum_scale_factor, "0.05");
    assert.ok("autovacuum_vacuum_scale_factor" in r.defaults && "n_dead_tup" in r.stats && "last_autovacuum" in r.stats);
    assert.equal((await vw("/api/autovacuum?schema=public&name=nope_" + P)).status, 404);
    r = (await vw("/api/stats?kind=indexes")).body;
    const ix = r.rows.find((x) => x.indexrelname === P + "_pname");
    assert.ok(ix && ix.unique === false && /CREATE INDEX/.test(ix.definition) && typeof ix.size_bytes === "number" && "statsReset" in r);
    assert.ok((await vw("/api/stats?kind=tables")).body.rows.some((x) => x.relname === P + "_parent" && "n_live_tup" in x));
    assert.ok((await vw("/api/stats?kind=io")).body.rows.some((x) => x.relname === P + "_parent" && "hit_ratio" in x));
    assert.equal((await vw("/api/stats?kind=nope")).status, 400);
    assert.ok((await vw("/api/pgsettings")).body.rows.some((x) => x.name === "max_connections" && x.context === "postmaster"));
    r = (await vw("/api/replication")).body;
    assert.ok(r.role === "primary" && r.wal.current_lsn && Array.isArray(r.replicas) && Array.isArray(r.slots), JSON.stringify(r));

    /* 83 terminate: admins, never the console's own connections */
    const own = Number((await admin("/api/sql", { sql: "select pg_backend_pid() as pid" })).body.rows[0].pid);
    r = await admin("/api/terminate", { pid: own });
    assert.equal(r.status, 400); assert.equal(r.body.error, "That is DB Studio's own connection");
    await other.connect();
    other.on("error", () => {});
    const victim = (await other.query("select pg_backend_pid() as pid")).rows[0].pid;
    assert.equal((await ed("/api/terminate", { pid: victim })).status, 403, "editors can't terminate");
    assert.equal((await admin("/api/terminate", { pid: victim })).status, 200);
    await assert.rejects(other.query("select 1"), "the session was ended");
    assert.ok((await admin("/api/activity?action=terminate")).body.rows.some((a) => a.ok && a.target === "pid " + victim));

    /* 84 alerts */
    r = (await vw("/api/alerts")).body;
    assert.deepEqual([r.enabled, r.alerts], [false, []]);
    assert.equal((await admin("/api/settings", { alerts: { enabled: true, connectionsPct: 150 } })).status, 400, "percent ≤ 100");
    assert.equal((await ed("/api/settings", { alerts: { enabled: true } })).status, 403);
    assert.equal((await admin("/api/settings", { alerts: { enabled: true, dbSizeMb: 0, cacheHitPct: "", junk: 1 } })).status, 200);
    assert.deepEqual((await vw("/api/settings")).body.alerts, { enabled: true, dbSizeMb: 0 });
    r = (await vw("/api/alerts")).body.alerts;
    const big = r.find((a) => a.id === "dbSize");
    assert.ok(big && big.level === "warning" && big.since && big.href, JSON.stringify(r));

    /* 88 privileges, row security, objects */
    await db.query(`grant select on ${P}_parent to public; grant update (name) on ${P}_parent to public`);
    r = (await vw(`/api/privileges?schema=public&name=${P}_parent`)).body;
    assert.ok(r.table.some((x) => x.grantee === "PUBLIC" && x.privilege === "SELECT" && x.grantable === false), JSON.stringify(r.table));
    assert.ok(r.columns.some((x) => x.column === "name" && x.grantee === "PUBLIC" && x.privilege === "UPDATE"));
    r = (await vw("/api/privileges?schema=public")).body;
    assert.ok(Array.isArray(r.schema) && r.schema.every((x) => typeof x.role === "string" && typeof x.usage === "boolean" && typeof x.create === "boolean"), JSON.stringify(r));
    assert.equal((await vw("/api/privileges?schema=nope_" + P)).status, 404);
    await db.query(`alter table ${P}_child enable row level security; create policy p7own on ${P}_child for select to public using (note = current_user)`);
    r = (await vw("/api/rls")).body;
    assert.ok(r.tables.some((t) => t.name === P + "_child" && t.rls === true && t.force === false));
    const pol = r.policies.find((p) => p.table === P + "_child");
    assert.ok(pol && pol.name === "p7own" && pol.command === "SELECT" && pol.permissive === true && pol.roles[0] === "public" && /current_user/i.test(pol.using), JSON.stringify(pol));
    r = (await vw("/api/objects")).body;
    assert.ok(r.roles.every((x) => typeof x.inherit === "boolean"));
    assert.ok(r.extensions.some((x) => x.name === "plpgsql" && x.default_version), "installed extensions carry default_version");

    /* 90 connection info: never the password */
    r = await vw("/api/conninfo");
    const pw = decodeURIComponent(new URL(process.env.DATABASE_URL).password);
    assert.equal(r.status, 200);
    assert.ok(!JSON.stringify(r.body).includes(pw), "no password anywhere");
    assert.ok(r.body.dsn.startsWith("postgres://") && r.body.psql.includes(r.body.dsn) && r.body.serverVersion && "in_use" in r.body.ssl, JSON.stringify(r.body));

    /* security DDL: admins only; passwords never stored */
    const role = { op: "create_role", role: "p7role" + process.pid, login: true, password: "hunter2-secret" };
    r = await ed("/api/ddl", { ...role, dryRun: true });
    assert.equal(r.status, 403); assert.match(r.body.error, /Only admins/);
    assert.equal((await ed("/api/ddl", { ops: [{ op: "set_rls", schema: "public", name: P + "_child", enabled: false }] })).status, 403);
    r = await admin("/api/ddl", { ...role, dryRun: true });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.ok(r.body.sql.includes("PASSWORD '***'") && !r.body.sql.includes("hunter2"), r.body.sql);
    assert.equal((await admin("/api/ddl", role)).status, 200);
    const R = "p7r" + process.pid;
    for (const sql of [`create role ${R}a password 'secret-one'`, `create role ${R}b login password $$secret-two$$`, `alter role ${R}a password $x$secret-three$x$`, `alter role ${R}b password U&'secret-four'`, `alter role ${R}a password'secret-five'`])
      assert.equal((await admin("/api/sql", { sql })).status, 200, sql);
    await sleep(300); // history is written in the background
    for (const [t, col] of [["dbconsole.history", "sql"], ["dbconsole.activity", "detail"], ["dbconsole.migrations", "sql"]]) {
      const n = (await db.query(`select count(*)::int n from ${t} where ${col} like '%hunter2%' or ${col} like '%secret-%'`)).rows[0].n;
      assert.equal(n, 0, "no password stored in " + t);
    }
    assert.ok((await db.query("select count(*)::int n from dbconsole.migrations where sql like $1", [`%${R}a PASSWORD '***'%`])).rows[0].n > 0, "redacted DDL recorded");
  } finally {
    W.p.kill();
    await other.end().catch(() => {});
    for (const r of ["p7role" + process.pid, `p7r${process.pid}a`, `p7r${process.pid}b`]) await db.query(`drop role if exists ${r}`).catch(() => {});
    await db.query("delete from dbconsole.users where username in ('p7ed', 'p7view')").catch(() => {});
    await db.query("delete from dbconsole.settings where key = 'alerts'").catch(() => {});
    await db.query(`drop table if exists ${P}_child, ${P}_parent, ${P}_nopk`);
  }
}

/* Phase 8: mock data, import upsert + coercion, SQL import, copy table (same database and to a branch), activity
   filters + export + facets, preferences */
{
  const M = "dbc_p8_" + process.pid;
  const BR8 = "chk_p8_" + process.pid;
  await db.query(`drop table if exists ${M}_child, ${M}_par, ${M}_up, ${M}_keep, ${M}_copy, ${M}_copy2, ${M}_sq; drop type if exists ${M}_mood`);
  await db.query(`create type ${M}_mood as enum ('happy', 'sad', 'meh')`);
  await db.query(`create table ${M}_par (id serial primary key, code text unique not null)`);
  await db.query(`create table ${M}_child (id serial primary key, par int not null references ${M}_par(id), email varchar(60) unique not null,
    mood ${M}_mood not null, score numeric(4,1), seen_at timestamptz, ip inet, tags text[], doubled int generated always as (2 * coalesce(score, 0)::int) stored,
    note text check (length(note) < 500))`);
  await db.query(`create table ${M}_up (id int primary key, name text, n int, ok boolean, d date)`);
  await db.query(`create table ${M}_keep (id int primary key)`);
  const Z = await start(5203, { DBCONSOLE_PROTECTED: `${M}_keep,dbconsole.users,dbconsole.prefs` });
  try {
    const admin = Z.call;
    await admin("/api/login", { password: PW });
    await admin("/api/users", { action: "create", username: "p8ed", role: "editor", password: "editor-pass-1" });
    await admin("/api/users", { action: "create", username: "p8view", role: "viewer", password: "viewer-pass-1" });
    const ed = Z.client(), vw = Z.client();
    assert.equal((await ed("/api/login", { username: "p8ed", password: "editor-pass-1" })).status, 200);
    assert.equal((await vw("/api/login", { username: "p8view", password: "viewer-pass-1" })).status, 200);

    /* 91 mock data */
    const child = { schema: "public", name: M + "_child" };
    let r = await ed("/api/mock", { ...child, count: 5 });
    assert.equal(r.status, 400, "a required foreign key with nothing to reference");
    assert.match(r.body.error, /no rows/);
    r = await ed("/api/mock", { schema: "public", name: M + "_par", count: 30, seed: 7 });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.inserted, 30); assert.equal(typeof r.body.ms, "number");
    assert.equal((await db.query(`select count(distinct code)::int n from ${M}_par`)).rows[0].n, 30, "unique column got unique values");
    const pv = await ed("/api/mock", { ...child, count: 500, seed: 3, dryRun: true });
    assert.equal(pv.status, 200, JSON.stringify(pv.body));
    assert.equal(pv.body.preview.length, 20, "preview: 20 rows");
    assert.deepEqual(pv.body.preview, (await ed("/api/mock", { ...child, count: 500, seed: 3, dryRun: true })).body.preview, "same seed, same preview");
    const g = Object.fromEntries(pv.body.columns.map((c) => [c.name, c.generator]));
    assert.deepEqual([g.id, g.par, g.email, g.seen_at, g.ip, g.doubled], ["default", "fk", "email", "timestamp", "ipv4", "default"]);
    assert.deepEqual(g.mood, { pick: ["happy", "sad", "meh"] }, "enum labels");
    assert.ok(pv.body.generators.some((x) => x.id === "cve"));
    assert.equal((await db.query(`select count(*)::int n from ${M}_child`)).rows[0].n, 0, "a dry run inserts nothing");
    r = await ed("/api/mock", { ...child, count: 2500, seed: 3, columns: { note: { pick: ["x", "y"] }, score: "null" } });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.inserted, 2500);
    const got = (await db.query(`select count(*)::int n, count(distinct email)::int e, count(*) filter (where par not in (select id from ${M}_par))::int bad, count(*) filter (where note not in ('x','y'))::int notes, count(score)::int scores from ${M}_child`)).rows[0];
    assert.deepEqual(got, { n: 2500, e: 2500, bad: 0, notes: 0, scores: 0 }, "fk values exist, emails unique, overrides applied");
    const first = (await db.query(`select email from ${M}_child order by id limit 20`)).rows.map((x) => x.email);
    assert.deepEqual(first, pv.body.preview.map((x) => x.email), "the insert matches the preview for the same seed");
    assert.equal((await ed("/api/mock", { ...child, count: 0 })).status, 400);
    assert.equal((await ed("/api/mock", { ...child, count: 100001 })).status, 400);
    assert.equal((await ed("/api/mock", { ...child, count: 1, columns: { nope: "word" } })).status, 400, "unknown column");
    assert.equal((await ed("/api/mock", { ...child, count: 1, columns: { note: "rm -rf" } })).status, 400, "unknown generator");
    assert.equal((await ed("/api/mock", { ...child, count: 1, columns: { doubled: "int" } })).status, 400, "generated column");
    assert.equal((await vw("/api/mock", { ...child, count: 1 })).status, 403, "viewers can't");
    assert.equal((await admin("/api/mock", { schema: "public", name: M + "_keep", count: 1 })).status, 403, "protected table");
    assert.ok((await admin("/api/activity?action=mock")).body.rows.some((a) => a.ok && a.target === `public.${M}_child` && /2500 row/.test(a.detail)), "mock logged");

    /* 92/93 import: upsert and coercion */
    const up = { schema: "public", name: M + "_up", columns: ["id", "name", "n", "ok", "d"] };
    r = await ed("/api/import", { ...up, rows: [["1", "a", "1", "true", "2024-01-02"], ["2", "b", "2", "false", null]] });
    assert.equal(r.status, 200); assert.equal(r.body.inserted, 2); assert.equal(r.body.imported, 2, "imported: alias of inserted");
    r = await ed("/api/import", { ...up, rows: [["1", "a2", "10", "true", null], ["3", "c", "3", "true", null]], onConflict: { target: ["id"], action: "update" } });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.deepEqual([r.body.inserted, r.body.updated, r.body.skipped], [1, 1, 0]);
    assert.equal((await db.query(`select name from ${M}_up where id = 1`)).rows[0].name, "a2");
    r = await ed("/api/import", { ...up, rows: [["1", "zzz", "0", null, null], ["4", "d", "4", null, null]], onConflict: { target: ["id"], action: "nothing" } });
    assert.deepEqual([r.body.inserted, r.body.skipped, r.body.updated], [1, 1, undefined]);
    assert.equal((await db.query(`select name from ${M}_up where id = 1`)).rows[0].name, "a2", "do nothing kept the row");
    r = await ed("/api/import", { ...up, rows: [["2", "B", "9", null, null]], onConflict: { target: ["id"], action: "update", update: ["name"] } });
    assert.deepEqual((await db.query(`select name, n from ${M}_up where id = 2`)).rows[0], { name: "B", n: 2 }, "only the chosen columns update");
    assert.equal((await ed("/api/import", { ...up, rows: [["5", "e", "5", null, null]], onConflict: { target: ["name"], action: "nothing" } })).status, 400, "target must be unique");
    assert.equal((await ed("/api/import", { ...up, rows: [["5", "e", "5", null, null]], onConflict: { target: ["id"], action: "merge" } })).status, 400);
    r = await ed("/api/import", { ...up, rows: [[" 6 ", "  f  ", "1,234", "Yes", "31/12/2024"], ["7", "", "2", "off", "12/31/24"], ["8", "h", "3", "N", "2024.03.04"]],
      coerce: { trim: true, emptyAsNull: true, booleans: true, numbers: true, dates: "auto" } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual((await db.query(`select id, name, n, ok, d::text from ${M}_up where id >= 6 order by id`)).rows,
      [{ id: 6, name: "f", n: 1234, ok: true, d: "2024-12-31" }, { id: 7, name: null, n: 2, ok: false, d: "2024-12-31" }, { id: 8, name: "h", n: 3, ok: false, d: "2024-03-04" }], "coerced");
    r = await ed("/api/import", { ...up, rows: [["9", "i", "1", null, "03/04/2024"]], coerce: { dates: "dmy" } });
    assert.equal((await db.query(`select d::text from ${M}_up where id = 9`)).rows[0].d, "2024-04-03", "dmy");
    assert.equal((await ed("/api/import", { ...up, rows: [["10", "x", "1", null, null]], coerce: { dates: "yesterday" } })).status, 400);
    r = await ed("/api/import", { ...up, rows: [["11", "k", "1.234", null, null], ["12", "l", "-5", null, null]], coerce: { decimalComma: true } });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual((await db.query(`select n from ${M}_up where id in (11, 12) order by id`)).rows.map((x) => x.n), [1234, -5], "decimal comma: dots are thousands");

    /* 93 SQL import */
    const sqlImport = (who, body, ct = "application/sql", q = "") => fetch(`http://127.0.0.1:5203/api/import/sql${q}`, { method: "POST", headers: { "content-type": ct, cookie: who === "ed" ? edCookie : Z.cookie() }, body }).then(async (x) => ({ status: x.status, body: await x.json() }));
    let edCookie = "";
    { const res = await fetch("http://127.0.0.1:5203/api/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "p8ed", password: "editor-pass-1" }) }); edCookie = res.headers.get("set-cookie").split(";")[0]; }
    r = await sqlImport("ed", `create table ${M}_sq (id int primary key, t text);\ninsert into ${M}_sq values (1, 'a;b'), (2, $$x$$);\ncomment on table ${M}_sq is 'p8';`);
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.statements, 3);
    assert.equal((await db.query(`select count(*)::int n from ${M}_sq`)).rows[0].n, 2);
    r = await ed("/api/import/sql", { sql: `insert into ${M}_sq values (3, 'c'); insert into ${M}_sq values (1, 'dup')` });
    assert.equal(r.status, 400); assert.match(r.body.error, /Statement 2 of 2/); assert.equal(r.body.statement, 2);
    assert.equal((await db.query(`select count(*)::int n from ${M}_sq`)).rows[0].n, 2, "a failing script rolls back");
    assert.equal((await sqlImport("ed", "select 1;", "text/plain")).status, 415, "text/plain needs no CORS preflight: refused");
    r = await sqlImport("ed", `copy ${M}_sq (id, t) from stdin;\n4\td\n\\.\n`);
    assert.equal(r.status, 400); assert.match(r.body.error, /Backups → Restore/, "COPY from stdin refused");
    assert.match((await sqlImport("ed", "\\connect other\nselect 1;")).body.error, /psql commands/);
    assert.equal((await ed("/api/import/sql", { sql: `drop table ${M}_keep`, confirmed: true })).status, 403, "protected table");
    r = await ed("/api/import/sql", { sql: `delete from ${M}_sq` });
    assert.equal(r.status, 428, "destructive needs confirming"); assert.equal(r.body.confirm.destructive[0].why, "deletes every row");
    assert.equal((await ed("/api/import/sql", { sql: `delete from ${M}_sq`, dryRun: true })).status, 428, "dryRun can't skip the gate");
    assert.equal((await sqlImport("ed", `delete from ${M}_sq where id = 2`, "application/sql", "?confirmed=1")).status, 200);
    assert.equal((await vw("/api/import/sql", { sql: "select 1" })).status, 403, "viewers can't import SQL");
    assert.equal((await ed("/api/import/sql", { sql: "  " })).status, 400);
    const big = await fetch(`http://127.0.0.1:5203/api/import/sql`, { method: "POST", headers: { "content-type": "application/sql", cookie: edCookie }, body: "-".repeat(21 * 1024 * 1024) }).catch(() => ({ status: 413 }));
    assert.equal(big.status, 413, "20 MB cap");
    assert.equal((await fetch(`http://127.0.0.1:5203/api/import`, { method: "POST", headers: { "content-type": "text/plain", cookie: edCookie }, body: "{}" })).status, 415, "raw bodies only on the SQL import route");
    await admin("/api/sql", { sql: `create role p8pw${process.pid} password 'p8-secret-x'` });
    await admin("/api/import/sql", { sql: `alter role p8pw${process.pid} password 'p8-secret-y'` });
    const leak = (await db.query("select count(*)::int n from dbconsole.activity where detail like '%p8-secret-%'")).rows[0].n;
    assert.equal(leak, 0, "SQL import is redacted in the log");
    assert.ok((await db.query("select count(*)::int n from dbconsole.migrations where source = 'import' and sql like $1", [`%create table ${M}_sq%`])).rows[0].n > 0, "DDL recorded as a migration");

    /* 94 copy table, same database */
    const src = { schema: "public", name: M + "_child" };
    r = await ed("/api/copytable", { from: { ...src, database: MAIN }, to: { schema: "public", name: M + "_copy" }, mode: "create", withData: true });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rows, 2500);
    assert.equal((await db.query(`select count(*)::int n from ${M}_copy`)).rows[0].n, 2500);
    assert.ok((await db.query(`select count(*)::int n from pg_indexes where tablename = '${M}_copy'`)).rows[0].n >= 2, "indexes copied");
    assert.equal((await ed("/api/copytable", { from: src, to: { schema: "public", name: M + "_copy" }, mode: "create", withData: false })).status, 409, "exists");
    r = await ed("/api/copytable", { from: src, to: { schema: "public", name: M + "_copy" }, mode: "replace", withData: true });
    assert.equal(r.status, 428, "replace asks first");
    assert.equal((await ed("/api/copytable", { from: src, to: { schema: "public", name: M + "_copy" }, mode: "replace", withData: true, dryRun: true })).status, 428, "dryRun can't skip it");
    r = await ed("/api/copytable", { from: src, to: { schema: "public", name: M + "_copy" }, mode: "replace", withData: true, confirmed: true });
    assert.equal(r.body.rows, 2500); assert.equal((await db.query(`select count(*)::int n from ${M}_copy`)).rows[0].n, 2500, "replaced, not doubled");
    r = await ed("/api/copytable", { from: { schema: "public", name: M + "_up" }, to: { schema: "public", name: M + "_copy2" }, mode: "create", withData: false, withIndexes: false });
    assert.equal(r.status, 200); assert.equal(r.body.rows, 0);
    assert.equal((await db.query(`select count(*)::int n from pg_indexes where tablename = '${M}_copy2'`)).rows[0].n, 0, "without indexes");
    assert.equal((await ed("/api/copytable", { from: { schema: "public", name: M + "_up" }, to: { schema: "public", name: M + "_copy2" }, mode: "append" })).body.rows, 10, "append");
    assert.equal((await admin("/api/copytable", { from: src, to: { schema: "public", name: M + "_keep" }, mode: "replace", withData: true, confirmed: true })).status, 403, "protected target");
    assert.equal((await ed("/api/copytable", { from: src, to: src, mode: "append" })).status, 400, "same table");
    assert.equal((await ed("/api/copytable", { from: src, to: { schema: "public", name: "x" }, mode: "create", withData: false, ...{ to: { database: "template1", schema: "public", name: "x" } } })).status, 404, "only main or branches");
    assert.equal((await vw("/api/copytable", { from: src, to: { schema: "public", name: "x" }, mode: "create" })).status, 403);
    assert.ok((await db.query("select count(*)::int n from dbconsole.migrations where source = 'copytable' and label like $1", [`%${M}_copy`])).rows[0].n > 0, "copy recorded as a migration");
    /* … to a branch database (made directly, marked the way DB Studio marks branches; no pg_dump needed) */
    await db.query(`create database ${BR8}`);
    await db.query(`comment on database ${BR8} is 'DB Studio branch of check'`);
    const brDb = new pg.Client(process.env.DATABASE_URL.replace(/\/[^/?]*(\?|$)/, `/${BR8}$1`));
    await brDb.connect();
    try {
      assert.equal((await brDb.query(`select to_regtype('${M}_mood') as t`)).rows[0].t, null, "the enum isn't in the branch yet");
      r = await ed("/api/copytable", { from: { ...src, database: MAIN }, to: { database: BR8, schema: "public", name: M + "_child" }, mode: "create", withData: true });
      assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.rows, 2500);
      assert.match(r.body.sql, /create type \S*_mood\S* as enum \('happy', 'sad', 'meh'\)/, "missing enum created first");
      assert.deepEqual((await brDb.query(`select count(*)::int n, count(distinct email)::int e, max(doubled) is not distinct from (select max(doubled) from ${M}_child) as g from ${M}_child`)).rows[0], { n: 2500, e: 2500, g: true });
      await brDb.query(`insert into ${M}_child (par, email, mood) values (1, 'new@x', 'meh')`); // the serial (now identity) continues after the copied ids
      assert.ok((await brDb.query(`select id from ${M}_child where email = 'new@x'`)).rows[0].id > 2500, "sequence moved past the copied rows");
      assert.equal((await brDb.query(`select count(*)::int n from pg_constraint where conrelid = '${M}_child'::regclass and contype = 'f'`)).rows[0].n, 0, "foreign keys aren't copied");
      await brDb.query(`delete from ${M}_child`);
      r = await ed("/api/copytable", { from: { ...src, database: MAIN }, to: { database: BR8, schema: "public", name: M + "_child" }, mode: "append", withData: true });
      assert.equal(r.body.rows, 2500, "append across databases");
      assert.equal((await ed("/api/copytable", { from: { schema: "public", name: M + "_up", database: MAIN }, to: { database: BR8, schema: "public", name: M + "_up2" }, mode: "create", withData: true })).body.rows, 10);
      assert.deepEqual((await brDb.query(`select name from ${M}_up2 where id = 1`)).rows[0], { name: "a2" });
    } finally {
      await brDb.end();
    }

    /* 99 activity: filters, facets, export; non-admins see their own rows */
    let a = (await admin(`/api/activity?user=p8ed&limit=500`)).body.rows;
    assert.ok(a.length && a.every((x) => x.username === "p8ed"), "filter by user");
    a = (await admin(`/api/activity?q=${encodeURIComponent(M + "_up")}&limit=500`)).body.rows;
    assert.ok(a.length && a.every((x) => (x.target || "").includes(M + "_up") || (x.detail || "").includes(M + "_up")), "q filter");
    assert.equal((await admin(`/api/activity?q=${encodeURIComponent("%_%nothing-like-this")}`)).body.rows.length, 0, "q escapes LIKE wildcards");
    assert.equal((await admin(`/api/activity?from=2999-01-01T00:00:00Z`)).body.rows.length, 0, "from");
    assert.ok((await admin(`/api/activity?to=${encodeURIComponent(new Date().toISOString())}&limit=1`)).body.rows.length === 1, "to");
    assert.equal((await admin(`/api/activity?from=yesterday`)).status, 400);
    a = (await ed("/api/activity?limit=500")).body.rows;
    assert.ok(a.length && a.every((x) => x.username === "p8ed"), "editors see their own rows");
    assert.equal((await ed("/api/activity?user=admin")).body.rows.length, 0, "…even when asking for someone else's");
    let f = (await admin("/api/activity/facets")).body;
    assert.ok(f.users.includes("p8ed") && f.users.includes("admin") && f.actions.includes("mock") && f.actions.includes("copytable"));
    f = (await ed("/api/activity/facets")).body;
    assert.deepEqual(f.users, ["p8ed"]);
    let ex = await admin(`/api/activity/export?format=csv&user=p8ed`);
    assert.equal(ex.status, 200); assert.match(ex.headers.get("content-disposition"), /activity-.*\.csv/);
    const lines = ex.body.trim().split("\r\n");
    assert.equal(lines[0], "id,at,ip,username,action,target,detail,ok,error");
    assert.ok(lines.length > 5 && lines.slice(1).every((l) => l.includes(",p8ed,")));
    ex = await admin(`/api/activity/export?format=json&action=mock`);
    assert.ok(Array.isArray(ex.body) && ex.body.length >= 2 && ex.body.every((x) => x.action === "mock" && typeof x.ok === "boolean"));
    await admin("/api/sql", { sql: "select '=HYPERLINK(1)' as x -- p8formula" });
    ex = await admin(`/api/activity/export?format=csv&q=p8formula`);
    assert.ok(!/(^|,)=HYPERLINK/m.test(ex.body) && ex.body.includes("p8formula"), "CSV export is formula-safe");
    ex = await ed(`/api/activity/export?format=json`);
    assert.ok(ex.body.length && ex.body.every((x) => x.username === "p8ed"), "editors export their own rows");
    assert.equal((await admin(`/api/activity/export?format=xml`)).status, 400);

    /* 100 preferences */
    assert.deepEqual((await vw("/api/prefs")).body, { prefs: {} });
    r = await vw("/api/prefs", { set: { "dbc-theme": "dark", "dbc-tabs": [{ sql: "select 1" }] } });
    assert.equal(r.status, 200); assert.deepEqual(r.body.prefs, { "dbc-tabs": [{ sql: "select 1" }], "dbc-theme": "dark" }, "viewers may");
    assert.deepEqual((await ed("/api/prefs")).body.prefs, {}, "per account");
    r = await vw("/api/prefs", { set: { "dbc-theme": "light" }, remove: ["dbc-tabs"] });
    assert.deepEqual(r.body.prefs, { "dbc-theme": "light" });
    assert.equal((await vw("/api/prefs", { set: { "theme": 1 } })).status, 400, "key must start with dbc-");
    assert.equal((await vw("/api/prefs", { set: { "dbc-Bad_Key": 1 } })).status, 400);
    assert.equal((await vw("/api/prefs", { remove: ["x; drop"] })).status, 400);
    assert.equal((await vw("/api/prefs", { set: { "dbc-big": "x".repeat(256 * 1024 + 1) } })).status, 413, "≤ 256 KB per value");
    r = await vw("/api/prefs", { set: Object.fromEntries(Array.from({ length: 200 }, (_, i) => ["dbc-k" + i, i])) });
    assert.equal(r.status, 400, "≤ 200 keys (200 + the theme)");
    assert.deepEqual((await vw("/api/prefs")).body.prefs, { "dbc-theme": "light" }, "a refused save changes nothing");
    assert.equal((await vw("/api/prefs", { set: Object.fromEntries(Array.from({ length: 199 }, (_, i) => ["dbc-k" + i, i])) })).status, 200);
    assert.equal((await admin("/api/activity?action=prefs")).body.rows.length, 0, "prefs aren't logged");
    assert.equal((await admin("/api/sql", { sql: "delete from dbconsole.prefs", confirmed: true })).status, 403, "prefs table protected");
  } finally {
    Z.p.kill();
    await db.query(`drop database if exists ${BR8}`).catch(() => {});
    await db.query(`drop role if exists p8pw${process.pid}`).catch(() => {});
    await db.query("delete from dbconsole.users where username in ('p8ed', 'p8view')").catch(() => {});
    await db.query("delete from dbconsole.prefs where username in ('p8ed', 'p8view')").catch(() => {});
    await db.query(`drop table if exists ${M}_child, ${M}_par, ${M}_up, ${M}_keep, ${M}_copy, ${M}_copy2, ${M}_sq; drop type if exists ${M}_mood`);
  }
}

/* Phase 2: backup options, branches, restore, scheduled backups, WAL status. Needs pg_dump/psql/pg_restore
   (the DB Studio image has them: docker run --rm --network host -v "$PWD":/w -w /w vaptlens-dbconsole node dbconsole/check.mjs) */
if (spawnSync("pg_dump", ["--version"]).status !== 0) {
  console.log("dbconsole check: backup/branch/restore part skipped (no pg_dump here)");
} else {
  await db.query(`create table ${T} (id int primary key, name text)`);
  await db.query(`insert into ${T} values (1, 'one'), (2, 'it''s two')`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dbc-bk-"));
  const BR = "chk_br_" + process.pid, NEW = "chk_rs_" + process.pid;
  const D = await start(5195, { DBCONSOLE_BACKUP_DIR: dir });
  try {
    const admin = D.call;
    await admin("/api/login", { password: PW });
    let r = await admin("/api/backup?scope=schema");
    assert.equal(r.status, 200); assert.match(r.body, /CREATE TABLE/); assert.doesNotMatch(r.body, /^COPY /m, "schema only: no data");
    r = await admin(`/api/backup?scope=data&inserts=1&tables=public.${T}`);
    assert.match(r.headers.get("content-disposition"), new RegExp(`public\\.${T}-data-`)); assert.match(r.body, /INSERT INTO public\.\S+ \(id, name\) VALUES/); assert.match(r.body, /it''s two/);
    assert.doesNotMatch(r.body, /CREATE TABLE/, "data only");
    assert.equal((await admin("/api/backup?scope=nope")).status, 400);
    assert.equal((await admin("/api/backup?tables=nodot")).status, 400);
    const plain = (await admin(`/api/backup?tables=public.${T}`)).body;

    /* branch: a copy to change, then drop */
    r = await admin("/api/branches", { action: "create", name: BR });
    assert.equal(r.status, 200, JSON.stringify(r.body)); assert.ok(r.body.branches.some((b) => b.name === BR));
    assert.equal((await admin("/api/branches", { action: "create", name: "Bad Name" })).status, 400);
    assert.equal((await admin("/api/branches", { action: "use", name: "template1" })).status, 404, "only branches can be opened");
    await admin("/api/branches", { action: "use", name: BR });
    assert.equal((await admin("/api/session")).body.branch, BR);
    assert.equal((await admin("/api/sql", { sql: `update ${T} set name = 'branch' where id = 1` })).status, 200);
    assert.equal((await admin("/api/sql", { sql: "select current_database() as d" })).body.rows[0].d, BR);
    assert.equal((await db.query(`select name from ${T} where id = 1`)).rows[0].name, "one", "main untouched by the branch");
    assert.equal((await admin("/api/users")).status, 200, "accounts still come from main");
    await admin("/api/branches", { action: "use", name: "" });
    assert.equal((await admin("/api/session")).body.branch, null);
    assert.equal((await admin("/api/branches", { action: "drop", name: "template1" })).status, 403, "only DB Studio branches can be dropped");
    r = await admin("/api/branches", { action: "drop", name: BR, confirmed: true });
    assert.equal(r.status, 200); assert.ok(!r.body.branches.some((b) => b.name === BR));

    /* restore: password always, into a new database */
    const up = (q, body, pw = PW) => fetch(`http://127.0.0.1:5195/api/restore?${q}`, { method: "POST", headers: { "content-type": "application/sql", cookie: D.cookie(), "x-dbc-password": encodeURIComponent(pw) }, body }).then(async (x) => ({ status: x.status, body: await x.json() }));
    assert.equal((await up(`target=new&name=${NEW}`, plain, "wrong")).status, 403, "wrong password refused");
    r = await up(`target=new&name=${NEW}`, plain);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const other = new pg.Client(process.env.DATABASE_URL.replace(/\/[^/?]*(\?|$)/, `/${NEW}$1`)); await other.connect();
    assert.deepEqual((await other.query(`select name from ${T} order by id`)).rows.map((x) => x.name), ["one", "it's two"], "restored rows");
    await other.end();
    r = await up(`target=current`, plain);
    assert.equal(r.status, 400, "a plain dump into a database that has the table fails…");
    assert.equal((await db.query(`select count(*)::int n from ${T}`)).rows[0].n, 2, "…and changes nothing (one transaction)");
    r = await up(`target=new&name=${NEW}`, "select 1;");
    assert.equal(r.status, 400, "existing database name refused");
    assert.equal((await db.query("select count(*)::int n from pg_database where datname = $1", [NEW])).rows[0].n, 1, "…and the existing database is kept");
    await db.query(`create database ${NEW}_plain`);
    assert.equal((await up(`target=new&name=${NEW}_plain`, "select 1;")).status, 400);
    assert.equal((await db.query("select count(*)::int n from pg_database where datname = $1", [NEW + "_plain"])).rows[0].n, 1, "a database DB Studio didn't make is never dropped");
    await db.query(`drop database ${NEW}_plain`);
    await admin("/api/branches", { action: "drop", name: NEW, confirmed: true });

    /* scheduled backups: run now, retention, download, restore from a stored file */
    r = await admin("/api/backups");
    assert.equal(r.body.configured, true); assert.deepEqual(r.body.files, []);
    assert.equal((await admin("/api/backups", { action: "schedule", hours: 5, keep: 1 })).status, 400);
    assert.equal((await admin("/api/backups", { action: "schedule", hours: 24, keep: 1 })).body.keep, 1);
    await admin("/api/backups", { action: "run" });
    await new Promise((ok) => setTimeout(ok, 1100)); // file names are per second
    r = await admin("/api/backups", { action: "run" });
    assert.equal(r.body.files.length, 1, "retention keeps 1");
    const name = r.body.files[0].name;
    const dl = await fetch(`http://127.0.0.1:5195/api/backups/file?name=${name}`, { headers: { cookie: D.cookie() } });
    assert.equal(dl.status, 200); assert.equal((await dl.arrayBuffer()).byteLength, r.body.files[0].bytes);
    assert.equal((await admin("/api/backups/file?name=../../etc/passwd")).status, 404, "no path traversal");
    r = await up(`target=new&name=${NEW}&file=${name}`, "");
    assert.equal(r.status, 200, JSON.stringify(r.body));
    await admin("/api/branches", { action: "drop", name: NEW, confirmed: true });
    r = await admin("/api/backups", { action: "delete", name });
    assert.deepEqual(r.body.files, []);
    await admin("/api/backups", { action: "schedule", hours: 0, keep: 7 });

    /* WAL / point-in-time status */
    r = (await admin("/api/wal")).body;
    assert.ok(["off", "on", "failing"].includes(r.verdict)); assert.ok(r.settings.wal_level);

    /* roles */
    await admin("/api/users", { action: "create", username: "vic", role: "editor", password: "editor-pass-1" });
    const vic = D.client();
    await vic("/api/login", { username: "vic", password: "editor-pass-1" });
    assert.equal((await vic("/api/branches", { action: "create", name: BR })).status, 403, "editors can't make branches");
    assert.equal((await vic("/api/backups", { action: "run" })).status, 403);
    assert.equal((await vic("/api/restore?target=current", {})).status, 403, "editors can't restore");
    assert.equal((await vic("/api/backups")).status, 200, "but can see the list");
  } finally {
    D.p.kill();
    for (const n of [BR, NEW, NEW + "_plain"]) await db.query(`drop database if exists ${n}`).catch(() => {});
    await db.query(`drop table if exists ${T}`);
    await db.query("delete from dbconsole.users where username = 'vic'").catch(() => {});
    await db.query("delete from dbconsole.settings where key in ('backupHours', 'backupKeep')").catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
/* DB1/DB2: a nested block comment hid a quote from sqlguard, and the console ran everyone's SQL as the superuser.
   Two walls, each checked on its own: the guard reads comments as Postgres does (viewers refused on every SQL path,
   admins' protected tables and confirmations hold), and viewers and editors sign in as roles that can't read files,
   run programs, signal other sessions or become a superuser, whatever gets past the guard. */
{
  const Q = "dbc_db1_" + process.pid, F = "/tmp/" + Q;
  await db.query(`drop table if exists ${Q}, ${Q}_free`);
  await db.query(`create table ${Q} (id int primary key)`);
  await db.query(`create table ${Q}_free (id int primary key)`);
  await db.query(`insert into ${Q} values (1), (2); insert into ${Q}_free values (1), (2)`);
  const W = await start(5207, { DBCONSOLE_PROTECTED: `public.${Q}` });
  const victim = new pg.Client(process.env.DATABASE_URL); // a superuser session the probes try to end
  await victim.connect();
  try {
    const vpid = (await victim.query("select pg_backend_pid() as p")).rows[0].p;
    const admin = W.client();
    await admin("/api/login", { password: PW });
    await admin("/api/users", { action: "create", username: "db1v", role: "viewer", password: "viewer-pass-1" });
    await admin("/api/users", { action: "create", username: "db1e", role: "editor", password: "editor-pass-1" });
    const vw = W.client(), ed = W.client();
    assert.equal((await vw("/api/login", { username: "db1v", password: "viewer-pass-1" })).status, 200);
    assert.equal((await ed("/api/login", { username: "db1e", password: "editor-pass-1" })).status, 200);
    const nest = (x) => "/* /* */ ' */ " + x + " -- '\n";
    const attacks = [
      `select pg_read_file('/etc/passwd')`,
      `select pg_terminate_backend(${vpid})`,
      `select set_config('role', 'postgres', false)`,
      `reset role`,
      `set role postgres`,
      `copy (select 'x') to program 'id > ${F}_v'`,
    ].map(nest);
    const viewerPaths = (sql) => [
      ["sql", () => vw("/api/sql", { sql })],
      ["export", () => vw("/api/sql/export", { sql, format: "csv" })],
      ["explain analyze", () => vw("/api/explain", { sql, analyze: true })],
      ["compare", () => vw("/api/compare", { left: { sql: "select 1 as id" }, right: { sql }, key: ["id"] })],
      ["grid condition", () => vw("/api/rows", { schema: "public", name: Q, filters: [{ op: "sql", value: sql.replace(/^(\/\*.*?\*\/ ' \*\/ )select /, "$1") + " is not null" }] })],
      ["transaction", async () => { await vw("/api/tx", { action: "begin" }); try { return await vw("/api/sql", { sql }); } finally { await vw("/api/tx", { action: "rollback" }); } }],
    ];
    const got = [];
    for (const sql of attacks) for (const [path, go] of viewerPaths(sql)) {
      const r = await go();
      // RESET ROLE on the viewer's own login is harmless: the role check below shows where it lands
      if (!/reset role/.test(sql)) assert.notEqual(r.status, 200, `viewer ${path} ran: ${sql}`);
      got.push([path, sql, r]);
    }
    /* editors: no guard for these, the database refuses them */
    for (const sql of [`copy (select 'x') to program 'id > ${F}_e'`, "select pg_read_file('/etc/passwd')", `select pg_terminate_backend(${vpid})`, "set role postgres", "select set_config('role', 'postgres', false)"]) {
      const r = await ed("/api/sql", { sql: nest(sql) });
      assert.equal(r.status, 400, `editor ran: ${sql}`);
      assert.match(r.body.error, /permission denied|must be (a )?superuser|only superusers|pg_execute_server_program/i, sql);
    }
    /* editors can't make the superuser run their code: no own admin row, no schema the superuser searches first,
       no functions (an exact-type overload in public beats pg_catalog's for every caller) */
    let r = await ed("/api/sql", { sql: "update dbconsole.users set role = 'admin' where username = 'db1e'" });
    assert.notEqual(r.status, 200, "an editor made itself admin");
    assert.equal((await db.query("select role from dbconsole.users where username = 'db1e'")).rows[0].role, "editor");
    for (const t of ["sessions", "settings", "activity"]) {
      r = await ed("/api/sql", { sql: `delete from dbconsole.${t} where false` });
      assert.notEqual(r.status, 200, "an editor wrote dbconsole." + t);
    }
    const su = (await db.query("select current_user u")).rows[0].u;
    r = await ed("/api/sql", { sql: `create schema "${su}"` });
    assert.notEqual(r.status, 200, "an editor made the superuser's $user schema");
    r = await ed("/api/sql", { sql: "create function public.quote_ident(name) returns text language sql as $$ select 'x' $$" });
    assert.notEqual(r.status, 200, "an editor made a function");
    assert.match(r.body.error, /functions|permission denied/i);
    r = await ed("/api/sql", { sql: "create procedure public.dbc_db1_p() language sql as $$ select 1 $$" });
    assert.notEqual(r.status, 200, "an editor made a procedure");
    r = await ed("/api/sql", { sql: `create table public.${Q}_ed (id int); insert into public.${Q}_ed values (1); drop table public.${Q}_ed`, confirmed: true });
    assert.equal(r.status, 200, "editors still make, fill and drop their own tables: " + JSON.stringify(r.body));
    /* nothing happened: the session lives, no file was written */
    assert.equal((await victim.query("select 1 as ok")).rows[0].ok, 1, "the superuser session was not ended");
    const files = (await db.query("select pg_stat_file($1, true) a, pg_stat_file($2, true) b", [F + "_v", F + "_e"])).rows[0];
    assert.ok(files.a == null && files.b == null, "no program ran");
    /* wall 1, the guard: every viewer probe refused by name, before reaching the database */
    for (const [path, sql, r] of got) assert.match(r.body.error || "", /^Viewers can't/, `guard missed (${path}): ${sql}`);
    r = await admin("/api/sql", { sql: nest(`drop table public.${Q}`) });
    assert.equal(r.status, 403, "protected table, behind a nested comment");
    r = await admin("/api/sql", { sql: nest(`delete from public.${Q}_free`) });
    assert.equal(r.status, 428, "a DELETE without WHERE asks first, behind a nested comment");
    r = await ed("/api/sql", { sql: nest(`delete from public.${Q}_free`) });
    assert.equal(r.status, 428);
    assert.equal((await db.query(`select (select count(*) from ${Q})::int + (select count(*) from ${Q}_free)::int n`)).rows[0].n, 4, "rows kept");
    /* wall 2, the role: what the database sees for viewers and editors, even after RESET ROLE */
    const who = "select current_user u, session_user s, current_setting('is_superuser') su, has_function_privilege('pg_read_file(text)', 'execute') rf, pg_has_role('pg_execute_server_program', 'member') ex";
    r = await vw("/api/sql", { sql: who });
    assert.deepEqual(r.body.rows[0], { u: "dbconsole_viewer", s: "dbconsole_viewer", su: "off", rf: "f", ex: "f" });
    await vw("/api/tx", { action: "begin" });
    await vw("/api/sql", { sql: nest("reset role") });
    r = await vw("/api/sql", { sql: who });
    await vw("/api/tx", { action: "rollback" });
    assert.deepEqual(r.body.rows[0], { u: "dbconsole_viewer", s: "dbconsole_viewer", su: "off", rf: "f", ex: "f" });
    r = await ed("/api/sql", { sql: "reset role; " + who });
    assert.deepEqual(r.body.rows[0], { u: "dbconsole_editor", s: "dbconsole_editor", su: "off", rf: "f", ex: "f" });
    r = await admin("/api/sql", { sql: "select current_setting('is_superuser') su" });
    assert.equal(r.body.rows[0].su, "on", "admins keep the DATABASE_URL user");
    /* the roles are repaired on start: a superuser grant someone added is refused, not used */
    await db.query("grant pg_execute_server_program to dbconsole_viewer");
    const W2 = await start(5208);
    try {
      const v2 = W2.client();
      await v2("/api/login", { username: "db1v", password: "viewer-pass-1" });
      r = await v2("/api/sql", { sql: "select 1" });
      assert.ok(r.status >= 400, "a viewer role with server-program rights is not used");
      assert.match(r.body.error, /pg_execute_server_program/);
    } finally {
      W2.p.kill();
      await db.query("revoke pg_execute_server_program from dbconsole_viewer");
    }
  } finally {
    W.p.kill();
    await victim.end().catch(() => {});
    await db.query(`drop table if exists ${Q}, ${Q}_free`);
    await db.query("delete from dbconsole.users where username in ('db1v', 'db1e')").catch(() => {});
  }
}
/* DB3: editors can't write the VAPTLens app's tables (users, sessions, audit, settings, …) on any route, in any
   database, now or created later. DB4: viewers and editors never read password hashes, session ids or approval
   tokens (vl_users, vl_sessions, vl_approvals, the console's own dbconsole.*) on any read path. */
{
  const tag = "dbc-db34-" + process.pid, HASH = "SECRETHASH" + process.pid, TOK = "SECRETTOKEN" + process.pid;
  const BR3 = "dbc_db34_br_" + process.pid;
  const app = ["vl_late", "vl_users", "vl_sessions", "vl_audit", "vl_audit_archive", "vl_workspace_members", "vl_settings", "vl_approvals"];
  const cleanup = async () => {
    await db.query(`drop table if exists ${app.join(", ")}, db34_src, db34_after, db34_copy, db34_admincopy cascade`);
    await db.query(`drop view if exists db34_ev cascade`).catch(() => {});
    await db.query("delete from dbconsole.users where username in ('db34v', 'db34e')").catch(() => {});
    await db.query(`drop database if exists ${BR3}`).catch(() => {});
  };
  await cleanup();
  /* the app's tables as server/server.mjs makes them (the columns the probes touch) */
  await db.query(`create table vl_users (id text primary key, username text not null unique, name text not null, role text not null, pw_hash text not null, created_at text not null);
    create table vl_sessions (id text primary key, user_id text not null references vl_users(id) on delete cascade, created_at text not null, last_seen text not null);
    create table vl_audit (seq bigserial primary key, at text, action text, hash text);
    create table vl_audit_archive (seq bigint primary key, at text);
    create table vl_workspace_members (workspace text, username text, primary key (workspace, username));
    create table vl_settings (key text primary key, value text not null);
    create table vl_approvals (id text primary key, status text, approve_token_hash text not null, reject_token_hash text not null, token_expires_at text not null);
    insert into vl_users values ('u1', 'padmin', 'P Admin', 'Administrator', '${HASH}', '2026-12-01'), ('u2', 'plead', 'P Lead', 'Remediation Lead', '${HASH}2', '2026-12-01');
    insert into vl_sessions values ('${TOK}', 'u1', '2026-12-01', '2026-12-01');
    insert into vl_audit (at, action, hash) select '2026-12-01', 'A' || g, 'h' || g from generate_series(1, 5) g;
    insert into vl_audit_archive values (1, '2026-12-01');
    insert into vl_workspace_members values ('w', 'plead');
    insert into vl_settings values ('idleMinutes', '30');
    insert into vl_approvals values ('a1', 'pending', '${TOK}A', '${TOK}R', '2027-01-01');
    analyze vl_users, vl_sessions, vl_approvals;`);
  const snap = async () => (await db.query(`select (select string_agg(id || ':' || role || ':' || pw_hash, ',' order by id) from vl_users) u,
    (select string_agg(id || ':' || user_id, ',' order by id) from vl_sessions) s, (select count(*) from vl_audit) a, (select count(*) from vl_audit_archive) aa,
    (select count(*) from vl_workspace_members) m, (select string_agg(key || '=' || value, ',' order by key) from vl_settings) st,
    (select string_agg(status || approve_token_hash, ',') from vl_approvals) ap`)).rows[0];
  const before = await snap();
  const W = await start(5209);
  try {
    const admin = W.client();
    await admin("/api/login", { password: PW });
    await admin("/api/users", { action: "create", username: "db34v", role: "viewer", password: "viewer-pass-1" });
    await admin("/api/users", { action: "create", username: "db34e", role: "editor", password: "editor-pass-1" });
    const vw = W.client(), ed = W.client();
    assert.equal((await vw("/api/login", { username: "db34v", password: "viewer-pass-1" })).status, 200);
    assert.equal((await ed("/api/login", { username: "db34e", password: "editor-pass-1" })).status, 200);
    const edCookie = W.cookie();
    /* made by the superuser after DB Studio set its roles up: the event trigger covers them */
    await db.query("create table vl_late (id int primary key, v text); insert into vl_late values (1, 'x'); create table db34_after (id int primary key, v text); insert into db34_after values (1, 'ok')");
    const cons = await db.query("select pw from dbconsole.users where username = 'db34v'");
    const CPW = cons.rows[0].pw, CSID = (await db.query("select id from dbconsole.sessions limit 1")).rows[0].id;
    const secrets = [HASH, TOK, CPW, CSID];
    const leak = (r) => secrets.find((x) => JSON.stringify(r.body ?? "").includes(x) || String(r.text ?? "").includes(x));
    const denied = (r, why) => {
      assert.notEqual(r.status, 200, why);
      assert.equal(leak(r), undefined, why + ": a secret came back");
    };

    /* DB3, the user's three statements, then every write route */
    const sqlProbes = [
      "update vl_users set role='Administrator' where username='plead'",
      "delete from vl_audit where 1=1",
      "insert into vl_sessions(id,user_id,created_at,last_seen) select encode(sha256('token-I-chose'::bytea), 'hex'), id, now()::text, now()::text from vl_users where username='padmin'",
      "delete from vl_audit_archive", "delete from vl_workspace_members", "update vl_settings set value = '99999'", "update vl_approvals set status = 'approved'",
      "insert into vl_late values (2, 'y')", "truncate vl_audit",
    ];
    for (const [i, sql] of sqlProbes.entries()) {
      const r = await ed("/api/sql", { sql, confirmed: true });
      denied(r, "editor wrote: " + sql);
      if (i < 3) assert.match(r.body.error, /permission denied/, sql); // the database refuses, not only a guard
    }
    denied(await ed("/api/batch", { schema: "public", name: "vl_users", ops: [{ kind: "update", pk: { id: "u2" }, values: { role: "Administrator" } }] }), "batch");
    denied(await ed("/api/update", { schema: "public", name: "vl_users", pk: { id: "u2" }, values: { role: "Administrator" } }), "update");
    denied(await ed("/api/insert", { schema: "public", name: "vl_settings", values: { key: "k", value: "v" } }), "insert");
    denied(await ed("/api/delete", { schema: "public", name: "vl_settings", pks: [{ key: "idleMinutes" }] }), "delete");
    denied(await ed("/api/import", { schema: "public", name: "vl_settings", columns: ["key", "value"], rows: [["k", "v"]] }), "import");
    denied(await ed("/api/mock", { schema: "public", name: "vl_settings", count: 2 }), "mock");
    denied(await ed("/api/truncate", { schema: "public", name: "vl_audit", confirmed: true }), "truncate");
    const promote = "update vl_users set role='Administrator' where username='plead'";
    denied(await ed("/api/import/sql", { sql: promote }), "import of a .sql file");
    const raw = await fetch("http://127.0.0.1:5209/api/import/sql", { method: "POST", headers: { "content-type": "application/sql", cookie: edCookie }, body: promote });
    denied({ status: raw.status, text: await raw.text() }, "import of a raw .sql body");
    assert.equal((await ed("/api/sql", { sql: "create table db34_src (id text, username text, name text, role text, pw_hash text, created_at text); insert into db34_src values ('u9', 'evil', 'E', 'Administrator', 'x', 'now')" })).status, 200);
    denied(await ed("/api/copytable", { from: { schema: "public", name: "db34_src" }, to: { schema: "public", name: "vl_users" }, mode: "append" }), "copytable");
    denied(await ed("/api/copytable", { from: { schema: "public", name: "vl_users" }, to: { schema: "public", name: "db34_copy" }, mode: "create", withData: true }), "copy of vl_users with its hashes");
    /* a copy an admin makes under another name keeps its secret columns hidden (by column name) */
    assert.equal((await admin("/api/sql", { sql: "create table db34_admincopy as select * from vl_users" })).status, 200);
    denied(await ed("/api/sql", { sql: "select pw_hash from db34_admincopy" }), "secret column in a renamed copy");
    assert.equal((await ed("/api/sql", { sql: "select username from db34_admincopy" })).status, 200);
    assert.equal((await ed("/api/tx", { action: "begin" })).status, 200);
    denied(await ed("/api/sql", { sql: "update vl_users set role = 'Administrator' where id = 'u2'" }), "transaction");
    await ed("/api/tx", { action: "rollback" });
    /* through objects of its own: a view (checked as the view's owner, the editor), a rule (refused outright) */
    assert.equal((await ed("/api/sql", { sql: "create view db34_ev as select id, role from vl_users" })).status, 200);
    denied(await ed("/api/sql", { sql: "update db34_ev set role = 'Administrator' where id = 'u2'" }), "update through the editor's view");
    denied(await ed("/api/sql", { sql: "create rule db34_r as on insert to db34_src do also update vl_users set role = 'Administrator'" }), "rule");
    assert.equal((await admin("/api/sql", { sql: "insert into db34_src (id) values ('by-admin')" })).status, 200, "an admin's insert fires no editor rule");
    /* vl_ names belong to the app */
    denied(await ed("/api/sql", { sql: "create table vl_future (id int)" }), "editor makes a vl_ table");
    denied(await ed("/api/sql", { sql: "alter table db34_src rename to vl_future" }), "editor renames to vl_");
    denied(await ed("/api/ddl", { op: "create_table", schema: "public", name: "vl_future2", columns: [{ name: "id", type: "int", pk: true }] }), "ddl vl_ table");
    /* editors still write ordinary tables, also ones made after start */
    assert.equal((await ed("/api/sql", { sql: "insert into db34_after values (2, 'ed'); delete from db34_after where id = 2" })).status, 200);

    /* DB4: the secrets never come back, by name, by *, by whole row, through any read path */
    for (const [who, c] of [["viewer", vw], ["editor", ed]]) {
      for (const sql of ["select pw_hash from vl_users", "select * from vl_users", "select u from vl_users u", "select to_jsonb(u) from vl_users u", "select id from vl_sessions",
        "select * from vl_sessions", "select approve_token_hash from vl_approvals", "select * from vl_approvals", "select * from dbconsole.users", "select pw, totp from dbconsole.users",
        "select * from dbconsole.sessions", "select id from dbconsole.sessions"]) {
        denied(await c("/api/sql", { sql }), `${who}: ${sql}`);
        denied(await c("/api/sql/export", { sql, format: "csv" }), `${who} export: ${sql}`);
      }
      let r = await c("/api/sql", { sql: "select id, username, role from vl_users order by id" });
      assert.equal(r.status, 200, who + " reads the rest of vl_users");
      assert.equal(r.body.rows.length, 2);
      r = await c("/api/rows", { schema: "public", name: "vl_users" });
      assert.equal(r.status, 200, who + " grid: " + JSON.stringify(r.body).slice(0, 200));
      assert.ok(r.body.rows.length === 2 && r.body.rows.every((x) => !("pw_hash" in x)), who + " grid without the hash");
      assert.deepEqual((await c("/api/meta", { schema: "public", name: "vl_users" })).body.hidden, ["pw_hash"]);
      r = await c("/api/rows", { schema: "public", name: "vl_sessions" });
      assert.equal(r.status, 200);
      assert.ok(r.body.rows.length === 1 && !("id" in r.body.rows[0]) && r.body.rows[0].user_id === "u1", who + " sessions grid without the id");
      assert.equal(leak(r), undefined);
      denied(await c("/api/rows", { schema: "public", name: "vl_users", filters: [{ op: "sql", value: `pw_hash like 'S%'` }] }), who + " grid condition on the hash");
      denied(await c("/api/rows", { schema: "public", name: "vl_users", sort: [{ col: "pw_hash" }] }), who + " sort by the hash");
      for (const r2 of [await c("/api/rows", { schema: "public", name: "vl_users", q: HASH }), await c("/api/emptycols", { schema: "public", name: "vl_users" }),
        await c("/api/referencing", { schema: "public", name: "vl_users", pk: { id: "u1" } }), await c("/api/search?q=" + HASH), await c("/api/search?q=pw_hash"),
        await c("/api/rows", { schema: "public", name: "vl_approvals" }), await c("/api/rows", { schema: "dbconsole", name: "users" }), await c("/api/rows", { schema: "dbconsole", name: "sessions" }),
        await c("/api/compare", { left: { schema: "public", name: "vl_users" }, right: { sql: "select 1 as id" }, key: ["id"] }),
        await c("/api/compare", { left: { sql: "select id, pw_hash from vl_users" }, right: { sql: "select 'u1' as id, '' as pw_hash" }, key: ["id"] }),
        await c("/api/sql", { sql: "select most_common_vals::text, histogram_bounds::text from pg_stats where tablename in ('vl_users', 'vl_sessions', 'vl_approvals')" }),
        await c("/api/explain", { sql: "select * from vl_users where pw_hash = 'x'", analyze: true }),
        /* every other read route, the ones the console runs as the superuser included */
        ...(await Promise.all(["objects", "overview", "stats", "advisor", "schema", "tables", "session", "settings", "queries", "prefs", "alerts", "replication", "wal",
          "branches", "backups", "activity", "activity/facets", "history", "metrics", "pgsettings", "rls", "conninfo", "migrations", "privileges?schema=public&name=vl_users",
          "autovacuum?schema=public&name=vl_users", "schema-sql?schema=public", "migrations/export", "activity/export?format=json", "activity/export?format=csv"].map((x) => c("/api/" + x)))),
        await c("/api/definition", { schema: "public", kind: "table", name: "vl_users" }), await c("/api/deps", { schema: "public", kind: "table", name: "vl_users" }),
        await c("/api/impact", { schema: "public", name: "vl_users", column: "pw_hash", to: "x" }), await c("/api/meta", { schema: "public", name: "vl_sessions" }),
        await c("/api/diff", { from: { schema: "public" }, to: { schema: "public" } })])
        assert.equal(leak(r2), undefined, who + " read a secret");
      assert.equal((await c("/api/backup")).status, 403, who + " downloads a dump");
      assert.equal((await c("/api/backups/file?name=x.sql")).status, 403);
      r = await c("/api/sql", { sql: "select v from db34_after where id = 1" });
      assert.equal(r.body.rows?.[0]?.v, "ok", who + " reads a table made after start");
      assert.equal(Number((await c("/api/sql", { sql: "select count(*)::int n from vl_late" })).body.rows[0].n), 1, who + " reads a later vl_ table");
    }
    /* a branch: copied from main with the app's tables; the same walls there */
    assert.equal((await admin("/api/branches", { action: "create", name: BR3 })).status, 200);
    for (const [who, c] of [["viewer", vw], ["editor", ed]]) {
      assert.equal((await c("/api/branches", { action: "use", name: BR3 })).status, 200, who + " opens the branch");
      assert.equal(Number((await c("/api/sql", { sql: "select count(*)::int n from db34_after" })).body.rows?.[0]?.n), 1, who + " reads in the branch");
      denied(await c("/api/sql", { sql: "select pw_hash from vl_users" }), who + " branch hash");
      denied(await c("/api/sql", { sql: "update vl_users set role = 'Administrator'", confirmed: true }), who + " branch write");
      await c("/api/branches", { action: "use", name: "" });
    }
    /* admins: unchanged */
    let r = await admin("/api/sql", { sql: "select pw_hash from vl_users where id = 'u1'" });
    assert.equal(r.body.rows[0].pw_hash, HASH, "admins read everything");
    assert.deepEqual(await snap(), before, "nothing in the app's tables changed");
  } finally {
    W.p.kill();
    await cleanup();
  }
}

/* DB2 hole: an editor's defaults and CHECKs ran as the superuser when an admin changed rows of the editor's table.
   Row changes on a table a non-superuser owns now run as that owner: edit, insert, import, generated data, copy. */
{
  const T = "db5_" + process.pid;
  const cleanup = async () => {
    await db.query(`drop table if exists ${T}, ${T}_copy, ${T}_mine cascade`);
    await db.query("delete from dbconsole.users where username = 'db5e'").catch(() => {});
  };
  await cleanup();
  const W = await start(5211);
  try {
    const admin = W.client();
    await admin("/api/login", { password: PW });
    await admin("/api/users", { action: "create", username: "db5e", role: "editor", password: "editor-pass-1" });
    const ed = W.client();
    assert.equal((await ed("/api/login", { username: "db5e", password: "editor-pass-1" })).status, 200);
    /* the editor's table: a default and a CHECK that tell who evaluates them (a real attack would call lo_export) */
    let r = await ed("/api/sql", { sql: `create table ${T} (id int primary key, who text default current_setting('is_superuser'), by text default current_user, check (current_setting('is_superuser') = 'off'))` });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const rows = async (t) => (await db.query(`select id, who, by from ${t} order by id`)).rows;
    r = await admin("/api/batch", { schema: "public", name: T, ops: [{ kind: "insert", values: { id: 1 } }] });
    assert.equal(r.status, 200, "admin insert into an editor's table ran its CHECK as superuser: " + JSON.stringify(r.body));
    assert.deepEqual(await rows(T), [{ id: 1, who: "off", by: "dbconsole_editor" }], "the editor's default ran as superuser");
    r = await admin("/api/batch", { schema: "public", name: T, ops: [{ kind: "update", pk: { id: 1 }, values: { by: "x" } }] });
    assert.equal(r.status, 200, "update: " + JSON.stringify(r.body));
    r = await admin("/api/import", { schema: "public", name: T, columns: ["id"], rows: [["2"]] });
    assert.equal(r.status, 200, "import: " + JSON.stringify(r.body));
    assert.equal((await rows(T))[1].who, "off", "import ran the default as superuser");
    r = await admin("/api/mock", { schema: "public", name: T, count: 3, seed: 5 });
    assert.equal(r.status, 200, "generated data: " + JSON.stringify(r.body));
    r = await admin("/api/copytable", { from: { schema: "public", name: T }, to: { schema: "public", name: T + "_copy" }, mode: "create", withData: true });
    assert.equal(r.status, 200, "copy: " + JSON.stringify(r.body));
    assert.equal((await db.query("select pg_get_userbyid(relowner) o from pg_class where relname = $1", [T + "_copy"])).rows[0].o, "dbconsole_editor", "a copy of an editor's table belongs to the editor");
    /* the admin's own tables: still the admin's rights */
    await db.query(`create table ${T}_mine (id int primary key, who text default current_setting('is_superuser'))`);
    assert.equal((await admin("/api/batch", { schema: "public", name: T + "_mine", ops: [{ kind: "insert", values: { id: 1 } }] })).status, 200);
    assert.equal((await db.query(`select who from ${T}_mine`)).rows[0].who, "on", "the admin's own table is unchanged");

    /* the admin's own SQL on an editor's table runs its expressions as the superuser, so editors may plant only calls
       that change nothing and read nothing beyond what they can: each attack below is refused when it is made */
    const mark = "/tmp/db5_" + process.pid;
    await db.query(`create sequence ${T}_su_seq; revoke all on sequence ${T}_su_seq from dbconsole_editor`);
    const attacks = [
      ["default writing a server file", `create table ${T}_a (id int, x oid default lo_export(lo_from_bytea(0, 'x'), '${mark}'))`],
      ["default reading a server file", `create table ${T}_a (id int, x text default pg_read_file('/etc/hostname'))`],
      ["default reading every table as the caller", `create table ${T}_a (id int, x xml default table_to_xml('pg_authid', true, false, ''))`],
      ["default on a sequence it doesn't own", `create table ${T}_a (id bigint default nextval('${T}_su_seq'))`],
      ["CHECK changing a setting", `create table ${T}_a (id int check (set_config('search_path', 'x', false) is not null))`],
      ["default added later", `alter table ${T} alter column by set default pg_stat_file('.')::text`],
      ["view", `create view ${T}_v as select pg_read_file('/etc/hostname') as x`],
      ["domain", `create domain ${T}_d as text check (lo_unlink(1) is not null)`],
      ["trigger on an existing function", `create trigger ${T}_t before insert on ${T} for each row execute function suppress_redundant_updates_trigger()`],
    ];
    for (const [what, sql] of attacks) {
      r = await ed("/api/sql", { sql });
      assert.notEqual(r.status, 200, what + " was accepted: " + sql);
      assert.match(JSON.stringify(r.body), /only built-in functions that change nothing/, what + ": " + JSON.stringify(r.body));
    }
    assert.equal((await db.query(`select count(*)::int n from pg_class where relname in ('${T}_a', '${T}_v') or exists (select 1 from pg_type where typname = '${T}_d') or exists (select 1 from pg_trigger where tgname = '${T}_t')`)).rows[0].n, 0, "nothing was made");
    /* what tables normally use is still fine */
    r = await ed("/api/sql", { sql: `create table ${T}_ok (id serial primary key, u uuid default gen_random_uuid(), at timestamptz default now(), r float default random(), n text check (length(n) < 50), p int references ${T} (id), w text default current_setting('application_name')); create index on ${T}_ok (lower(n)); create view ${T}_okv as select id, upper(n) from ${T}_ok` });
    assert.equal(r.status, 200, "ordinary defaults, checks, keys, indexes and views: " + JSON.stringify(r.body));
    /* the admin's typed SQL on it then works and can't be turned against them */
    r = await admin("/api/sql", { sql: `insert into ${T}_ok (n) values ('a') returning id` });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    /* an object made before this rule (here: given to the editor by an admin) shows in Health */
    await db.query(`create table ${T}_old (id int, x text default pg_read_file('/etc/hostname')); alter table ${T}_old owner to dbconsole_editor`);
    r = await admin("/api/advisor");
    assert.ok(r.body.items.some((i) => i.id.startsWith("editorcode:") && /pg_read_file/.test(i.title) && i.title.includes(T + "_old")), "Health lists the old object: " + JSON.stringify(r.body.items.filter((i) => i.category === "security")));
    await db.query(`drop table ${T}_old`);
  } finally {
    W.p.kill();
    await db.query(`drop table if exists ${T}_ok, ${T}_old cascade; drop view if exists ${T}_okv; drop sequence if exists ${T}_su_seq`).catch(() => {});
    await cleanup();
  }
}

await db.end();

console.log("dbconsole check: all passed");

/* DB Studio schema editing: structured input → DDL (one statement, or an array run in order in one transaction).
   Pure, no database access. Names are validated and quoted here; literals are quoted here; free-text expressions
   go through expr(), which keeps them inside their parentheses. Types and expressions are otherwise checked by
   Postgres itself: the server runs every statement with the extended query protocol, which refuses a second
   statement, so nothing can smuggle one in. */

const NAME = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const TYPE = /^[A-Za-z_][A-Za-z0-9_ ."]*(\(\s*\d+\s*(,\s*\d+\s*)?\))?(\[\])*$/;
const ARGS = /^[A-Za-z0-9_ ,."[\]()]*$/;
const INT = /^-?\d{1,19}$/;
const ON_DELETE = { "no action": "no action", restrict: "restrict", cascade: "cascade", "set null": "set null", "set default": "set default" };
const METHODS = ["btree", "hash", "gin", "gist", "brin", "spgist"];
const IDENTITY = { true: "by default", "by default": "by default", always: "always" };
const COMMENT_ON = ["table", "column", "view", "materialized view", "function", "procedure", "index", "schema", "type", "domain", "sequence", "trigger", "constraint"];

export class DdlError extends Error {}
const fail = (m) => {
  throw new DdlError(m);
};

/* security DDL: /api/ddl allows these ops to admins only */
export const ADMIN_OPS = new Set(["create_role", "alter_role", "drop_role", "grant_role", "revoke_role", "grant", "revoke", "default_privileges",
  "set_rls", "create_policy", "alter_policy", "drop_policy", "create_extension", "drop_extension", "update_extension"]);
/* SQL safe to log: every PASSWORD '…' / E'…' literal becomes PASSWORD '***' (doubled quotes and E-string escapes
   stay inside the literal) */
export const redact = (sql) => String(sql).replace(/\bpassword\s+(?:E'(?:[^'\\]|''|\\[^])*'|'(?:[^']|'')*')/gi, "PASSWORD '***'");

export function ident(name, what = "name") {
  if (typeof name !== "string" || !NAME.test(name)) fail(`Invalid ${what} "${name}": use letters, digits and _, starting with a letter or _ (at most 63)`);
  return '"' + name + '"';
}
const rel = (schema, name, what = "table") => ident(schema, "schema") + "." + ident(name, what);
function type(t) {
  /* an odd " would open a quoted identifier that swallows the rest of the statement */
  if (typeof t !== "string" || !TYPE.test(t.trim()) || (t.split('"').length - 1) % 2) fail(`Invalid type "${t}"`);
  return t.trim();
}
/* depth-0 skeleton of e: the text outside every (...), quote characters kept, quoted content dropped.
   null when quotes or parentheses don't balance (a ")" before its "(" counts as unbalanced). */
function skeleton(e) {
  let depth = 0, quote = "", top = "";
  for (const ch of e) {
    if (quote) {
      if (ch === quote) quote = "";
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      if (!depth) top += ch;
    } else if (ch === "(") {
      if (!depth++) top += ch;
    } else if (ch === ")") {
      if (--depth < 0) return null;
      if (!depth) top += ch;
    } else if (!depth) top += ch;
  }
  return quote || depth ? null : top;
}
/* an expression goes in as "(expr)": it must not close that parenthesis early, or text after it would become
   more ALTER actions. Parens must balance outside '…' and "…"; the lexer features that could hide a paren
   from this scan (comments, $$ strings, backslash escapes) are refused. */
function expr(e, what = "default") {
  if (typeof e !== "string" || !e.trim()) fail(`A ${what} needs an expression`);
  if (/;|--|\/\*|\$|\\|\0/.test(e)) fail(`A ${what} can't contain ; -- /* $ or \\`);
  if (skeleton(e) == null) fail(`Unbalanced quotes or parentheses in the ${what}`);
  return "(" + e.trim() + ")";
}
/* string literal: '…' with ' doubled; with a backslash, E'…' with \ doubled too, so it is safe whatever
   standard_conforming_strings says */
function lit(v, what = "text") {
  if (typeof v !== "string") fail(`Invalid ${what}`);
  if (v.includes("\0")) fail(`The ${what} can't contain a NUL character`);
  const q = "'" + v.replace(/'/g, "''") + "'";
  return v.includes("\\") ? "E" + q.replace(/\\/g, "\\\\") : q;
}
/* function identity arguments, e.g. "integer, text[]" or "in a numeric(10,2)": a strict character class and
   balanced parens, so a ")" can't end the list and start a second function name */
function args(a) {
  if (a == null) a = "";
  if (typeof a !== "string" || !ARGS.test(a) || skeleton(a) == null) fail(`Invalid arguments "${a}": a list of types like integer, text[]`);
  return "(" + a.trim() + ")";
}
function int(v, what) {
  const s = typeof v === "number" ? String(v) : v;
  if (typeof s !== "string" || !INT.test(s)) fail(`Invalid ${what} "${v}": a whole number`);
  return s;
}
const list = (names, what) => {
  if (!Array.isArray(names) || !names.length) fail(`Choose at least one ${what}`);
  return names.map((n) => ident(n, what)).join(", ");
};
const cascade = (b) => (b.cascade ? " cascade" : "");

/* table storage parameters that may be set: kind per name (toast.* only for the vacuum ones: toast tables aren't analyzed) */
const RELOPT = { fillfactor: "int", autovacuum_enabled: "bool", autovacuum_vacuum_threshold: "int", autovacuum_vacuum_scale_factor: "num",
  autovacuum_vacuum_insert_threshold: "int", autovacuum_vacuum_insert_scale_factor: "num", autovacuum_analyze_threshold: "int",
  autovacuum_analyze_scale_factor: "num", autovacuum_vacuum_cost_delay: "num", autovacuum_vacuum_cost_limit: "int",
  autovacuum_freeze_min_age: "int", autovacuum_freeze_max_age: "int", autovacuum_freeze_table_age: "int",
  autovacuum_multixact_freeze_min_age: "int", autovacuum_multixact_freeze_max_age: "int", autovacuum_multixact_freeze_table_age: "int" };
function relopt(k) {
  const base = typeof k === "string" && k.startsWith("toast.") ? k.slice(6) : k;
  const kind = Object.hasOwn(RELOPT, base) ? RELOPT[base] : "";
  if (!kind || (base !== k && (!base.startsWith("autovacuum_") || base.startsWith("autovacuum_analyze")))) fail(`Unknown storage parameter "${k}"`);
  return kind;
}
function reloptValue(k, v) {
  const kind = relopt(k), s = typeof v === "number" ? String(v) : v;
  if (kind === "bool") return v === true || v === "true" ? "true" : v === false || v === "false" ? "false" : fail(`${k} is true or false`);
  if (typeof s !== "string" || !(kind === "int" ? INT : /^-?\d{1,19}(\.\d{1,19})?$/).test(s)) fail(`Invalid ${k} "${v}": a ${kind === "int" ? "whole " : ""}number`);
  return s;
}
/* role list for grants and policies: names, or PUBLIC */
const grantees = (names, what = "role") => {
  if (!Array.isArray(names) || !names.length) fail(`Choose at least one ${what}`);
  return names.map((n) => (typeof n === "string" && n.toUpperCase() === "PUBLIC" ? "public" : ident(n, what))).join(", ");
};
const TABLE_PRIVS = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "ALL"];
const SEQ_PRIVS = ["USAGE", "SELECT", "UPDATE", "ALL"];
const FN_PRIVS = ["EXECUTE", "ALL"];
const GRANT_ON = { table: TABLE_PRIVS, schema: ["USAGE", "CREATE", "ALL"], sequence: SEQ_PRIVS, function: FN_PRIVS,
  all_tables_in_schema: TABLE_PRIVS, all_sequences_in_schema: SEQ_PRIVS, all_functions_in_schema: FN_PRIVS };
const COLUMN_PRIVS = ["SELECT", "INSERT", "UPDATE", "REFERENCES"];
/* privilege list for objects of one kind; with columns, each privilege gets the column list */
function privileges(p, allowed, kind, columns) {
  if (!Array.isArray(p) || !p.length) fail("Choose at least one privilege");
  const up = p.map((x) => (typeof x === "string" ? x.toUpperCase() : x));
  for (const x of up) if (!allowed.includes(x)) fail(`${x} can't be granted on ${kind.replace(/_/g, " ")}`);
  if (new Set(up).size !== up.length) fail("A privilege is listed twice");
  if (up.length > 1 && up.includes("ALL")) fail("ALL already includes the other privileges");
  const cols = Array.isArray(columns) && columns.length ? ` (${list(columns, "column")})` : "";
  if (cols) {
    if (kind !== "table") fail("Columns can only be given for a table");
    for (const x of up) if (!COLUMN_PRIVS.includes(x)) fail(`${x} can't be granted on columns`);
  }
  return up.map((x) => x.toLowerCase() + cols).join(", ");
}
/* the object of grant/revoke */
function grantOn(b) {
  if (b.on === "schema") return "schema " + ident(b.schema, "schema");
  if (b.on.startsWith("all_")) return `all ${b.on.split("_")[1]} in schema ${ident(b.schema, "schema")}`;
  return b.on + " " + rel(b.schema, b.name, b.on) + (b.on === "function" && b.args != null ? args(b.args) : "");
}
/* role attributes: only the ones given as booleans, plus connection limit, password, valid until */
const ROLE_ATTRS = ["superuser", "createdb", "createrole", "inherit", "login", "replication", "bypassrls"];
function roleAttrs(b, creating) {
  const out = [];
  for (const k of ROLE_ATTRS) {
    if (b[k] == null) continue;
    if (typeof b[k] !== "boolean") fail(`${k} is true or false`);
    out.push((b[k] ? "" : "no") + k);
  }
  if (b.connlimit != null && b.connlimit !== "") {
    const n = int(b.connlimit, "connection limit");
    if (Number(n) < -1) fail("The connection limit is -1 (no limit) or more");
    out.push("connection limit " + n);
  }
  if (b.password === null && !creating) out.push("PASSWORD null");
  else if (b.password != null && b.password !== "") out.push("PASSWORD " + lit(b.password, "password"));
  if (b.validUntil != null && b.validUntil !== "") out.push("valid until " + lit(b.validUntil, "valid until date"));
  return out;
}
const EXT = /^[A-Za-z_][A-Za-z0-9_-]{0,62}$/;
const extName = (n) => (typeof n === "string" && EXT.test(n) ? '"' + n + '"' : fail(`Invalid extension name "${n}"`));
const POLICY_COMMANDS = ["ALL", "SELECT", "INSERT", "UPDATE", "DELETE"];
const has = (v) => v != null && v !== "";

/* row-security policy starting points; {col} is a column the UI fills in (quoted) */
export const POLICY_TEMPLATES = [
  { id: "owner_only", label: "Owner only", description: "Each user sees and changes only rows whose {col} is their role name.", command: "ALL", permissive: true,
    using: "{col} = current_user", check: "{col} = current_user" },
  { id: "read_all", label: "Read all", description: "Everyone may read every row. Add Owner only as well for read-all, write-owner.", command: "SELECT", permissive: true,
    using: "true", check: "" },
  { id: "tenant", label: "Tenant isolation", description: "Rows whose {col} matches the app.tenant setting (SET app.tenant = '…' per session); fails if it is not set.",
    command: "ALL", permissive: true, using: "{col} = current_setting('app.tenant')", check: "{col} = current_setting('app.tenant')" },
  { id: "deny_all", label: "Deny all", description: "A restrictive policy that blocks every row, whatever other policies allow.", command: "ALL", permissive: false,
    using: "false", check: "false" },
  { id: "authenticated_read", label: "Authenticated read", description: "Reading is allowed once the app has set app.user_id for the session.", command: "SELECT",
    permissive: true, using: "nullif(current_setting('app.user_id', true), '') is not null", check: "" },
];

/* column definition: {name, type, nullable, default, identity, generated, unique} */
function columnDef(c) {
  if (!c || typeof c !== "object") fail("Column missing");
  let s = ident(c.name, "column") + " " + type(c.type);
  const hasDefault = c.default != null && c.default !== "";
  const hasGen = c.generated != null && c.generated !== "";
  if (c.identity) {
    const k = IDENTITY[c.identity] || fail("Identity is always or by default");
    if (hasDefault || hasGen) fail("An identity column can't also have a default or a generated expression");
    s += ` generated ${k} as identity`;
  } else if (hasGen) {
    if (hasDefault) fail("A generated column can't also have a default");
    s += " generated always as " + expr(c.generated, "generated expression") + " stored";
  } else if (hasDefault) s += " default " + expr(c.default);
  if (c.nullable === false) s += " not null";
  if (c.unique) s += " unique";
  return s;
}

/* index element: "col" | {name, opclass?, desc?} | {expr, opclass?, desc?} */
function indexItem(c) {
  if (typeof c === "string") return ident(c, "column");
  if (!c || typeof c !== "object") fail("Invalid index column");
  let s = c.expr != null ? expr(c.expr, "index expression") : ident(c.name, "column");
  if (c.opclass) s += " " + ident(c.opclass, "operator class");
  if (c.desc) s += " desc";
  return s;
}

/* partition bound: in (…) | from (…) to (…) | with (…) | default */
function bound(v) {
  if (typeof v === "string" && /^\s*default\s*$/i.test(v)) return "default";
  expr(v, "partition bound");
  const top = skeleton(v).replace(/\s+/g, "").toLowerCase();
  if (!["in()", "from()to()", "with()"].includes(top)) fail("A partition bound is in (…), from (…) to (…), with (modulus …, remainder …) or default");
  return "for values " + v.trim();
}

export function buildDdl(b) {
  const t = () => rel(b.schema, b.name);
  const s = () => ident(b.schema, "schema");
  switch (b.op) {
    case "create_table": {
      const cols = b.columns;
      if (!Array.isArray(cols) || !cols.length) fail("A table needs at least one column");
      const pk = cols.filter((c) => c.pk).map((c) => c.name);
      const parts = cols.map(columnDef);
      if (pk.length) parts.push("primary key (" + list(pk, "column") + ")");
      return `create table ${t()} (\n  ${parts.join(",\n  ")}\n)`;
    }
    case "rename_table":
      return `alter table ${t()} rename to ${ident(b.to, "table")}`;
    case "drop_table":
      return `drop table ${t()}${cascade(b)}`;
    case "duplicate_table": {
      const to = rel(b.schema, b.to, "table");
      const out = [`create table ${to} (like ${t()} including all)`];
      /* overriding system value: identity "always" columns keep their values. Generated columns can't be
         inserted into: when the table has any, pass columns = the other columns */
      if (b.withData) {
        const c = Array.isArray(b.columns) && b.columns.length ? list(b.columns, "column") : "";
        out.push(c ? `insert into ${to} (${c}) overriding system value select ${c} from ${t()}` : `insert into ${to} overriding system value select * from ${t()}`);
      }
      return out;
    }
    case "add_column":
      return `alter table ${t()} add column ${columnDef(b.column)}`;
    case "rename_column":
      return `alter table ${t()} rename column ${ident(b.column, "column")} to ${ident(b.to, "column")}`;
    case "alter_type": {
      const c = ident(b.column, "column"), ty = type(b.type);
      return `alter table ${t()} alter column ${c} type ${ty} using ${c}::${ty}`;
    }
    case "set_default":
      return `alter table ${t()} alter column ${ident(b.column, "column")} ` + (b.default == null || b.default === "" ? "drop default" : "set default " + expr(b.default));
    case "set_nullable":
      return `alter table ${t()} alter column ${ident(b.column, "column")} ${b.nullable ? "drop" : "set"} not null`;
    case "drop_column":
      return `alter table ${t()} drop column ${ident(b.column, "column")}`;
    case "set_identity": {
      const c = `alter table ${t()} alter column ${ident(b.column, "column")} `;
      if (b.identity === "none") return c + "drop identity if exists";
      const k = (b.identity !== true && IDENTITY[b.identity]) || fail("Identity is always, by default or none");
      /* Postgres only adds identity to a not-null column: set it in the same statement */
      return b.had ? c + `set generated ${k}` : `${c}set not null, ${c.slice(c.indexOf("alter column"))}add generated ${k} as identity`;
    }
    case "create_index": {
      const cols = b.columns;
      if (!Array.isArray(cols) || !cols.length) fail("Choose at least one column");
      const auto = cols.map((c) => (typeof c === "string" ? c : c && c.name ? c.name : "expr")).join("_");
      const name = b.index ? ident(b.index, "index") : ident(`${b.name}_${auto}_idx`.slice(0, 63), "index");
      const method = b.method || "btree";
      if (!METHODS.includes(method)) fail("Unknown index method");
      let q = `create ${b.unique ? "unique " : ""}index ${b.concurrently ? "concurrently " : ""}${name} on ${t()}`;
      if (method !== "btree") q += ` using ${method}`;
      q += ` (${cols.map(indexItem).join(", ")})`;
      if (b.include && b.include.length) q += ` include (${list(b.include, "column")})`;
      if (b.where != null && b.where !== "") q += " where " + expr(b.where, "index condition");
      return q;
    }
    case "drop_index":
      return `drop index ${rel(b.schema, b.index, "index")}`;
    case "add_fk": {
      const cols = b.columns || [], refs = b.refColumns || [];
      if (cols.length !== refs.length) fail("Pick as many referenced columns as columns");
      const del = ON_DELETE[b.onDelete || "no action"] || fail("Unknown on delete action");
      const name = b.constraint ? ident(b.constraint, "constraint") : ident(`${b.name}_${cols.join("_")}_fkey`.slice(0, 63), "constraint");
      return `alter table ${t()} add constraint ${name} foreign key (${list(cols, "column")}) references ${rel(b.refSchema, b.refTable)} (${list(refs, "column")}) on delete ${del}`;
    }
    case "add_check":
      return `alter table ${t()} add ${b.constraint ? "constraint " + ident(b.constraint, "constraint") + " " : ""}check ${expr(b.check, "check")}${b.notValid ? " not valid" : ""}`;
    case "add_unique":
      return `alter table ${t()} add ${b.constraint ? "constraint " + ident(b.constraint, "constraint") + " " : ""}unique (${list(b.columns, "column")})`;
    case "validate_constraint":
      return `alter table ${t()} validate constraint ${ident(b.constraint, "constraint")}`;
    case "drop_constraint":
      return `alter table ${t()} drop constraint ${ident(b.constraint, "constraint")}`;
    case "comment": {
      const k = b.target;
      if (!COMMENT_ON.includes(k)) fail("Unknown comment target");
      let on;
      if (k === "schema") on = ident(b.name ?? b.schema, "schema");
      else if (k === "column") on = rel(b.schema, b.name) + "." + ident(b.column, "column");
      else if (k === "trigger" || k === "constraint") on = ident(b.name, k) + " on " + rel(b.schema, b.table);
      else if (k === "function" || k === "procedure") on = rel(b.schema, b.name, k) + args(b.args);
      else on = rel(b.schema, b.name, k);
      return `comment on ${k} ${on} is ${b.text == null ? "null" : lit(b.text, "comment")}`;
    }
    case "create_view": {
      const q = typeof b.query === "string" ? b.query.trim().replace(/;\s*$/, "") : "";
      if (!/^\(*\s*(select|with|values)\b/i.test(q)) fail("A view query starts with select, with or values");
      if (b.materialized && b.replace) fail("A materialized view can't be replaced: drop it and create it again");
      const cols = Array.isArray(b.columns) && b.columns.length ? ` (${list(b.columns, "column")})` : "";
      /* the data clause goes on its own line so a trailing -- comment in the query can't swallow it */
      const data = b.materialized && b.withData === false ? "\nwith no data" : "";
      return `create ${b.replace ? "or replace " : ""}${b.materialized ? "materialized " : ""}view ${rel(b.schema, b.name, "view")}${cols} as\n${q}${data}`;
    }
    case "drop_view":
      return `drop ${b.materialized ? "materialized " : ""}view ${rel(b.schema, b.name, "view")}${cascade(b)}`;
    case "refresh_matview":
      return `refresh materialized view ${b.concurrently ? "concurrently " : ""}${rel(b.schema, b.name, "view")}`;
    case "create_enum": {
      if (!Array.isArray(b.labels) || !b.labels.length) fail("An enum needs at least one label");
      return `create type ${rel(b.schema, b.name, "type")} as enum (${b.labels.map((l) => lit(l, "label")).join(", ")})`;
    }
    case "add_enum_value": {
      if (b.before && b.after) fail("Choose before or after, not both");
      const pos = b.before ? " before " + lit(b.before, "label") : b.after ? " after " + lit(b.after, "label") : "";
      return `alter type ${rel(b.schema, b.name, "type")} add value ${lit(b.value, "label")}${pos}`;
    }
    case "rename_enum_value":
      return `alter type ${rel(b.schema, b.name, "type")} rename value ${lit(b.from, "label")} to ${lit(b.to, "label")}`;
    case "create_domain": {
      let q = `create domain ${rel(b.schema, b.name, "domain")} as ${type(b.type)}`;
      if (b.default != null && b.default !== "") q += " default " + expr(b.default);
      if (b.notNull) q += " not null";
      if (b.check != null && b.check !== "") q += " check " + expr(b.check, "check");
      return q;
    }
    case "create_composite": {
      if (!Array.isArray(b.fields) || !b.fields.length) fail("A composite type needs at least one field");
      return `create type ${rel(b.schema, b.name, "type")} as (${b.fields.map((f) => ident(f && f.name, "field") + " " + type(f.type)).join(", ")})`;
    }
    case "drop_type": {
      const k = b.kind || "type";
      if (k !== "type" && k !== "domain") fail("kind is type or domain");
      return `drop ${k} ${rel(b.schema, b.name, k)}${cascade(b)}`;
    }
    case "create_schema":
      return `create schema ${s()}`;
    case "drop_schema":
      return `drop schema ${s()}${cascade(b)}`;
    case "rename_schema":
      return `alter schema ${s()} rename to ${ident(b.to, "schema")}`;
    case "create_sequence": {
      let q = `create sequence ${rel(b.schema, b.sequence ?? b.name, "sequence")}`;
      if (b.increment != null && b.increment !== "") q += " increment by " + int(b.increment, "increment");
      if (b.start != null && b.start !== "") q += " start with " + int(b.start, "start");
      if (b.ownedBy) q += ` owned by ${rel(b.schema, b.ownedBy.table)}.${ident(b.ownedBy.column, "column")}`;
      return q;
    }
    case "set_sequence":
      /* quoted names never contain ', so the regclass literal is safe */
      return `select setval('${rel(b.schema, b.sequence, "sequence")}', ${int(b.value, "value")}, ${b.isCalled === false ? "false" : "true"})`;
    case "drop_sequence":
      return `drop sequence ${rel(b.schema, b.sequence ?? b.name, "sequence")}${cascade(b)}`;
    case "create_function": {
      const d = typeof b.definition === "string" ? b.definition.trim() : "";
      if (!/^create\s+(or\s+replace\s+)?(function|procedure)\s/i.test(d)) fail("A definition starts with create [or replace] function or procedure");
      return d;
    }
    case "drop_function": {
      const k = b.kind || "function";
      if (k !== "function" && k !== "procedure") fail("kind is function or procedure");
      return `drop ${k} ${rel(b.schema, b.function, k)}${args(b.args)}${cascade(b)}`;
    }
    case "create_trigger": {
      const timing = ["before", "after", "instead of"].includes(b.timing) ? b.timing : fail("timing is before, after or instead of");
      const ev = Array.isArray(b.events) && b.events.length ? b.events : fail("Choose at least one event");
      const events = ev.map((e) => {
        if (!["insert", "update", "delete", "truncate"].includes(e)) fail("Unknown trigger event");
        return e === "update" && Array.isArray(b.updateOf) && b.updateOf.length ? "update of " + list(b.updateOf, "column") : e;
      });
      if (new Set(ev).size !== ev.length) fail("An event is listed twice");
      const each = b.forEach === "row" || b.forEach === "statement" ? b.forEach : fail("for each is row or statement");
      const when = b.when != null && b.when !== "" ? " when " + expr(b.when, "condition") : "";
      const f = b.function || {};
      return `create trigger ${ident(b.trigger, "trigger")} ${timing} ${events.join(" or ")} on ${t()} for each ${each}${when} execute function ${rel(f.schema, f.name, "function")}()`;
    }
    case "drop_trigger":
      return `drop trigger ${ident(b.trigger, "trigger")} on ${t()}`;
    case "enable_trigger":
      return `alter table ${t()} ${b.enabled ? "enable" : "disable"} trigger ${ident(b.trigger, "trigger")}`;
    case "create_partition":
      return `create table ${rel(b.schema, b.partition, "partition")} partition of ${t()} ${bound(b.bound)}`;
    case "detach_partition":
      return `alter table ${t()} detach partition ${rel(b.schema, b.partition, "partition")}`;
    case "set_reloptions": {
      const o = b.options && typeof b.options === "object" ? Object.entries(b.options) : [];
      if (!o.length) fail("Choose at least one storage parameter");
      return `alter table ${t()} set (${o.map(([k, v]) => `${k} = ${reloptValue(k, v)}`).join(", ")})`;
    }
    case "reset_reloptions": {
      if (!Array.isArray(b.keys) || !b.keys.length) fail("Choose at least one storage parameter");
      for (const k of b.keys) relopt(k);
      return `alter table ${t()} reset (${b.keys.join(", ")})`;
    }
    case "create_role": {
      const a = roleAttrs(b, true);
      if (Array.isArray(b.inRoles) && b.inRoles.length) a.push("in role " + list(b.inRoles, "role"));
      return `create role ${ident(b.role, "role")}${a.length ? " with " + a.join(" ") : ""}`;
    }
    case "alter_role": {
      const r = ident(b.role, "role"), a = roleAttrs(b, false), out = [];
      if (a.length) out.push(`alter role ${r} with ${a.join(" ")}`);
      /* there is no alter role … in role: membership is a grant (an existing one only raises a notice); removals use revoke_role */
      if (Array.isArray(b.inRoles) && b.inRoles.length) out.push(`grant ${list(b.inRoles, "role")} to ${r}`);
      if (has(b.rename)) out.push(`alter role ${r} rename to ${ident(b.rename, "role")}`);
      return out.length ? (out.length === 1 ? out[0] : out) : fail("Nothing to change");
    }
    case "drop_role": {
      const r = ident(b.role, "role");
      if (!has(b.reassignTo)) return `drop role ${r}`;
      if (b.reassignTo === b.role) fail("Reassign to another role");
      return [`reassign owned by ${r} to ${ident(b.reassignTo, "role")}`, `drop owned by ${r}`, `drop role ${r}`];
    }
    case "grant_role":
    case "revoke_role": {
      if (b.role === b.member) fail("A role can't be a member of itself");
      const r = ident(b.role, "role"), m = ident(b.member, "member");
      return b.op === "grant_role" ? `grant ${r} to ${m}${b.admin ? " with admin option" : ""}` : `revoke ${r} from ${m}`;
    }
    case "grant":
    case "revoke": {
      if (!Object.hasOwn(GRANT_ON, b.on)) fail("Unknown object kind for a grant");
      const p = privileges(b.privileges, GRANT_ON[b.on], b.on, b.columns);
      if (b.op === "revoke") return `revoke ${p} on ${grantOn(b)} from ${grantees(b.from)}${cascade(b)}`;
      const to = grantees(b.to);
      if (b.withGrantOption && b.to.some((n) => n.toUpperCase() === "PUBLIC")) fail("The grant option can't be given to PUBLIC");
      return `grant ${p} on ${grantOn(b)} to ${to}${b.withGrantOption ? " with grant option" : ""}`;
    }
    case "default_privileges": {
      const DP = { tables: TABLE_PRIVS, sequences: SEQ_PRIVS, functions: FN_PRIVS };
      const allowed = Object.hasOwn(DP, b.on) ? DP[b.on] : fail("Default privileges are for tables, sequences or functions");
      if (typeof b.grant !== "boolean") fail("grant is true (grant) or false (revoke)");
      const p = privileges(b.privileges, allowed, b.on);
      const head = `alter default privileges${has(b.forRole) ? " for role " + ident(b.forRole, "role") : ""} in schema ${s()} `;
      return head + (b.grant ? `grant ${p} on ${b.on} to ` : `revoke ${p} on ${b.on} from `) + grantees(b.roles);
    }
    case "set_rls": {
      const a = [];
      if (b.enabled != null) a.push((b.enabled ? "enable" : "disable") + " row level security");
      if (b.force != null) a.push((b.force ? "" : "no ") + "force row level security");
      return a.length ? `alter table ${t()} ${a.join(", ")}` : fail("Nothing to change");
    }
    case "create_policy": {
      const c = typeof b.command === "string" ? b.command.toUpperCase() : "";
      if (!POLICY_COMMANDS.includes(c)) fail("command is ALL, SELECT, INSERT, UPDATE or DELETE");
      if (c === "INSERT" && has(b.using)) fail("An INSERT policy has only a check expression");
      if ((c === "SELECT" || c === "DELETE") && has(b.check)) fail(`A ${c} policy has only a using expression`);
      if (!has(b.using) && !has(b.check)) fail("A policy needs a using or check expression");
      let q = `create policy ${ident(b.policy, "policy")} on ${t()} as ${b.permissive === false ? "restrictive" : "permissive"} for ${c.toLowerCase()}`;
      if (Array.isArray(b.roles) && b.roles.length) q += " to " + grantees(b.roles);
      if (has(b.using)) q += " using " + expr(b.using, "using expression");
      if (has(b.check)) q += " with check " + expr(b.check, "check expression");
      return q;
    }
    case "alter_policy": {
      const head = `alter policy ${ident(b.policy, "policy")} on ${t()}`, out = [];
      let a = "";
      if (Array.isArray(b.roles)) a += " to " + (b.roles.length ? grantees(b.roles) : "public");
      if (has(b.using)) a += " using " + expr(b.using, "using expression");
      if (has(b.check)) a += " with check " + expr(b.check, "check expression");
      if (a) out.push(head + a);
      /* rename last: the changes above still name the policy by its old name */
      if (has(b.rename)) out.push(`${head} rename to ${ident(b.rename, "policy")}`);
      return out.length ? (out.length === 1 ? out[0] : out) : fail("Nothing to change");
    }
    case "drop_policy":
      return `drop policy ${ident(b.policy, "policy")} on ${t()}`;
    case "create_extension": {
      let q = `create extension ${extName(b.name)}`;
      if (has(b.schema)) q += " schema " + ident(b.schema, "schema");
      if (has(b.version)) q += " version " + lit(b.version, "version");
      return q + cascade(b);
    }
    case "drop_extension":
      return `drop extension ${extName(b.name)}${cascade(b)}`;
    case "update_extension":
      return `alter extension ${extName(b.name)} update${has(b.version) ? " to " + lit(b.version, "version") : ""}`;
    default:
      fail("Unknown operation: " + b.op);
  }
}

/* node dbconsole/ddl.mjs → self-check */
if (import.meta.url === "file://" + process.argv[1]) {
  const assert = await import("node:assert/strict");
  const eq = (b, sql) => assert.equal(buildDdl({ schema: "public", name: "t", ...b }), sql);
  const bad = (b, re) => assert.throws(() => buildDdl({ schema: "public", name: "t", ...b }), re);
  eq({ op: "create_table", columns: [{ name: "id", type: "bigint", identity: true, pk: true }, { name: "n", type: "varchar(20)", nullable: false, default: "'x'" }] },
    `create table "public"."t" (\n  "id" bigint generated by default as identity,\n  "n" varchar(20) default ('x') not null,\n  primary key ("id")\n)`);
  eq({ op: "alter_type", column: "n", type: "text[]" }, `alter table "public"."t" alter column "n" type text[] using "n"::text[]`);
  eq({ op: "set_default", column: "n", default: "" }, `alter table "public"."t" alter column "n" drop default`);
  eq({ op: "add_fk", columns: ["p"], refSchema: "public", refTable: "u", refColumns: ["id"], onDelete: "cascade" },
    `alter table "public"."t" add constraint "t_p_fkey" foreign key ("p") references "public"."u" ("id") on delete cascade`);
  bad({ op: "rename_table", to: 'x"; drop table y; --' }, /Invalid table/);
  bad({ op: "add_column", column: { name: "a", type: "int; drop table t" } }, /Invalid type/);
  bad({ op: "set_default", column: "a", default: "1; drop table t" }, /can't contain/);
  bad({ op: "set_default", column: "a", default: "1) , add column evil int, alter column a set default (2" }, /Unbalanced/);
  bad({ op: "set_default", column: "a", default: "')' ) , add column x int, alter a set default (')'" }, /Unbalanced/);
  bad({ op: "set_default", column: "a", default: "$$'$$) , add column x int" }, /can't contain/);
  eq({ op: "set_default", column: "a", default: "coalesce(')', 'x')" }, `alter table "public"."t" alter column "a" set default (coalesce(')', 'x'))`);
  bad({ op: "add_fk", columns: ["a"], refSchema: "public", refTable: "u", refColumns: ["id"], onDelete: "explode" }, /on delete/);
  bad({ op: "nope" }, /Unknown operation/);
  /* Phase 4: column defs */
  const T = `"public"."t"`, A = `alter table ${T} `;
  eq({ op: "add_column", column: { name: "a", type: "int", identity: "always" } }, A + `add column "a" int generated always as identity`);
  eq({ op: "add_column", column: { name: "a", type: "int", identity: "by default", nullable: false } }, A + `add column "a" int generated by default as identity not null`);
  eq({ op: "add_column", column: { name: "g", type: "int", generated: "a * 2" } }, A + `add column "g" int generated always as (a * 2) stored`);
  bad({ op: "add_column", column: { name: "g", type: "int", generated: "a", identity: true } }, /identity column can't/);
  bad({ op: "add_column", column: { name: "g", type: "int", generated: "a", default: "1" } }, /generated column can't/);
  bad({ op: "add_column", column: { name: "g", type: "int", identity: true, default: "1" } }, /identity column can't/);
  bad({ op: "add_column", column: { name: "g", type: "int", identity: "sometimes" } }, /Identity is/);
  bad({ op: "add_column", column: { name: "g", type: "int", generated: "a) stored, add column x int generated always as (1" } }, /Unbalanced/);
  bad({ op: "add_column", column: { name: "g", type: 'text", "x' } }, /Invalid type/);
  /* indexes */
  eq({ op: "create_index", columns: ["a", "b"] }, `create index "t_a_b_idx" on ${T} ("a", "b")`);
  eq({ op: "create_index", index: "i", unique: true, concurrently: true, method: "btree", columns: [{ name: "a", desc: true }, { expr: "lower(b)", opclass: "text_pattern_ops" }], include: ["c"], where: "d is not null" },
    `create unique index concurrently "i" on ${T} ("a" desc, (lower(b)) "text_pattern_ops") include ("c") where (d is not null)`);
  eq({ op: "create_index", method: "gin", columns: ["tags"] }, `create index "t_tags_idx" on ${T} using gin ("tags")`);
  eq({ op: "create_index", columns: [{ expr: "a + 1" }] }, `create index "t_expr_idx" on ${T} ((a + 1))`);
  bad({ op: "create_index", method: "btree; drop", columns: ["a"] }, /index method/);
  bad({ op: "create_index", columns: [] }, /at least one/);
  bad({ op: "create_index", columns: ["a"], where: "true) with (fillfactor=10" }, /Unbalanced/);
  bad({ op: "create_index", columns: [{ expr: "a)), (b" }] }, /Unbalanced/);
  bad({ op: "create_index", columns: [{ name: "a", opclass: "x y" }] }, /Invalid operator class/);
  /* constraints, identity */
  eq({ op: "add_check", constraint: "c", check: "a > 0", notValid: true }, A + `add constraint "c" check (a > 0) not valid`);
  eq({ op: "add_check", check: "a > 0" }, A + `add check (a > 0)`);
  bad({ op: "add_check", check: "a > 0) not valid, drop column b, add check (true" }, /Unbalanced/);
  bad({ op: "add_check", check: "" }, /needs an expression/);
  eq({ op: "add_unique", columns: ["a", "b"], constraint: "u" }, A + `add constraint "u" unique ("a", "b")`);
  eq({ op: "add_unique", columns: ["a"] }, A + `add unique ("a")`);
  eq({ op: "validate_constraint", constraint: "c" }, A + `validate constraint "c"`);
  eq({ op: "set_identity", column: "a", identity: "always", had: false }, A + `alter column "a" set not null, alter column "a" add generated always as identity`);
  eq({ op: "set_identity", column: "a", identity: "by default", had: true }, A + `alter column "a" set generated by default`);
  eq({ op: "set_identity", column: "a", identity: "none" }, A + `alter column "a" drop identity if exists`);
  bad({ op: "set_identity", column: "a", identity: "maybe" }, /Identity is/);
  /* comments */
  eq({ op: "comment", target: "table", text: "it's" }, `comment on table ${T} is 'it''s'`);
  eq({ op: "comment", target: "table", text: null }, `comment on table ${T} is null`);
  eq({ op: "comment", target: "table", text: "a\\' x" }, `comment on table ${T} is E'a\\\\'' x'`);
  eq({ op: "comment", target: "column", column: "a", text: "" }, `comment on column ${T}."a" is ''`);
  eq({ op: "comment", target: "materialized view", name: "mv", text: "x" }, `comment on materialized view "public"."mv" is 'x'`);
  eq({ op: "comment", target: "function", name: "f", args: "integer, numeric(10,2), text[]", text: "x" }, `comment on function "public"."f"(integer, numeric(10,2), text[]) is 'x'`);
  eq({ op: "comment", target: "procedure", name: "p", text: "x" }, `comment on procedure "public"."p"() is 'x'`);
  eq({ op: "comment", target: "trigger", name: "tr", table: "t", text: "x" }, `comment on trigger "tr" on ${T} is 'x'`);
  eq({ op: "comment", target: "constraint", name: "c", table: "t", text: "x" }, `comment on constraint "c" on ${T} is 'x'`);
  eq({ op: "comment", target: "schema", name: "s", text: "x" }, `comment on schema "s" is 'x'`);
  eq({ op: "comment", target: "index", name: "i", text: "x" }, `comment on index "public"."i" is 'x'`);
  bad({ op: "comment", target: "role", text: "x" }, /Unknown comment target/);
  bad({ op: "comment", target: "table", text: "a\0b" }, /NUL/);
  bad({ op: "comment", target: "table", text: 5 }, /Invalid comment/);
  bad({ op: "comment", target: "function", name: "f", args: "int), public.g(int", text: "x" }, /Invalid arguments/);
  bad({ op: "comment", target: "function", name: "f", args: "int; drop", text: "x" }, /Invalid arguments/);
  /* tables */
  assert.deepEqual(buildDdl({ op: "duplicate_table", schema: "public", name: "t", to: "t2", withData: true }),
    [`create table "public"."t2" (like ${T} including all)`, `insert into "public"."t2" overriding system value select * from ${T}`]);
  assert.deepEqual(buildDdl({ op: "duplicate_table", schema: "public", name: "t", to: "t2" }), [`create table "public"."t2" (like ${T} including all)`]);
  assert.deepEqual(buildDdl({ op: "duplicate_table", schema: "public", name: "t", to: "t2", withData: true, columns: ["id", "a"] }),
    [`create table "public"."t2" (like ${T} including all)`, `insert into "public"."t2" ("id", "a") overriding system value select "id", "a" from ${T}`]);
  bad({ op: "duplicate_table", to: "t2 x" }, /Invalid table/);
  bad({ op: "duplicate_table", to: "t2", withData: true, columns: ["a from x --"] }, /Invalid column/);
  /* views */
  eq({ op: "create_view", name: "v", query: "  select 1 as a;  " }, `create view "public"."v" as\nselect 1 as a`);
  eq({ op: "create_view", name: "v", replace: true, columns: ["x"], query: "with q as (select 1) select * from q" }, `create or replace view "public"."v" ("x") as\nwith q as (select 1) select * from q`);
  eq({ op: "create_view", name: "v", materialized: true, withData: false, query: "values (1)" }, `create materialized view "public"."v" as\nvalues (1)\nwith no data`);
  eq({ op: "create_view", name: "v", materialized: true, query: "SELECT 1" }, `create materialized view "public"."v" as\nSELECT 1`);
  bad({ op: "create_view", name: "v", query: "delete from t returning *" }, /starts with select/);
  bad({ op: "create_view", name: "v", query: "selectx 1" }, /starts with select/);
  bad({ op: "create_view", name: "v", materialized: true, replace: true, query: "select 1" }, /can't be replaced/);
  eq({ op: "drop_view", name: "v", cascade: true }, `drop view "public"."v" cascade`);
  eq({ op: "drop_view", name: "v", materialized: true }, `drop materialized view "public"."v"`);
  eq({ op: "refresh_matview", name: "v", concurrently: true }, `refresh materialized view concurrently "public"."v"`);
  eq({ op: "refresh_matview", name: "v" }, `refresh materialized view "public"."v"`);
  /* types */
  eq({ op: "create_enum", name: "mood", labels: ["sad", "it's ok"] }, `create type "public"."mood" as enum ('sad', 'it''s ok')`);
  bad({ op: "create_enum", name: "mood", labels: [] }, /at least one/);
  bad({ op: "create_enum", name: "mood", labels: [1] }, /Invalid label/);
  eq({ op: "add_enum_value", name: "mood", value: "happy", after: "sad" }, `alter type "public"."mood" add value 'happy' after 'sad'`);
  eq({ op: "add_enum_value", name: "mood", value: "meh", before: "sad" }, `alter type "public"."mood" add value 'meh' before 'sad'`);
  eq({ op: "add_enum_value", name: "mood", value: "x') , ('y" }, `alter type "public"."mood" add value 'x'') , (''y'`);
  bad({ op: "add_enum_value", name: "mood", value: "x", before: "a", after: "b" }, /not both/);
  eq({ op: "rename_enum_value", name: "mood", from: "sad", to: "blue" }, `alter type "public"."mood" rename value 'sad' to 'blue'`);
  eq({ op: "create_domain", name: "pos", type: "integer", notNull: true, default: "1", check: "value > 0" }, `create domain "public"."pos" as integer default (1) not null check (value > 0)`);
  eq({ op: "create_domain", name: "d", type: "text" }, `create domain "public"."d" as text`);
  bad({ op: "create_domain", name: "d", type: "int", check: "value > 0) check (true" }, /Unbalanced/);
  eq({ op: "create_composite", name: "pt", fields: [{ name: "x", type: "float8" }, { name: "y", type: "numeric(10,2)" }] }, `create type "public"."pt" as ("x" float8, "y" numeric(10,2))`);
  bad({ op: "create_composite", name: "pt", fields: [] }, /at least one field/);
  bad({ op: "create_composite", name: "pt", fields: [{ name: "x", type: "int), y (int" }] }, /Invalid type/);
  eq({ op: "drop_type", name: "mood", cascade: true }, `drop type "public"."mood" cascade`);
  eq({ op: "drop_type", name: "pos", kind: "domain" }, `drop domain "public"."pos"`);
  bad({ op: "drop_type", name: "x", kind: "table" }, /kind is/);
  /* schemas */
  eq({ op: "create_schema", schema: "s" }, `create schema "s"`);
  eq({ op: "drop_schema", schema: "s", cascade: true }, `drop schema "s" cascade`);
  eq({ op: "rename_schema", schema: "s", to: "s2" }, `alter schema "s" rename to "s2"`);
  bad({ op: "rename_schema", schema: "s", to: "a b" }, /Invalid schema/);
  /* sequences */
  eq({ op: "create_sequence", sequence: "sq", start: "10", increment: -2, ownedBy: { table: "t", column: "a" } }, `create sequence "public"."sq" increment by -2 start with 10 owned by ${T}."a"`);
  eq({ op: "create_sequence", sequence: "sq" }, `create sequence "public"."sq"`);
  bad({ op: "create_sequence", sequence: "sq", start: "1 cycle" }, /Invalid start/);
  eq({ op: "set_sequence", sequence: "sq", value: "42" }, `select setval('"public"."sq"', 42, true)`);
  eq({ op: "set_sequence", sequence: "sq", value: "-9223372036854775808", isCalled: false }, `select setval('"public"."sq"', -9223372036854775808, false)`);
  bad({ op: "set_sequence", sequence: "sq", value: "1, false); select 1 --" }, /Invalid value/);
  bad({ op: "set_sequence", sequence: "sq'x", value: "1" }, /Invalid sequence/);
  eq({ op: "drop_sequence", sequence: "sq", cascade: true }, `drop sequence "public"."sq" cascade`);
  /* functions */
  const fn = "create or replace function public.f() returns trigger language plpgsql as $$ begin return new; end; $$";
  eq({ op: "create_function", definition: "\n  " + fn + "\n" }, fn);
  eq({ op: "create_function", definition: "CREATE PROCEDURE p() LANGUAGE sql AS $$ select 1 $$" }, "CREATE PROCEDURE p() LANGUAGE sql AS $$ select 1 $$");
  bad({ op: "create_function", definition: "drop table t; create function f()" }, /starts with create/);
  bad({ op: "create_function", definition: "create table f()" }, /starts with create/);
  bad({ op: "create_function", definition: "-- x\ncreate function f()" }, /starts with create/);
  eq({ op: "drop_function", function: "f", args: "integer, text[]" }, `drop function "public"."f"(integer, text[])`);
  eq({ op: "drop_function", function: "p", kind: "procedure", args: "", cascade: true }, `drop procedure "public"."p"() cascade`);
  bad({ op: "drop_function", function: "f", args: "int), public.g(int" }, /Invalid arguments/);
  bad({ op: "drop_function", function: "f", args: "int' or" }, /Invalid arguments/);
  bad({ op: "drop_function", function: "f", args: '")' }, /Invalid arguments/);
  bad({ op: "drop_function", function: "f", kind: "aggregate" }, /kind is/);
  /* triggers */
  eq({ op: "create_trigger", trigger: "tr", timing: "before", events: ["insert", "update"], updateOf: ["a", "b"], forEach: "row", when: "new.a is distinct from old.a", function: { schema: "public", name: "f" } },
    `create trigger "tr" before insert or update of "a", "b" on ${T} for each row when (new.a is distinct from old.a) execute function "public"."f"()`);
  eq({ op: "create_trigger", trigger: "tr", timing: "after", events: ["truncate"], forEach: "statement", function: { schema: "x", name: "f" } },
    `create trigger "tr" after truncate on ${T} for each statement execute function "x"."f"()`);
  bad({ op: "create_trigger", trigger: "tr", timing: "during", events: ["insert"], forEach: "row", function: { schema: "public", name: "f" } }, /timing/);
  bad({ op: "create_trigger", trigger: "tr", timing: "after", events: [], forEach: "row", function: { schema: "public", name: "f" } }, /at least one event/);
  bad({ op: "create_trigger", trigger: "tr", timing: "after", events: ["select"], forEach: "row", function: { schema: "public", name: "f" } }, /Unknown trigger event/);
  bad({ op: "create_trigger", trigger: "tr", timing: "after", events: ["insert"], forEach: "each", function: { schema: "public", name: "f" } }, /for each/);
  bad({ op: "create_trigger", trigger: "tr", timing: "after", events: ["insert"], forEach: "row", when: "true) execute function g(", function: { schema: "public", name: "f" } }, /Unbalanced/);
  bad({ op: "create_trigger", trigger: "tr", timing: "after", events: ["insert"], forEach: "row", function: { schema: "public", name: "f()" } }, /Invalid function/);
  eq({ op: "drop_trigger", trigger: "tr" }, `drop trigger "tr" on ${T}`);
  eq({ op: "enable_trigger", trigger: "tr", enabled: true }, A + `enable trigger "tr"`);
  eq({ op: "enable_trigger", trigger: "tr", enabled: false }, A + `disable trigger "tr"`);
  /* partitions */
  eq({ op: "create_partition", partition: "p1", bound: "from ('2026-01-01') to ('2027-01-01')" }, `create table "public"."p1" partition of ${T} for values from ('2026-01-01') to ('2027-01-01')`);
  eq({ op: "create_partition", partition: "p2", bound: "IN ('a', 'b')" }, `create table "public"."p2" partition of ${T} for values IN ('a', 'b')`);
  eq({ op: "create_partition", partition: "p3", bound: "with (modulus 4, remainder 0)" }, `create table "public"."p3" partition of ${T} for values with (modulus 4, remainder 0)`);
  eq({ op: "create_partition", partition: "pd", bound: " DEFAULT " }, `create table "public"."pd" partition of ${T} default`);
  bad({ op: "create_partition", partition: "p", bound: "in (1) tablespace x" }, /partition bound is/);
  bad({ op: "create_partition", partition: "p", bound: "in (1) partition by range (a)" }, /partition bound is/);
  bad({ op: "create_partition", partition: "p", bound: "in (1); drop table t" }, /can't contain/);
  bad({ op: "create_partition", partition: "p", bound: "in ('a)" }, /Unbalanced/);
  bad({ op: "create_partition", partition: "p", bound: "1" }, /partition bound is/);
  eq({ op: "detach_partition", partition: "p1" }, A + `detach partition "public"."p1"`);
  /* Phase 7: storage parameters */
  eq({ op: "set_reloptions", options: { fillfactor: 70, autovacuum_enabled: false, autovacuum_vacuum_scale_factor: "0.05", "toast.autovacuum_vacuum_threshold": "100" } },
    A + `set (fillfactor = 70, autovacuum_enabled = false, autovacuum_vacuum_scale_factor = 0.05, toast.autovacuum_vacuum_threshold = 100)`);
  eq({ op: "reset_reloptions", keys: ["fillfactor", "toast.autovacuum_enabled"] }, A + `reset (fillfactor, toast.autovacuum_enabled)`);
  bad({ op: "set_reloptions", options: {} }, /at least one/);
  bad({ op: "set_reloptions", options: { "fillfactor = 10) , owner to x --": 1 } }, /Unknown storage parameter/);
  bad({ op: "set_reloptions", options: { "toast.autovacuum_analyze_threshold": 1 } }, /Unknown storage parameter/);
  bad({ op: "set_reloptions", options: { "toast.fillfactor": 50 } }, /Unknown storage parameter/);
  bad({ op: "set_reloptions", options: { constructor: 1 } }, /Unknown storage parameter/);
  bad({ op: "set_reloptions", options: { fillfactor: "70)" } }, /Invalid fillfactor/);
  bad({ op: "set_reloptions", options: { fillfactor: 0.5 } }, /whole number/);
  bad({ op: "set_reloptions", options: { autovacuum_vacuum_scale_factor: "1e3" } }, /Invalid/);
  bad({ op: "set_reloptions", options: { autovacuum_enabled: "yes" } }, /true or false/);
  bad({ op: "reset_reloptions", keys: ["fillfactor) , owner to x"] }, /Unknown storage parameter/);
  /* roles */
  const R = (b) => buildDdl(b);
  assert.equal(R({ op: "create_role", role: "app", login: true, password: "it's", superuser: false, createdb: false, createrole: false, inherit: true, replication: false, bypassrls: false, connlimit: 5, validUntil: "2027-01-01", inRoles: ["readers"] }),
    `create role "app" with nosuperuser nocreatedb nocreaterole inherit login noreplication nobypassrls connection limit 5 PASSWORD 'it''s' valid until '2027-01-01' in role "readers"`);
  assert.equal(R({ op: "create_role", role: "g" }), `create role "g"`);
  assert.equal(R({ op: "create_role", role: "u", login: true, password: "a\\'b" }), `create role "u" with login PASSWORD E'a\\\\''b'`);
  assert.throws(() => R({ op: "create_role", role: 'x" superuser --' }), /Invalid role/);
  assert.throws(() => R({ op: "create_role", role: "x", login: "true" }), /login is true or false/);
  assert.throws(() => R({ op: "create_role", role: "x", connlimit: -2 }), /connection limit/);
  assert.throws(() => R({ op: "create_role", role: "x", connlimit: "1 superuser" }), /Invalid connection limit/);
  assert.throws(() => R({ op: "create_role", role: "x", password: "a\0" }), /NUL/);
  assert.throws(() => R({ op: "create_role", role: "x", inRoles: ["a b"] }), /Invalid role/);
  assert.equal(R({ op: "alter_role", role: "app", password: null, login: false }), `alter role "app" with nologin PASSWORD null`);
  assert.deepEqual(R({ op: "alter_role", role: "app", superuser: true, rename: "app2" }), [`alter role "app" with superuser`, `alter role "app" rename to "app2"`]);
  assert.equal(R({ op: "alter_role", role: "app", rename: "app2", password: "" }), `alter role "app" rename to "app2"`);
  assert.deepEqual(R({ op: "alter_role", role: "app", login: true, inRoles: ["readers", "x"], rename: "app2" }), [`alter role "app" with login`, `grant "readers", "x" to "app"`, `alter role "app" rename to "app2"`]);
  assert.throws(() => R({ op: "alter_role", role: "app" }), /Nothing to change/);
  assert.equal(R({ op: "drop_role", role: "app" }), `drop role "app"`);
  assert.deepEqual(R({ op: "drop_role", role: "app", reassignTo: "postgres" }), [`reassign owned by "app" to "postgres"`, `drop owned by "app"`, `drop role "app"`]);
  assert.throws(() => R({ op: "drop_role", role: "app", reassignTo: "app" }), /another role/);
  assert.equal(R({ op: "grant_role", role: "readers", member: "app", admin: true }), `grant "readers" to "app" with admin option`);
  assert.equal(R({ op: "revoke_role", role: "readers", member: "app" }), `revoke "readers" from "app"`);
  assert.throws(() => R({ op: "grant_role", role: "a", member: "a" }), /itself/);
  /* redact */
  assert.equal(redact(`create role "u" with login PASSWORD 'it''s; x' valid until 'infinity'`), `create role "u" with login PASSWORD '***' valid until 'infinity'`);
  assert.equal(redact(R({ op: "create_role", role: "u", password: "a\\'b ''" })), `create role "u" with PASSWORD '***'`);
  assert.equal(redact(`alter role a password 'x'; alter role b encrypted password 'y''z' login`), `alter role a PASSWORD '***'; alter role b encrypted PASSWORD '***' login`);
  assert.equal(redact(`alter role a with password E'q\\'r' login`), `alter role a with PASSWORD '***' login`);
  assert.equal(redact(`alter role a PASSWORD null`), `alter role a PASSWORD null`);
  assert.equal(redact(`select 'no secrets here'`), `select 'no secrets here'`);
  /* grants */
  assert.equal(R({ op: "grant", privileges: ["select", "INSERT"], on: "table", schema: "public", name: "t", to: ["app", "PUBLIC"] }), `grant select, insert on table ${T} to "app", public`);
  assert.equal(R({ op: "grant", privileges: ["SELECT", "UPDATE"], on: "table", schema: "public", name: "t", columns: ["a", "b"], to: ["app"], withGrantOption: true }),
    `grant select ("a", "b"), update ("a", "b") on table ${T} to "app" with grant option`);
  assert.equal(R({ op: "grant", privileges: ["USAGE", "CREATE"], on: "schema", schema: "s", to: ["app"] }), `grant usage, create on schema "s" to "app"`);
  assert.equal(R({ op: "grant", privileges: ["USAGE"], on: "sequence", schema: "public", name: "sq", to: ["app"] }), `grant usage on sequence "public"."sq" to "app"`);
  assert.equal(R({ op: "grant", privileges: ["EXECUTE"], on: "function", schema: "public", name: "f", args: "integer", to: ["app"] }), `grant execute on function "public"."f"(integer) to "app"`);
  assert.equal(R({ op: "grant", privileges: ["EXECUTE"], on: "function", schema: "public", name: "f", to: ["app"] }), `grant execute on function "public"."f" to "app"`);
  assert.equal(R({ op: "grant", privileges: ["ALL"], on: "all_tables_in_schema", schema: "public", to: ["app"] }), `grant all on all tables in schema "public" to "app"`);
  assert.equal(R({ op: "grant", privileges: ["SELECT"], on: "all_sequences_in_schema", schema: "public", to: ["app"] }), `grant select on all sequences in schema "public" to "app"`);
  assert.equal(R({ op: "grant", privileges: ["EXECUTE"], on: "all_functions_in_schema", schema: "public", to: ["app"] }), `grant execute on all functions in schema "public" to "app"`);
  assert.equal(R({ op: "revoke", privileges: ["DELETE"], on: "table", schema: "public", name: "t", from: ["public"], cascade: true }), `revoke delete on table ${T} from public cascade`);
  const G = { op: "grant", on: "table", schema: "public", name: "t", to: ["app"] };
  assert.throws(() => R({ ...G, privileges: ["EXECUTE"] }), /can't be granted on table/);
  assert.throws(() => R({ ...G, on: "schema", privileges: ["SELECT"] }), /can't be granted on schema/);
  assert.throws(() => R({ ...G, on: "function", privileges: ["SELECT"] }), /can't be granted on function/);
  assert.throws(() => R({ ...G, privileges: ["ALL", "SELECT"] }), /ALL already/);
  assert.throws(() => R({ ...G, privileges: ["SELECT", "select"] }), /twice/);
  assert.throws(() => R({ ...G, privileges: ["DELETE"], columns: ["a"] }), /on columns/);
  assert.throws(() => R({ ...G, on: "all_tables_in_schema", privileges: ["SELECT"], columns: ["a"] }), /only be given for a table/);
  assert.throws(() => R({ ...G, privileges: ["SELECT"], to: ["PUBLIC"], withGrantOption: true }), /PUBLIC/);
  assert.throws(() => R({ ...G, privileges: ["SELECT"], to: [] }), /at least one role/);
  assert.throws(() => R({ ...G, privileges: ["SELECT"], to: ['app"; drop table t; --'] }), /Invalid role/);
  assert.throws(() => R({ ...G, privileges: ["SELECT on t to x; --"] }), /can't be granted/);
  assert.throws(() => R({ ...G, privileges: ["SELECT"], on: "database" }), /Unknown object kind/);
  assert.throws(() => R({ ...G, privileges: ["SELECT"], on: "constructor" }), /Unknown object kind/);
  assert.throws(() => R({ ...G, on: "function", privileges: ["EXECUTE"], args: "int) to x; --" }), /Invalid arguments/);
  assert.equal(R({ op: "default_privileges", schema: "public", forRole: "owner", grant: true, privileges: ["SELECT"], on: "tables", roles: ["app"] }),
    `alter default privileges for role "owner" in schema "public" grant select on tables to "app"`);
  assert.equal(R({ op: "default_privileges", schema: "public", grant: false, privileges: ["EXECUTE"], on: "functions", roles: ["PUBLIC"] }),
    `alter default privileges in schema "public" revoke execute on functions from public`);
  assert.throws(() => R({ op: "default_privileges", schema: "public", grant: true, privileges: ["EXECUTE"], on: "tables", roles: ["app"] }), /can't be granted on tables/);
  assert.throws(() => R({ op: "default_privileges", schema: "public", grant: true, privileges: ["USAGE"], on: "schemas", roles: ["app"] }), /tables, sequences or functions/);
  assert.throws(() => R({ op: "default_privileges", schema: "public", privileges: ["SELECT"], on: "tables", roles: ["app"] }), /grant is true/);
  /* row security */
  eq({ op: "set_rls", enabled: true, force: true }, A + `enable row level security, force row level security`);
  eq({ op: "set_rls", enabled: false }, A + `disable row level security`);
  eq({ op: "set_rls", force: false }, A + `no force row level security`);
  bad({ op: "set_rls" }, /Nothing to change/);
  eq({ op: "create_policy", policy: "own", command: "all", permissive: true, roles: ["app", "PUBLIC"], using: "owner = current_user", check: "owner = current_user" },
    `create policy "own" on ${T} as permissive for all to "app", public using (owner = current_user) with check (owner = current_user)`);
  eq({ op: "create_policy", policy: "deny", command: "ALL", permissive: false, roles: [], using: "false" }, `create policy "deny" on ${T} as restrictive for all using (false)`);
  eq({ op: "create_policy", policy: "ins", command: "INSERT", permissive: true, roles: ["app"], check: "tenant = current_setting('app.tenant')" },
    `create policy "ins" on ${T} as permissive for insert to "app" with check (tenant = current_setting('app.tenant'))`);
  bad({ op: "create_policy", policy: "p", command: "INSERT", using: "true", check: "true" }, /only a check/);
  bad({ op: "create_policy", policy: "p", command: "SELECT", using: "true", check: "true" }, /only a using/);
  bad({ op: "create_policy", policy: "p", command: "DELETE", check: "true" }, /only a using/);
  bad({ op: "create_policy", policy: "p", command: "UPDATE" }, /needs a using or check/);
  bad({ op: "create_policy", policy: "p", command: "TRUNCATE", using: "true" }, /command is/);
  bad({ op: "create_policy", policy: "p", command: "ALL", using: "true) with check (true" }, /Unbalanced/);
  bad({ op: "create_policy", policy: "p", command: "ALL", using: "true; drop table t" }, /can't contain/);
  bad({ op: "create_policy", policy: 'p" on x --', command: "ALL", using: "true" }, /Invalid policy/);
  eq({ op: "alter_policy", policy: "own", roles: [], using: "true" }, `alter policy "own" on ${T} to public using (true)`);
  eq({ op: "alter_policy", policy: "own", check: "a > 0" }, `alter policy "own" on ${T} with check (a > 0)`);
  assert.deepEqual(buildDdl({ op: "alter_policy", schema: "public", name: "t", policy: "own", roles: ["app"], rename: "mine" }),
    [`alter policy "own" on ${T} to "app"`, `alter policy "own" on ${T} rename to "mine"`]);
  eq({ op: "alter_policy", policy: "own", rename: "mine" }, `alter policy "own" on ${T} rename to "mine"`);
  bad({ op: "alter_policy", policy: "own" }, /Nothing to change/);
  eq({ op: "drop_policy", policy: "own" }, `drop policy "own" on ${T}`);
  for (const p of POLICY_TEMPLATES) {
    const fill = (x) => x.replaceAll("{col}", '"owner"');
    buildDdl({ op: "create_policy", schema: "public", name: "t", policy: p.id, command: p.command, permissive: p.permissive, roles: [], using: fill(p.using), check: fill(p.check) });
  }
  /* extensions */
  assert.equal(R({ op: "create_extension", name: "uuid-ossp", schema: "ext", version: "1.1", cascade: true }), `create extension "uuid-ossp" schema "ext" version '1.1' cascade`);
  assert.equal(R({ op: "create_extension", name: "pgcrypto" }), `create extension "pgcrypto"`);
  assert.equal(R({ op: "drop_extension", name: "pgcrypto", cascade: true }), `drop extension "pgcrypto" cascade`);
  assert.equal(R({ op: "update_extension", name: "pgcrypto" }), `alter extension "pgcrypto" update`);
  assert.equal(R({ op: "update_extension", name: "pgcrypto", version: "1.3'; x" }), `alter extension "pgcrypto" update to '1.3''; x'`);
  assert.throws(() => R({ op: "create_extension", name: 'x" cascade; --' }), /Invalid extension/);
  assert.throws(() => R({ op: "drop_extension", name: "a b" }), /Invalid extension/);
  assert.deepEqual([...ADMIN_OPS].filter((o) => { try { buildDdl({ op: o }); } catch (e) { return /Unknown operation/.test(e.message); } }), []);
  { /* sqlguard.mjs: splitting, classifying, protected tables */
    const { statements, statementAt, classify, protectedHit } = await import("./sqlguard.mjs");
  const t = (sql) => statements(sql).map((s) => sql.slice(s.from, s.to));
  assert.deepEqual(t("select 1; drop table vl_audit"), ["select 1", "drop table vl_audit"]);
  assert.deepEqual(t("select ';' as a; select 2;\n"), ["select ';' as a", "select 2"]);
  assert.deepEqual(t("select 'it''s;'; select 3"), ["select 'it''s;'", "select 3"]);
  assert.deepEqual(t('select 1 as "a;b"; select 4'), ['select 1 as "a;b"', "select 4"]);
  assert.deepEqual(t("-- x; y\nselect 5; /* a;b */ select 6"), ["-- x; y\nselect 5", "/* a;b */ select 6"]);
  assert.deepEqual(t("create function f() returns int as $$ select 1; $$ language sql; select 7"), ["create function f() returns int as $$ select 1; $$ language sql", "select 7"]);
  assert.deepEqual(t("do $b$ begin perform 1; end $b$; select $1"), ["do $b$ begin perform 1; end $b$", "select $1"]);
  const s = "select 1;\n\nselect 2;\n";
  const at = (p) => { const r = statementAt(s, p); return s.slice(r.from, r.to); };
  assert.equal(at(3), "select 1");
  assert.equal(at(13), "select 2");
  assert.equal(at(s.length), "select 2");
  assert.equal(statementAt("  ", 1), null);

  const c = (sql) => classify(sql);
  assert.equal(c("select * from t").write, false);
  assert.equal(c("  -- note\n select 1").write, false);
  assert.equal(c("select * into x from t").write, true, "select into writes");
  assert.equal(c("with a as (delete from t returning *) select * from a").write, true, "writable CTE");
  assert.equal(c("with a as (select 1) select * from a").write, false);
  assert.equal(c("explain select 1").write, false);
  assert.equal(c("explain analyze delete from t").write, true, "explain analyze runs the delete");
  assert.equal(c("vacuum t").write, true);
  assert.equal(c("drop table vl_audit").destructive, "drops table");
  assert.equal(c("drop table if exists x").destructive, "drops table");
  assert.equal(c("truncate t").destructive, "empties a table");
  assert.equal(c("alter table t drop column x").destructive, "drops part of a table");
  assert.equal(c("delete from t").destructive, "deletes every row");
  assert.equal(c("delete from t where id = 1").destructive, "");
  assert.equal(c("update t set a = 1").destructive, "updates every row");
  assert.equal(c("update t set a = 'where'").destructive, "updates every row", "a WHERE inside a string doesn't count");
  assert.equal(c("update t set a = 1 where id = 2").destructive, "");
  assert.equal(c("insert into t values (1)").destructive, "");
  assert.equal(c("delete from t where id = 1").dml, true);
  assert.equal(c("create table t (a int)").dml, false);

  const P = ["vl_audit", "vl_users", "public.vl_meta", "dbconsole.activity"];
  assert.equal(protectedHit("drop table vl_audit", P), "vl_audit");
  assert.equal(protectedHit('DROP TABLE public."vl_audit"', P), "vl_audit");
  assert.equal(protectedHit("drop table if exists foo, vl_users cascade", P), "vl_users");
  assert.equal(protectedHit("truncate vl_meta", P), "public.vl_meta");
  assert.equal(protectedHit("alter table vl_users rename to x", P), "vl_users");
  assert.equal(protectedHit("alter table vl_users add column note text", P), "", "adding a column is allowed");
  assert.equal(protectedHit("delete from vl_audit", P), "vl_audit");
  assert.equal(protectedHit("delete from vl_users where id = '1'", P), "", "targeted delete allowed");
  assert.equal(protectedHit("drop schema public cascade", P), "vl_audit");
  assert.equal(protectedHit("drop table vl_audit_archive", P), "", "a longer name is not a match");
  assert.equal(protectedHit("select * from vl_audit", P), "");
  assert.equal(protectedHit("drop table activity", P), "dbconsole.activity");
  /* DB1: block comments nest in Postgres; a nested one must not hide a quote that hides the rest */
  const { sideEffectCall } = await import("./sqlguard.mjs");
  const probe = "/* /* */ ' */ select pg_read_file('/etc/passwd') -- '";
  assert.equal(sideEffectCall(probe), "pg_read_file");
  assert.equal(sideEffectCall("/* /* */ ' */ copy (select 1) to program 'id' -- '"), "COPY");
  assert.equal(sideEffectCall("/* a /* b */ c */ select 1"), null, "a nested comment alone is fine");
  assert.equal(protectedHit("/* /* */ ' */ drop table vl_audit -- '", P), "vl_audit");
  assert.equal(classify("/* /* */ ' */ delete from t -- '").destructive, "deletes every row");
  assert.deepEqual(t("/* a /* ; */ ; */ select 1; select 2"), ["/* a /* ; */ ; */ select 1", "select 2"]);
  }
  console.log("ddl.mjs: all passed (DDL builder + SQL guard)");
}

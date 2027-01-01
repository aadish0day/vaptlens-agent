/* SQL statement guard, shared by DB Studio's server (enforces) and page (explains before sending).
   Text analysis only: it reads statements, it never runs them. It cannot see inside dynamic SQL
   (EXECUTE in a DO block or a function body); read-only mode and database grants are the hard limits.
   Self-check: node dbconsole/ddl.mjs (kept there so this file stays browser-safe). */

/* end (exclusive) of the 'string' or "identifier" starting at i: doubled quotes, and backslash escapes in E'…' */
function quoteEnd(s, i) {
  const q = s[i];
  const esc = q === "'" && /[eE]/.test(s[i - 1] || "") && !/[A-Za-z0-9_$]/.test(s[i - 2] || "");
  let j = i + 1;
  while (j < s.length) {
    if (esc && s[j] === "\\") j += 2;
    else if (s[j] === q) {
      if (s[j + 1] !== q) return j + 1;
      j += 2;
    } else j++;
  }
  return s.length;
}
// end (exclusive) of the block comment starting at i. Block comments nest in Postgres: a comment holding another
// comment is still open after the inner one ends, and quotes inside a comment mean nothing. Ending at the first
// star-slash let a nested comment hide a quote that then hid the rest of the statement from every check (DB1)
function commentEnd(s, i) {
  let depth = 0, j = i;
  while (j < s.length) {
    if (s[j] === "/" && s[j + 1] === "*") {
      depth++;
      j += 2;
    } else if (s[j] === "*" && s[j + 1] === "/") {
      depth--;
      j += 2;
      if (!depth) return j;
    } else j++;
  }
  return s.length;
}
/* $tag$ at i (not a $n parameter, not the $ inside an identifier like a$b) */
function dollarTag(s, i) {
  if (/[A-Za-z0-9_$]/.test(s[i - 1] || "")) return null;
  const m = /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.exec(s.slice(i));
  return m ? m[0] : null;
}

/* Split on top-level semicolons. Skips ';' in 'strings' (with '' escapes), "identifiers", $tag$ bodies $tag$,
   -- line comments and block comments. Returns trimmed [from, to) offsets. */
export function statements(sql) {
  const out = [];
  let start = 0, i = 0;
  const push = (end) => {
    let a = start, b = end;
    while (a < b && /\s/.test(sql[a])) a++;
    while (b > a && /\s/.test(sql[b - 1])) b--;
    if (b > a) out.push({ from: a, to: b });
  };
  while (i < sql.length) {
    const c = sql[i], n = sql[i + 1];
    if (c === "'" || c === '"') {
      i = quoteEnd(sql, i);
    } else if (c === "-" && n === "-") {
      while (i < sql.length && sql[i] !== "\n") i++;
    } else if (c === "/" && n === "*") {
      i = commentEnd(sql, i);
    } else if (c === "$") {
      const tag = dollarTag(sql, i);
      if (tag) {
        const e = sql.indexOf(tag, i + tag.length);
        i = e < 0 ? sql.length : e + tag.length;
      } else i++;
    } else if (c === ";") {
      push(i);
      start = ++i;
    } else i++;
  }
  push(sql.length);
  return out;
}

/* the statement the cursor is in; between statements, the one just before it */
export function statementAt(sql, pos) {
  const list = statements(sql);
  return list.find((s) => pos >= s.from && pos <= s.to) || [...list].reverse().find((s) => s.to <= pos) || list[0] || null;
}

/* lower-cased text with string contents, quoted identifiers kept, comments and $-bodies blanked: keywords only */
function mask(s) {
  let out = "", i = 0;
  while (i < s.length) {
    const c = s[i], n = s[i + 1];
    if (c === "'") {
      out += "''";
      i = quoteEnd(s, i);
    } else if (c === '"') {
      const j = quoteEnd(s, i);
      out += s.slice(i, j).toLowerCase(); // "Quoted" names stay visible for the protected-table check
      i = j;
    } else if (c === "-" && n === "-") {
      while (i < s.length && s[i] !== "\n") i++;
      out += " ";
    } else if (c === "/" && n === "*") {
      i = commentEnd(s, i);
      out += " ";
    } else if (c === "$" && dollarTag(s, i)) {
      const tag = dollarTag(s, i);
      const e = s.indexOf(tag, i + tag.length);
      i = e < 0 ? s.length : e + tag.length;
      out += " $$ ";
    } else {
      out += c.toLowerCase();
      i++;
    }
  }
  return out.replace(/\s+/g, " ").trim();
}

const READ = new Set(["select", "show", "explain", "values", "table", "with", "fetch"]);
const DML = /\b(insert|update|delete|merge)\b/;

/* One statement → what it does.
   write: changes data or schema (anything that is not a plain read)
   destructive: DROP, TRUNCATE, ALTER … DROP, DELETE/UPDATE without WHERE: asks for confirmation
   dml: INSERT/UPDATE/DELETE/MERGE only, so it can be dry-run in a transaction to count rows */
export function classify(text) {
  const m = mask(text);
  const kw = (/^[a-z]+/.exec(m) || [""])[0];
  const analyze = kw === "explain" && /\banaly[sz]e\b/.test(m);
  let write = !READ.has(kw) || (kw === "select" && /\binto\b/.test(m)) || (kw === "with" && DML.test(m)) || (analyze && DML.test(m));
  if (kw === "explain" && !analyze) write = false;
  const noWhere = (word) => new RegExp("\\b" + word + "\\b").test(m) && !/\bwhere\b/.test(m);
  let destructive = "";
  if (kw === "drop") destructive = "drops " + (/^drop (materialized view|foreign table|event trigger|access method|[a-z]+)/.exec(m) || ["", "an object"])[1];
  else if (kw === "truncate") destructive = "empties a table";
  else if (kw === "alter" && /\bdrop\b/.test(m)) destructive = "drops part of a table";
  else if ((kw === "delete" || (kw === "with" && /\bdelete\b/.test(m))) && noWhere("delete")) destructive = "deletes every row";
  else if ((kw === "update" || (kw === "with" && /\bupdate\b/.test(m))) && noWhere("update")) destructive = "updates every row";
  const dml = kw === "insert" || kw === "update" || kw === "delete" || kw === "merge" || (kw === "with" && DML.test(m) && !/\b(create|drop|alter|truncate)\b/.test(m));
  return { keyword: kw, write, destructive, dml, masked: m };
}

/* protected tables (names, optionally schema-qualified): DROP, TRUNCATE, ALTER … DROP/RENAME, DELETE/UPDATE
   without WHERE on them are refused; so is DROP SCHEMA of a schema that holds one */
export function protectedHit(text, list) {
  const { keyword: kw, masked: m, destructive } = classify(text);
  const risky = kw === "drop" || kw === "truncate" || (kw === "alter" && /\b(drop|rename)\b/.test(m)) || /every row/.test(destructive);
  if (!risky) return "";
  for (const full of list) {
    const [schema, name] = full.includes(".") ? full.split(".") : ["", full];
    const id = (s) => `(?:"${s}"|${s})`;
    if (new RegExp(`(^|[\\s,.(])${id(name)}($|[\\s,;)])`).test(m)) return full;
    if (kw === "drop" && /^drop schema\b/.test(m) && new RegExp(`\\b${id(schema || "public")}\\b`).test(m)) return full;
  }
  return "";
}

/* Viewers' SQL runs in a read-only transaction, but that doesn't stop everything. The first side effect found, or
   null: a call (bare, "quoted" or schema-qualified, outside strings and comments) to a function that signals
   backends, reads/writes server files, takes advisory locks, changes settings or runs SQL given as text; or a
   statement a read-only transaction still allows (COPY TO a file/program, LOAD, DO, LOCK, REINDEX, COMMIT which
   would end the read-only transaction, SET which outlives it on the pooled connection or changes how strings parse, …), named in upper case. pg_sleep and txid_current stay allowed. */
const SIDE_FNS = new RegExp(
  '(?:^|[^a-z0-9_$"])"?(' +
    [
      "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile", "pg_signal_backend", "pg_promote",
      "pg_switch_wal", "pg_create_restore_point", "pg_start_backup", "pg_backup_start", "pg_stop_backup", "pg_backup_stop",
      "pg_read_file", "pg_read_binary_file", "pg_ls_\\w*", "pg_stat_file", "pg_file_\\w*", "lo_import", "lo_export", "lo_unlink",
      "lo_from_bytea", "lo_put", "lo_create", "lo_creat", "lowrite", "lo_truncate\\w*", "dblink\\w*", "pg_advisory\\w*", "pg_try_advisory\\w*",
      "set_config", "pg_notify", "nextval", "setval", "pg_create_\\w*replication_slot", "pg_copy_\\w*replication_slot",
      "pg_drop_replication_slot", "pg_replication_slot_advance", "pg_logical_emit_message", "pg_stat_reset\\w*",
      "pg_log_backend_memory_contexts", "query_to_xml\\w*", "ts_stat", "ts_rewrite",
    ].join("|") +
    ')"?\\s*\\(',
);
const SIDE_STMTS = new Set(["do", "copy", "load", "notify", "listen", "unlisten", "checkpoint", "reindex", "analyze", "analyse", "vacuum",
  "cluster", "lock", "call", "discard", "commit", "end", "abort", "rollback", "begin", "start", "set", "reset"]);
export function sideEffectCall(sql) {
  const m = mask(String(sql));
  for (const st of m.split(";")) {
    const kw = (/^\s*([a-z]+)/.exec(st) || [])[1];
    if (SIDE_STMTS.has(kw)) return kw.toUpperCase();
    if (kw === "prepare" && /^\s*prepare\s+transaction\b/.test(st)) return "PREPARE TRANSACTION";
  }
  if (/(^|[^a-z0-9_$])u&"/.test(m)) return 'U&"…" names';
  const f = SIDE_FNS.exec(m);
  return f ? f[1] : null;
}

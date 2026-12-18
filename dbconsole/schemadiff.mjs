/* DB Studio schema diff (Phase 5, item 56): two catalog snapshots, one schema each → the ordered DDL that turns
   the target ("to", what exists now) into the source ("from", what we want). Pure, no database access.
   Snapshot format and rules: docs/dbconsole-phase5-contract.md.

   Safety rules: no CASCADE anywhere (a missed dependency makes Postgres refuse, and the server runs everything in
   one transaction); never a drop where an alter works; everything that can lose data is `destructive`.

   Schema rewriting: captured definitions (pg_get_*def, format_type, defaults) carry schema-qualified names. Both
   snapshots are first canonicalized: every qualified occurrence of their own schema (`"src".` or, for a plain
   lower-case name, `src.`, at an identifier boundary: not preceded by a letter, digit, _, $, . or ") becomes
   `"target".`. Limitations: the text is not parsed, so the same spelling inside a string literal or a comment in
   a function body is rewritten too (wanted for 'src.seq'::regclass, unwanted for prose); unqualified references
   are left alone and resolve through the session search_path. The server should snapshot with
   `search_path = pg_catalog` so that pg_get_*def qualifies every user object.

   Order: FK drops → trigger drops → view drops (dependents first) → constraint/index drops → table drops →
   identity drops → extensions → enums/domains → sequences → tables → columns → sequence ownership → functions → constraints
   (defaults that call a function created here are set after the functions) → constraints (PK/unique/check/exclusion, then FKs) → indexes → views (dependencies first) → triggers → comments → function,
   sequence and type drops (last, once no column default/type still uses them). Functions come before views and
   constraints (deviation from the contract's list) because views and check constraints call functions far more
   often than SQL-language functions read views.

   Dependency detection is textual (a view "depends on" every table/view/function whose name appears in its
   definition). Over-matching only drops and recreates a view, index or trigger that didn't need it. */
import { ident } from "./ddl.mjs";

const NAMEISH = '"(?:[^"]|"")+"|[A-Za-z_][\\w$]*';
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/* catalog names are real identifiers; ident() refuses the odd ones (spaces, dashes), which get standard quoting */
const q = (n) => {
  try {
    return ident(n);
  } catch {
    return '"' + String(n).replace(/"/g, '""') + '"';
  }
};
const lit = (s) => (/\\/.test(s) ? "E'" + s.replace(/\\/g, "\\\\").replace(/'/g, "''") + "'" : "'" + s.replace(/'/g, "''") + "'");
const forms = (name) => ['"' + name.replace(/"/g, '""') + '"'].concat(/^[a-z_][a-z0-9_$]*$/.test(name) ? [name] : []);

function mentions(text, name) {
  if (!text) return false;
  return new RegExp(`(^|[^\\w$])(?:${forms(name).map(reEsc).join("|")})(?![\\w$])`).test(text);
}
function rewriter(src, tgt) {
  const re = new RegExp(`(^|[^\\w$."])(?:${forms(src).map(reEsc).join("|")})\\.(?=["A-Za-z_])`, "g");
  const to = q(tgt) + ".";
  return (s) => (typeof s === "string" ? s.replace(re, (m, pre) => pre + to) : s ?? null);
}
/* "create sequence|domain <any name>" → `${verb} <qualified>`; null if the head isn't recognised */
const HEAD = new RegExp(`^\\s*create\\s+(?:(?:temporary|temp|unlogged)\\s+)?(sequence|domain)\\s+(?:if\\s+not\\s+exists\\s+)?(?:(?:${NAMEISH})\\.)?(?:${NAMEISH})`, "i");
const withHead = (def, verb, qname) => (HEAD.test(def) ? def.replace(HEAD, (m, what) => `${verb} ${what.toLowerCase()} ${qname}`) : null);
const strip = (d) => (d || "").trim().replace(/;\s*$/, "");

function canon(s, rw) {
  s = s || {};
  const o = { tables: {}, views: {}, functions: {}, enums: {}, domains: {}, sequences: {}, extensions: [...(s.extensions || [])] };
  for (const [n, t] of Object.entries(s.tables || {}))
    o.tables[n] = {
      kind: t.kind || "table",
      comment: t.comment ?? null,
      columns: (t.columns || []).map((c) => ({ name: c.name, type: rw(c.type), nullable: c.nullable !== false, default: rw(c.default), identity: c.identity || null, generated: rw(c.generated), comment: c.comment ?? null })),
      /* PG 18 lists NOT NULL as constraints of type n: those are handled through column nullability */
      constraints: (t.constraints || []).filter((c) => c.type !== "n").map((c) => ({ name: c.name, type: c.type, def: rw(c.def) })),
      /* indexes backing a PK/unique/exclusion constraint come with the constraint (same name) */
      indexes: (t.indexes || []).filter((i) => !i.constraint && !(t.constraints || []).some((c) => c.name === i.name && "pux".includes(c.type))).map((i) => ({ name: i.name, def: strip(rw(i.def)) })),
      triggers: (t.triggers || []).map((r) => ({ name: r.name, def: strip(rw(r.def)), enabled: r.enabled !== false })),
    };
  for (const [n, v] of Object.entries(s.views || {})) o.views[n] = { kind: v.kind || "view", def: strip(rw(v.def)), comment: v.comment ?? null };
  for (const [k, f] of Object.entries(s.functions || {})) {
    const i = k.indexOf("(");
    const name = i < 0 ? k : k.slice(0, i), args = i < 0 ? "" : rw(k.slice(i + 1, k.lastIndexOf(")")));
    o.functions[name + "(" + args + ")"] = { name, args, kind: f.kind || "function", def: strip(rw(f.def)), comment: f.comment ?? null };
  }
  for (const [n, e] of Object.entries(s.enums || {})) o.enums[n] = { labels: [...(e.labels || [])], comment: e.comment ?? null };
  for (const [n, d] of Object.entries(s.domains || {})) o.domains[n] = { def: strip(rw(d.def)), comment: d.comment ?? null };
  for (const [n, d] of Object.entries(s.sequences || {})) o.sequences[n] = { def: strip(rw(d.def)), ownedBy: d.ownedBy || null };
  return o;
}

const keys = (o) => Object.keys(o).sort();
const byName = (arr) => new Map(arr.map((x) => [x.name, x]));
/* dependencies first; deps(n) lists names in the same set; cycles are broken arbitrarily */
function topo(names, deps) {
  const out = [], seen = new Set();
  const visit = (n) => {
    if (seen.has(n)) return;
    seen.add(n);
    for (const d of deps(n)) if (d !== n) visit(d);
    out.push(n);
  };
  [...names].sort().forEach(visit);
  return out;
}
const referenced = (fkDef) => {
  const m = new RegExp(`REFERENCES\\s+(?:(?:${NAMEISH})\\.)?(${NAMEISH})\\s*\\(`, "i").exec(fkDef || "");
  return m ? (m[1][0] === '"' ? m[1].slice(1, -1).replace(/""/g, '"') : m[1]) : null;
};
const isIdentitySeq = (snap, s) => {
  if (!s.ownedBy) return false;
  const [t, c] = splitOwner(s.ownedBy);
  return !!snap.tables[t]?.columns.find((x) => x.name === c)?.identity;
};
const splitOwner = (o) => [o.slice(0, o.lastIndexOf(".")), o.slice(o.lastIndexOf(".") + 1)];
const returnsOf = (def) => (/\n\s*RETURNS\s+([^\n]+)/i.exec(def) || [])[1]?.trim() || "";

const PHASES = ["fkDrop", "trigDrop", "viewDrop", "conDrop", "tableDrop", "identityDrop", "ext", "types", "seq", "tableCreate", "columns", "owned", "funcs", "lateDefault", "con", "fk", "idx", "viewCreate", "trig", "comments", "funcDrop", "seqDrop", "typeDrop"];

export function diffSchemas(from, to, opts = {}) {
  from = from || {};
  to = to || {};
  const tgt = opts.targetSchema || to.schema || from.schema || "public";
  const A = canon(from, rewriter(from.schema || tgt, tgt)); /* source: what we want */
  const B = canon(to, rewriter(to.schema || tgt, tgt)); /* target: what exists */
  const S = (n) => q(tgt) + "." + q(n);
  const warnings = [];
  const P = Object.fromEntries(PHASES.map((p) => [p, []]));
  const add = (ph, sql, object, kind, action, destructive = false, note) => P[ph].push(note ? { sql, object, kind, action, destructive, note } : { sql, object, kind, action, destructive });
  const cmt = (object, on, target, c) => add("comments", `comment on ${on} ${target} is ${c == null ? "null" : lit(c)}`, object, "comment", "alter");

  /* ---------- plan tables and columns ---------- */
  const tDropped = keys(B.tables).filter((t) => !A.tables[t]);
  const tAdded = keys(A.tables).filter((t) => !B.tables[t]);
  const tCommon = keys(A.tables).filter((t) => B.tables[t]);
  const colPlan = {}; /* t → { drop: [], add: [], regen: [], alter: [[b, a]] } (a = source column, b = target column) */
  const affectedTables = new Set(tDropped); /* lose or retype columns: views reading them are rebuilt */
  for (const t of tCommon) {
    const a = A.tables[t], b = B.tables[t], am = byName(a.columns), bm = byName(b.columns);
    if (a.kind !== b.kind) warnings.push(`Table ${t} is ${a.kind === "partitioned" ? "partitioned" : "not partitioned"} in the source but not in the target: convert it by hand.`);
    const p = (colPlan[t] = { drop: [], add: [], regen: [], alter: [] });
    for (const c of b.columns) if (!am.has(c.name)) p.drop.push(c);
    for (const c of a.columns) {
      const o = bm.get(c.name);
      if (!o) p.add.push(c);
      else if ((c.generated || null) !== (o.generated || null)) p.regen.push(c);
      else p.alter.push([o, c]);
    }
    if (p.drop.length || p.regen.length || p.alter.some(([o, c]) => o.type !== c.type)) affectedTables.add(t);
    for (const d of p.drop) {
      const twin = p.add.find((c) => c.type === d.type);
      if (twin) warnings.push(`${t}: column ${d.name} is dropped and ${twin.name} added with the same type (${d.type}). Renames are not detected: if it is one, run alter table … rename column instead to keep the data.`);
    }
  }
  for (const t of tAdded)
    if (A.tables[t].kind === "partitioned") warnings.push(`Table ${t} is partitioned: the snapshot has no partition key, create it by hand (its constraints, indexes and triggers are skipped too).`);
  const skipT = new Set(tAdded.filter((t) => A.tables[t].kind === "partitioned"));
  /* columns that get physically dropped on a table that stays: indexes/constraints/triggers using them vanish too */
  const goneCols = (t) => (colPlan[t] ? [...colPlan[t].drop, ...colPlan[t].regen].map((c) => c.name) : []);
  const touchesGone = (t, def) => goneCols(t).some((c) => mentions(def, c));

  /* ---------- functions ---------- */
  const fRemoved = keys(B.functions).filter((k) => !A.functions[k]);
  const fRecreate = keys(A.functions).filter((k) => B.functions[k] && B.functions[k].def !== A.functions[k].def && (B.functions[k].kind !== A.functions[k].kind || returnsOf(B.functions[k].def) !== returnsOf(A.functions[k].def)));
  const fGoneNames = [...new Set([...fRemoved, ...fRecreate].map((k) => B.functions[k].name))];
  /* a default calling a function this diff creates is set after the functions phase */
  const fNewNames = [...new Set([...keys(A.functions).filter((k) => !B.functions[k]), ...fRecreate].map((k) => A.functions[k].name))];
  const lateDefault = (d) => d != null && fNewNames.some((f) => mentions(d, f));

  /* ---------- constraints, indexes, triggers on tables in both ---------- */
  const conDrop = [], conAdd = [], idxDrop = [], idxAdd = [], trigDrop = [], trigAdd = [], trigToggle = [];
  const refChanged = new Set(); /* tables whose PK/unique keys get dropped: FKs pointing at them must go first */
  for (const t of tCommon) {
    const a = A.tables[t], b = B.tables[t], am = byName(a.constraints), bm = byName(b.constraints);
    for (const c of b.constraints) {
      const s = am.get(c.name);
      if (!s || s.def !== c.def || touchesGone(t, c.def)) {
        conDrop.push([t, c]);
        if (c.type === "p" || c.type === "u") refChanged.add(t);
        if (s) conAdd.push([t, s]);
      }
    }
    for (const c of a.constraints) if (!bm.has(c.name)) conAdd.push([t, c]);
    const ai = byName(a.indexes), bi = byName(b.indexes);
    for (const i of b.indexes) {
      const s = ai.get(i.name);
      if (!s || s.def !== i.def || touchesGone(t, i.def)) {
        idxDrop.push([t, i]);
        if (/^\s*create\s+unique/i.test(i.def)) refChanged.add(t);
        if (s) idxAdd.push([t, s]);
      }
    }
    for (const i of a.indexes) if (!bi.has(i.name)) idxAdd.push([t, i]);
    const ar = byName(a.triggers), br = byName(b.triggers);
    for (const r of b.triggers) {
      const s = ar.get(r.name);
      if (!s || s.def !== r.def || touchesGone(t, r.def) || fGoneNames.some((f) => mentions(r.def, f))) {
        trigDrop.push([t, r]);
        if (s) trigAdd.push([t, s]);
      } else if (s.enabled !== r.enabled) trigToggle.push([t, s]);
    }
    for (const r of a.triggers) if (!br.has(r.name)) trigAdd.push([t, r]);
  }
  for (const t of tAdded) {
    if (skipT.has(t)) continue;
    const a = A.tables[t];
    for (const c of a.constraints) conAdd.push([t, c]);
    for (const i of a.indexes) idxAdd.push([t, i]);
    for (const r of a.triggers) trigAdd.push([t, r]);
  }
  /* FKs (on surviving tables) that reference a table whose keys are rebuilt: drop first, add back after */
  const dropping = new Set(conDrop.map(([t, c]) => t + "\0" + c.name));
  for (const t of tCommon)
    for (const c of B.tables[t].constraints)
      if (c.type === "f" && refChanged.has(referenced(c.def)) && !dropping.has(t + "\0" + c.name)) {
        conDrop.push([t, c]);
        const s = A.tables[t].constraints.find((x) => x.name === c.name);
        if (s) conAdd.push([t, s]);
      }

  /* ---------- views ---------- */
  const vDrop = new Set(keys(B.views).filter((v) => !A.views[v] || A.views[v].def !== B.views[v].def || A.views[v].kind !== B.views[v].kind));
  for (const v of keys(B.views)) if ([...affectedTables].some((t) => mentions(B.views[v].def, t)) || fGoneNames.some((f) => mentions(B.views[v].def, f))) vDrop.add(v);
  for (let grew = true; grew; ) {
    grew = false;
    for (const v of keys(B.views)) if (!vDrop.has(v) && [...vDrop].some((d) => mentions(B.views[v].def, d))) vDrop.add(v), (grew = true);
  }
  const vCreate = new Set(keys(A.views).filter((v) => !B.views[v] || vDrop.has(v)));
  const depsIn = (snap) => (v) => keys(snap.views).filter((o) => o !== v && mentions(snap.views[v].def, o));

  /* ---------- emit: drops ---------- */
  const ref = (t) => `alter table ${S(t)}`;
  for (const [t, c] of conDrop.filter(([, c]) => c.type === "f")) add("fkDrop", `${ref(t)} drop constraint ${q(c.name)}`, t, "constraint", "drop");
  for (const [t, r] of trigDrop) add("trigDrop", `drop trigger ${q(r.name)} on ${S(t)}`, t, "trigger", "drop");
  for (const v of topo(keys(B.views), depsIn(B)).reverse().filter((v) => vDrop.has(v))) {
    const m = B.views[v].kind === "materialized view";
    add("viewDrop", `drop ${m ? "materialized view" : "view"} ${S(v)}`, v, B.views[v].kind, "drop", false,
      A.views[v] ? (m ? "recreated below and repopulated; its indexes and grants are not recreated" : "recreated below; grants on it are not recreated") : undefined);
  }
  for (const [t, c] of conDrop.filter(([, c]) => c.type !== "f")) add("conDrop", `${ref(t)} drop constraint ${q(c.name)}`, t, "constraint", "drop");
  for (const [t, i] of idxDrop) add("conDrop", `drop index ${S(i.name)}`, t, "index", "drop");
  for (const t of tDropped) add("tableDrop", `drop table ${S(t)}`, t, "table", "drop", true, `drops table ${t} and all its rows`);

  /* ---------- emit: creates and alters ---------- */
  for (const e of A.extensions.filter((e) => !B.extensions.includes(e)).sort()) add("ext", `create extension if not exists ${q(e)}`, e, "extension", "create");

  for (const n of keys(A.enums)) {
    const a = A.enums[n], b = B.enums[n];
    if (!b) {
      add("types", `create type ${S(n)} as enum (${a.labels.map(lit).join(", ")})`, n, "enum", "create");
      continue;
    }
    /* target labels must be a subsequence of the source's: then only additions, which Postgres can do */
    let j = 0;
    for (const l of a.labels) if (j < b.labels.length && l === b.labels[j]) j++;
    if (j < b.labels.length) {
      warnings.push(`Enum ${n}: labels were removed or reordered (target: ${b.labels.join(", ")}; source: ${a.labels.join(", ")}). Postgres can't drop enum values: recreate the type by hand.`);
      continue;
    }
    a.labels.forEach((l, i) => {
      if (b.labels.includes(l)) return;
      /* emitted in order, so the previous source label exists by now; the first one goes before the first kept label */
      const first = a.labels.find((x) => b.labels.includes(x));
      const pos = i > 0 ? ` after ${lit(a.labels[i - 1])}` : first ? ` before ${lit(first)}` : "";
      add("types", `alter type ${S(n)} add value ${lit(l)}${pos}`, n, "enum", "alter", false, "a new enum value can be used only after this transaction commits");
    });
  }
  const typeUsed = (n) => Object.values(B.tables).some((t) => t.columns.some((c) => mentions(c.type, n))) || Object.values(B.domains).some((d) => mentions(d.def.replace(HEAD, ""), n));
  for (const n of topo(keys(A.domains), (d) => keys(A.domains).filter((o) => o !== d && mentions(A.domains[d].def.replace(HEAD, ""), o)))) {
    const a = A.domains[n], b = B.domains[n];
    const sql = withHead(a.def, "create", S(n));
    if (!sql) {
      warnings.push(`Domain ${n}: unrecognised definition, create it by hand.`);
      continue;
    }
    if (b && b.def === a.def) continue;
    if (b) {
      if (typeUsed(n)) {
        warnings.push(`Domain ${n} differs but columns or domains use it: change it by hand with alter domain.`);
        continue;
      }
      add("types", `drop domain ${S(n)}`, n, "domain", "drop", false, "recreated below (nothing uses it)");
    }
    add("types", sql, n, "domain", "create");
  }

  for (const n of keys(A.sequences)) {
    const a = A.sequences[n], b = B.sequences[n];
    if (isIdentitySeq(A, a)) continue;
    if (!b || isIdentitySeq(B, b)) {
      const sql = withHead(a.def, "create", S(n));
      if (sql) add("seq", sql, n, "sequence", "create");
      else warnings.push(`Sequence ${n}: unrecognised definition, create it by hand.`);
    } else if (a.def !== b.def) {
      const sql = withHead(a.def, "alter", S(n));
      if (sql) add("seq", sql, n, "sequence", "alter");
      else warnings.push(`Sequence ${n}: unrecognised definition, align it by hand.`);
    }
    if (a.ownedBy !== (b && !isIdentitySeq(B, b) ? b.ownedBy : null)) {
      const [t, c] = a.ownedBy ? splitOwner(a.ownedBy) : [];
      add("owned", `alter sequence ${S(n)} owned by ${a.ownedBy ? S(t) + "." + q(c) : "none"}`, n, "sequence", "alter");
    }
  }

  const colDef = (c) =>
    q(c.name) + " " + c.type +
    (c.generated ? ` generated always as (${c.generated}) stored` : "") +
    (c.identity ? ` generated ${c.identity} as identity` : "") +
    (c.default != null && !c.identity && !c.generated && !lateDefault(c.default) ? ` default ${c.default}` : "") +
    (c.nullable ? "" : " not null");
  const deferDefault = (t, c) => !c.identity && !c.generated && lateDefault(c.default) && add("lateDefault", `${ref(t)} alter column ${q(c.name)} set default ${c.default}`, t, "column", "alter");
  for (const t of tAdded) {
    if (skipT.has(t)) continue;
    const cols = A.tables[t].columns;
    add("tableCreate", `create table ${S(t)} (${cols.length ? "\n  " + cols.map(colDef).join(",\n  ") + "\n" : ""})`, t, "table", "create");
    cols.forEach((c) => deferDefault(t, c));
  }

  for (const t of tCommon) {
    const p = colPlan[t], A_ = `${ref(t)} alter column `;
    for (const c of p.drop) add("columns", `${ref(t)} drop column ${q(c.name)}`, t, "column", "drop", true, `drops column ${t}.${c.name} and its data`);
    for (const c of p.regen) add("columns", `${ref(t)} drop column ${q(c.name)}`, t, "column", "drop", true, `generated expression of ${t}.${c.name} changed: dropped and added back (values are recomputed)`);
    for (const c of [...p.add, ...p.regen]) {
      add("columns", `${ref(t)} add column ${colDef(c)}`, t, "column", "create", false, !c.nullable && (c.default == null || lateDefault(c.default)) && !c.identity && !c.generated ? "not null without a default: fails if the table has rows" : undefined);
      deferDefault(t, c);
    }
    for (const [o, c] of p.alter) {
      const C = A_ + q(c.name);
      const typeChanged = o.type !== c.type;
      /* early: drops the identity sequence, whose name a new serial sequence may reuse */
      if (o.identity && !c.identity) add("identityDrop", `${C} drop identity`, t, "column", "alter");
      let cur = o.identity ? null : o.default;
      const want = c.identity ? null : c.default;
      if (cur != null && (typeChanged || (c.identity && !o.identity))) add("columns", `${C} drop default`, t, "column", "alter"), (cur = null);
      if (typeChanged) add("columns", `${C} type ${c.type} using ${q(c.name)}::${c.type}`, t, "column", "alter", true, `changes ${t}.${c.name} from ${o.type} to ${c.type}: values may be truncated, rounded or fail to convert`);
      if (cur !== want) add(lateDefault(want) ? "lateDefault" : "columns", want == null ? `${C} drop default` : `${C} set default ${want}`, t, "column", "alter");
      if (o.nullable !== c.nullable) add("columns", `${C} ${c.nullable ? "drop" : "set"} not null`, t, "column", "alter", false, c.nullable ? undefined : "fails if the column has nulls");
      if (c.identity && !o.identity) add("columns", `${C} add generated ${c.identity} as identity`, t, "column", "alter", false, "the identity sequence starts at 1: restart it above the current maximum if the column has values");
      else if (c.identity && o.identity && c.identity !== o.identity) add("columns", `${C} set generated ${c.identity}`, t, "column", "alter");
    }
  }

  for (const k of keys(A.functions)) {
    const a = A.functions[k], b = B.functions[k];
    if (b && b.def === a.def) continue;
    if (fRecreate.includes(k)) add("funcs", `drop ${b.kind} ${S(b.name)}(${b.args})`, a.name, b.kind, "drop", false, "return type or kind changed: dropped and created again");
    add("funcs", a.def, a.name, a.kind, b && !fRecreate.includes(k) ? "alter" : "create");
  }

  const consAdd = (ph, list) => list.forEach(([t, c]) => add(ph, `${ref(t)} add constraint ${q(c.name)} ${c.def}`, t, "constraint", "create"));
  consAdd("con", conAdd.filter(([, c]) => c.type !== "f"));
  consAdd("fk", conAdd.filter(([, c]) => c.type === "f"));
  for (const [t, i] of idxAdd) add("idx", i.def, t, "index", "create");
  for (const v of topo(keys(A.views), depsIn(A)).filter((v) => vCreate.has(v)))
    add("viewCreate", `create ${A.views[v].kind === "materialized view" ? "materialized view" : "view"} ${S(v)} as\n${A.views[v].def}`, v, A.views[v].kind, "create");
  for (const [t, r] of trigAdd) {
    add("trig", r.def, t, "trigger", "create");
    if (!r.enabled) add("trig", `${ref(t)} disable trigger ${q(r.name)}`, t, "trigger", "alter");
  }
  for (const [t, r] of trigToggle) add("trig", `${ref(t)} ${r.enabled ? "enable" : "disable"} trigger ${q(r.name)}`, t, "trigger", "alter");

  /* ---------- comments (new objects: when set; existing: when different) ---------- */
  const differs = (a, b) => (a ?? null) !== (b ?? null);
  for (const t of keys(A.tables)) {
    if (skipT.has(t)) continue;
    const a = A.tables[t], b = B.tables[t], bm = b ? byName(b.columns) : new Map();
    const regen = new Set((colPlan[t]?.regen || []).map((c) => c.name));
    if (b ? differs(a.comment, b.comment) : a.comment != null) cmt(t, "table", S(t), a.comment);
    for (const c of a.columns) {
      const o = regen.has(c.name) ? null : bm.get(c.name);
      if (o ? differs(c.comment, o.comment) : c.comment != null) cmt(t, "column", S(t) + "." + q(c.name), c.comment);
    }
  }
  for (const v of keys(A.views)) if (vCreate.has(v) ? A.views[v].comment != null : differs(A.views[v].comment, B.views[v].comment)) cmt(v, A.views[v].kind === "materialized view" ? "materialized view" : "view", S(v), A.views[v].comment);
  for (const k of keys(A.functions)) {
    const a = A.functions[k], b = B.functions[k];
    if (!b || fRecreate.includes(k) ? a.comment != null : differs(a.comment, b.comment)) cmt(a.name, a.kind, `${S(a.name)}(${a.args})`, a.comment);
  }
  for (const n of keys(A.enums)) if (B.enums[n] ? differs(A.enums[n].comment, B.enums[n].comment) : A.enums[n].comment != null) cmt(n, "type", S(n), A.enums[n].comment);
  for (const n of keys(A.domains)) {
    const recreated = P.types.some((s) => s.kind === "domain" && s.action === "drop" && s.object === n);
    if (B.domains[n] && !recreated ? differs(A.domains[n].comment, B.domains[n].comment) : A.domains[n].comment != null) cmt(n, "domain", S(n), A.domains[n].comment);
  }

  /* ---------- emit: late drops (after columns stop using them) ---------- */
  for (const k of fRemoved) add("funcDrop", `drop ${B.functions[k].kind} ${S(B.functions[k].name)}(${B.functions[k].args})`, B.functions[k].name, B.functions[k].kind, "drop");
  for (const n of keys(B.sequences).filter((n) => !A.sequences[n])) {
    const s = B.sequences[n];
    if (isIdentitySeq(B, s)) continue;
    if (s.ownedBy) {
      const [t, c] = splitOwner(s.ownedBy);
      if (tDropped.includes(t) || goneCols(t).includes(c)) continue; /* goes with its column */
    }
    add("seqDrop", `drop sequence ${S(n)}`, n, "sequence", "drop", true, `drops sequence ${n} (its current value is lost)`);
  }
  for (const n of keys(B.domains).filter((n) => !A.domains[n])) add("typeDrop", `drop domain ${S(n)}`, n, "domain", "drop");
  for (const n of keys(B.enums).filter((n) => !A.enums[n])) add("typeDrop", `drop type ${S(n)}`, n, "enum", "drop");

  return { statements: PHASES.flatMap((p) => P[p]), warnings };
}

export function scriptOf(result) {
  const st = (result && result.statements) || [];
  const head = [
    "-- DB Studio schema diff: makes the target match the source",
    `-- ${st.length} statement${st.length === 1 ? "" : "s"}, ${st.filter((s) => s.destructive).length} destructive`,
    ...((result && result.warnings) || []).map((w) => "-- warning: " + w.replace(/\s*\n\s*/g, " ")),
  ].join("\n");
  if (!st.length) return head + "\n-- no differences\n";
  const one = (s) => (s.destructive ? `-- DESTRUCTIVE: ${(s.note || `${s.action} ${s.kind} ${s.object}`).replace(/\s*\n\s*/g, " ")}\n` : "") + s.sql;
  return head + "\n\n" + st.map(one).join(";\n\n") + ";\n";
}

/* ---------- self-check: node dbconsole/schemadiff.mjs ---------- */
if (import.meta.url === "file://" + process.argv[1]) {
  const assert = (await import("node:assert/strict")).default;
  const col = (name, type, x = {}) => ({ name, type, nullable: true, default: null, identity: null, generated: null, comment: null, ...x });
  const tbl = (columns, x = {}) => ({ kind: "table", comment: null, columns, constraints: [], indexes: [], triggers: [], ...x });
  const snap = (schema, x = {}) => ({ schema, tables: {}, views: {}, functions: {}, enums: {}, domains: {}, sequences: {}, extensions: [], ...x });
  const sqls = (r) => r.statements.map((s) => s.sql);
  const idx = (r, re) => r.statements.findIndex((s) => re.test(s.sql));
  const has = (r, re) => assert.ok(idx(r, re) >= 0, `missing ${re}\n${sqls(r).join("\n")}`);

  /* identical → empty */
  const base = () => snap("public", {
    tables: {
      users: tbl([col("id", "integer", { nullable: false, identity: "always" }), col("email", "text", { nullable: false }), col("age", "integer")], {
        constraints: [{ name: "users_pkey", type: "p", def: "PRIMARY KEY (id)" }],
        indexes: [{ name: "users_pkey", def: "CREATE UNIQUE INDEX users_pkey ON public.users USING btree (id)", constraint: true }],
      }),
      orders: tbl([col("id", "bigint", { nullable: false }), col("user_id", "integer"), col("total", "numeric(10,2)", { default: "0" })], {
        constraints: [{ name: "orders_pkey", type: "p", def: "PRIMARY KEY (id)" }, { name: "orders_user_fk", type: "f", def: "FOREIGN KEY (user_id) REFERENCES public.users(id)" }],
      }),
    },
    views: { big_orders: { kind: "view", def: " SELECT id, total\n   FROM public.orders\n  WHERE total > 100::numeric;", comment: null } },
    functions: { "add_one(x integer)": { kind: "function", def: "CREATE OR REPLACE FUNCTION public.add_one(x integer)\n RETURNS integer\n LANGUAGE sql\nAS $function$ select x + 1 $function$\n", comment: null } },
    enums: { mood: { labels: ["sad", "ok", "happy"], comment: null } },
    sequences: { order_no: { def: "create sequence public.order_no as bigint increment by 1 start with 1", ownedBy: null } },
  });
  assert.deepEqual(diffSchemas(base(), base()), { statements: [], warnings: [] });
  assert.match(scriptOf(diffSchemas(base(), base())), /no differences/);

  /* full create script against an empty snapshot, in a safe order; schema rewritten */
  {
    const r = diffSchemas(base(), snap("public"));
    const order = [/create type "public"."mood"/, /create sequence "public"."order_no"/, /create table "public"."orders"/, /create table "public"."users"/, /add_one/, /add constraint "users_pkey"/, /add constraint "orders_user_fk"/, /create view "public"."big_orders"/];
    const at = order.map((re) => idx(r, re));
    assert.ok(at.every((i) => i >= 0) && at.slice(1, 3).every((i, k) => i > at[k]), sqls(r).join("\n"));
    assert.ok(idx(r, /orders_user_fk/) > idx(r, /users_pkey/) && idx(r, /big_orders/) > idx(r, /orders_user_fk/));
    assert.ok(r.statements.every((s) => !s.destructive && s.action === "create"));
    has(r, /"id" integer generated always as identity not null/);
    has(r, /"total" numeric\(10,2\) default 0/);
    has(r, /REFERENCES "public"\.users\(id\)/);
    assert.ok(!sqls(r).some((s) => /users_pkey ON/.test(s)), "constraint-backed index skipped");
    const into = diffSchemas(base(), snap("staging"));
    assert.ok(sqls(into).every((s) => !/public/.test(s)), sqls(into).join("\n"));
    has(into, /create table "staging"."users"/);
    has(into, /FROM "staging"\.orders/);
    has(into, /FUNCTION "staging"\.add_one/);
    /* cross-schema diff of identical content is empty: both sides are canonicalized to the target schema */
    const st = JSON.parse(JSON.stringify(base()).replace(/public\./g, '\\"staging\\".').replace(/"schema":"public"/, '"schema":"staging"'));
    assert.deepEqual(diffSchemas(base(), st).statements, []);
  }
  /* rewriting stays at identifier boundaries */
  {
    const rw = rewriter("app", "x");
    assert.equal(rw('select app.t, "app".u, myapp.v, db.app.w, "app x".y, nextval(\'app.s\'::regclass)'), 'select "x".t, "x".u, myapp.v, db.app.w, "app x".y, nextval(\'"x".s\'::regclass)');
    assert.equal(rewriter("App", "x")("App.t, \"App\".u"), 'App.t, "x".u', "mixed-case schema: only the quoted form is the schema");
  }

  /* columns: add, drop (destructive), type, nullability, default, identity, generated */
  {
    const a = base(), b = base();
    a.tables.users.columns = [col("id", "integer", { nullable: false, identity: "by default" }), col("email", "character varying(200)", { nullable: true, default: "'x'::text" }), col("nick", "text"), col("score", "integer", { generated: "(age * 2)" }), col("age", "integer", { nullable: false })];
    b.tables.users.columns.push(col("old", "text"), col("score", "integer", { generated: "(age * 3)" }));
    b.tables.users.columns[1].default = "'y'::text";
    const r = diffSchemas(a, b);
    const s = (re) => r.statements.find((x) => re.test(x.sql));
    assert.equal(s(/drop column "old"/).destructive, true);
    assert.equal(s(/drop column "score"/).destructive, true);
    has(r, /add column "score" integer generated always as \(\(age \* 2\)\) stored/);
    has(r, /add column "nick" text$/);
    assert.ok(idx(r, /alter column "email" drop default/) < idx(r, /"email" type character varying\(200\) using "email"::character varying\(200\)/), "default dropped before the type change");
    assert.equal(s(/"email" type/).destructive, true);
    assert.ok(idx(r, /"email" type/) < idx(r, /"email" set default 'x'::text/));
    has(r, /"email" drop not null/);
    has(r, /"age" set not null/);
    has(r, /"id" set generated by default/);
    assert.ok(r.warnings.some((w) => /old is dropped and nick added/.test(w)), r.warnings.join("\n"));
    /* identity added: default dropped and not null set first; identity dropped: before anything else */
    const c = base(), d = base();
    c.tables.orders.columns[0] = col("id", "bigint", { nullable: false, identity: "always" });
    d.tables.orders.columns[0] = col("id", "bigint", { nullable: true, default: "nextval('public.order_no'::regclass)" });
    const r2 = diffSchemas(c, d);
    assert.deepEqual(sqls(r2).slice(0, 3), ['alter table "public"."orders" alter column "id" drop default', 'alter table "public"."orders" alter column "id" set not null', 'alter table "public"."orders" alter column "id" add generated always as identity']);
    const r3 = diffSchemas(d, c);
    assert.match(sqls(r3)[0], /"id" drop identity/);
    has(r3, /"id" set default nextval\('"public"\.order_no'::regclass\)/);
    has(r3, /"id" drop not null/);
  }
  /* constraints/indexes: changed → drop + add; FKs dropped first and added last; PK change rebuilds FKs to it */
  {
    const a = base(), b = base();
    a.tables.users.constraints[0].def = "PRIMARY KEY (id, email)";
    a.tables.orders.constraints.push({ name: "orders_total_ck", type: "c", def: "CHECK ((total >= (0)::numeric))" });
    a.tables.orders.indexes.push({ name: "orders_user_ix", def: "CREATE INDEX orders_user_ix ON public.orders USING btree (user_id)" });
    b.tables.orders.indexes.push({ name: "orders_user_ix", def: "CREATE INDEX orders_user_ix ON public.orders USING hash (user_id)" });
    const r = diffSchemas(a, b);
    const fkDrop = idx(r, /drop constraint "orders_user_fk"/), pkDrop = idx(r, /drop constraint "users_pkey"/);
    assert.ok(fkDrop === 0 && pkDrop > fkDrop, sqls(r).join("\n"));
    assert.ok(idx(r, /add constraint "users_pkey" PRIMARY KEY \(id, email\)/) < idx(r, /add constraint "orders_user_fk"/));
    has(r, /add constraint "orders_total_ck" CHECK/);
    assert.ok(idx(r, /drop index "public"."orders_user_ix"/) < idx(r, /CREATE INDEX orders_user_ix ON "public".orders USING btree/));
    assert.ok(r.statements.every((s) => !s.destructive));
    has(r, /^alter table "public"."orders" add constraint "orders_user_fk" FOREIGN KEY \(user_id\) REFERENCES "public".users\(id\)$/);
    assert.ok(idx(r, /add constraint "orders_total_ck"/) < idx(r, /add constraint "orders_user_fk"/));
  }
  /* tables: drop (destructive), FKs to it dropped first; owned sequence goes with it */
  {
    const a = base(), b = base();
    delete a.tables.users;
    a.tables.orders.constraints.pop();
    a.views = {};
    b.sequences.users_seq = { def: "create sequence public.users_seq", ownedBy: "users.age" };
    const r = diffSchemas(a, b);
    assert.ok(idx(r, /drop constraint "orders_user_fk"/) < idx(r, /drop table "public"."users"/));
    assert.equal(r.statements.find((s) => /drop table/.test(s.sql)).destructive, true);
    assert.ok(!sqls(r).some((s) => /users_seq/.test(s)));
  }
  /* views: dependents of a changed column dropped before, recreated after (in dependency order); matviews */
  {
    const a = base(), b = base();
    a.tables.orders.columns[2] = col("total", "numeric(12,2)", { default: "0" });
    for (const s of [a, b]) {
      s.views.top = { kind: "view", def: " SELECT id\n   FROM public.big_orders;", comment: "top ones" };
      s.views.stats = { kind: "materialized view", def: " SELECT count(*) AS n\n   FROM public.users;", comment: null };
    }
    const r = diffSchemas(a, b);
    const at = (re) => idx(r, re);
    assert.ok(at(/drop view "public"."top"/) < at(/drop view "public"."big_orders"/));
    assert.ok(at(/drop view "public"."big_orders"/) < at(/"total" type numeric\(12,2\)/));
    assert.ok(at(/"total" type/) < at(/create view "public"."big_orders"/) && at(/create view "public"."big_orders"/) < at(/create view "public"."top"/));
    assert.ok(at(/create view "public"."top"/) < at(/comment on view "public"."top" is 'top ones'/));
    assert.equal(at(/stats/), -1, "unrelated matview untouched");
    has(r, /create view "public"."big_orders" as\nSELECT id, total\n   FROM "public".orders\n  WHERE total > 100::numeric$/);
    b.views.stats.def = " SELECT count(*) AS m\n   FROM public.users;";
    const r2 = diffSchemas(a, b);
    assert.ok(idx(r2, /drop materialized view "public"."stats"/) < idx(r2, /create materialized view "public"."stats"/));
    delete a.views.top;
    has(diffSchemas(a, b), /drop view "public"."top"/);
  }
  /* functions: replace, drop + create on return-type change (with dependent triggers), drop at the end */
  {
    const a = base(), b = base();
    a.functions["add_one(x integer)"].def = a.functions["add_one(x integer)"].def.replace("x + 1", "x + 2");
    let r = diffSchemas(a, b);
    assert.deepEqual(r.statements.map((s) => [s.action, s.kind, s.object]), [["alter", "function", "add_one"]]);
    assert.match(r.statements[0].sql, /^CREATE OR REPLACE FUNCTION "public"\.add_one/);
    a.functions["add_one(x integer)"].def = a.functions["add_one(x integer)"].def.replace("RETURNS integer", "RETURNS bigint");
    b.functions["trg()"] = { kind: "function", def: "CREATE OR REPLACE FUNCTION public.trg()\n RETURNS trigger\n LANGUAGE plpgsql\nAS $function$ begin return new; end $function$\n", comment: null };
    a.functions["trg()"] = { ...b.functions["trg()"] };
    a.functions["trg()"].def = a.functions["trg()"].def.replace("RETURNS trigger", "RETURNS event_trigger");
    for (const s of [a, b]) s.tables.users.triggers = [{ name: "users_tr", def: "CREATE TRIGGER users_tr BEFORE INSERT ON public.users FOR EACH ROW EXECUTE FUNCTION public.trg()", enabled: true }];
    b.functions["gone(a text)"] = { kind: "procedure", def: "CREATE OR REPLACE PROCEDURE public.gone(a text)\n LANGUAGE sql\nAS $procedure$ select 1 $procedure$\n", comment: null };
    r = diffSchemas(a, b);
    assert.ok(idx(r, /drop trigger "users_tr"/) < idx(r, /drop function "public"."trg"\(\)/));
    assert.ok(idx(r, /drop function "public"."trg"\(\)/) < idx(r, /FUNCTION "public"\.trg\(\)/) && idx(r, /FUNCTION "public"\.trg\(\)/) < idx(r, /CREATE TRIGGER users_tr/));
    has(r, /drop function "public"."add_one"\(x integer\)/);
    assert.equal(sqls(r).at(-1), 'drop procedure "public"."gone"(a text)');
    /* trigger enable/disable only */
    const c = base(), d = base();
    c.tables.users.triggers = [{ name: "t1", def: "CREATE TRIGGER t1 AFTER UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.trg()", enabled: false }];
    d.tables.users.triggers = [{ ...c.tables.users.triggers[0], enabled: true }];
    assert.deepEqual(sqls(diffSchemas(c, d)), ['alter table "public"."users" disable trigger "t1"']);
    assert.deepEqual(sqls(diffSchemas(c, base())), [c.tables.users.triggers[0].def.replace(/public\./g, '"public".'), 'alter table "public"."users" disable trigger "t1"']);
  }
  /* enums: new labels with position; removed/reordered → warning only; dropped type last */
  {
    const a = base(), b = base();
    a.enums.mood.labels = ["awful", "sad", "ok", "good", "happy", "ecstatic"];
    const r = diffSchemas(a, b);
    assert.deepEqual(sqls(r), [
      `alter type "public"."mood" add value 'awful' before 'sad'`,
      `alter type "public"."mood" add value 'good' after 'ok'`,
      `alter type "public"."mood" add value 'ecstatic' after 'happy'`,
    ]);
    a.enums.mood.labels = ["ok", "sad", "happy"];
    const r2 = diffSchemas(a, b);
    assert.equal(r2.statements.length, 0);
    assert.match(r2.warnings[0], /can't drop enum values/);
    delete a.enums.mood;
    a.tables.users.columns.push(col("m", "public.mood"));
    b.tables.users.columns.push(col("m", "text"));
    const r3 = diffSchemas(a, b);
    assert.equal(sqls(r3).at(-1), 'drop type "public"."mood"');
  }
  /* domains, sequences, extensions, comments */
  {
    const a = base(), b = base();
    a.domains.pos = { def: "CREATE DOMAIN public.pos AS integer CHECK (VALUE > 0)", comment: "positive" };
    b.domains.pos = { def: "CREATE DOMAIN public.pos AS integer CHECK (VALUE >= 0)", comment: null };
    a.sequences.order_no.def = "create sequence public.order_no as bigint increment by 5 start with 1";
    a.sequences.o2 = { def: "create sequence public.o2", ownedBy: "orders.id" };
    a.extensions = ["pgcrypto", "citext"];
    b.extensions = ["pgcrypto"];
    a.tables.users.comment = "people";
    a.tables.users.columns[1].comment = "it's \\ here";
    let r = diffSchemas(a, b);
    has(r, /^create extension if not exists "citext"$/);
    assert.ok(idx(r, /drop domain "public"."pos"/) < idx(r, /create domain "public"."pos" AS integer CHECK \(VALUE > 0\)/));
    has(r, /^alter sequence "public"."order_no" as bigint increment by 5 start with 1$/);
    has(r, /^create sequence "public"."o2"$/);
    has(r, /^alter sequence "public"."o2" owned by "public"."orders"."id"$/);
    has(r, /^comment on table "public"."users" is 'people'$/);
    has(r, /^comment on column "public"."users"."email" is E'it''s \\\\ here'$/);
    has(r, /^comment on domain "public"."pos" is 'positive'$/);
    b.tables.users.columns.push(col("p", "public.pos"));
    a.tables.users.columns.push(col("p", "public.pos"));
    r = diffSchemas(a, b);
    assert.equal(idx(r, /(drop|create) domain/), -1, "a used domain is never dropped");
    assert.ok(r.warnings.some((w) => /Domain pos differs/.test(w)));
    a.sequences = {};
    r = diffSchemas(a, b);
    const sd = r.statements.find((s) => /drop sequence "public"."order_no"/.test(s.sql));
    assert.ok(sd && sd.destructive);
    /* identity-owned sequences are never created or dropped explicitly */
    const c = base(), d = base();
    c.sequences.users_id_seq = { def: "create sequence public.users_id_seq", ownedBy: "users.id" };
    assert.deepEqual(sqls(diffSchemas(c, d)), []);
    assert.deepEqual(sqls(diffSchemas(d, c)), []);
  }
  /* partitioned tables are skipped with a warning; script format */
  {
    const a = base();
    a.tables.events = tbl([col("at", "date")], { kind: "partitioned", indexes: [{ name: "ev_ix", def: "CREATE INDEX ev_ix ON ONLY public.events USING btree (at)" }] });
    const r = diffSchemas(a, base());
    assert.equal(r.statements.length, 0);
    assert.match(r.warnings[0], /events is partitioned/);
    const b = base(), c = base();
    delete b.tables.users;
    b.tables.orders.constraints.pop();
    b.views = {};
    const res = diffSchemas(b, c);
    const sc = scriptOf(res);
    assert.match(sc, /^-- DB Studio schema diff/);
    assert.match(sc, /-- 3 statements, 1 destructive/);
    assert.match(sc, /;\n\n-- DESTRUCTIVE: drops table users and all its rows\ndrop table "public"."users";\n$/);
    assert.equal(sc.split(";\n\n").length, 3);
  }
  /* enum: the first new label goes before the first kept one (not a label that doesn't exist yet) */
  {
    const a = snap("public", { enums: { e: { labels: ["x", "y", "ok"], comment: null }, f: { labels: ["a"], comment: null } } });
    const b = snap("public", { enums: { e: { labels: ["ok"], comment: null }, f: { labels: [], comment: null } } });
    assert.deepEqual(sqls(diffSchemas(a, b)), [`alter type "public"."e" add value 'x' before 'ok'`, `alter type "public"."e" add value 'y' after 'x'`, `alter type "public"."f" add value 'a'`]);
  }
  /* an index backing an exclusion constraint is skipped even when the snapshot doesn't flag it */
  {
    const a = snap("public", { tables: { r: tbl([col("p", "tsrange")], { constraints: [{ name: "r_excl", type: "x", def: "EXCLUDE USING gist (p WITH &&)" }], indexes: [{ name: "r_excl", def: "CREATE INDEX r_excl ON public.r USING gist (p)", constraint: false }] }) } });
    assert.deepEqual(sqls(diffSchemas(a, snap("public"))), ['create table "public"."r" (\n  "p" tsrange\n)', 'alter table "public"."r" add constraint "r_excl" EXCLUDE USING gist (p WITH &&)']);
  }
  /* a default calling a function created by the same diff is set after the functions */
  {
    const a = base(), b = base();
    a.functions["next_ref()"] = { kind: "function", def: "CREATE OR REPLACE FUNCTION public.next_ref()\n RETURNS text\n LANGUAGE sql\nAS $function$ select 'r' $function$\n", comment: null };
    a.tables.orders.columns.push(col("ref", "text", { default: "public.next_ref()" }));
    a.tables.notes = tbl([col("ref", "text", { default: "public.next_ref()", nullable: false }), col("n", "integer", { default: "0" })]);
    const r = diffSchemas(a, b);
    has(r, /^create table "public"."notes" \(\n  "ref" text not null,\n  "n" integer default 0\n\)$/);
    has(r, /^alter table "public"."orders" add column "ref" text$/);
    const f = idx(r, /FUNCTION "public"\.next_ref/);
    assert.ok(f >= 0 && idx(r, /"notes" alter column "ref" set default "public".next_ref\(\)/) > f && idx(r, /"orders" alter column "ref" set default "public".next_ref\(\)/) > f, sqls(r).join("\n"));
  }
  console.log("schemadiff.mjs: all passed");
}

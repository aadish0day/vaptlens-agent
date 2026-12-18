/* Visual query builder (Phase 6, item 74). OWNER: plan agent. Contract: docs/dbconsole-phase6-contract.md */
import React, { useEffect, useMemo, useState } from "react";
import * as V from "@/ui";
import { api, type ForeignKey } from "./api";
import type { Ctx } from "./Studio";

/* GET /api/schema: every table with its columns, and every foreign key (so both join directions come from one call) */
type Col = { name: string; type: string; pk: boolean };
type T = { schema: string; name: string; kind: string; columns: Col[] };
type FK = ForeignKey & { schema: string; name: string };
type S = { tables: T[]; foreignKeys: FK[] };

/* one table in the query. `via`: how it joins an earlier one. reverse = this table holds the FK (it references `from`). */
export type Inst = { alias: string; key: string; via?: { from: string; fk: FK; reverse: boolean; left: boolean } };
export type QCol = { alias: string; col: string; as: string };
export type QFilter = { alias: string; col: string; op: string; value: string };
export type QOrder = { alias: string; col: string; desc: boolean };
export type Query = { insts: Inst[]; cols: QCol[]; filters: QFilter[]; order: QOrder[]; limit: string };

const OPS = ["=", "<>", "<", "<=", ">", ">=", "LIKE", "ILIKE", "IN", "IS NULL", "IS NOT NULL"];
const NUMERIC = /^(smallint|integer|bigint|numeric|decimal|real|double precision|money)\b/;
const tkey = (s: string, n: string) => s + "." + n;
/* identifiers always quoted, `"` doubled; literals quoted, `'` doubled; a number stays bare only against a numeric column */
export const qi = (s: string) => '"' + s.replace(/"/g, '""') + '"';
export const lit = (v: string, type = "") => (NUMERIC.test(type) && /^-?\d+(\.\d+)?$/.test(v.trim()) ? v.trim() : "'" + v.replace(/'/g, "''") + "'");

export function buildSql(q: Query, tables: Map<string, T>): string {
  if (!q.insts.length) return "";
  const t = (key: string) => tables.get(key);
  const typeOf = (alias: string, col: string) => t(q.insts.find((i) => i.alias === alias)?.key || "")?.columns.find((c) => c.name === col)?.type || "";
  const ref = (alias: string, col: string) => alias + "." + qi(col);
  const from = (i: Inst) => qi(t(i.key)!.schema) + "." + qi(t(i.key)!.name) + " AS " + i.alias;
  const lines = ["SELECT"];
  lines.push(q.cols.length ? q.cols.map((c) => "  " + ref(c.alias, c.col) + (c.as.trim() ? " AS " + qi(c.as.trim()) : "")).join(",\n") : "  *");
  lines.push("FROM " + from(q.insts[0]));
  for (const i of q.insts.slice(1)) {
    const v = i.via!;
    /* reverse: i holds the FK columns, `from` holds the referenced ones */
    const on = v.fk.columns.map((c, k) => (v.reverse ? ref(i.alias, c) + " = " + ref(v.from, v.fk.refColumns[k]) : ref(i.alias, v.fk.refColumns[k]) + " = " + ref(v.from, c))).join(" AND ");
    lines.push("  " + (v.left ? "LEFT JOIN " : "JOIN ") + from(i) + " ON " + on);
  }
  const where = q.filters
    .filter((f) => f.col && f.op)
    .map((f) => {
      const r = ref(f.alias, f.col), ty = typeOf(f.alias, f.col);
      if (f.op === "IS NULL" || f.op === "IS NOT NULL") return r + " " + f.op;
      if (f.op === "IN") return r + " IN (" + (f.value.split(",").map((x) => x.trim()).filter(Boolean).map((x) => lit(x, ty)).join(", ") || "NULL") + ")";
      return r + " " + f.op + " " + lit(f.value, /LIKE/.test(f.op) ? "" : ty);
    });
  if (where.length) lines.push("WHERE " + where.join("\n  AND "));
  if (q.order.length) lines.push("ORDER BY " + q.order.map((o) => ref(o.alias, o.col) + (o.desc ? " DESC" : "")).join(", "));
  const lim = parseInt(q.limit, 10);
  if (lim > 0) lines.push("LIMIT " + lim);
  return lines.join("\n") + ";";
}

const EMPTY: Query = { insts: [], cols: [], filters: [], order: [], limit: "100" };

/* modal: pick a table, join tables through foreign keys, choose columns, filters, order, limit → SQL text */
export function QueryBuilder(props: { ctx: Ctx; open: boolean; onClose: () => void; onInsert: (sql: string) => void }) {
  const [s, setS] = useState<S | null>(null);
  const [err, setErr] = useState("");
  const [q, setQ] = useState<Query>(EMPTY);
  const load = () => {
    setErr("");
    api<S>("schema").then(setS, (e) => setErr(e.message));
  };
  useEffect(() => {
    if (props.open && !s) load();
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps

  const tables = useMemo(() => new Map((s?.tables || []).map((t) => [tkey(t.schema, t.name), t])), [s]);
  const sql = useMemo(() => buildSql(q, tables), [q, tables]);
  const name = (i: Inst) => i.alias + " · " + (tables.get(i.key)?.name || i.key);

  /* joins offered from every table already in the query: its own FKs (→ parent) and FKs pointing at it (← child) */
  const offers = useMemo(() => {
    const out: { label: string; via: Inst["via"]; key: string }[] = [];
    for (const i of q.insts)
      for (const fk of s?.foreignKeys || []) {
        if (tkey(fk.schema, fk.name) === i.key) out.push({ key: tkey(fk.refSchema, fk.refTable), via: { from: i.alias, fk, reverse: false, left: false }, label: `${i.alias}.${fk.columns.join(", ")} → ${fk.refTable}` });
        if (tkey(fk.refSchema, fk.refTable) === i.key) out.push({ key: tkey(fk.schema, fk.name), via: { from: i.alias, fk, reverse: true, left: false }, label: `${fk.name}.${fk.columns.join(", ")} → ${i.alias}` });
      }
    return out;
  }, [q.insts, s]);

  const setBase = (key: string) => setQ({ ...EMPTY, limit: q.limit, insts: [{ alias: "t1", key }] });
  const addJoin = (n: number) => {
    const o = offers[n];
    let k = q.insts.length + 1;
    while (q.insts.some((i) => i.alias === "t" + k)) k++;
    setQ({ ...q, insts: [...q.insts, { alias: "t" + k, key: o.key, via: o.via }] });
  };
  /* removing a table removes the tables joined through it, and everything that used them */
  const removeInst = (alias: string) => {
    const gone = new Set([alias]);
    for (const i of q.insts) if (i.via && gone.has(i.via.from)) gone.add(i.alias); // insts are in join order
    const keep = <X extends { alias: string }>(xs: X[]) => xs.filter((x) => !gone.has(x.alias));
    setQ({ ...q, insts: q.insts.filter((i) => !gone.has(i.alias)), cols: keep(q.cols), filters: keep(q.filters), order: keep(q.order) });
  };
  const setVia = (alias: string, left: boolean) => setQ({ ...q, insts: q.insts.map((i) => (i.alias === alias && i.via ? { ...i, via: { ...i.via, left } } : i)) });
  const toggleCol = (alias: string, col: string, on: boolean) => setQ({ ...q, cols: on ? [...q.cols, { alias, col, as: "" }] : q.cols.filter((c) => !(c.alias === alias && c.col === col)) });
  const setAs = (alias: string, col: string, as: string) => setQ({ ...q, cols: q.cols.map((c) => (c.alias === alias && c.col === col ? { ...c, as } : c)) });
  const list = <K extends "filters" | "order">(k: K, xs: Query[K]) => setQ({ ...q, [k]: xs });

  /* every column of every table in the query, as "alias.col" select options */
  const colOpts = q.insts.flatMap((i) => (tables.get(i.key)?.columns || []).map((c) => ({ value: i.alias + "\u0000" + c.name, label: i.alias + "." + c.name + "  " + c.type })));
  const split = (v: string) => {
    const [alias, col] = v.split("\u0000");
    return { alias, col };
  };
  const close = () => {
    setQ(EMPTY);
    props.onClose();
  };

  return (
    <V.Modal
      open={props.open}
      onClose={close}
      title="Query builder"
      subtitle="Join tables through their foreign keys; the SQL updates as you go."
      width="var(--modal-width-lg)"
      footer={
        <>
          <V.Button variant="ghost" onClick={close}>
            Cancel
          </V.Button>
          <V.Button variant="primary" icon="terminal" disabled={!sql} onClick={() => (props.onInsert(sql), close())}>
            Open in editor
          </V.Button>
        </>
      }
    >
      {err ? (
        <V.StateView kind="error" title="Couldn’t load the schema" action={<V.Button icon="refresh" onClick={load}>Try again</V.Button>}>
          {err}
        </V.StateView>
      ) : !s ? (
        <div className="dbc-center">
          <V.Spinner size={20} label="Loading schema" showLabel />
        </div>
      ) : (
        <div className="dbc-qb">
          <section>
            <h3>Tables</h3>
            <div className="dbc-qb-row">
              <V.Select ariaLabel="Base table" placeholder="Pick a table…" filterable options={s.tables.map((t) => ({ value: tkey(t.schema, t.name), label: t.schema + "." + t.name }))} value={q.insts[0]?.key ?? null} onChange={setBase} />
              {q.insts.length ? <V.Select ariaLabel="Add a join" placeholder={offers.length ? "Join a related table…" : "No foreign keys to join"} disabled={!offers.length} filterable={offers.length > 8} options={offers.map((o, n) => ({ value: String(n), label: o.label }))} value={null} onChange={(v: string) => addJoin(+v)} /> : null}
            </div>
            {q.insts.slice(1).map((i) => (
              <div className="dbc-qb-row" key={i.alias}>
                <span className="dbc-mono dbc-grow">
                  {name(i)} <span className="dbc-faint">on {i.via!.reverse ? `${i.alias}.${i.via!.fk.columns.join(", ")} = ${i.via!.from}.${i.via!.fk.refColumns.join(", ")}` : `${i.alias}.${i.via!.fk.refColumns.join(", ")} = ${i.via!.from}.${i.via!.fk.columns.join(", ")}`}</span>
                </span>
                <V.Checkbox label="Keep rows without a match (LEFT)" checked={i.via!.left} onChange={(on: boolean) => setVia(i.alias, on)} />
                <V.Button size="sm" variant="ghost" icon="x" onClick={() => removeInst(i.alias)} aria-label={"Remove " + name(i)}>
                  Remove
                </V.Button>
              </div>
            ))}
          </section>

          {q.insts.length ? (
            <>
              <section>
                <h3>Columns {q.cols.length ? "" : <span className="dbc-faint">(none ticked: all, *)</span>}</h3>
                {q.insts.map((i) => (
                  <div className="dbc-qb-cols" key={i.alias} role="group" aria-label={"Columns of " + name(i)}>
                    {(tables.get(i.key)?.columns || []).map((c) => {
                      const on = q.cols.find((x) => x.alias === i.alias && x.col === c.name);
                      return (
                        <div className="dbc-qb-col" key={c.name}>
                          <V.Checkbox label={i.alias + "." + c.name} checked={!!on} onChange={(v: boolean) => toggleCol(i.alias, c.name, v)} />
                          {on ? <V.Input icon={false} className="dbc-mono" aria-label={"Alias for " + i.alias + "." + c.name} placeholder="alias" value={on.as} onChange={(e: any) => setAs(i.alias, c.name, e.target.value)} /> : null}
                        </div>
                      );
                    })}
                  </div>
                ))}
              </section>

              <section>
                <h3>Filters (all must match)</h3>
                {q.filters.map((f, n) => {
                  const set = (p: Partial<QFilter>) => list("filters", q.filters.map((x, m) => (m === n ? { ...x, ...p } : x)));
                  return (
                    <div className="dbc-qb-row" key={n}>
                      <V.Select ariaLabel="Filter column" filterable={colOpts.length > 8} options={colOpts} value={f.alias + "\u0000" + f.col} onChange={(v: string) => set(split(v))} />
                      <V.Select ariaLabel="Operator" options={OPS} value={f.op} onChange={(op: string) => set({ op })} />
                      {f.op.startsWith("IS ") ? null : <V.Input icon={false} className="dbc-mono" aria-label="Value" placeholder={f.op === "IN" ? "a, b, c" : "value"} value={f.value} onChange={(e: any) => set({ value: e.target.value })} />}
                      <V.IconButton size="sm" icon="x" label="Remove filter" onClick={() => list("filters", q.filters.filter((_, m) => m !== n))} />
                    </div>
                  );
                })}
                <div>
                  <V.Button size="sm" icon="plus" onClick={() => list("filters", [...q.filters, { ...split(colOpts[0].value), op: "=", value: "" }])}>
                    Add filter
                  </V.Button>
                </div>
              </section>

              <section>
                <h3>Order and limit</h3>
                {q.order.map((o, n) => {
                  const set = (p: Partial<QOrder>) => list("order", q.order.map((x, m) => (m === n ? { ...x, ...p } : x)));
                  return (
                    <div className="dbc-qb-row" key={n}>
                      <V.Select ariaLabel="Order by column" filterable={colOpts.length > 8} options={colOpts} value={o.alias + "\u0000" + o.col} onChange={(v: string) => set(split(v))} />
                      <V.Select ariaLabel="Direction" options={[{ value: "asc", label: "Ascending" }, { value: "desc", label: "Descending" }]} value={o.desc ? "desc" : "asc"} onChange={(v: string) => set({ desc: v === "desc" })} />
                      <V.IconButton size="sm" icon="x" label="Remove sort" onClick={() => list("order", q.order.filter((_, m) => m !== n))} />
                    </div>
                  );
                })}
                <div className="dbc-qb-row">
                  <V.Button size="sm" icon="plus" onClick={() => list("order", [...q.order, { ...split(colOpts[0].value), desc: false }])}>
                    Add sort
                  </V.Button>
                  <label className="dbc-qb-row">
                    <span>Limit</span>
                    <V.Input icon={false} type="number" min={0} className="dbc-num-sm" aria-label="Limit (empty or 0: no limit)" value={q.limit} onChange={(e: any) => setQ({ ...q, limit: e.target.value })} />
                  </label>
                </div>
              </section>
            </>
          ) : null}

          <section>
            <h3>SQL</h3>
            <pre className="dbc-qb-sql" aria-live="polite">
              {sql || "Pick a table to start."}
            </pre>
          </section>
        </div>
      )}
    </V.Modal>
  );
}

/* Results area pieces (Phase 6, items 62, 63, 70, 73). OWNER: results agent. Contract: docs/dbconsole-phase6-contract.md */
import React, { useEffect, useState } from "react";
import * as V from "@/ui";
import { browserSave, toCsv } from "@/app/lib/save";
import { fmtN, isLong, stamp, type Row, type StatementResult } from "./api";
import type { Ctx } from "./Studio";

/* ---------- 63: placeholders ---------- */

/* `:name` and `$1` placeholders outside strings, quoted identifiers, comments, $tag$ bodies and `::casts`.
   Returns the names in order of first use (`$n` as "$1", "$2"…) and the text with `:name` turned into `$n`. */
export function findParams(sql: string): { names: string[]; text: string; error?: string } {
  const named: string[] = [];
  let maxPos = 0, out = "", i = 0;
  const positions: [number, number, string][] = []; // [from, to, name] of :name tokens
  while (i < sql.length) {
    const c = sql[i], n = sql[i + 1];
    if (c === "'" || c === '"') {
      i++;
      while (i < sql.length && !(sql[i] === c && sql[i + 1] !== c)) i += sql[i] === c ? 2 : 1;
      i++;
    } else if (c === "-" && n === "-") {
      while (i < sql.length && sql[i] !== "\n") i++;
    } else if (c === "/" && n === "*") {
      const e = sql.indexOf("*/", i + 2);
      i = e < 0 ? sql.length : e + 2;
    } else if (c === ":" && n === ":") {
      i += 2;
    } else if (c === ":" && /[A-Za-z_]/.test(n || "")) {
      const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(i + 1))![0];
      positions.push([i, i + 1 + m.length, m]);
      if (!named.includes(m)) named.push(m);
      i += 1 + m.length;
    } else if (c === "$" && /\d/.test(n || "")) {
      const m = /^\d+/.exec(sql.slice(i + 1))![0];
      maxPos = Math.max(maxPos, Number(m));
      i += 1 + m.length;
    } else if (c === "$") {
      const tag = /^\$[A-Za-z_]?[A-Za-z0-9_]*\$/.exec(sql.slice(i));
      if (tag) {
        const e = sql.indexOf(tag[0], i + tag[0].length);
        i = e < 0 ? sql.length : e + tag[0].length;
      } else i++;
    } else i++;
  }
  if (named.length && maxPos) return { names: [], text: sql, error: "Use either :name or $1 placeholders, not both." };
  if (maxPos) return { names: Array.from({ length: maxPos }, (_, k) => "$" + (k + 1)), text: sql };
  let last = 0;
  for (const [from, to, name] of positions) {
    out += sql.slice(last, from) + "$" + (named.indexOf(name) + 1);
    last = to;
  }
  return { names: named, text: out + sql.slice(last) };
}

/* throws on failure; run with esbuild in a scratch script */
export function checkParams() {
  const eq = (a: unknown, b: unknown) => {
    if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(JSON.stringify(a) + " !== " + JSON.stringify(b));
  };
  eq(findParams("select :a, :b, :a"), { names: ["a", "b"], text: "select $1, $2, $1" });
  eq(findParams("select x::int, ':no', \":no\", $$ :no $$ -- :no\n/* :no */ from t where y = :yes").names, ["yes"]);
  eq(findParams("select a[1:2] from t").names, []);
  eq(findParams("select $2, $1").names, ["$1", "$2"]);
  eq(!!findParams("select $1, :a").error, true);
  eq(findParams("select $fn$ $1 $fn$").names, []);
}

type PVal = { v: string; null: boolean };
const PKEY = (tab: number) => "dbc-params-" + tab;

/* asks for one value per placeholder; values are remembered per query tab */
export function ParamsDialog(props: { ask: { names: string[]; tab: number } | null; onDone: (values: (string | null)[] | null) => void }) {
  const { ask } = props;
  const [vals, setVals] = useState<Record<string, PVal>>({});
  useEffect(() => {
    if (!ask) return;
    let saved: Record<string, PVal> = {};
    try {
      saved = JSON.parse(localStorage.getItem(PKEY(ask.tab)) || "{}") || {};
    } catch {}
    setVals(Object.fromEntries(ask.names.map((n) => [n, saved[n] || { v: "", null: false }])));
  }, [ask]);
  if (!ask) return null;
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    let saved: Record<string, PVal> = {};
    try {
      saved = JSON.parse(localStorage.getItem(PKEY(ask.tab)) || "{}") || {};
    } catch {}
    localStorage.setItem(PKEY(ask.tab), JSON.stringify({ ...saved, ...vals }));
    props.onDone(ask.names.map((n) => (vals[n]?.null ? null : vals[n]?.v ?? "")));
  };
  return (
    <V.Modal
      open
      title="Parameters"
      subtitle="Values are sent separately from the query, never pasted into it."
      onClose={() => props.onDone(null)}
      width="var(--modal-width-sm)"
      footer={
        <>
          <V.Button onClick={() => props.onDone(null)}>Cancel</V.Button>
          <V.Button variant="primary" icon="play" type="submit" form="dbc-params">Run</V.Button>
        </>
      }
    >
      <form id="dbc-params" className="dbc-params" onSubmit={submit}>
        {ask.names.map((n, i) => {
          const p = vals[n] || { v: "", null: false };
          const set = (x: Partial<PVal>) => setVals((s) => ({ ...s, [n]: { ...p, ...x } }));
          return (
            <div key={n} className="dbc-param">
              <label htmlFor={"dbc-p-" + i} className="dbc-mono">{n.startsWith("$") ? n : ":" + n}</label>
              <V.Input icon={false} id={"dbc-p-" + i} className="dbc-mono" autoFocus={i === 0} disabled={p.null} value={p.null ? "" : p.v} placeholder={p.null ? "NULL" : ""} onChange={(e: any) => set({ v: e.target.value })} />
              <V.Checkbox label="NULL" checked={p.null} onChange={(v: boolean) => set({ null: v })} />
            </div>
          );
        })}
      </form>
    </V.Modal>
  );
}

/* ---------- 62: one tab per statement ---------- */

const head = (s: string) => (/^\s*(\w+)/.exec(s)?.[1] || "statement").toLowerCase();
export const resultLabel = (r: StatementResult, i: number) =>
  `${i + 1} ${r.command ? r.command.toLowerCase() : head(r.sql)} · ` +
  (r.fields.length ? `${fmtN(r.rows.length)} row${r.rows.length === 1 ? "" : "s"}` : r.rowCount != null ? `${fmtN(r.rowCount)} affected` : "done");

export function ResultTabs(props: { results: StatementResult[]; active: number; onPick: (i: number) => void }) {
  const { results, active } = props;
  const pick = (i: number) => {
    props.onPick(i);
    setTimeout(() => document.getElementById("dbc-rt-" + i)?.focus());
  };
  return (
    <div
      className="dbc-rtabs"
      role="tablist"
      aria-label="Statement results"
      onKeyDown={(e) => {
        const n = results.length;
        if (e.key === "ArrowRight") pick((active + 1) % n);
        else if (e.key === "ArrowLeft") pick((active - 1 + n) % n);
        else if (e.key === "Home") pick(0);
        else if (e.key === "End") pick(n - 1);
        else return;
        e.preventDefault();
      }}
    >
      {results.map((r, i) => (
        <button key={i} id={"dbc-rt-" + i} type="button" role="tab" aria-selected={i === active} tabIndex={i === active ? 0 : -1} className={"dbc-rtab" + (i === active ? " is-active" : "")} title={r.sql} onClick={() => props.onPick(i)}>
          {resultLabel(r, i)}
          {r.capped ? <span className="dbc-faint"> · capped</span> : null}
        </button>
      ))}
    </div>
  );
}

/* the grid (or a message for statements without rows) for one result */
export function ResultGrid(props: { r: StatementResult; onView: (col: string, value: string) => void }) {
  const { r } = props;
  if (!r.fields.length)
    return (
      <V.StateView kind="all-clear" size="sm" title={r.command || "Done"}>
        {r.rowCount != null ? `${fmtN(r.rowCount)} row(s) affected.` : "Statement executed."}
      </V.StateView>
    );
  return (
    <>
      <table className="dbc-grid">
        <thead>
          <tr>
            <th className="dbc-num" scope="col">#</th>
            {r.fields.map((f, i) => <th key={i} scope="col"><span className="dbc-col">{f}</span></th>)}
          </tr>
        </thead>
        <tbody>
          {r.rows.map((row, i) => (
            <tr key={i}>
              <td className="dbc-num">{i + 1}</td>
              {r.fields.map((f, j) => {
                const v = row[f];
                return (
                  <td key={j} className={v == null ? "is-null" : ""} title={v == null ? "NULL" : v.slice(0, 500)} onDoubleClick={() => isLong(v) && props.onView(f, v!)}>
                    {v == null ? "NULL" : v}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      {!r.rows.length ? <p className="dbc-faint dbc-pad">No rows returned.</p> : null}
    </>
  );
}

/* ---------- 70: chart ---------- */

const MAX_POINTS = 2000, MAX_BARS = 50, MAX_SLICES = 10;
const KINDS = [
  { value: "bar", label: "Bar" },
  { value: "line", label: "Line" },
  { value: "scatter", label: "Scatter" },
  { value: "donut", label: "Donut" },
];
const num = (v: string | null) => (v == null || v.trim() === "" ? null : Number(v));
/* numeric = every non-null value is a finite number, and there is at least one */
export function numericCols(r: StatementResult) {
  const rows = r.rows.slice(0, MAX_POINTS);
  return r.fields.filter((f) => {
    let seen = false;
    for (const row of rows) {
      const n = num(row[f]);
      if (n == null) continue;
      if (!Number.isFinite(n)) return false;
      seen = true;
    }
    return seen;
  });
}
/* sum per label, biggest first; the rest folded into "Other" */
function grouped(rows: Row[], x: string, y: string, keep: number) {
  const m = new Map<string, number>();
  for (const row of rows) {
    const k = row[x] ?? "NULL";
    m.set(k, (m.get(k) || 0) + (num(row[y]) || 0));
  }
  const all = [...m].map(([label, value]) => ({ label, value }));
  if (all.length <= keep) return all;
  all.sort((a, b) => b.value - a.value);
  const rest = all.slice(keep - 1).reduce((a, d) => a + d.value, 0);
  return [...all.slice(0, keep - 1), { label: "Other", value: rest }];
}

export function ChartView(props: { r: StatementResult }) {
  const { r } = props;
  const nums = numericCols(r);
  const [kind, setKind] = useState("bar");
  const [x, setX] = useState(() => r.fields.find((f) => !nums.includes(f)) || r.fields[0]);
  const [ys, setYs] = useState<string[]>(() => nums.filter((f) => f !== x).slice(0, 1));
  const rows = r.rows.slice(0, MAX_POINTS);
  if (!nums.length) return <V.StateView kind="empty" size="sm" title="Nothing to chart">This result has no numeric column.</V.StateView>;
  const yCols = ys.filter((y) => r.fields.includes(y));
  const multi = kind === "line" || kind === "scatter";
  const y0 = yCols[0];
  let chart: React.ReactNode = null;
  if (!y0) chart = <p className="dbc-faint dbc-pad">Pick a Y column.</p>;
  else if (kind === "bar") chart = <V.BarChart data={grouped(rows, x, y0, MAX_BARS).map((d) => ({ ...d, value: Math.max(0, d.value) }))} label={`${y0} by ${x}`} static />;
  else if (kind === "donut")
    chart = <V.DonutChart data={grouped(rows, x, y0, MAX_SLICES).map((d, i) => ({ ...d, value: Math.max(0, d.value), color: `var(--chart-${(i % 6) + 1})` }))} label={`${y0} by ${x}`} legend static />;
  else if (kind === "line") chart = <V.LineChart labels={rows.map((row) => row[x] ?? "NULL")} series={yCols.map((y) => ({ label: y, values: rows.map((row) => num(row[y])) }))} label={yCols.join(", ") + " by " + x} static legend />;
  else chart = nums.includes(x) ? <Scatter rows={rows} x={x} ys={yCols} /> : <p className="dbc-faint dbc-pad">Scatter needs a numeric X column.</p>;
  return (
    <div className="dbc-chart">
      <div className="dbc-chartbar">
        <V.Select ariaLabel="Chart type" options={KINDS} value={kind} onChange={(v: string) => (setKind(v), v === "bar" || v === "donut" ? setYs(ys.slice(0, 1)) : null)} />
        <V.Select ariaLabel="X column" options={r.fields.map((f) => ({ value: f, label: "X: " + f }))} value={x} onChange={setX} />
        {multi ? (
          <fieldset className="dbc-ycols">
            <legend className="dbc-faint">Y</legend>
            {nums.map((f) => (
              <V.Checkbox key={f} label={f} checked={ys.includes(f)} onChange={(on: boolean) => setYs(on ? [...ys, f] : ys.filter((y) => y !== f))} />
            ))}
          </fieldset>
        ) : (
          <V.Select ariaLabel="Y column" options={nums.map((f) => ({ value: f, label: "Y: " + f }))} value={y0 || ""} onChange={(v: string) => setYs([v])} />
        )}
        {r.rows.length > MAX_POINTS ? <span className="dbc-faint">First {fmtN(MAX_POINTS)} rows</span> : null}
      </div>
      {chart}
    </div>
  );
}

/* V.ScatterChart is the CVSS chart (fixed 0–10 axis, severity rows), so plain X/Y points are drawn here */
function Scatter(props: { rows: Row[]; x: string; ys: string[] }) {
  const W = 480, H = 240, L = 48, B = 24, T = 8, R = 8;
  const pts = props.ys.flatMap((y, s) => props.rows.map((row) => [num(row[props.x]), num(row[y]), s] as const).filter((p) => p[0] != null && p[1] != null)) as [number, number, number][];
  const ext = (k: 0 | 1) => {
    let lo = Math.min(...pts.map((p) => p[k])), hi = Math.max(...pts.map((p) => p[k]));
    if (!(hi > lo)) (lo -= 1), (hi += 1);
    return [lo, hi];
  };
  if (!pts.length) return <p className="dbc-faint dbc-pad">No points with both values.</p>;
  const [x0, x1] = ext(0), [y0, y1] = ext(1);
  const X = (v: number) => L + ((W - L - R) * (v - x0)) / (x1 - x0);
  const Y = (v: number) => T + (H - T - B) * (1 - (v - y0) / (y1 - y0));
  const ticks = [0, 0.5, 1];
  const fmt = (v: number) => (Math.abs(v) >= 1000 ? v.toExponential(1) : String(Math.round(v * 100) / 100));
  return (
    <div className="vl-chart dbc-scatter">
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={`${props.ys.join(", ")} against ${props.x}`}>
        {ticks.map((t) => (
          <g key={t}>
            <line className="vl-grid" x1={L} x2={W - R} y1={Y(y0 + (y1 - y0) * t)} y2={Y(y0 + (y1 - y0) * t)} />
            <text className="vl-axis" x={L - 6} y={Y(y0 + (y1 - y0) * t) + 4} textAnchor="end">{fmt(y0 + (y1 - y0) * t)}</text>
            <text className="vl-axis" x={X(x0 + (x1 - x0) * t)} y={H - 6} textAnchor="middle">{fmt(x0 + (x1 - x0) * t)}</text>
          </g>
        ))}
        {pts.map((p, i) => (
          <circle key={i} className={"dbc-pt dbc-pt-" + ((p[2] % 6) + 1)} cx={X(p[0])} cy={Y(p[1])} r={3}>
            <title>{`${props.ys[p[2]]}: ${p[0]}, ${p[1]}`}</title>
          </circle>
        ))}
      </svg>
      {props.ys.length > 1 ? <V.ChartLegend items={props.ys.map((y, i) => ({ label: y, color: `var(--chart-${(i % 6) + 1})` }))} /> : null}
    </div>
  );
}

/* ---------- downloads: this page (CSV/JSON) and 73: every row, streamed by the server ---------- */

export function DownloadMenu(props: { ctx: Ctx; r: StatementResult; params?: (string | null)[] }) {
  const { ctx, r } = props;
  const [busy, setBusy] = useState("");
  async function all(format: "csv" | "json") {
    setBusy(format);
    try {
      const res = await fetch("/api/sql/export", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sql: r.sql, format, ...(props.params ? { params: props.params } : {}) }),
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.error || "Export failed (" + res.status + ")");
      }
      browserSave(ctx, `query-${stamp()}.${format}`, await res.blob());
    } catch (e: any) {
      ctx.toast({ title: "Download failed", message: e.message, tone: "danger" });
    }
    setBusy("");
  }
  return (
    <V.Popover
      triggerClassName="vl-btn vl-btn-secondary vl-btn-sm"
      trigger={<><V.Icon name="download" size={14} /><span className="dbc-hide-sm">Download</span></>}
      title="Download"
      align="end"
    >
      {(close: () => void) => (
        <div className="dbc-dlmenu">
          <p className="dbc-faint">Rows shown ({fmtN(r.rows.length)})</p>
          <V.Button size="sm" icon="download" onClick={() => (browserSave(ctx, `query-${stamp()}.csv`, toCsv([r.fields, ...r.rows.map((x) => r.fields.map((f) => x[f]))])), close?.())}>CSV</V.Button>
          <V.Button size="sm" icon="download" onClick={() => (browserSave(ctx, `query-${stamp()}.json`, JSON.stringify(r.rows, null, 2)), close?.())}>JSON</V.Button>
          <p className="dbc-faint">All rows (runs the statement again, read-only)</p>
          <V.Button size="sm" icon="download" loading={busy === "csv"} disabled={!!busy} onClick={() => all("csv")}>All rows as CSV</V.Button>
          <V.Button size="sm" icon="download" loading={busy === "json"} disabled={!!busy} onClick={() => all("json")}>All rows as JSON</V.Button>
        </div>
      )}
    </V.Popover>
  );
}

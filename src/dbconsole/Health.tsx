/* Health page (Phase 7, items 75, 76, 79, 80). OWNER: health agent. Contract: docs/dbconsole-phase7-contract.md
   Route #/health/<tab lower-case>. Advisor (GET /api/advisor), Maintenance (POST /api/maintenance, GET /api/autovacuum,
   reloptions through /api/ddl), Statistics (GET /api/stats?kind=indexes|tables|io). */
import React, { useEffect, useMemo, useState } from "react";
import * as V from "@/ui";
import { api, cancelled, fmtN, tableHash, type TableInfo } from "./api";
import { CodeCell, Failed, Loading, useLoad } from "./Database";
import { Field, FormDialog, useDdl, type Op } from "./Schema";
import type { Ctx } from "./Studio";

export const HEALTH_TABS = ["Advisor", "Maintenance", "Statistics"] as const;
export type HealthTab = (typeof HEALTH_TABS)[number];

type Viewing = { title: string; text: string } | null;
type Row = Record<string, any>;

/* a route the server doesn't have yet answers 404 "Not found": say so instead of a bare error */
const Problem = (p: { error: string; retry: () => void }) => (
  <Failed error={p.error === "Not found" ? "This DB Studio server doesn’t support this yet: update it." : p.error} retry={p.retry} />
);
const num = (v: any): number | null => (v == null || v === "" || isNaN(Number(v)) ? null : Number(v));
const when = (iso: any) => (iso ? new Date(iso).toLocaleString() : "never");
const latest = (a: any, b: any) => (!a ? b || null : !b ? a : Date.parse(a) > Date.parse(b) ? a : b);
const UNITS: Record<string, number> = { bytes: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3, tb: 1024 ** 4 };
/* "16 kB" (pg_size_pretty) or a byte count → bytes, for sorting */
function bytes(v: any): number | null {
  if (num(v) != null) return Number(v);
  const m = /^([\d.]+)\s*(bytes|kb|mb|gb|tb)$/i.exec(String(v ?? "").trim());
  return m ? Number(m[1]) * UNITS[m[2].toLowerCase()] : null;
}
const role = (ctx: Ctx) => ctx.session.user.role;
const canEdit = (ctx: Ctx) => !ctx.session.readOnly && role(ctx) !== "viewer";
const isAdmin = (ctx: Ctx) => !ctx.session.readOnly && role(ctx) === "admin";
const roNote = (ctx: Ctx) => (ctx.session.envReadOnly ? "Writes are disabled on this server (DBCONSOLE_READONLY)." : "Viewers can look but not change anything.");

export function HealthView(props: { ctx: Ctx; tab: HealthTab }) {
  const [viewing, setViewing] = useState<Viewing>(null);
  return (
    <>
      <div className="dbc-ph">
        <h2>Health</h2>
      </div>
      <div className="dbc-tabs">
        <V.Tabs tabs={HEALTH_TABS.map((label) => ({ label }))} value={props.tab} onChange={(t: HealthTab) => location.assign("#/health/" + t.toLowerCase())} label="Health views" />
      </div>
      <div className="dbc-structure">
        {props.tab === "Advisor" ? <AdvisorTab /> : props.tab === "Maintenance" ? <MaintenanceTab ctx={props.ctx} /> : <StatsTab view={setViewing} />}
      </div>
      <V.Drawer open={!!viewing} title={viewing?.title || ""} mono onClose={() => setViewing(null)} footer={viewing ? <V.CopyButton text={viewing.text} /> : null}>
        {viewing ? <pre className="dbc-pre">{viewing.text}</pre> : null}
      </V.Drawer>
    </>
  );
}

/* ---------- Advisor (76) ---------- */
type Level = "error" | "warning" | "info";
type AdvItem = { id: string; level: Level; category: string; title: string; detail: string; object?: { schema: string; name: string; kind: string }; fix?: string; doc?: string };
const LEVELS: { level: Level; label: string; tone: string }[] = [
  { level: "error", label: "Errors", tone: "danger" },
  { level: "warning", label: "Warnings", tone: "signal" },
  { level: "info", label: "Suggestions", tone: "neutral" },
];
const LINKABLE = /^(table|partitioned|partitioned table|view|matview|materialized view|mat\. view|foreign)$/i;

/* writes the SQL into a new SQL editor tab (SqlView reads localStorage "dbc-tabs" on mount) and opens the editor */
function openInSql(sql: string, name: string) {
  let st: { tabs: { id: number; name: string; sql: string }[]; active: number } | null = null;
  try {
    st = JSON.parse(localStorage.getItem("dbc-tabs") || "null");
  } catch {
    st = null;
  }
  if (!st?.tabs?.length) {
    const old = localStorage.getItem("dbc-sql"); // the single-editor query SqlView would turn into tab 1
    st = { tabs: old != null ? [{ id: 1, name: "Query 1", sql: old }] : [], active: 1 };
  }
  const id = Math.max(0, ...st.tabs.map((t) => t.id)) + 1;
  st.tabs.push({ id, name, sql });
  st.active = id;
  localStorage.setItem("dbc-tabs", JSON.stringify(st));
  location.assign("#/sql");
}

function AdvisorTab() {
  const { data, error, busy, load } = useLoad<{ items: AdvItem[] }>("advisor");
  const [cat, setCat] = useState("");
  const items = data?.items || [];
  const cats = useMemo(() => [...new Set(items.map((i) => i.category))].sort(), [items]);
  const shown = cat ? items.filter((i) => i.category === cat) : items;
  if (error) return <Problem error={error} retry={load} />;
  if (!data) return <Loading label="Checking the database" />;
  return (
    <section aria-label="Advisor">
      <div className="dbc-toolbar is-flat">
        <V.Select
          ariaLabel="Category"
          value={cat}
          onChange={setCat}
          options={[{ value: "", label: `All categories (${items.length})` }, ...cats.map((c) => ({ value: c, label: `${c} (${items.filter((i) => i.category === c).length})` }))]}
        />
        <V.IconButton icon="refresh" label="Check again" title="Check again" onClick={load} disabled={busy} />
        <span className="dbc-grow" />
        <span className="dbc-faint dbc-hide-sm">Fixes are suggestions: nothing runs until you run it.</span>
      </div>
      {!shown.length ? (
        <V.StateView kind="empty" title="Nothing to fix">
          {cat ? "No findings in this category." : "The advisor found no problems in this database."}
        </V.StateView>
      ) : (
        LEVELS.map(({ level, label, tone }) => {
          const list = shown.filter((i) => (i.level || "info") === level);
          if (!list.length) return null;
          return (
            <div key={level} className="dbc-hl-group">
              <h3>
                {label} <V.CountBadge count={list.length} tone={tone} label={label.toLowerCase()} />
              </h3>
              <ul className="dbc-hl-list">
                {list.map((it, i) => <AdvisorItem key={(it.id || "") + i} it={it} showCat={!cat && cats.length > 1} />)}
              </ul>
            </div>
          );
        })
      )}
    </section>
  );
}

/* showCat: the category tag says something only when the list mixes categories */
function AdvisorItem({ it, showCat }: { it: AdvItem; showCat: boolean }) {
  const o = it.object;
  const objName = o ? (o.schema ? o.schema + "." : "") + o.name : "";
  return (
    <li>
      <details className={"dbc-hl-item is-" + (it.level || "info")}>
        <summary>
          <V.Icon name="chevron-right" size={12} className="dbc-hl-chev" />
          <span className="dbc-hl-dot" aria-hidden="true" />
          <span className="dbc-hl-title">{it.title}</span>
          {showCat ? <span className="dbc-badge dbc-hide-sm">{it.category}</span> : null}
          {objName && !it.title.includes(objName) ? <span className="dbc-faint dbc-mono dbc-hide-sm">{objName}</span> : null}
        </summary>
        <div className="dbc-hl-body">
          {it.detail ? <p className="dbc-prewrap">{it.detail}</p> : null}
          {o ? (
            <p>
              {o.kind || "object"}{" "}
              {o.schema && LINKABLE.test(o.kind || "") ? <a className="dbc-mono" href={tableHash(o.schema, o.name)}>{objName}</a> : <span className="dbc-mono">{objName}</span>}
            </p>
          ) : null}
          {it.fix ? (
            <>
              <pre className="dbc-pre dbc-sqlpreview">{it.fix}</pre>
              <div className="dbc-toolbar is-flat">
                <V.CopyButton text={it.fix} />
                <V.Button icon="terminal" onClick={() => openInSql(it.fix!, "Advisor fix")}>Open in SQL editor</V.Button>
              </div>
            </>
          ) : null}
          {it.doc ? <p><V.ExternalLink href={it.doc}>Documentation</V.ExternalLink></p> : null}
        </div>
      </details>
    </li>
  );
}

/* ---------- Maintenance (75) + autovacuum (79) ---------- */
type Action = "vacuum" | "vacuum_full" | "analyze" | "reindex";
const ACTIONS: { id: Action; label: string; admin?: boolean; what: string; locks: string }[] = [
  { id: "vacuum", label: "Vacuum", what: "Marks space held by deleted and updated rows as reusable and refreshes the visibility map. The file doesn’t shrink.", locks: "Reads and writes carry on. Only other maintenance and schema changes on the table wait." },
  { id: "vacuum_full", label: "Vacuum full", admin: true, what: "Rewrites the table into a new file and gives the freed space back to the operating system. Needs free disk space about the size of the table.", locks: "Locks the table completely: every read and write waits until it finishes." },
  { id: "analyze", label: "Analyze", what: "Samples rows to refresh the statistics the query planner uses to pick plans.", locks: "Reads and writes carry on." },
  { id: "reindex", label: "Reindex", what: "Rebuilds the indexes from scratch, removing index bloat or corruption.", locks: "Blocks writes to the table, and reads that use its indexes, until it finishes. Concurrently avoids that, but takes longer." },
];
type Ran = { label: string; ms: number; notices: string[] };
type ActRow = { id: string; at: string; action: string; target: string | null; detail: string | null; ok: boolean; error: string | null };

function MaintenanceTab(props: { ctx: Ctx }) {
  const { ctx } = props;
  const admin = isAdmin(ctx);
  const [tables, setTables] = useState<TableInfo[] | null>(null);
  const [target, setTarget] = useState(""); // "schema.name", or "*" = whole database
  const [action, setAction] = useState<Action>("vacuum");
  const [verbose, setVerbose] = useState(false);
  const [conc, setConc] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ran, setRan] = useState<Ran | null>(null);
  const [err, setErr] = useState("");
  const [recent, setRecent] = useState<ActRow[]>([]);
  const loadRecent = () => api<{ rows?: ActRow[] }>("activity?action=maintenance&limit=10").then((d) => setRecent(d.rows || []), () => setRecent([]));
  useEffect(() => {
    api<{ tables: TableInfo[] }>("tables").then(
      (d) => {
        const t = (d.tables || []).filter((x) => x.kind === "r" || x.kind === "p" || x.kind === "m");
        setTables(t);
        /* start on the app's own data, not DB Studio's dbconsole.* tables that sort first */
        const first = t.find((x) => x.schema !== "dbconsole") || t[0];
        setTarget((cur) => cur || (first ? first.schema + "." + first.name : admin ? "*" : ""));
      },
      (e) => {
        setTables([]);
        setErr(e.message);
      },
    );
    loadRecent();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const table = tables?.find((t) => t.schema + "." + t.name === target) || null;
  const act = ACTIONS.find((a) => a.id === action)!;
  const whole = target === "*";
  const allowed = canEdit(ctx) && (admin || (!whole && !act.admin));
  const reason = !canEdit(ctx) ? roNote(ctx) : !allowed ? (whole ? "Only admins can run maintenance on the whole database." : "Only admins can run Vacuum full: it locks the table.") : "";

  async function run() {
    setBusy(true);
    setErr("");
    const label = act.label + (whole ? " (whole database)" : " " + target) + (action === "reindex" && conc ? " concurrently" : "");
    try {
      const body: Record<string, any> = { action: action === "vacuum_full" ? "vacuum" : action, full: action === "vacuum_full", verbose, concurrently: action === "reindex" && conc };
      if (table) Object.assign(body, { schema: table.schema, name: table.name });
      const r = await api<{ ok: boolean; ms?: number; notices?: string[] }>("maintenance", body);
      setRan({ label, ms: r.ms ?? 0, notices: r.notices || [] });
      ctx.toast({ title: label + ": done" });
      loadRecent();
    } catch (e: any) {
      if (!cancelled(e)) setErr(e.message === "Not found" ? "This DB Studio server doesn’t support maintenance yet: update it." : e.message + (e.detail ? "\n" + e.detail : ""));
    }
    setBusy(false);
  }

  if (!tables) return <Loading label="Loading tables" />;
  return (
    <>
      <section aria-labelledby="dbc-hl-maint" className="dbc-hl-maint">
        <h3 id="dbc-hl-maint">Run maintenance</h3>
        {!canEdit(ctx) ? <V.Alert tone="info">{roNote(ctx)}</V.Alert> : null}
        <div className="dbc-hl-form">
          <Field label="Table" id="dbc-hl-target" hint={admin ? undefined : "admins can also pick the whole database"}>
            <V.Select
              ariaLabel="Table"
              value={target}
              onChange={(v: string) => { setTarget(v); setRan(null); }}
              options={[...(admin ? [{ value: "*", label: "Whole database" }] : []), ...tables.map((t) => ({ value: t.schema + "." + t.name, label: t.schema + "." + t.name }))]}
            />
          </Field>
          <Field label="Action" id="dbc-hl-action">
            <V.Select ariaLabel="Action" value={action} onChange={(v: Action) => { setAction(v); setRan(null); }} options={ACTIONS.map((a) => ({ value: a.id, label: a.label + (a.admin && !admin ? " (admin)" : "") }))} />
          </Field>
          <div className="dbc-hl-opts">
            <V.Checkbox label="Verbose (show progress notices)" checked={verbose} onChange={setVerbose} />
            {action === "reindex" ? <V.Checkbox label="Concurrently (no blocking lock, slower)" checked={conc} onChange={setConc} /> : null}
          </div>
        </div>
        <dl className="dbc-hl-explain">
          <dt>What it does</dt>
          <dd>{act.what}</dd>
          <dt>What it locks</dt>
          <dd>{action === "reindex" && conc ? "Reads and writes carry on; it builds new indexes alongside the old ones and swaps them in." : act.locks}</dd>
          {whole ? (
            <>
              <dt>Scope</dt>
              <dd>Every table in the database, one after another. This can take a long time (stops after 30 minutes).</dd>
            </>
          ) : null}
        </dl>
        <div className="dbc-toolbar is-flat">
          <V.Button variant={action === "vacuum_full" ? "danger" : "primary"} icon="play" loading={busy} disabled={!allowed || !target || busy} onClick={run}>Run {act.label.toLowerCase()}</V.Button>
          {reason && canEdit(ctx) ? <span className="dbc-faint">{reason}</span> : null}
          {!tables.length && !admin ? <span className="dbc-faint">No tables in this database.</span> : null}
        </div>
        {err ? <V.Alert tone="error"><span className="dbc-prewrap">{err}</span></V.Alert> : null}
        {ran ? (
          <div className="dbc-hl-result" role="status">
            <p><b>{ran.label}</b> finished in {fmtN(Math.round(ran.ms))} ms.</p>
            {ran.notices.length ? <pre className="dbc-pre dbc-hl-notices">{ran.notices.join("\n")}</pre> : <p className="dbc-faint">No notices{verbose ? "" : " (turn on Verbose to see progress)"}.</p>}
          </div>
        ) : null}
      </section>
      {table ? <AutovacuumPanel key={target} ctx={ctx} schema={table.schema} name={table.name} partitioned={table.kind === "p"} /> : null}
      {recent.length ? (
        <section aria-labelledby="dbc-hl-recent">
          <h3 id="dbc-hl-recent">Recent maintenance</h3>
          <ul className="dbc-deflist">
            {recent.map((r) => (
              <li key={r.id}>
                <span className="dbc-defname">{r.target || r.detail || r.action}</span> <span className="dbc-faint">{when(r.at)}</span>{" "}
                {r.ok ? <span className="dbc-badge is-ok">ok</span> : <span className="dbc-badge is-signal">failed</span>}
                {r.detail && r.target ? <code>{r.detail}</code> : null}
                {r.error ? <code>{r.error}</code> : null}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </>
  );
}

type Av = {
  options: Record<string, string>;
  defaults: Record<string, string>;
  stats: { last_vacuum: string | null; last_autovacuum: string | null; last_analyze: string | null; last_autoanalyze: string | null; n_dead_tup: any; n_live_tup: any; vacuum_count: any; autovacuum_count: any; analyze_count?: any; autoanalyze_count?: any } | null;
};
/* table storage parameters the ddl agent's set_reloptions accepts (autovacuum_*, fillfactor) */
const AV_KEYS = [
  "autovacuum_enabled", "autovacuum_vacuum_threshold", "autovacuum_vacuum_scale_factor", "autovacuum_vacuum_insert_threshold", "autovacuum_vacuum_insert_scale_factor",
  "autovacuum_analyze_threshold", "autovacuum_analyze_scale_factor", "autovacuum_vacuum_cost_delay", "autovacuum_vacuum_cost_limit",
  "autovacuum_freeze_min_age", "autovacuum_freeze_max_age", "autovacuum_freeze_table_age", "fillfactor",
];
/* the server-wide setting behind a table option */
function defaultOf(d: Record<string, string>, k: string) {
  const alt = k === "autovacuum_enabled" ? "autovacuum" : k === "fillfactor" ? "" : k.replace(/^autovacuum_freeze_(min|table)_age$/, "vacuum_freeze_$1_age");
  return d[k] ?? (alt ? d[alt] : undefined) ?? (k === "fillfactor" ? "100" : "—");
}
const literal = (v: string): string | number | boolean => (/^(true|false|on|off)$/i.test(v) ? /^(true|on)$/i.test(v) : num(v) != null ? Number(v) : v);

function AutovacuumPanel(props: { ctx: Ctx; schema: string; name: string; partitioned?: boolean }) {
  const { ctx, schema, name } = props;
  const q = new URLSearchParams({ schema, name });
  const { data, error, load } = useLoad<Av>("autovacuum?" + q);
  const ddl = useDdl(ctx);
  const [edit, setEdit] = useState<Record<string, string> | null>(null);
  const opts = data?.options || {};
  const defs = data?.defaults || {};
  const keys = [...AV_KEYS, ...Object.keys(opts).filter((k) => !AV_KEYS.includes(k))];
  const s = data?.stats;
  const live = num(s?.n_live_tup) || 0, dead = num(s?.n_dead_tup) || 0;

  function submit() {
    if (!edit) return;
    const set: Record<string, any> = {};
    const reset: string[] = [];
    for (const k of keys) {
      const v = (edit[k] ?? "").trim();
      if (v && v !== (opts[k] ?? "")) set[k] = literal(v);
      else if (!v && opts[k] != null) reset.push(k);
    }
    const ops: Op[] = [];
    if (Object.keys(set).length) ops.push({ op: "set_reloptions", schema, name, options: set });
    if (reset.length) ops.push({ op: "reset_reloptions", schema, name, keys: reset });
    if (!ops.length) return setEdit(null);
    setEdit(null);
    ddl.open({ ops, title: "Autovacuum settings for " + schema + "." + name, after: () => load() });
  }

  return (
    <section aria-labelledby="dbc-hl-av">
      <h3 id="dbc-hl-av">Autovacuum: <span className="dbc-mono">{schema}.{name}</span></h3>
      {error ? (
        <Problem error={error} retry={load} />
      ) : !data ? (
        <Loading label="Loading autovacuum settings" />
      ) : (
        <>
          <div className="dbc-stats">
            <div className="dbc-stat"><span className="dbc-stat-label">Live rows</span><span className="dbc-stat-value">{fmtN(live)}</span></div>
            <div className="dbc-stat">
              <span className="dbc-stat-label">Dead rows</span>
              <span className="dbc-stat-value">{fmtN(dead)}</span>
              <span className="dbc-faint">{live + dead ? ((100 * dead) / (live + dead)).toFixed(1) + "% of all" : "—"}</span>
            </div>
            <div className="dbc-stat">
              <span className="dbc-stat-label">Last vacuum</span>
              <span className="dbc-stat-value">{when(latest(s?.last_vacuum, s?.last_autovacuum))}</span>
              <span className="dbc-faint">{fmtN(s?.vacuum_count ?? 0)} manual · {fmtN(s?.autovacuum_count ?? 0)} auto</span>
            </div>
            <div className="dbc-stat">
              <span className="dbc-stat-label">Last analyze</span>
              <span className="dbc-stat-value">{when(latest(s?.last_analyze, s?.last_autoanalyze))}</span>
              <span className="dbc-faint">{fmtN(s?.analyze_count ?? 0)} manual · {fmtN(s?.autoanalyze_count ?? 0)} auto</span>
            </div>
          </div>
          <div className="dbc-toolbar is-flat">
            <span className="dbc-faint">{Object.keys(opts).length ? Object.keys(opts).length + " setting(s) overridden for this table." : "This table uses the server defaults."}</span>
            <span className="dbc-grow" />
            {props.partitioned ? (
              <span className="dbc-faint">A partitioned table holds no rows itself: set autovacuum on each partition.</span>
            ) : canEdit(ctx) ? (
              <V.Button icon="edit" onClick={() => setEdit(Object.fromEntries(keys.map((k) => [k, opts[k] ?? ""])))}>Edit settings</V.Button>
            ) : (
              <span className="dbc-faint">{roNote(ctx)}</span>
            )}
          </div>
          <div className="dbc-gridwrap is-boxed">
            <table className="dbc-grid">
              <thead>
                <tr>
                  <th scope="col"><span className="dbc-col">Setting</span></th>
                  <th scope="col"><span className="dbc-col">This table</span></th>
                  <th scope="col"><span className="dbc-col">Server default</span></th>
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k} className={opts[k] != null ? "dbc-hl-set" : undefined}>
                    <td className="dbc-mono">{k}</td>
                    <td className="dbc-mono">{opts[k] ?? <span className="dbc-faint">default</span>}</td>
                    <td className="dbc-mono dbc-faint">{defaultOf(defs, k)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <FormDialog open={!!edit} title={"Autovacuum: " + schema + "." + name} onClose={() => setEdit(null)} onSubmit={submit} wide>
        <p className="dbc-faint">Leave a field blank to use the server default.</p>
        <div className="dbc-hl-avform">
          {edit
            ? keys.map((k) => (
                <Field key={k} label={k} id={"dbc-hl-av-" + k} hint={"default " + defaultOf(defs, k)}>
                  <V.Input icon={false} id={"dbc-hl-av-" + k} className="dbc-mono" value={edit[k]} placeholder={defaultOf(defs, k)} onChange={(e) => setEdit({ ...edit, [k]: e.target.value })} />
                </Field>
              ))
            : null}
        </div>
      </FormDialog>
      {ddl.modal}
    </section>
  );
}

/* ---------- Statistics (80) ---------- */
type Col = { key: string; label: string; num?: boolean; val: (r: Row) => number | string | null; cell?: (r: Row) => React.ReactNode; td?: (r: Row) => React.ReactNode };
type SortState = { key: string; dir: "asc" | "desc" };

function SortTable(p: { cols: Col[]; rows: Row[]; initial: SortState; rowClass?: (r: Row) => string | undefined; caption: string }) {
  const [sort, setSort] = useState<SortState>(p.initial);
  const sorted = useMemo(() => {
    const col = p.cols.find((c) => c.key === sort.key) || p.cols[0];
    const m = sort.dir === "asc" ? 1 : -1;
    return [...p.rows].sort((a, b) => {
      const x = col.val(a), y = col.val(b);
      if (x == null || y == null) return x == null ? (y == null ? 0 : 1) : -1; // empty last
      return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y))) * m;
    });
  }, [p.rows, p.cols, sort]);
  return (
    <div className="dbc-gridwrap is-boxed">
      <table className="dbc-grid">
        <caption className="dbc-hl-sr">{p.caption}</caption>
        <thead>
          <tr>
            {p.cols.map((c) => (
              <th key={c.key} scope="col" className={c.num ? "dbc-num" : undefined} aria-sort={sort.key === c.key ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}>
                <button type="button" className="dbc-sort" onClick={() => setSort(sort.key === c.key ? { key: c.key, dir: sort.dir === "asc" ? "desc" : "asc" } : { key: c.key, dir: c.num ? "desc" : "asc" })}>
                  <span className="dbc-col">
                    {c.label}
                    {sort.key === c.key ? <V.Icon name={sort.dir === "asc" ? "arrow-up" : "arrow-down"} size={12} /> : null}
                  </span>
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((r, i) => (
            <tr key={i} className={p.rowClass?.(r)}>
              {p.cols.map((c) => (c.td ? <React.Fragment key={c.key}>{c.td(r)}</React.Fragment> : <td key={c.key} className={c.num ? "dbc-num" : undefined}>{c.cell ? c.cell(r) : c.val(r) == null ? "—" : c.num ? fmtN(c.val(r) as number) : String(c.val(r))}</td>))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const STAT_KINDS = ["Indexes", "Tables", "I/O"] as const;
const KIND_PARAM: Record<string, string> = { Indexes: "indexes", Tables: "tables", "I/O": "io" };
const sch = (r: Row) => r.schemaname ?? r.schema ?? "";
const rel = (r: Row) => r.relname ?? r.table ?? r.name ?? "";
const tableCell = (r: Row) => <a className="dbc-mono" href={tableHash(sch(r), rel(r))}>{sch(r)}.{rel(r)}</a>;
/* same rule as the advisor: 0 scans on an index of 1 MB or more. Smaller ones show 0 scans because Postgres reads
   small tables sequentially, which says the table is small, not that the index is useless */
const isUnused = (r: Row) => num(r.idx_scan) === 0 && !(r.unique === true || r.unique === "true" || r.primary === true) && (num(r.size_bytes) || 0) >= 1048576;
/* hit ratio 0..100 from block counts, else the server's ratio (0..1 or 0..100) */
function hitPct(r: Row): number | null {
  const hit = (num(r.heap_blks_hit) || 0) + (num(r.idx_blks_hit) || 0) + (num(r.toast_blks_hit) || 0);
  const read = (num(r.heap_blks_read) || 0) + (num(r.idx_blks_read) || 0) + (num(r.toast_blks_read) || 0);
  if (hit + read) return (100 * hit) / (hit + read);
  const h = num(r.hit_ratio ?? r.ratio);
  return h == null ? null : h <= 1 ? h * 100 : h;
}
const ago = (r: Row, a: string, b: string) => latest(r[a], r[b]);

type StatKind = (typeof STAT_KINDS)[number];
function StatsTab(props: { view: (v: Viewing) => void }) {
  const [kind, setKind] = useState<StatKind>("Indexes");
  return <StatsKind key={kind} kind={kind} setKind={setKind} view={props.view} />; // fresh load per kind: no old rows under new columns
}
function StatsKind(props: { kind: StatKind; setKind: (k: StatKind) => void; view: (v: Viewing) => void }) {
  const { kind, setKind } = props;
  const [q, setQ] = useState("");
  const { data, error, busy, load } = useLoad<{ rows?: Row[]; statsReset?: string | null }>("stats?kind=" + KIND_PARAM[kind]);
  const all = data?.rows || [];
  const ql = q.trim().toLowerCase();
  const rows = ql ? all.filter((r) => [sch(r), rel(r), r.indexrelname, r.index].some((v) => v && String(v).toLowerCase().includes(ql))) : all;

  const cols: Col[] =
    kind === "Indexes"
      ? [
          {
            key: "index", label: "Index", val: (r) => r.indexrelname ?? r.index ?? "",
            cell: (r) => (
              <span className="dbc-hl-idx">
                <span className="dbc-mono">{r.indexrelname ?? r.index}</span>
                {r.unique === true || r.unique === "true" ? <span className="dbc-badge">unique</span> : null}
                {isUnused(r) ? <span className="dbc-badge is-signal">unused</span> : null}
              </span>
            ),
          },
          { key: "table", label: "Table", val: (r) => sch(r) + "." + rel(r), cell: tableCell },
          { key: "scans", label: "Scans", num: true, val: (r) => num(r.idx_scan) },
          { key: "read", label: "Tuples read", num: true, val: (r) => num(r.idx_tup_read) },
          { key: "fetch", label: "Tuples fetched", num: true, val: (r) => num(r.idx_tup_fetch) },
          { key: "size", label: "Size", num: true, val: (r) => bytes(r.size_bytes ?? r.size), cell: (r) => r.size ?? "—" },
          { key: "def", label: "Definition", val: (r) => r.definition ?? r.def ?? "", td: (r) => <CodeCell text={r.definition ?? r.def ?? ""} title={r.indexrelname ?? r.index ?? "Index"} view={props.view} /> },
        ]
      : kind === "Tables"
        ? [
            { key: "table", label: "Table", val: (r) => sch(r) + "." + rel(r), cell: tableCell },
            { key: "seq", label: "Seq scans", num: true, val: (r) => num(r.seq_scan) },
            { key: "idx", label: "Index scans", num: true, val: (r) => num(r.idx_scan) },
            {
              key: "idxpct", label: "Index use", num: true,
              val: (r) => { const s = num(r.seq_scan) || 0, i = num(r.idx_scan) || 0; return s + i ? (100 * i) / (s + i) : null; },
              cell: (r) => { const s = num(r.seq_scan) || 0, i = num(r.idx_scan) || 0; return s + i ? Math.round((100 * i) / (s + i)) + "%" : "—"; },
            },
            { key: "live", label: "Live rows", num: true, val: (r) => num(r.n_live_tup) },
            {
              key: "dead", label: "Dead rows", num: true, val: (r) => num(r.n_dead_tup),
              cell: (r) => { const l = num(r.n_live_tup) || 0, d = num(r.n_dead_tup) || 0; return <span className={l + d && d / (l + d) > 0.2 ? "dbc-hl-warn" : undefined}>{fmtN(d)}{l + d ? <span className="dbc-faint"> ({Math.round((100 * d) / (l + d))}%)</span> : null}</span>; },
            },
            { key: "ins", label: "Inserted", num: true, val: (r) => num(r.n_tup_ins) },
            { key: "upd", label: "Updated", num: true, val: (r) => num(r.n_tup_upd) },
            { key: "del", label: "Deleted", num: true, val: (r) => num(r.n_tup_del) },
            { key: "vac", label: "Last vacuum", val: (r) => { const t = ago(r, "last_vacuum", "last_autovacuum"); return t ? Date.parse(t) : null; }, cell: (r) => when(ago(r, "last_vacuum", "last_autovacuum")) },
            { key: "ana", label: "Last analyze", val: (r) => { const t = ago(r, "last_analyze", "last_autoanalyze"); return t ? Date.parse(t) : null; }, cell: (r) => when(ago(r, "last_analyze", "last_autoanalyze")) },
          ]
        : [
            { key: "table", label: "Table", val: (r) => sch(r) + "." + rel(r), cell: tableCell },
            {
              key: "ratio", label: "Cache hit ratio", val: hitPct,
              cell: (r) => { const p = hitPct(r); return p == null ? <span className="dbc-faint">no reads yet</span> : <div className="dbc-hl-bar"><V.ProgressBar value={p} tone={p < 90 ? "warn" : undefined} ariaLabel={"Cache hit ratio " + sch(r) + "." + rel(r)} valueText={p.toFixed(1) + "%"} showValue /></div>; },
            },
            { key: "hh", label: "Heap hit", num: true, val: (r) => num(r.heap_blks_hit) },
            { key: "hr", label: "Heap read", num: true, val: (r) => num(r.heap_blks_read) },
            { key: "ih", label: "Index hit", num: true, val: (r) => num(r.idx_blks_hit) },
            { key: "ir", label: "Index read", num: true, val: (r) => num(r.idx_blks_read) },
            { key: "th", label: "Toast hit", num: true, val: (r) => num(r.toast_blks_hit) },
            { key: "tr", label: "Toast read", num: true, val: (r) => num(r.toast_blks_read) },
          ];
  const initial: SortState = kind === "Indexes" ? { key: "scans", dir: "asc" } : kind === "Tables" ? { key: "seq", dir: "desc" } : { key: "ratio", dir: "asc" };
  const unused = kind === "Indexes" ? all.filter(isUnused).length : 0;

  return (
    <section aria-label="Statistics">
      <div className="dbc-toolbar is-flat">
        <V.SegmentedControl options={STAT_KINDS as unknown as string[]} value={kind} onChange={(k: StatKind) => setKind(k)} label="Statistics kind" />
        <V.Input icon={false} aria-label="Filter by table or index" placeholder="Filter by name" value={q} onChange={(e) => setQ(e.target.value)} className="dbc-hl-filter" />
        <V.IconButton icon="refresh" label="Refresh" title="Refresh" onClick={load} disabled={busy} />
        <span className="dbc-grow" />
        {data ? <span className="dbc-faint">Counted since {data.statsReset ? new Date(data.statsReset).toLocaleString() : "the server started"}</span> : null}
      </div>
      {kind === "Indexes" && unused ? (
        <p className="dbc-faint">{unused} index{unused === 1 ? " of 1 MB or more has" : "es of 1 MB or more have"} never been scanned in that time. Unused indexes cost writes and space; check replicas and rare reports before dropping them.</p>
      ) : null}
      {error ? (
        <Problem error={error} retry={load} />
      ) : !data ? (
        <Loading label="Loading statistics" />
      ) : !rows.length ? (
        <V.StateView kind="empty" title={ql ? "No matches" : "No statistics yet"}>{ql ? "Nothing matches that name." : "There are no user tables or indexes to report on."}</V.StateView>
      ) : (
        <SortTable cols={cols} rows={rows} initial={initial} caption={kind + " statistics"} rowClass={kind === "Indexes" ? (r) => (isUnused(r) ? "dbc-hl-unused" : undefined) : undefined} />
      )}
    </section>
  );
}

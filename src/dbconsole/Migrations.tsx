/* Migrations page (Phase 5): schema diff, migration history, data compare, schema export. OWNER: ui agent.
   Route #/migrate/<tab lower-case>. Contract: docs/dbconsole-phase5-contract.md */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import * as V from "@/ui";
import { browserSave } from "@/app/lib/save";
import { api, cancelled, fmtN, stamp, type Row } from "./api";
import { CodeCell, Failed, Grid, Loading } from "./Database";
import { Field, Text } from "./Schema";
import type { Ctx } from "./Studio";

export const MIGRATE_TABS = ["Diff", "History", "Compare", "Export"] as const;
export type MigrateTab = (typeof MIGRATE_TABS)[number];

type Viewing = { title: string; text: string } | null;
type Branches = { main: string; current: string; branches: { name: string }[] };
type Stmt = { sql: string; object: string; kind: string; action: "create" | "alter" | "drop"; destructive: boolean; note?: string };
type DiffResult = { statements: Stmt[]; warnings: string[]; script: string; hash: string; fromLabel: string; toLabel: string };
type Mig = { id: string; at: string; username: string; database: string; source: string; label: string | null; sql: string };
type Side = { mode: "Table" | "Query"; db: string; schema: string; name: string; sql: string };
type CompareResult = {
  columns: string[]; onlyLeft: Row[]; onlyRight: Row[]; changed: { key: Row; left: Row; right: Row; cols: string[] }[];
  same: number; truncated: boolean; capped?: boolean; columnsOnlyLeft?: string[]; columnsOnlyRight?: string[];
  counts?: { same: number; changed: number; onlyLeft: number; onlyRight: number };
};

/* a missing route (server not updated yet) or an odd answer becomes an inline error, never a crash */
const explain = (e: any) => (e?.status === 404 && e.message === "Not found" ? "This DB Studio server doesn’t support this yet: update it." : e?.message || String(e));
function need<T>(d: any, key: string): T {
  if (!d || d[key] === undefined) throw new Error(d?.error || "Unexpected answer from the server");
  return d as T;
}
/* a .sql file as text: refuses error JSON and the HTML page a proxy might answer with */
async function fetchSql(url: string, fallback: string) {
  const res = await fetch(url);
  const type = res.headers.get("content-type") || "";
  if (!res.ok || /json|html/.test(type)) {
    const d = /json/.test(type) ? await res.json().catch(() => ({})) : {};
    throw new Error(explain({ status: res.status, message: d.error || "Request failed (" + res.status + ")" }));
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") || "")?.[1] || fallback + "-" + stamp() + ".sql";
  return { name, text: await res.text() };
}
const canWrite = (ctx: Ctx) => ctx.session.user.role === "admin" && !ctx.session.readOnly;

/* databases (main + branches) and the schema / table names of the open database, for pickers */
function usePickLists() {
  const [dbs, setDbs] = useState<string[]>([]);
  const [main, setMain] = useState("");
  const [schemas, setSchemas] = useState<string[]>([]);
  const [tables, setTables] = useState<{ schema: string; name: string }[]>([]);
  useEffect(() => {
    api<Branches>("branches").then((d) => { setMain(d.main); setDbs([d.main, ...d.branches.map((b) => b.name)]); }, () => {});
    api<{ tables: { schema: string; name: string }[] }>("tables").then((d) => setTables(d.tables || []), () => {});
    api<{ schemas?: { name: string }[] }>("objects").then((d) => setSchemas((d.schemas || []).map((s) => s.name)), () => {});
  }, []);
  const allSchemas = useMemo(() => [...new Set([...schemas, ...tables.map((t) => t.schema)])].sort(), [schemas, tables]);
  return { dbs, main, schemas: allSchemas, tables };
}
type Lists = ReturnType<typeof usePickLists>;

function DbPick(p: { id: string; lists: Lists; value: string; set: (v: string) => void }) {
  const opts = p.lists.dbs.length ? p.lists.dbs : p.value ? [p.value] : [];
  return (
    <Field label="Database" id={p.id}>
      <V.Select ariaLabel="Database" options={opts.map((d) => ({ value: d, label: d + (d === p.lists.main ? " (main)" : "") }))} value={p.value} onChange={p.set} />
    </Field>
  );
}

export function MigrationsView(props: { ctx: Ctx; tab: MigrateTab }) {
  const [viewing, setViewing] = useState<Viewing>(null);
  const lists = usePickLists();
  return (
    <>
      <div className="dbc-ph">
        <h2>Migrations</h2>
      </div>
      <div className="dbc-tabs">
        <V.Tabs tabs={MIGRATE_TABS.map((label) => ({ label }))} value={props.tab} onChange={(t: MigrateTab) => location.assign("#/migrate/" + t.toLowerCase())} label="Migration views" />
      </div>
      <datalist id="dbc-mg-schemas">{lists.schemas.map((s) => <option key={s} value={s} />)}</datalist>
      <div className="dbc-structure">
        {props.tab === "Diff" ? <DiffTab ctx={props.ctx} lists={lists} /> : props.tab === "History" ? <HistoryTab ctx={props.ctx} lists={lists} view={setViewing} /> : props.tab === "Compare" ? <CompareTab lists={lists} /> : <ExportTab ctx={props.ctx} lists={lists} />}
      </div>
      <V.Drawer open={!!viewing} title={viewing?.title || ""} mono onClose={() => setViewing(null)} footer={viewing ? <V.CopyButton text={viewing.text} /> : null}>
        {viewing ? <pre className="dbc-pre">{viewing.text}</pre> : null}
      </V.Drawer>
    </>
  );
}

/* ---------- Diff ---------- */
function Endpoint(p: { id: string; title: string; hint: string; lists: Lists; db: string; setDb: (v: string) => void; schema: string; setSchema: (v: string) => void }) {
  return (
    <fieldset className="dbc-mg-side">
      <legend>{p.title} <span className="dbc-faint">{p.hint}</span></legend>
      <DbPick id={p.id + "-db"} lists={p.lists} value={p.db} set={p.setDb} />
      <Field label="Schema" id={p.id + "-schema"}>
        <Text id={p.id + "-schema"} value={p.schema} set={p.setSchema} list="dbc-mg-schemas" required />
      </Field>
    </fieldset>
  );
}

function DiffTab(props: { ctx: Ctx; lists: Lists }) {
  const { ctx, lists } = props;
  const [fromDb, setFromDb] = useState("");
  const [toDb, setToDb] = useState("");
  const [fromSchema, setFromSchema] = useState("public");
  const [toSchema, setToSchema] = useState("public");
  const [d, setD] = useState<DiffResult | null>(null);
  const [pick, setPick] = useState<Set<number>>(new Set());
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");
  useEffect(() => {
    // default: the first branch (where changes were tried) → main
    if (!lists.main || fromDb) return;
    setFromDb(lists.dbs[1] || lists.main);
    setToDb(lists.main);
  }, [lists.main]); // eslint-disable-line react-hooks/exhaustive-deps
  const body = { from: { db: fromDb || undefined, schema: fromSchema.trim() }, to: { db: toDb || undefined, schema: toSchema.trim() } };
  const sameSide = (fromDb || lists.main) === (toDb || lists.main) && fromSchema.trim() === toSchema.trim();

  async function compare() {
    setBusy("diff");
    setErr("");
    try {
      const r = need<DiffResult>(await api("diff", body), "statements");
      r.warnings = r.warnings || [];
      setD(r);
      setPick(new Set(r.statements.map((_, i) => i)));
    } catch (e: any) {
      setD(null);
      setErr(explain(e));
    }
    setBusy("");
  }
  async function apply() {
    if (!d) return;
    const n = pick.size;
    if (!(await ctx.confirm(`Apply ${n} statement${n === 1 ? "" : "s"} to ${d.toLabel}?`, "They run on the target in one transaction: if one fails, nothing changes. Download a backup first if you might need the old structure.", "Apply"))) return;
    setBusy("apply");
    setErr("");
    try {
      const expect = d.hash; // the server fingerprints the script it showed; apply recomputes and compares
      await api("diff/apply", { ...body, script: d.script, pick: [...pick].sort((a, b) => a - b), expect });
      ctx.toast({ title: "Applied to " + d.toLabel });
      ctx.refreshTables();
      await compare();
    } catch (e: any) {
      if (!cancelled(e)) setErr(e.status === 409 ? "The schemas changed since you looked: compare again." : explain(e));
    }
    setBusy("");
  }
  const groups = useMemo(() => {
    const m = new Map<string, { s: Stmt; i: number }[]>();
    d?.statements.forEach((s, i) => m.set(s.object, [...(m.get(s.object) || []), { s, i }])); // keep the original index: pick refers to it
    return [...m];
  }, [d]);
  const toggle = (i: number, on: boolean) => setPick((cur) => { const n = new Set(cur); on ? n.add(i) : n.delete(i); return n; });
  const destructive = d ? d.statements.filter((s) => s.destructive).length : 0;

  return (
    <section className="dbc-set">
      <p className="dbc-muted">Typical use: make a branch (Database → Backups), change it, then diff branch → main to get the migration script.</p>
      <form className="dbc-mg-pair" onSubmit={(e) => { e.preventDefault(); compare(); }}>
        <Endpoint id="dbc-df-from" title="Source" hint="what you want" lists={lists} db={fromDb} setDb={setFromDb} schema={fromSchema} setSchema={setFromSchema} />
        <Endpoint id="dbc-df-to" title="Target" hint="what to change" lists={lists} db={toDb} setDb={setToDb} schema={toSchema} setSchema={setToSchema} />
        {/* the same schema on both sides can only ever be "identical": say what to pick instead */}
        <div className="dbc-row">
          <V.Button type="submit" variant="primary" icon="columns" loading={busy === "diff"} disabled={sameSide} title={sameSide ? "Pick two different sides to compare" : undefined}>Compare</V.Button>
          {sameSide ? <span className="dbc-faint">{lists.dbs.length > 1 ? "Pick a different database or schema on one side." : "Both sides are the same. Make a branch (Database → Backups) or pick another schema to compare."}</span> : null}
        </div>
      </form>
      {err ? <V.Alert tone="error">{err}</V.Alert> : null}
      {d ? (
        <>
          {d.warnings.length ? (
            <V.Alert tone="warning" title="Check before applying">
              <ul className="dbc-mg-list">{d.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
            </V.Alert>
          ) : null}
          {!d.statements.length ? (
            <V.Alert tone="success" title="Identical">{d.toLabel} already matches {d.fromLabel}.</V.Alert>
          ) : (
            <>
              <h3>
                {d.statements.length} statement{d.statements.length === 1 ? "" : "s"} <span className="dbc-faint">{d.fromLabel} → {d.toLabel}{destructive ? ` · ${destructive} destructive` : ""}</span>
              </h3>
              <ul className="dbc-mg-stmts">
                {groups.map(([obj, items]) => (
                  <li key={obj}>
                    <b className="dbc-mono">{obj}</b>
                    {items.map(({ s, i }) => (
                      <div key={i} className={"dbc-mg-stmt" + (s.destructive ? " is-destructive" : "")}>
                        {canWrite(ctx) ? <V.Checkbox label={<span className="vl-sr">Include statement {i + 1}</span>} checked={pick.has(i)} onChange={(on: boolean) => toggle(i, on)} /> : null}
                        <div className="dbc-mg-stmtbody">
                          <span className="dbc-row">
                            <span className="dbc-badge">{s.action} {s.kind}</span>
                            {s.destructive ? <span className="dbc-badge is-signal">destructive</span> : null}
                            {s.note ? <span className="dbc-faint">{s.note}</span> : null}
                          </span>
                          <code>{s.sql}</code>
                        </div>
                      </div>
                    ))}
                  </li>
                ))}
              </ul>
              <h3>Script</h3>
              <pre className="dbc-pre dbc-mg-script" tabIndex={0} aria-label="Migration script">{d.script}</pre>
              <div className="dbc-row">
                <V.CopyButton text={d.script} />
                <V.Button icon="download" onClick={() => browserSave(ctx, "migration-" + stamp() + ".sql", d.script)}>Download .sql</V.Button>
                {canWrite(ctx) ? (
                  <V.Button variant={destructive ? "danger" : "primary"} icon="play" loading={busy === "apply"} disabled={!pick.size} onClick={apply}>
                    Apply {pick.size === d.statements.length ? "" : `${pick.size} of ${d.statements.length} `}to target
                  </V.Button>
                ) : null}
              </div>
            </>
          )}
        </>
      ) : null}
    </section>
  );
}

/* ---------- History ---------- */
const PAGE = 50;
function HistoryTab(props: { ctx: Ctx; lists: Lists; view: (v: Viewing) => void }) {
  const { ctx, lists } = props;
  const [database, setDatabase] = useState("");
  const [rows, setRows] = useState<Mig[] | null>(null);
  const [more, setMore] = useState(false);
  const [err, setErr] = useState("");
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState("");
  const admin = canWrite(ctx);
  const fetchPage = useCallback(async (before?: string) => {
    try {
      const qs = new URLSearchParams({ limit: String(PAGE) });
      if (before) qs.set("before", before);
      if (database) qs.set("database", database);
      const d = need<{ rows: Mig[] }>(await api("migrations?" + qs), "rows");
      setRows((cur) => (before && cur ? [...cur, ...d.rows] : d.rows));
      setMore(d.rows.length === PAGE);
      setErr("");
    } catch (e: any) {
      setErr(explain(e));
    }
  }, [database]);
  useEffect(() => {
    setRows(null);
    setSel(new Set());
    fetchPage();
  }, [fetchPage]);

  async function exportSql(range: boolean) {
    setBusy(range ? "range" : "all");
    try {
      const qs = new URLSearchParams();
      if (database) qs.set("database", database);
      if (range && from.trim()) qs.set("from", from.trim());
      if (range && to.trim()) qs.set("to", to.trim());
      const f = await fetchSql("/api/migrations/export?" + qs, "migrations");
      browserSave(ctx, f.name, f.text);
    } catch (e: any) {
      ctx.toast({ title: "Export failed", message: explain(e), tone: "danger" });
    }
    setBusy("");
  }
  async function remove() {
    if (!(await ctx.confirm(`Delete ${sel.size} migration record${sel.size === 1 ? "" : "s"}?`, "Only the history entries are removed; the database structure doesn’t change.", "Delete"))) return;
    try {
      await api("migrations", { action: "delete", ids: [...sel] });
      ctx.toast({ title: "Deleted " + sel.size });
      setSel(new Set());
      fetchPage();
    } catch (e: any) {
      if (!cancelled(e)) ctx.toast({ title: "Couldn’t delete", message: explain(e), tone: "danger" });
    }
  }
  const toggle = (id: string, on: boolean) => setSel((cur) => { const n = new Set(cur); on ? n.add(id) : n.delete(id); return n; });

  return (
    <section className="dbc-set">
      {rows && !rows.length && !database ? null : <div className="dbc-row">
        <V.Select ariaLabel="Database" value={database} onChange={setDatabase} options={[{ value: "", label: "All databases" }, ...lists.dbs.map((d) => ({ value: d, label: d }))]} />
        <V.IconButton icon="refresh" label="Refresh" onClick={() => fetchPage()} />
        {admin && sel.size ? <V.Button icon="trash" variant="ghost" onClick={remove}>Delete {sel.size}</V.Button> : null}
      </div>}
      {rows && rows.length ? <form className="dbc-row" onSubmit={(e) => { e.preventDefault(); exportSql(true); }}>
        <V.Button icon="download" loading={busy === "all"} onClick={() => exportSql(false)}>Export all</V.Button>
        <label className="dbc-inline">from #<V.Input icon={false} type="number" min={1} className="dbc-num-sm" aria-label="First migration number" value={from} onChange={(e) => setFrom(e.target.value)} /></label>
        <label className="dbc-inline">to #<V.Input icon={false} type="number" min={1} className="dbc-num-sm" aria-label="Last migration number" value={to} onChange={(e) => setTo(e.target.value)} /></label>
        <V.Button type="submit" variant="ghost" icon="download" loading={busy === "range"} disabled={!from.trim() && !to.trim()}>Export range</V.Button>
      </form> : null}
      {err ? <Failed error={err} retry={() => fetchPage()} /> : rows == null ? <Loading label="Loading migrations" /> : rows.length ? (
        <>
          <Grid head={[...(admin ? [""] : []), "#", "When", "User", "Database", "Source", "Label", "SQL"]} num={admin ? [1] : [0]}>
            {rows.map((r) => (
              <tr key={r.id}>
                {admin ? <td><V.Checkbox label={<span className="vl-sr">Select migration {r.id}</span>} checked={sel.has(r.id)} onChange={(on: boolean) => toggle(r.id, on)} /></td> : null}
                <td className="dbc-num">{r.id}</td>
                <td className="dbc-faint" title={r.at}>{new Date(r.at).toLocaleString()}</td>
                <td>{r.username}</td>
                <td>{r.database}</td>
                <td><span className="dbc-badge">{r.source}</span></td>
                <td>{r.label || <span className="dbc-faint">—</span>}</td>
                <CodeCell text={r.sql} title={`Migration ${r.id} · ${r.source}`} view={props.view} />
              </tr>
            ))}
          </Grid>
          {more ? <V.Button onClick={() => fetchPage(rows[rows.length - 1].id)}>Load more</V.Button> : null}
        </>
      ) : (
        <div className="dbc-mg-empty"><V.StateView
          kind="empty"
          illustration="inbox-zero"
          title={database ? `No migrations for ${database}` : "No migrations yet"}
          action={database ? <V.Button variant="ghost" onClick={() => setDatabase("")}>Show all databases</V.Button> : <div className="dbc-row"><V.Button icon="git-branch" onClick={() => location.assign("#/migrate/diff")}>Compare schemas</V.Button><V.Button variant="ghost" icon="terminal" onClick={() => location.assign("#/sql")}>Open SQL editor</V.Button></div>}
        >
          Every schema change made in DB Studio is recorded here as a numbered migration: table and column edits, applied diffs and DDL run in the SQL editor. Export them as a .sql file to replay elsewhere.
        </V.StateView></div>
      )}
    </section>
  );
}

/* ---------- Compare ---------- */
function SideForm(p: { id: string; title: string; lists: Lists; side: Side; set: (s: Side) => void }) {
  const { side, set } = p;
  const names = p.lists.tables.filter((t) => t.schema === side.schema.trim()).map((t) => t.name);
  return (
    <fieldset className="dbc-mg-side">
      <legend>{p.title}</legend>
      <V.ToggleButtonGroup label={p.title + " kind"} options={["Table", "Query"]} value={side.mode} onChange={(mode: Side["mode"]) => set({ ...side, mode })} />
      <DbPick id={p.id + "-db"} lists={p.lists} value={side.db} set={(db) => set({ ...side, db })} />
      {side.mode === "Table" ? (
        <>
          <Field label="Schema" id={p.id + "-schema"}><Text id={p.id + "-schema"} value={side.schema} set={(schema) => set({ ...side, schema })} list="dbc-mg-schemas" required /></Field>
          <Field label="Table" id={p.id + "-name"}>
            <Text id={p.id + "-name"} value={side.name} set={(name) => set({ ...side, name })} list={p.id + "-tables"} required />
            <datalist id={p.id + "-tables"}>{names.map((n) => <option key={n} value={n} />)}</datalist>
          </Field>
        </>
      ) : (
        <Field label="Query" id={p.id + "-sql"} hint="one select, read-only">
          <V.Textarea id={p.id + "-sql"} className="dbc-mg-sql" rows={6} spellCheck={false} value={side.sql} required onChange={(e: any) => set({ ...side, sql: e.target.value })} />
        </Field>
      )}
    </fieldset>
  );
}
const sideBody = (s: Side) => (s.mode === "Table" ? { db: s.db || undefined, schema: s.schema.trim(), name: s.name.trim() } : { db: s.db || undefined, sql: s.sql });

function CompareTab(props: { lists: Lists }) {
  const { lists } = props;
  const blank: Side = { mode: "Table", db: "", schema: "public", name: "", sql: "" };
  const [left, setLeft] = useState<Side>(blank);
  const [right, setRight] = useState<Side>(blank);
  const [key, setKey] = useState("");
  const [d, setD] = useState<CompareResult | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!lists.main) return;
    setLeft((s) => (s.db ? s : { ...s, db: lists.main }));
    setRight((s) => (s.db ? s : { ...s, db: lists.dbs[1] || lists.main }));
  }, [lists.main]); // eslint-disable-line react-hooks/exhaustive-deps
  const bothTables = left.mode === "Table" && right.mode === "Table";

  async function run() {
    setBusy(true);
    setErr("");
    try {
      const k = key.split(",").map((x) => x.trim()).filter(Boolean);
      const r = need<CompareResult>(await api("compare", { left: sideBody(left), right: sideBody(right), key: k }), "columns");
      setD({ ...r, onlyLeft: r.onlyLeft || [], onlyRight: r.onlyRight || [], changed: r.changed || [] });
    } catch (e: any) {
      setD(null);
      setErr(explain(e));
    }
    setBusy(false);
  }
  const RowGrid = (p: { rows: Row[]; label: string }) =>
    p.rows.length ? (
      <Grid head={d!.columns}>{p.rows.map((r, i) => <tr key={i}>{d!.columns.map((c) => <Cell key={c} v={r[c]} />)}</tr>)}</Grid>
    ) : <p className="dbc-faint">No rows only on the {p.label}.</p>;

  return (
    <section className="dbc-set">
      <form className="dbc-mg-pair" onSubmit={(e) => { e.preventDefault(); run(); }}>
        <SideForm id="dbc-cp-l" title="Left" lists={lists} side={left} set={setLeft} />
        <SideForm id="dbc-cp-r" title="Right" lists={lists} side={right} set={setRight} />
        <div className="dbc-mg-key">
          <Field label="Key columns" id="dbc-cp-key" hint={bothTables ? "comma-separated; empty = primary key" : "comma-separated; required for queries"}>
            <Text id="dbc-cp-key" value={key} set={setKey} placeholder={bothTables ? "primary key" : "id"} required={!bothTables} />
          </Field>
          <V.Button type="submit" variant="primary" icon="columns" loading={busy}>Compare</V.Button>
        </div>
      </form>
      {err ? <V.Alert tone="error">{err}</V.Alert> : null}
      {d ? (
        <>
          <div className="dbc-stats">
            {([["Same", d.same], ["Changed", d.counts?.changed ?? d.changed.length], ["Only left", d.counts?.onlyLeft ?? d.onlyLeft.length], ["Only right", d.counts?.onlyRight ?? d.onlyRight.length]] as [string, number][]).map(([l, n]) => (
              <div key={l} className="dbc-stat"><div className="dbc-stat-label">{l}</div><div className="dbc-stat-value">{fmtN(n)}</div></div>
            ))}
          </div>
          {d.truncated ? <V.Alert tone="warning">Not everything was compared: a side has more rows than can be read (50 000), so the counts cover only the rows read.</V.Alert> : null}
          {d.capped ? <p className="dbc-faint">Each list below shows the first 500 rows.</p> : null}
          {d.columnsOnlyLeft?.length || d.columnsOnlyRight?.length ? (
            <p className="dbc-faint">
              Not compared:{d.columnsOnlyLeft?.length ? ` only left ${d.columnsOnlyLeft.join(", ")}` : ""}{d.columnsOnlyRight?.length ? ` · only right ${d.columnsOnlyRight.join(", ")}` : ""}
            </p>
          ) : null}
          <h3>Changed <span className="dbc-faint">{d.changed.length}</span></h3>
          {d.changed.length ? (
            <Grid head={["", ...d.columns]}>
              {d.changed.map((c, i) => (
                <React.Fragment key={i}>
                  <tr className="dbc-mg-pairtop">
                    <th scope="row" className="dbc-faint">left</th>
                    {d.columns.map((col) => <Cell key={col} v={c.left[col]} cls={c.cols.includes(col) ? "dbc-diff-old" : undefined} />)}
                  </tr>
                  <tr>
                    <th scope="row" className="dbc-faint">right</th>
                    {d.columns.map((col) => <Cell key={col} v={c.right[col]} cls={c.cols.includes(col) ? "dbc-diff-new" : undefined} />)}
                  </tr>
                </React.Fragment>
              ))}
            </Grid>
          ) : <p className="dbc-faint">No changed rows.</p>}
          <h3>Only left <span className="dbc-faint">{d.onlyLeft.length}</span></h3>
          <RowGrid rows={d.onlyLeft} label="left" />
          <h3>Only right <span className="dbc-faint">{d.onlyRight.length}</span></h3>
          <RowGrid rows={d.onlyRight} label="right" />
        </>
      ) : null}
    </section>
  );
}
const Cell = (p: { v: string | null | undefined; cls?: string }) => (
  <td className={p.cls}>{p.v == null ? <span className="dbc-faint">null</span> : p.v}</td>
);

/* ---------- Export ---------- */
const PREVIEW_LINES = 400;
function ExportTab(props: { ctx: Ctx; lists: Lists }) {
  const { ctx, lists } = props;
  const [db, setDb] = useState("");
  const [schema, setSchema] = useState("public");
  const [got, setGot] = useState<{ name: string; text: string; key: string } | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (!db && lists.main) setDb(lists.main); }, [lists.main]); // eslint-disable-line react-hooks/exhaustive-deps
  const key = new URLSearchParams({ schema: schema.trim(), ...(db ? { db } : {}) }).toString();

  async function load(save: boolean) {
    setErr("");
    let r = got && got.key === key ? got : null;
    if (!r) {
      setBusy(true);
      try {
        r = { ...(await fetchSql("/api/schema-sql?" + key, "schema")), key };
        setGot(r);
      } catch (e: any) {
        setErr(explain(e));
      }
      setBusy(false);
    }
    if (r && save) browserSave(ctx, r.name, r.text);
  }
  const lines = got ? got.text.split("\n") : [];
  return (
    <section className="dbc-set">
      <p className="dbc-muted">The DDL of one schema (structure only, no data, no owners or grants): a starting point for a fresh database or a review.</p>
      <form className="dbc-mg-pair" onSubmit={(e) => { e.preventDefault(); load(false); }}>
        <DbPick id="dbc-ex-db" lists={lists} value={db} set={setDb} />
        <Field label="Schema" id="dbc-ex-schema"><Text id="dbc-ex-schema" value={schema} set={setSchema} list="dbc-mg-schemas" required /></Field>
        <div className="dbc-row">
          <V.Button type="submit" icon="eye" loading={busy}>Preview</V.Button>
          <V.Button variant="primary" icon="download" disabled={!schema.trim()} onClick={() => load(true)}>Download schema SQL</V.Button>
        </div>
      </form>
      {err ? <V.Alert tone="error">{err}</V.Alert> : null}
      {got && got.key === key ? (
        <>
          <p className="dbc-faint">{got.name} · {fmtN(lines.length)} lines{lines.length > PREVIEW_LINES ? `, first ${PREVIEW_LINES} shown` : ""}</p>
          <pre className="dbc-pre dbc-mg-script" tabIndex={0} aria-label="Schema SQL preview">{lines.slice(0, PREVIEW_LINES).join("\n")}</pre>
        </>
      ) : null}
    </section>
  );
}

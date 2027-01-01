import React, { useCallback, useEffect, useState } from "react";
import * as V from "@/ui";
import { api, fmtN, tableHash } from "./api";
import type { Ctx } from "./Studio";
import { BackupsView, downloadDump } from "./Backups";
import { ObjectsView } from "./Objects";
import { fmtBytes } from "./Cells";

/* Database page: health overview, catalog objects, and the console's own activity log. */

export type DbTab = "Overview" | "Objects" | "Backups" | "Activity";
const TAB_HASH: Record<DbTab, string> = { Overview: "#/db", Objects: "#/db/objects", Backups: "#/db/backups", Activity: "#/db/activity" };

type Viewing = { title: string; text: string } | null;

export function DatabaseView(props: { ctx: Ctx; tab: DbTab }) {
  const [viewing, setViewing] = useState<Viewing>(null);
  return (
    <>
      <div className="dbc-ph">
        <h2>Database <span className="dbc-faint">{props.ctx.session.database.db}</span></h2>
      </div>
      <div className="dbc-tabs">
        <V.Tabs tabs={[{ label: "Overview" }, { label: "Objects" }, { label: "Backups" }, { label: "Activity" }]} value={props.tab} onChange={(t: DbTab) => location.assign(TAB_HASH[t])} label="Database views" />
      </div>
      {props.tab === "Overview" ? <Overview ctx={props.ctx} view={setViewing} /> : props.tab === "Objects" ? <ObjectsView ctx={props.ctx} view={setViewing} /> : props.tab === "Backups" ? <BackupsView ctx={props.ctx} /> : <Activity ctx={props.ctx} view={setViewing} />}
      <V.Drawer open={!!viewing} title={viewing?.title || ""} mono onClose={() => setViewing(null)} footer={viewing ? <V.CopyButton text={viewing.text} /> : null}>
        {viewing ? <pre className="dbc-pre">{viewing.text}</pre> : null}
      </V.Drawer>
    </>
  );
}

/* ---------- helpers (Objects.tsx uses them too) ---------- */
export function useLoad<T>(path: string) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    setBusy(true);
    try {
      setData(await api<T>(path));
      setError("");
    } catch (e: any) {
      setError(e.status === 404 && e.message === "Not found" ? "This DB Studio server doesn’t support this yet: update it." : e.message);
    } finally {
      setBusy(false);
    }
  }, [path]);
  useEffect(() => {
    load();
  }, [load]);
  return { data, error, busy, load };
}
const dur = (secs: number | null) => {
  if (secs == null) return "—";
  if (secs < 60) return secs.toFixed(secs < 10 ? 1 : 0) + " s";
  if (secs < 3600) return Math.floor(secs / 60) + " m " + Math.floor(secs % 60) + " s";
  if (secs < 86400) return Math.floor(secs / 3600) + " h " + Math.floor((secs % 3600) / 60) + " m";
  return Math.floor(secs / 86400) + " d " + Math.floor((secs % 86400) / 3600) + " h";
};
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : "never");
/* run 6: rows in the shape of what is coming instead of a centred spinner, so the page doesn't jump when it lands; the
   label stays for screen readers */
export const Loading = (p: { label: string }) => (
  <div className="dbc-loading" role="status">
    <span className="vl-sr">{p.label}</span>
    <V.Skeleton variant="rows" rows={6} />
  </div>
);
export const Failed = (p: { error: string; retry: () => void }) => (
  <V.StateView kind="error" title="Couldn’t load this" action={<V.Button icon="refresh" onClick={p.retry}>Try again</V.Button>}>{p.error}</V.StateView>
);
/* a clipped code cell that opens in full in the drawer */
export function CodeCell(p: { text: string; title: string; view: (v: Viewing) => void }) {
  return (
    <td>
      <button type="button" className="dbc-codecell" title="Show all" onClick={() => p.view({ title: p.title, text: p.text })}>
        {p.text}
      </button>
    </td>
  );
}
export function Grid(p: { head: string[]; children: React.ReactNode; num?: number[] }) {
  return (
    <div className="dbc-gridwrap is-boxed">
      <table className="dbc-grid">
        <thead>
          <tr>{p.head.map((h, i) => <th key={h + i} scope="col" className={p.num?.includes(i) ? "dbc-num" : undefined}><span className="dbc-col">{h}</span></th>)}</tr>
        </thead>
        <tbody>{p.children}</tbody>
      </table>
    </div>
  );
}

/* ---------- Overview ---------- */
type OverviewData = {
  db: { name: string; size: string; size_bytes?: number; version: string; started: string; max_connections: number };
  connections: { state: string; n: number }[];
  cache: { hit_pct: string | null; commits: string; rollbacks: string; deadlocks: string };
  tables: { schema: string; name: string; size: string; live: string; dead: string; vacuumed: string | null; analyzed: string | null }[];
  running: { pid: number; user: string; app: string; state: string; wait: string | null; secs: number | null; query: string }[];
  locks: { pid: number; locktype: string; mode: string; relation: string | null; blocked_by: number[]; secs: number | null; query: string }[];
  slow: { available: boolean; hint?: string; rows?: { query: string; calls: string; total_ms: number; mean_ms: number; rows: string }[] };
};

function Overview(props: { ctx: Ctx; view: (v: Viewing) => void }) {
  const { ctx } = props;
  const { data: d, error, busy, load } = useLoad<OverviewData>("overview");
  const [auto, setAuto] = useState(false);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    if (!auto) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [auto, load]);

  async function downloadBackup() {
    setSaving(true);
    try {
      await downloadDump(ctx, "/api/backup");
    } catch (e: any) {
      ctx.toast({ title: "Backup failed", message: e.message, tone: "danger" });
    } finally {
      setSaving(false);
    }
  }
  async function cancel(pid: number) {
    if (!(await ctx.confirm("Cancel this query?", `Asks Postgres to cancel the query running in backend ${pid}. Its transaction rolls back.`, "Cancel query"))) return;
    try {
      await api("cancel", { pid });
      ctx.toast({ title: `Cancel sent to ${pid}` });
      load();
    } catch (e: any) {
      ctx.toast({ title: "Couldn’t cancel", message: e.message, tone: "danger" });
    }
  }

  async function terminate(pid: number) {
    if (!(await ctx.confirm("Terminate this connection?", `Ends backend ${pid}: the client’s session is closed and its open transaction rolls back. The client has to reconnect.`, "Terminate"))) return;
    try {
      await api("terminate", { pid });
      ctx.toast({ title: `Terminated ${pid}` });
      load();
    } catch (e: any) {
      ctx.toast({ title: "Couldn’t terminate", message: e.message, tone: "danger" });
    }
  }
  const isAdmin = ctx.session.user.role === "admin" && !ctx.session.readOnly;

  if (!d) return error ? <Failed error={error} retry={load} /> : <Loading label="Loading overview" />;
  const totalConn = d.connections.reduce((a, c) => a + c.n, 0);
  const upSecs = (Date.now() - new Date(d.db.started).getTime()) / 1000;
  const stats: [string, string, string?][] = [
    ["Size", d.db.size_bytes != null ? fmtBytes(d.db.size_bytes) : d.db.size], // pg_size_pretty says "8975 kB" up to 10 MB
    ["Connections", `${totalConn} / ${d.db.max_connections}`, d.connections.map((c) => `${c.n} ${c.state}`).join(" · ")],
    ["Cache hit", d.cache.hit_pct == null ? "—" : d.cache.hit_pct + " %", "of reads served from memory"],
    ["Uptime", dur(upSecs), "since " + when(d.db.started)],
    ["Transactions", fmtN(d.cache.commits), fmtN(d.cache.rollbacks) + " rolled back"],
    ["Deadlocks", fmtN(d.cache.deadlocks)],
  ];
  return (
    <div className="dbc-structure">
      <div className="dbc-toolbar is-flat">
        <V.IconButton icon="refresh" label="Refresh" onClick={load} disabled={busy} />
        <V.Checkbox label="Auto-refresh every 5 s" checked={auto} onChange={setAuto} />
        <span className="dbc-grow" />
        <a className="dbc-faint dbc-hide-sm" href="#/db/backups">Options, schedules and restore</a>
        <V.Button icon="download" loading={saving} onClick={downloadBackup}>Download backup</V.Button>
      </div>

      <div className="dbc-stats">
        {stats.map(([label, value, sub]) => (
          <div key={label} className="dbc-stat">
            <div className="dbc-stat-label">{label}</div>
            <div className="dbc-stat-value">{value}</div>
            {sub ? <div className="dbc-faint">{sub}</div> : null}
          </div>
        ))}
      </div>

      <section>
        <h3>Running queries <span className="dbc-faint">{d.running.length}</span></h3>
        {d.running.length ? (
          <Grid head={["PID", "User", "App", "State", "Wait", "Running for", "Query", ""]} num={[0, 5]}>
            {d.running.map((r) => (
              <tr key={r.pid} className={r.secs != null && r.secs > 30 ? "is-warn" : undefined}>
                <td className="dbc-num">{r.pid}</td>
                <td>{r.user}</td>
                <td className="dbc-faint">{r.app || "—"}</td>
                <td>{r.state}</td>
                <td className="dbc-faint">{r.wait || "—"}</td>
                <td className="dbc-num">{dur(r.secs)}</td>
                <CodeCell text={r.query} title={`Query · pid ${r.pid}`} view={props.view} />
                <td>
                  {ctx.session.readOnly ? null : (
                    <span className="dbc-mon-acts">
                      <V.Button size="sm" variant="ghost" onClick={() => cancel(r.pid)}>Cancel</V.Button>
                      {isAdmin ? <V.Button size="sm" variant="ghost" onClick={() => terminate(r.pid)}>Terminate</V.Button> : null}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </Grid>
        ) : <p className="dbc-faint">No queries running right now.</p>}
      </section>

      <section>
        <h3>Waiting locks <span className="dbc-faint">{d.locks.length}</span></h3>
        {d.locks.length ? (
          <Grid head={["PID", "Lock", "Mode", "On", "Blocked by", "Waiting", "Query"]} num={[0, 5]}>
            {d.locks.map((l, i) => (
              <tr key={l.pid + "-" + i} className="is-warn">
                <td className="dbc-num">{l.pid}</td>
                <td>{l.locktype}</td>
                <td>{l.mode}</td>
                <td>{l.relation || "—"}</td>
                <td>{l.blocked_by.length ? l.blocked_by.join(", ") : "—"}</td>
                <td className="dbc-num">{dur(l.secs)}</td>
                <CodeCell text={l.query} title={`Query · pid ${l.pid}`} view={props.view} />
              </tr>
            ))}
          </Grid>
        ) : <p className="dbc-faint">Nothing is waiting on a lock.</p>}
      </section>

      <section>
        <h3>Largest tables</h3>
        {d.tables.length ? (
          <Grid head={["Table", "Size", "Live rows", "Dead rows", "Last vacuum", "Last analyze"]} num={[2, 3]}>
            {d.tables.map((t) => (
              <tr key={t.schema + "." + t.name}>
                <td><a href={tableHash(t.schema, t.name)}><span className="dbc-faint">{t.schema}.</span>{t.name}</a></td>
                <td>{t.size}</td>
                <td className="dbc-num">{fmtN(t.live)}</td>
                <td className={"dbc-num" + (Number(t.dead) > Number(t.live) * 0.2 && Number(t.dead) > 1000 ? " is-warn" : "")}>{fmtN(t.dead)}</td>
                <td className="dbc-faint">{when(t.vacuumed)}</td>
                <td className="dbc-faint">{when(t.analyzed)}</td>
              </tr>
            ))}
          </Grid>
        ) : <p className="dbc-faint">No tables yet.</p>}
      </section>

      <section>
        <h3>Slowest queries</h3>
        {d.slow.available ? (
          d.slow.rows!.length ? (
            <Grid head={["Query", "Calls", "Total", "Mean", "Rows"]} num={[1, 2, 3, 4]}>
              {d.slow.rows!.map((r, i) => (
                <tr key={i}>
                  <CodeCell text={r.query} title="Query" view={props.view} />
                  <td className="dbc-num">{fmtN(r.calls)}</td>
                  <td className="dbc-num">{fmtN(r.total_ms)} ms</td>
                  <td className="dbc-num">{r.mean_ms} ms</td>
                  <td className="dbc-num">{fmtN(r.rows)}</td>
                </tr>
              ))}
            </Grid>
          ) : <p className="dbc-faint">No statements recorded yet.</p>
        ) : <V.Alert tone="info">{d.slow.hint}</V.Alert>}
      </section>
    </div>
  );
}

/* ---------- Activity ---------- */
type ActRow = { id: string; at: string; ip: string | null; username?: string | null; action: string; target: string | null; detail: string | null; ok: boolean; error: string | null };
const ACTIONS = ["login", "sql", "batch", "insert", "update", "delete", "import", "ddl", "cancel", "terminate", "maintenance", "tx", "backup", "restore", "branch", "users", "settings"];
type ActFilter = { user: string; action: string; from: string; to: string; q: string };
const NO_FILTER: ActFilter = { user: "", action: "", from: "", to: "", q: "" };

/* filters as query parameters; dates are local days, sent as ISO instants (to = end of that day) */
function actQuery(f: ActFilter) {
  const qs = new URLSearchParams();
  if (f.user) qs.set("user", f.user);
  if (f.action) qs.set("action", f.action);
  if (f.from) qs.set("from", new Date(f.from + "T00:00:00").toISOString());
  if (f.to) qs.set("to", new Date(f.to + "T23:59:59.999").toISOString());
  if (f.q.trim()) qs.set("q", f.q.trim());
  return qs;
}

function Activity(props: { ctx: Ctx; view: (v: Viewing) => void }) {
  const { ctx } = props;
  const admin = ctx.session.user.role === "admin";
  const [f, setF] = useState<ActFilter>(NO_FILTER);
  const [qText, setQText] = useState("");
  const [facets, setFacets] = useState<{ users: string[]; actions: string[] } | null>(null);
  const [legacy, setLegacy] = useState(false); // server without Phase 8 filters: only action works
  const [rows, setRows] = useState<ActRow[] | null>(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState("");
  const [unavailable, setUnavailable] = useState("");
  const [exporting, setExporting] = useState("");
  const PAGE = 50;
  const set = (p: Partial<ActFilter>) => setF((x) => ({ ...x, ...p }));
  useEffect(() => {
    api<{ users: string[]; actions: string[] }>("activity/facets")
      .then(setFacets)
      .catch((e) => e.status === 404 && setLegacy(true));
  }, []);
  const fetchPage = useCallback(
    async (before?: string) => {
      try {
        const qs = actQuery(f);
        qs.set("limit", String(PAGE));
        if (before) qs.set("before", before);
        const d = await api<{ available: boolean; error?: string; rows: ActRow[] }>("activity?" + qs);
        if (!d.available) setUnavailable(d.error || "");
        setRows((cur) => (before && cur ? [...cur, ...d.rows] : d.rows));
        setMore(d.rows.length === PAGE);
        setError("");
      } catch (e: any) {
        setError(e.message);
      }
    },
    [f],
  );
  useEffect(() => {
    setRows(null);
    fetchPage();
  }, [fetchPage]);
  async function exportAs(format: "csv" | "json") {
    setExporting(format);
    try {
      const qs = actQuery(f);
      qs.set("format", format);
      await downloadDump(ctx, "/api/activity/export?" + qs);
    } catch (e: any) {
      ctx.toast({ title: "Export failed", message: /Not found|\(404\)/.test(e.message) ? "This DB Studio server doesn’t support this yet: update it." : e.message, tone: "danger" });
    }
    setExporting("");
  }
  const actions = facets?.actions.length ? facets.actions : ACTIONS;
  const filtered = f.user || f.action || f.from || f.to || f.q.trim();

  return (
    <div className="dbc-structure">
      <div className="dbc-toolbar is-flat dbc-actfilters">
        {admin && facets && facets.users.length > 1 ? (
          <V.Select ariaLabel="User" value={f.user} onChange={(v: string) => set({ user: v })} options={[{ value: "", label: "All users" }, ...facets.users.map((u) => ({ value: u, label: u }))]} />
        ) : null}
        <V.Select ariaLabel="Action" value={f.action} onChange={(v: string) => set({ action: v })} options={[{ value: "", label: "All actions" }, ...actions.map((a) => ({ value: a, label: a }))]} />
        {legacy ? null : (
          <>
            <label className="dbc-actdate">
              <span className="dbc-faint">From</span>
              <V.Input icon={false} type="date" aria-label="From date" value={f.from} max={f.to || undefined} onChange={(e) => set({ from: e.target.value })} />
            </label>
            <label className="dbc-actdate">
              <span className="dbc-faint">To</span>
              <V.Input icon={false} type="date" aria-label="To date" value={f.to} min={f.from || undefined} onChange={(e) => set({ to: e.target.value })} />
            </label>
            <V.SearchInput className="dbc-search" value={qText} onChange={setQText} onSearch={(v: string) => set({ q: v })} placeholder="Search target and details" label="Search target and details" debounce={300} />
          </>
        )}
        {filtered ? <V.Button variant="ghost" onClick={() => (setF(NO_FILTER), setQText(""))}>Clear</V.Button> : null}
        <V.IconButton icon="refresh" label="Refresh" onClick={() => fetchPage()} />
        <span className="dbc-grow" />
        {admin && !legacy ? (
          <V.Popover
            triggerClassName="vl-btn vl-btn-secondary vl-btn-md"
            trigger={
              <>
                <V.Icon name="download" size={14} />
                <span className="dbc-hide-sm">Export</span>
              </>
            }
            title="Export"
            align="end"
          >
            {(close: () => void) => (
              <div className="dbc-menu-list">
                <V.Button variant="ghost" icon="download" loading={exporting === "csv"} onClick={() => (close(), exportAs("csv"))}>Matching entries as CSV</V.Button>
                <V.Button variant="ghost" icon="download" loading={exporting === "json"} onClick={() => (close(), exportAs("json"))}>Matching entries as JSON</V.Button>
              </div>
            )}
          </V.Popover>
        ) : null}
      </div>
      <p className="dbc-faint">
        {legacy ? "This server can only filter by action: update it for user, date and text filters. " : ""}
        {admin ? "" : "You see your own entries. "}Changes made here are not in VAPTLens’s own audit log.
      </p>
      {unavailable ? <V.Alert tone="error">Activity can’t be stored in this database: {unavailable}. Entries go to the container log instead.</V.Alert> : null}
      {error ? <Failed error={error} retry={() => fetchPage()} /> : rows == null ? <Loading label="Loading activity" /> : rows.length ? (
        <>
          <Grid head={["When", "User", "Action", "Target", "Details", "From", "Result"]}>
            {rows.map((r) => (
              <tr key={r.id} className={r.ok ? undefined : "is-warn"}>
                <td className="dbc-faint" title={r.at}>{new Date(r.at).toLocaleString()}</td>
                <td>{r.username || "—"}</td>
                <td><span className={"dbc-badge" + (r.ok ? "" : " is-signal")}>{r.action}</span></td>
                <td>{r.target || "—"}</td>
                {r.detail ? <CodeCell text={r.detail} title={`${r.action} · ${new Date(r.at).toLocaleString()}`} view={props.view} /> : <td className="dbc-faint">—</td>}
                <td className="dbc-faint">{r.ip || "—"}</td>
                <td>{r.ok ? "ok" : <span title={r.error || ""}>failed{r.error ? ": " + r.error.slice(0, 80) : ""}</span>}</td>
              </tr>
            ))}
          </Grid>
          {more ? <V.Button onClick={() => fetchPage(rows[rows.length - 1].id)}>Load older</V.Button> : null}
        </>
      ) : <p className="dbc-faint">{filtered ? "No entries match these filters." : "Nothing recorded yet."}</p>}
    </div>
  );
}

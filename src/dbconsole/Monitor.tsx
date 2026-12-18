/* Monitor page (Phase 7, items 77, 78, 81, 82, 84) + alert banner. OWNER: monitor agent.
   Route #/monitor/<tab lower-case>. Contract: docs/dbconsole-phase7-contract.md */
import React, { useCallback, useEffect, useMemo, useState } from "react";
import * as V from "@/ui";
import { api, fmtN } from "./api";
import { Failed, Grid, Loading, useLoad } from "./Database";
import { Field } from "./Schema";
import type { Ctx } from "./Studio";

export const MONITOR_TABS = ["Charts", "Logs", "Server", "Alerts"] as const;
export type MonitorTab = (typeof MONITOR_TABS)[number];

const isAdmin = (ctx: Ctx) => ctx.session.user.role === "admin" && !ctx.session.readOnly;
const explain = (e: any) => (e?.status === 404 && e.message === "Not found" ? "This DB Studio server doesn’t support this yet: update it." : e?.message || String(e));

/* runs fn now, every ms while the page is visible, and again when it becomes visible */
function useVisiblePoll(fn: () => void, ms: number) {
  useEffect(() => {
    fn();
    const t = setInterval(() => !document.hidden && fn(), ms);
    const vis = () => !document.hidden && fn();
    document.addEventListener("visibilitychange", vis);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", vis);
    };
  }, [fn, ms]);
}

export function MonitorView(props: { ctx: Ctx; tab: MonitorTab }) {
  const { ctx, tab } = props;
  return (
    <>
      <div className="dbc-ph">
        <h2>Monitor <span className="dbc-faint">{ctx.session.mainDb}</span></h2>
      </div>
      <div className="dbc-tabs">
        <V.Tabs tabs={MONITOR_TABS.map((label) => ({ label }))} value={tab} onChange={(t: MonitorTab) => location.assign("#/monitor/" + t.toLowerCase())} label="Monitor views" />
      </div>
      <div className="dbc-structure">
        {tab === "Charts" ? <ChartsTab /> : tab === "Logs" ? <LogsTab ctx={ctx} /> : tab === "Server" ? <ServerTab /> : <AlertsTab ctx={ctx} />}
      </div>
    </>
  );
}

/* ---------- Charts (77) ---------- */
type Point = {
  at: string; connections: number | null; active: number | null; tps: number | { commit: number | null; rollback: number | null } | null;
  cacheHit: number | null; dbSize: number | null; longestQuery: number | null; waitingLocks: number | null;
  rowsPerSec: { read: number | null; inserted: number | null; updated: number | null; deleted: number | null } | null;
};
const RANGES = ["1h", "6h", "24h", "7d"];
const MAX_POINTS = 60; // ponytail: client-side bucket average; the chart draws a dot and a hit area per point
const LABEL_EVERY = 10;

/* average each bucket of points, ignoring nulls; a bucket of only nulls stays a gap */
function bucket(values: (number | null)[], n: number) {
  if (values.length <= n) return values;
  const size = values.length / n;
  return Array.from({ length: n }, (_, i) => {
    const xs = values.slice(Math.floor(i * size), Math.floor((i + 1) * size)).filter((v): v is number => v != null && isFinite(v));
    return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null;
  });
}
const round = (v: number | null) => (v == null ? null : Math.round(v * 100) / 100);
const last = (xs: (number | null)[]) => [...xs].reverse().find((v) => v != null) ?? null;
const fmt = (v: number | null, unit: string) => (v == null ? "n/a" : fmtN(Math.round(v * 100) / 100) + (unit ? " " + unit : ""));

type Series = { label: string; values: (number | null)[]; color?: string; dashed?: boolean };
function Chart(p: { id: string; title: string; unit: string; labels: string[]; series: Series[]; range: string }) {
  const series = p.series.map((s) => ({ ...s, values: bucket(s.values, MAX_POINTS).map(round) }));
  const n = series[0]?.values.length || 0;
  const times = bucket(p.labels.map((l) => new Date(l).getTime()), MAX_POINTS);
  const labels = times.map((t, i) => {
    if (i % LABEL_EVERY && i !== n - 1) return "";
    const d = new Date(t || 0);
    return p.range === "7d" ? d.toLocaleDateString([], { month: "short", day: "numeric" }) : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  });
  /* text alternative: the chart itself is static (no per-point tab stops) */
  const summary = series
    .map((s) => {
      const xs = s.values.filter((v): v is number => v != null);
      return `${s.label}: now ${fmt(last(s.values), p.unit)}, max ${fmt(xs.length ? Math.max(...xs) : null, p.unit)}`;
    })
    .join("; ");
  return (
    <figure className="dbc-mon-chart">
      <figcaption><b>{p.title}</b>{p.unit ? <span className="dbc-faint"> {p.unit}</span> : null}</figcaption>
      <V.LineChart id={"dbc-mon-" + p.id} static labels={labels} series={series} height={160} label={`${p.title}, last ${p.range}. ${summary}`} />
      <p className="dbc-faint dbc-mon-sum">{summary}</p>
    </figure>
  );
}

function ChartsTab() {
  const [range, setRange] = useState("1h");
  const [points, setPoints] = useState<Point[] | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try {
      const d = await api<{ points: Point[] }>("metrics?range=" + range);
      if (!Array.isArray(d?.points)) throw new Error("Unexpected answer from the server");
      setPoints(d.points);
      setError("");
    } catch (e: any) {
      setError(explain(e));
    }
  }, [range]);
  useEffect(() => setPoints(null), [range]);
  useVisiblePoll(load, 30000);

  const toolbar = (
    <div className="dbc-toolbar is-flat">
      <V.SegmentedControl label="Time range" options={RANGES} value={range} onChange={setRange} />
      <V.IconButton icon="refresh" label="Refresh" onClick={load} />
      <span className="dbc-grow" />
      <span className="dbc-faint dbc-hide-sm">Sampled every 30 s · refreshes every 30 s · kept 7 days</span>
    </div>
  );
  if (error && !points) return <>{toolbar}<Failed error={error} retry={load} /></>;
  if (!points) return <>{toolbar}<Loading label="Loading metrics" /></>;
  if (points.length < 2)
    return (
      <>
        {toolbar}
        <V.StateView kind="empty" title="No samples yet">
          DB Studio samples the main database every 30 seconds and keeps 7 days. Collection has started: charts appear after the first two samples, about a minute from now.
        </V.StateView>
      </>
    );
  const at = points.map((p) => p.at);
  const col = (f: (p: Point) => number | null | undefined) => points.map((p) => { const v = f(p); return v == null ? null : Number(v); });
  const tps = (k: "commit" | "rollback") => col((p) => (p.tps && typeof p.tps === "object" ? p.tps[k] : null));
  const tpsSplit = points.some((p) => p.tps && typeof p.tps === "object");
  const hit = col((p) => p.cacheHit);
  const hitPct = hit.every((v) => v == null || v <= 1) ? hit.map((v) => (v == null ? null : v * 100)) : hit;
  const rows = (k: "read" | "inserted" | "updated" | "deleted") => col((p) => p.rowsPerSec?.[k]);
  const charts: { id: string; title: string; unit: string; series: Series[] }[] = [
    { id: "conn", title: "Connections", unit: "", series: [{ label: "Total", values: col((p) => p.connections) }, { label: "Active", values: col((p) => p.active) }] },
    { id: "tps", title: "Transactions per second", unit: "/s", series: tpsSplit ? [{ label: "Commit", values: tps("commit") }, { label: "Rollback", values: tps("rollback"), color: "var(--sev-high)" }] : [{ label: "TPS", values: col((p) => (typeof p.tps === "number" ? p.tps : null)) }] },
    { id: "hit", title: "Cache hit", unit: "%", series: [{ label: "Hit", values: hitPct }] },
    { id: "size", title: "Database size", unit: "MB", series: [{ label: "Size", values: col((p) => (p.dbSize == null ? null : p.dbSize / 1048576)) }] },
    { id: "long", title: "Longest running query", unit: "s", series: [{ label: "Longest", values: col((p) => p.longestQuery) }] },
    { id: "locks", title: "Waiting locks", unit: "", series: [{ label: "Waiting", values: col((p) => p.waitingLocks), color: "var(--sev-medium)" }] },
    { id: "rows", title: "Rows per second", unit: "/s", series: [{ label: "Read", values: rows("read") }, { label: "Inserted", values: rows("inserted") }, { label: "Updated", values: rows("updated") }, { label: "Deleted", values: rows("deleted") }] },
  ];
  return (
    <>
      {toolbar}
      {error ? <V.Alert tone="warning">Couldn’t refresh: {error}</V.Alert> : null}
      <div className="dbc-mon-charts">
        {charts.map((c) => <Chart key={c.id} {...c} labels={at} range={range} />)}
      </div>
    </>
  );
}

/* ---------- Logs (78) ---------- */
type LogLine = { at?: string; level?: string; pid?: number | string; text: string };
type Logs = { available: boolean; reason?: string; files?: (string | { name: string; size?: number; modification?: string })[]; file?: string; lines?: LogLine[] };
const LEVELS = ["", "PANIC", "FATAL", "ERROR", "WARNING", "LOG"];
const levelClass = (l?: string) => (/PANIC|FATAL|ERROR/i.test(l || "") ? "is-error" : /WARN/i.test(l || "") ? "is-warning" : "");

function LogsTab(props: { ctx: Ctx }) {
  if (props.ctx.session.user.role !== "admin")
    return <V.Alert tone="info">Server logs are for admins: they can contain SQL and values from other people’s sessions.</V.Alert>;
  return <LogsView />;
}
function LogsView() {
  const [q, setQ] = useState("");
  const [level, setLevel] = useState("");
  const [file, setFile] = useState("");
  const [limit, setLimit] = useState(500);
  const qs = new URLSearchParams({ q, level, file, limit: String(limit) }).toString();
  const { data, error, busy, load } = useLoad<Logs>("logs?" + qs);

  if (!data) return error ? <Failed error={error} retry={load} /> : <Loading label="Loading logs" />;
  if (!data.available)
    return (
      <V.StateView kind="empty" title="Logs aren’t readable from here">
        {data.reason}
        <span className="dbc-mon-hint">
          To enable: set <code>logging_collector = on</code> (needs a restart), and connect DB Studio as a superuser or
          run <code>GRANT pg_read_server_files, pg_monitor TO &lt;user&gt;</code>.
        </span>
      </V.StateView>
    );
  const files = (data.files || []).map((f) => (typeof f === "string" ? f : f.name));
  const lines = data.lines || [];
  return (
    <>
      <div className="dbc-toolbar is-flat">
        <V.Select ariaLabel="Log file" value={file || data.file} onChange={setFile} options={files.map((f) => ({ value: f, label: f }))} />
        <V.Select ariaLabel="Level" value={level} onChange={setLevel} options={LEVELS.map((l) => ({ value: l, label: l || "All levels" }))} />
        <V.SearchInput label="Search log lines" placeholder="Search lines" defaultValue={q} debounce={400} onSearch={setQ} />
        <V.IconButton icon="refresh" label="Refresh" onClick={load} disabled={busy} />
        <span className="dbc-grow" />
        <span className="dbc-faint">{fmtN(lines.length)} lines, newest first</span>
      </div>
      {error ? <V.Alert tone="warning">Couldn’t refresh: {error}</V.Alert> : null}
      {lines.length ? (
        <ol className="dbc-mon-log" aria-label={"Log lines from " + data.file}>
          {lines.map((l, i) => (
            <li key={i} className={levelClass(l.level)}>
              {l.at ? <span className="dbc-faint">{l.at}</span> : null}
              {l.level ? <b>{l.level}</b> : null}
              {l.pid != null ? <span className="dbc-faint">[{l.pid}]</span> : null}
              <span className="dbc-mon-logtext">{l.text}</span>
            </li>
          ))}
        </ol>
      ) : <p className="dbc-faint">No lines match.</p>}
      {lines.length >= limit && limit < 2000 ? <V.Button onClick={() => setLimit(2000)}>Load more (up to 2000)</V.Button> : null}
    </>
  );
}

/* ---------- Server (81, 82) ---------- */
type PgSetting = {
  name: string; setting: string; unit: string | null; category: string; short_desc: string; context: string; source: string;
  pending_restart: boolean; boot_val: string | null; reset_val: string | null; min_val: string | null; max_val: string | null; enumvals: string[] | null;
};
function ServerTab() {
  return (
    <>
      <Replication />
      <PgSettings />
    </>
  );
}

function PgSettings() {
  const { data, error, busy, load } = useLoad<{ rows: PgSetting[] }>("pgsettings");
  const [q, setQ] = useState("");
  const [cat, setCat] = useState("");
  const [restart, setRestart] = useState(false);
  const [changed, setChanged] = useState(false);
  const rows = data?.rows || [];
  const cats = useMemo(() => [...new Set(rows.map((r) => r.category))].sort(), [rows]);
  const needle = q.trim().toLowerCase();
  const shown = rows.filter(
    (r) =>
      (!cat || r.category === cat) &&
      (!restart || r.pending_restart) &&
      (!changed || r.source !== "default") &&
      (!needle || r.name.toLowerCase().includes(needle) || (r.short_desc || "").toLowerCase().includes(needle)),
  );
  return (
    <section>
      <h3>Settings <span className="dbc-faint">{data ? `${shown.length} of ${rows.length}` : ""}</span></h3>
      {!data ? error ? <Failed error={error} retry={load} /> : <Loading label="Loading settings" /> : (
        <>
          <div className="dbc-toolbar is-flat">
            <V.SearchInput label="Search settings" placeholder="Name or description" value={q} onChange={setQ} />
            <V.Select ariaLabel="Category" value={cat} onChange={setCat} options={[{ value: "", label: "All categories" }, ...cats.map((c) => ({ value: c, label: c }))]} />
            <V.Checkbox label="Needs restart" checked={restart} onChange={setRestart} />
            <V.Checkbox label="Changed from default" checked={changed} onChange={setChanged} />
            <V.IconButton icon="refresh" label="Refresh" onClick={load} disabled={busy} />
          </div>
          <p className="dbc-faint">Read-only. Change settings in postgresql.conf or with ALTER SYSTEM from the SQL editor.</p>
          {shown.length ? (
            <Grid head={["Name", "Value", "Source", "Applies", "Description"]}>
              {shown.map((r) => (
                <tr key={r.name} className={r.pending_restart ? "is-warn" : undefined}>
                  <td className="dbc-mono">{r.name}</td>
                  <td className="dbc-mono" title={[r.boot_val != null ? "default " + r.boot_val : "", r.min_val != null ? `range ${r.min_val}–${r.max_val}` : "", r.enumvals?.length ? "one of " + r.enumvals.join(", ") : ""].filter(Boolean).join(" · ")}>
                    {r.setting}{r.unit ? <span className="dbc-faint"> {r.unit}</span> : null}
                    {r.pending_restart ? <span className="dbc-badge is-signal">restart</span> : null}
                  </td>
                  <td className={r.source === "default" ? "dbc-faint" : undefined}>{r.source}</td>
                  <td className="dbc-faint">{r.context}</td>
                  <td className="dbc-faint">{r.short_desc}</td>
                </tr>
              ))}
            </Grid>
          ) : <p className="dbc-faint">No settings match.</p>}
        </>
      )}
    </section>
  );
}

type Repl = { role: "primary" | "standby"; wal?: Record<string, unknown>; replicas?: Record<string, unknown>[]; slots?: Record<string, unknown>[]; subscriptions?: number; publications?: number };
const show = (v: unknown) => (v == null ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v));
const GB = 1024 ** 3;
const retained = (s: Record<string, unknown>) => {
  const k = Object.keys(s).find((k) => /retained/i.test(k));
  return k ? Number(s[k]) : null;
};
function Rows(p: { rows: Record<string, unknown>[]; warn?: (r: Record<string, unknown>) => boolean }) {
  const head = Object.keys(p.rows[0] || {});
  return (
    <Grid head={head}>
      {p.rows.map((r, i) => (
        <tr key={i} className={p.warn?.(r) ? "is-warn" : undefined}>
          {head.map((h) => <td key={h}>{show(r[h])}</td>)}
        </tr>
      ))}
    </Grid>
  );
}
function Replication() {
  const { data: d, error, load } = useLoad<Repl>("replication");
  const replicas = d?.replicas || [];
  const slots = d?.slots || [];
  const heavy = (s: Record<string, unknown>) => s.active === false || (retained(s) ?? 0) > GB;
  return (
    <section>
      <h3>Replication</h3>
      {!d ? error ? <Failed error={error} retry={load} /> : <Loading label="Loading replication" /> : (
        <div className="dbc-mon-repl">
          <dl className="dbc-mon-kv">
            <dt>Role</dt><dd><span className={"dbc-badge" + (d.role === "standby" ? " is-signal" : "")}>{d.role}</span></dd>
            {Object.entries(d.wal || {}).map(([k, v]) => <React.Fragment key={k}><dt>{k.replace(/_/g, " ").replace(/\b(lsn|wal)\b/gi, (m) => m.toUpperCase())}</dt><dd className="dbc-mono">{show(v)}</dd></React.Fragment>)}
            <dt>Publications</dt><dd>{show(d.publications ?? 0)}</dd>
            <dt>Subscriptions</dt><dd>{show(d.subscriptions ?? 0)}</dd>
          </dl>
          <h4>Replicas <span className="dbc-faint">{replicas.length}</span></h4>
          {replicas.length ? <Rows rows={replicas} /> : <p className="dbc-faint">No replicas connected.</p>}
          <h4>Replication slots <span className="dbc-faint">{slots.length}</span></h4>
          {slots.some(heavy) ? <V.Alert tone="warning">A slot is inactive or holds more than 1 GB of WAL. Postgres keeps that WAL until the slot is used or dropped, and the disk can fill up.</V.Alert> : null}
          {slots.length ? <Rows rows={slots} warn={heavy} /> : <p className="dbc-faint">No replication slots.</p>}
        </div>
      )}
    </section>
  );
}

/* ---------- Alerts (84) ---------- */
type Alert = { id: string; level: "error" | "warning" | "info" | string; title: string; detail?: string; since?: string; href?: string };
type Thresholds = { enabled?: boolean; dbSizeMb?: number; connectionsPct?: number; longQueryS?: number; waitingLocks?: number; cacheHitPct?: number; replicationLagS?: number; deadTuplesPct?: number };
const FIELDS: { key: Exclude<keyof Thresholds, "enabled">; label: string; hint: string }[] = [
  { key: "dbSizeMb", label: "Database size", hint: "MB, above" },
  { key: "connectionsPct", label: "Connections", hint: "% of max_connections, above" },
  { key: "longQueryS", label: "Long query", hint: "seconds running, above" },
  { key: "waitingLocks", label: "Waiting locks", hint: "count, above" },
  { key: "cacheHitPct", label: "Cache hit", hint: "%, below" },
  { key: "replicationLagS", label: "Replication lag", hint: "seconds, above" },
  { key: "deadTuplesPct", label: "Dead tuples", hint: "% of a table, above" },
];
const RANK: Record<string, number> = { error: 0, warning: 1, info: 2 };
const rank = (a: Alert) => RANK[a.level] ?? 1;
const tone = (l: string) => (l === "error" ? "error" : l === "info" ? "info" : "warning");

function AlertsTab(props: { ctx: Ctx }) {
  const admin = isAdmin(props.ctx);
  const alerts = useLoad<{ alerts: Alert[] }>("alerts");
  const [form, setForm] = useState<Record<string, any>>({});
  const [loaded, setLoaded] = useState("");
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    api<{ alerts?: Thresholds | string }>("settings").then(
      (s) => {
        let t: Thresholds = {};
        try {
          t = (typeof s.alerts === "string" ? JSON.parse(s.alerts) : s.alerts) || {};
        } catch {}
        setForm({ enabled: !!t.enabled, ...Object.fromEntries(FIELDS.map((f) => [f.key, t[f.key] == null ? "" : String(t[f.key])])) });
        setLoaded("ok");
      },
      (e) => setLoaded(explain(e)),
    );
  }, []);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const out: Thresholds = { enabled: !!form.enabled };
    for (const f of FIELDS) {
      const v = (form[f.key] || "").trim();
      if (v === "") continue;
      const n = Number(v);
      if (!isFinite(n) || n < 0) return props.ctx.toast({ title: `${f.label}: enter a number of 0 or more`, tone: "danger" });
      out[f.key] = n;
    }
    setSaving(true);
    try {
      await api("settings", { alerts: out });
      props.ctx.toast({ title: "Alert thresholds saved" });
      alerts.load();
    } catch (err: any) {
      props.ctx.toast({ title: "Couldn’t save thresholds", message: explain(err), tone: "danger" });
    }
    setSaving(false);
  }

  const list = [...(alerts.data?.alerts || [])].sort((a, b) => rank(a) - rank(b));
  return (
    <>
      <section>
        <h3>Active alerts <span className="dbc-faint">{alerts.data ? list.length : ""}</span> <V.IconButton icon="refresh" label="Refresh alerts" onClick={alerts.load} disabled={alerts.busy} /></h3>
        {!alerts.data ? alerts.error ? <Failed error={alerts.error} retry={alerts.load} /> : <Loading label="Loading alerts" /> : list.length ? (
          <ul className="dbc-mon-alerts">
            {list.map((a) => (
              <li key={a.id} className={"is-" + tone(a.level)}>
                <V.Icon name={tone(a.level) === "info" ? "info" : "alert-triangle"} size={16} />
                <div>
                  <b>{a.title}</b>
                  {a.detail ? <div className="dbc-faint">{a.detail}</div> : null}
                  {a.since ? <div className="dbc-faint">since {new Date(a.since).toLocaleString()}</div> : null}
                </div>
                {a.href ? <a href={a.href}>Open</a> : null}
              </li>
            ))}
          </ul>
        ) : <p className="dbc-faint">No alerts right now.</p>}
      </section>
      <section>
        <h3>Thresholds</h3>
        {!admin ? <p className="dbc-faint">Only admins can change thresholds.</p> : null}
        {loaded === "" ? <Loading label="Loading thresholds" /> : loaded !== "ok" ? <V.Alert tone="warning">{loaded}</V.Alert> : (
          <form className="dbc-mon-form" onSubmit={save}>
            <fieldset disabled={!admin || saving}>
              <V.Checkbox label="Alerts on" checked={!!form.enabled} onChange={(v: boolean) => setForm({ ...form, enabled: v })} />
              <div className="dbc-mon-fields">
                {FIELDS.map((f) => (
                  <Field key={f.key} label={f.label} hint={f.hint} id={"dbc-mon-" + f.key}>
                    <V.Input icon={false} id={"dbc-mon-" + f.key} type="number" min={0} inputMode="decimal" placeholder="off" value={form[f.key] || ""} onChange={(e) => setForm({ ...form, [f.key]: e.target.value })} />
                  </Field>
                ))}
              </div>
              <p className="dbc-faint">Leave a field empty to switch that check off. Checks run against the latest 30-second sample.</p>
              {admin ? <V.Button type="submit" variant="primary" loading={saving}>Save thresholds</V.Button> : null}
            </fieldset>
          </form>
        )}
      </section>
    </>
  );
}

/* mounted at the top of <main> on every page: the most severe active alert, dismissible per alert until it changes.
   Silent on any error (old server, no permission, offline). */
const DISMISS_KEY = "dbc-alerts-dismissed";
const alertKey = (a: Alert) => a.id + "|" + (a.since || "");
function readDismissed(): string[] {
  try {
    return JSON.parse(sessionStorage.getItem(DISMISS_KEY) || "[]");
  } catch {
    return [];
  }
}
export function AlertBanner(props: { ctx: Ctx }) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [dismissed, setDismissed] = useState<string[]>(readDismissed);
  const poll = useCallback(() => {
    api<{ alerts: Alert[] }>("alerts").then((d) => setAlerts(Array.isArray(d?.alerts) ? d.alerts : []), () => {});
  }, []);
  useVisiblePoll(poll, 60000);
  const active = alerts.filter((a) => !dismissed.includes(alertKey(a))).sort((a, b) => rank(a) - rank(b));
  if (!active.length || location.hash.startsWith("#/monitor/alerts")) return null;
  const top = active[0];
  function dismiss() {
    const next = [...dismissed, alertKey(top)];
    setDismissed(next);
    try {
      sessionStorage.setItem(DISMISS_KEY, JSON.stringify(next));
    } catch {}
  }
  return (
    <div className={"dbc-mon-banner is-" + tone(top.level)} role="status">
      <V.Icon name={tone(top.level) === "info" ? "info" : "alert-triangle"} size={16} />
      <span className="dbc-mon-banner-text">
        <b>{top.title}</b>
        {top.detail ? <span className="dbc-faint dbc-hide-sm"> {top.detail}</span> : null}
        {active.length > 1 ? <span className="dbc-faint"> · {active.length - 1} more</span> : null}
      </span>
      <a href={top.href || "#/monitor/alerts"}>{top.href ? "Open" : "View alerts"}</a>
      <V.IconButton icon="x" size="sm" variant="ghost" label="Dismiss this alert" onClick={dismiss} />
    </div>
  );
}

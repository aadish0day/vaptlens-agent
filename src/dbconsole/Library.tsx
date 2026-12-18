/* Saved queries (server-side, folders, shared) + server history (Phase 6, items 65, 66, 72). OWNER: library agent.
   Contract: docs/dbconsole-phase6-contract.md */
import React, { useEffect, useMemo, useRef, useState } from "react";
import * as V from "@/ui";
import type { Ctx } from "./Studio";
import { api, cancelled, fmtN, type SavedQuery, type ServerHist } from "./api";
import { Field } from "./Schema";
import { clock, dur, groupLabel } from "./History";

const LOCAL_KEY = "dbc-saved";
type Local = { name: string; sql: string };
function readLocal(): Local[] {
  try {
    const v = JSON.parse(localStorage.getItem(LOCAL_KEY) || "[]");
    return Array.isArray(v) ? v.filter((q) => q && typeof q.sql === "string" && q.sql.trim()).map((q) => ({ name: String(q.name || "Untitled").slice(0, 120), sql: q.sql })) : [];
  } catch {
    return [];
  }
}
/* a missing route (server not updated yet) reads better than "Not found" */
const why = (e: any) => (e?.status === 404 ? "This server does not offer this yet. Update DB Studio’s server to use it." : e?.message || "Request failed");

/* ---------- saved queries ---------- */

type Draft = { id?: string; name: string; folder: string; description: string; sql: string; shared: boolean };

/* side panel / drawer listing saved queries grouped by folder; open loads the SQL into the current tab */
export function SavedPanel(props: { ctx: Ctx; open: boolean; onClose: () => void; onOpen: (sql: string, name: string) => void; currentSql: string; currentName: string }) {
  const { ctx } = props;
  const role = ctx.session.user.role;
  const canShare = role !== "viewer";
  const [rows, setRows] = useState<SavedQuery[] | null>(null);
  const [err, setErr] = useState("");
  const [q, setQ] = useState("");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [local, setLocal] = useState<Local[]>(readLocal);
  const [busy, setBusy] = useState(false);

  async function load() {
    setErr("");
    try {
      setRows((await api<{ rows: SavedQuery[] }>("queries")).rows || []);
    } catch (e) {
      setRows(null);
      setErr(why(e));
    }
  }
  useEffect(() => {
    if (props.open) {
      setLocal(readLocal());
      load();
    }
  }, [props.open]);

  async function save(d: Draft) {
    setBusy(true);
    try {
      await api("queries", { action: "save", id: d.id, name: d.name.trim(), folder: d.folder.trim(), description: d.description, sql: d.sql, shared: canShare && d.shared });
      ctx.toast({ title: d.id ? `Updated “${d.name.trim()}”` : `Saved “${d.name.trim()}”`, tone: "ok" });
      setDraft(null);
      await load();
    } catch (e) {
      if (!cancelled(e)) ctx.toast({ title: "Could not save the query", message: why(e), tone: "danger" });
    }
    setBusy(false);
  }
  async function remove(s: SavedQuery) {
    if (!(await ctx.confirm(`Delete “${s.name}”?`, s.mine ? "Removes this saved query." : `Removes ${s.owner}’s saved query for everyone.`, "Delete"))) return;
    try {
      await api("queries", { action: "delete", id: s.id });
      setRows((r) => (r || []).filter((x) => x.id !== s.id));
    } catch (e) {
      if (!cancelled(e)) ctx.toast({ title: "Could not delete the query", message: why(e), tone: "danger" });
    }
  }
  async function importLocal() {
    setBusy(true);
    try {
      await api("queries", { action: "import", items: local.slice(0, 500).map((l) => ({ name: l.name, sql: l.sql })) });
      localStorage.removeItem(LOCAL_KEY);
      setLocal([]);
      ctx.toast({ title: `Moved ${local.length} saved ${local.length === 1 ? "query" : "queries"} to the server`, tone: "ok" });
      await load();
    } catch (e) {
      if (!cancelled(e)) ctx.toast({ title: "Could not move the saved queries", message: why(e), tone: "danger" });
    }
    setBusy(false);
  }

  const folders = useMemo(() => [...new Set((rows || []).map((r) => r.folder).filter(Boolean))].sort(), [rows]);
  const groups = useMemo(() => {
    const ql = q.trim().toLowerCase();
    const m = new Map<string, SavedQuery[]>();
    for (const r of rows || []) {
      if (ql && ![r.name, r.folder, r.description, r.sql, r.owner].some((t) => (t || "").toLowerCase().includes(ql))) continue;
      const g = r.folder || "";
      (m.get(g) || m.set(g, []).get(g)!).push(r);
    }
    /* named folders A–Z, Unfiled last */
    return [...m].sort((a, b) => (!a[0] ? 1 : !b[0] ? -1 : a[0].localeCompare(b[0])));
  }, [rows, q]);

  return (
    <>
      <V.Drawer
        open={props.open}
        title="Saved queries"
        meta={rows ? `${rows.length} ${rows.length === 1 ? "query" : "queries"} · on the server` : undefined}
        onClose={props.onClose}
        footer={
          <V.Button variant="primary" icon="save" disabled={!props.currentSql.trim() || !rows} onClick={() => setDraft({ name: props.currentName || "", folder: "", description: "", sql: props.currentSql, shared: false })}>
            Save current query
          </V.Button>
        }
      >
        <div className="dbc-hist dbc-lib">
          {err ? (
            <div className="dbc-lib-err" role="alert">
              <p>Saved queries could not be loaded: {err}</p>
              <V.Button size="sm" icon="refresh" onClick={load}>Try again</V.Button>
            </div>
          ) : !rows ? (
            <V.Spinner label="Loading saved queries" />
          ) : (
            <>
              {local.length ? (
                <div className="dbc-lib-note">
                  <p>{local.length} saved {local.length === 1 ? "query is" : "queries are"} kept only in this browser.</p>
                  <V.Button size="sm" icon="upload" loading={busy} onClick={importLocal}>
                    Move {local.length} saved {local.length === 1 ? "query" : "queries"} from this browser
                  </V.Button>
                </div>
              ) : null}
              {rows.length ? (
                <>
                  <V.SearchInput value={q} onChange={setQ} placeholder="Search saved queries" label="Search saved queries" debounce={0} />
                  {groups.length ? (
                    groups.map(([folder, items]) => (
                      <details key={folder || "\0"} className="dbc-lib-folder" open>
                        <summary>
                          <V.Icon name="folder" size={14} />
                          <span>{folder || "Unfiled"}</span>
                          <span className="dbc-faint">{items.length}</span>
                        </summary>
                        <ul>
                          {items.map((s) => (
                            <li key={s.id}>
                              <button type="button" className="dbc-hist-open" onClick={() => props.onOpen(s.sql, s.name)} title="Open in the editor">
                                <span className="dbc-lib-name">
                                  <b>{s.name}</b>
                                  {s.shared ? <span className="dbc-badge is-signal">shared</span> : null}
                                  {!s.mine ? <span className="dbc-badge">{s.owner}</span> : null}
                                </span>
                                {s.description ? <span className="dbc-lib-desc">{s.description}</span> : null}
                                <code>{s.sql}</code>
                              </button>
                              <span className="dbc-hist-actions">
                                {s.mine && canShare ? (
                                  <V.IconButton icon="users" size="sm" label={(s.shared ? "Stop sharing " : "Share ") + s.name} pressed={s.shared} onClick={() => save({ ...s, shared: !s.shared })} />
                                ) : null}
                                {s.mine ? <V.IconButton icon="edit" size="sm" label={"Edit " + s.name} onClick={() => setDraft({ ...s })} /> : null}
                                {s.mine || role === "admin" ? <V.IconButton icon="trash" size="sm" label={"Delete " + s.name} onClick={() => remove(s)} /> : null}
                              </span>
                            </li>
                          ))}
                        </ul>
                      </details>
                    ))
                  ) : (
                    <p className="dbc-faint">No saved query matches “{q}”.</p>
                  )}
                </>
              ) : (
                <V.StateView kind="empty" size="sm" title="No saved queries">
                  Save the query in the editor to find it here on any device.{canShare ? " Share it to let other DB Studio users open it." : ""}
                </V.StateView>
              )}
            </>
          )}
        </div>
      </V.Drawer>
      <SaveDialog draft={draft} folders={folders} canShare={canShare} busy={busy} onClose={() => setDraft(null)} onSave={save} />
    </>
  );
}

function SaveDialog(props: { draft: Draft | null; folders: string[]; canShare: boolean; busy: boolean; onClose: () => void; onSave: (d: Draft) => void }) {
  const [d, setD] = useState<Draft | null>(props.draft);
  useEffect(() => {
    if (props.draft) setD(props.draft);
  }, [props.draft]);
  if (!d) return null;
  const set = (k: keyof Draft) => (v: any) => setD({ ...d, [k]: v });
  return (
    <V.Modal
      open={!!props.draft}
      title={d.id ? "Edit saved query" : "Save query"}
      onClose={props.onClose}
      width="var(--modal-width-sm)"
      footer={
        <>
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant="primary" type="submit" form="dbc-lib-save" loading={props.busy}>{d.id ? "Save changes" : "Save"}</V.Button>
        </>
      }
    >
      <form
        id="dbc-lib-save"
        className="dbc-setform"
        onSubmit={(e) => {
          e.preventDefault();
          props.onSave(d);
        }}
      >
        <Field label="Name" id="dbc-lib-name">
          <V.Input icon={false} id="dbc-lib-name" value={d.name} onChange={(e) => set("name")(e.target.value)} required maxLength={120} autoFocus />
        </Field>
        <Field label="Folder" id="dbc-lib-folder" hint="empty = Unfiled">
          <V.Input icon={false} id="dbc-lib-folder" list="dbc-lib-folders" value={d.folder} onChange={(e) => set("folder")(e.target.value)} maxLength={120} />
          <datalist id="dbc-lib-folders">{props.folders.map((f) => <option key={f} value={f} />)}</datalist>
        </Field>
        <V.Textarea label="Description" value={d.description} onChange={(e) => set("description")(e.target.value)} maxLength={2000} rows={3} />
        {props.canShare ? (
          <V.Checkbox label="Share with every DB Studio user" checked={d.shared} onChange={set("shared")} />
        ) : (
          <p className="dbc-faint">Viewers save private queries only.</p>
        )}
      </form>
    </V.Modal>
  );
}

/* ---------- server history ---------- */

const PAGE = 100;
/* date inputs give local days: from = start of that day, to = end of that day */
const isoDay = (d: string, end: boolean) => new Date(d + (end ? "T23:59:59.999" : "T00:00:00")).toISOString();

/* history across devices (server), searchable by text, date range, duration, ok/failed */
export function ServerHistoryDrawer(props: { ctx: Ctx; open: boolean; onClose: () => void; onOpen: (sql: string) => void }) {
  const { ctx } = props;
  const admin = ctx.session.user.role === "admin";
  const [q, setQ] = useState("");
  const [qText, setQText] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [failed, setFailed] = useState(false);
  const [minMs, setMinMs] = useState("");
  const [all, setAll] = useState(false);
  const [rows, setRows] = useState<ServerHist[] | null>(null);
  const [more, setMore] = useState(false);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);

  function query(before?: string) {
    const p = new URLSearchParams({ limit: String(PAGE) });
    if (q.trim()) p.set("q", q.trim());
    if (from) p.set("from", isoDay(from, false));
    if (to) p.set("to", isoDay(to, true));
    if (failed) p.set("ok", "0");
    if (Number(minMs) > 0) p.set("minMs", String(Number(minMs)));
    if (all && admin) p.set("all", "1");
    if (before) p.set("before", before);
    return "history?" + p;
  }
  const seq = useRef(0); // only the newest request may write: quick filter changes answer out of order
  async function load(append?: boolean) {
    const n = ++seq.current;
    setLoading(true);
    setErr("");
    try {
      const last = append && rows && rows.length ? rows[rows.length - 1].id : undefined;
      const got = (await api<{ rows: ServerHist[] }>(query(last))).rows || [];
      if (n !== seq.current) return;
      setRows((r) => (append ? [...(r || []), ...got] : got));
      setMore(got.length === PAGE);
    } catch (e) {
      if (n !== seq.current) return;
      if (!append) setRows(null);
      setErr(why(e));
    }
    setLoading(false);
  }
  useEffect(() => {
    if (props.open) load();
  }, [props.open, q, from, to, failed, minMs, all]);

  async function del(ids: string[]) {
    try {
      await api("history", { action: "delete", ids });
      setRows((r) => (r || []).filter((x) => !ids.includes(x.id)));
    } catch (e) {
      if (!cancelled(e)) ctx.toast({ title: "Could not remove the entry", message: why(e), tone: "danger" });
    }
  }
  async function clear() {
    if (!(await ctx.confirm("Clear your query history?", "Removes every query you ran from the server’s history. Saved queries stay.", "Clear history"))) return;
    try {
      await api("history", { action: "clear" });
      await load();
    } catch (e) {
      if (!cancelled(e)) ctx.toast({ title: "Could not clear the history", message: why(e), tone: "danger" });
    }
  }

  const groups = useMemo(() => {
    const m = new Map<string, ServerHist[]>();
    for (const h of rows || []) {
      const g = groupLabel(Date.parse(h.at) || 0);
      (m.get(g) || m.set(g, []).get(g)!).push(h);
    }
    return [...m];
  }, [rows]);
  const filtered = !!(q.trim() || from || to || failed || Number(minMs) > 0);

  return (
    <V.Drawer
      open={props.open}
      title="Query history"
      meta={rows ? `${rows.length}${more ? "+" : ""} ${rows.length === 1 ? "query" : "queries"} · on the server` : undefined}
      onClose={props.onClose}
      footer={
        rows && rows.length ? (
          <V.Button variant="ghost" icon="trash" className="dbc-btn-danger" onClick={clear}>
            Clear my history
          </V.Button>
        ) : null
      }
    >
      <div className="dbc-hist">
        <div className="dbc-lib-filters">
          <V.SearchInput value={qText} onChange={setQText} onSearch={setQ} placeholder="Search history" label="Search history" debounce={300} />
          <div className="dbc-lib-row">
            <Field label="From" id="dbc-lib-from">
              <V.Input icon={false} id="dbc-lib-from" type="date" value={from} max={to || undefined} onChange={(e) => setFrom(e.target.value)} />
            </Field>
            <Field label="To" id="dbc-lib-to">
              <V.Input icon={false} id="dbc-lib-to" type="date" value={to} min={from || undefined} onChange={(e) => setTo(e.target.value)} />
            </Field>
            <Field label="Slower than (ms)" id="dbc-lib-ms">
              <V.Input icon={false} id="dbc-lib-ms" type="number" min={0} step={100} inputMode="numeric" value={minMs} onChange={(e) => setMinMs(e.target.value)} />
            </Field>
          </div>
          <div className="dbc-lib-row">
            <V.Checkbox label="Failed only" checked={failed} onChange={setFailed} />
            {admin ? <V.Toggle label="Everyone" title="Show every user’s queries" checked={all} onChange={setAll} /> : null}
          </div>
        </div>
        {err && !rows ? (
          <div className="dbc-lib-err" role="alert">
            <p>History could not be loaded: {err}</p>
            <V.Button size="sm" icon="refresh" onClick={() => load()}>Try again</V.Button>
          </div>
        ) : !rows ? (
          <V.Spinner label="Loading history" />
        ) : rows.length ? (
          <>
            {groups.map(([label, items]) => (
              <section key={label} aria-label={label}>
                <h3 className="dbc-hist-day">{label}</h3>
                <ul>
                  {items.map((h) => {
                    const ms = h.ms == null ? undefined : Number(h.ms), n = h.rows == null ? null : Number(h.rows);
                    return (
                      <li key={h.id} className={h.ok ? "" : "is-err"}>
                        <button type="button" className="dbc-hist-open" onClick={() => props.onOpen(h.sql)} title="Open in the editor">
                          <code>{h.sql}</code>
                          <span className="dbc-hist-meta">
                            <span className="dbc-hist-dot" aria-hidden="true" />
                            <span>{clock(Date.parse(h.at) || 0)}</span>
                            {all ? <span>{h.username}</span> : null}
                            {h.database ? <span>{h.database}</span> : null}
                            {h.ok ? (
                              <>
                                {n != null ? <span>{fmtN(n)} {n === 1 ? "row" : "rows"}</span> : null}
                                {ms != null ? <span>{dur(ms)}</span> : null}
                              </>
                            ) : (
                              <span className="dbc-hist-error" title={h.error || undefined}>{h.error || "Failed"}</span>
                            )}
                          </span>
                        </button>
                        <span className="dbc-hist-actions">
                          <V.CopyButton text={h.sql} iconOnly label="Copy query" />
                          {!all || h.username === ctx.session.user.name ? <V.IconButton icon="trash" size="sm" label="Remove from history" onClick={() => del([h.id])} /> : null}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              </section>
            ))}
            {err ? <p className="dbc-hist-error" role="alert">{err}</p> : null}
            {more ? (
              <V.Button size="sm" loading={loading} onClick={() => load(true)}>Load more</V.Button>
            ) : null}
          </>
        ) : filtered ? (
          <p className="dbc-faint">No query in the history matches these filters.</p>
        ) : (
          <V.StateView kind="empty" size="sm" title="No queries yet">
            Queries you run appear here on every device, newest first, with how long they took.
          </V.StateView>
        )}
      </div>
    </V.Drawer>
  );
}

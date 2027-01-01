import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import * as V from "@/ui";
import { browserSave, toCsv } from "@/app/lib/save";
import { api, cancelled, dirtyTables, fmtN, hashFilters, isJson, isLong, KIND, pretty, prettyAny, stamp, tableHash, type Column, type Deps, type Filter, type FilterGroups, type ForeignKey, type Meta, type Referencing, type Row, type RowsResponse, type SortKey } from "./api";
import type { Ctx } from "./Studio";
import { ImportDialog } from "./Import";
import { CopyTableDialog, MockDialog, writeBlock } from "./DataTools";
import { downloadDump } from "./Backups";
import { CheckDialog, ColumnDialog, DepList, DuplicateDialog, ForeignKeyDialog, IndexDialog, PartitionDialog, RenameTableDialog, ReorderDialog, UniqueDialog, useDdl } from "./Schema";
import { FilterPanel, SavedViews, SortEditor, filterCount, groupsOf, type ViewState } from "./Filters";
import { checkJson, CopyMenu, JsonEditor, parsePaste, RecordView, ValueViewer } from "./Cells";

type Data = { rows: Row[]; total: number; estimated?: boolean };
const NUMERIC = /^(smallint|integer|bigint|int[248]?|numeric|decimal|real|double precision|float[48]?)\b/;

/* per-table column layout, kept in this browser */
type ColPrefs = { hidden: string[]; pinned: string[]; widths: Record<string, number>; hideEmpty?: boolean };
const NO_PREFS: ColPrefs = { hidden: [], pinned: [], widths: {} };
/* hidden: a shared link's hidden columns, applied for this view only; saved once the user changes the layout */
function useColPrefs(key: string, hidden?: string[]) {
  const [prefs, setState] = useState<ColPrefs>(() => {
    let saved = NO_PREFS;
    try {
      saved = { ...NO_PREFS, ...JSON.parse(localStorage.getItem(key) || "{}") };
    } catch {}
    return hidden ? { ...saved, hidden } : saved;
  });
  const update = (fn: (p: ColPrefs) => ColPrefs) =>
    setState((p) => {
      const n = fn(p);
      localStorage.setItem(key, JSON.stringify(n));
      return n;
    });
  return [prefs, update] as const;
}
const toggleIn = (list: string[], v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);
/* a staged change to one row, keyed by its primary key as loaded: new values, or a delete */
type Pending = { pk: Row; values: Record<string, string | null>; del?: boolean };
type Op = { kind: "insert" | "update" | "delete"; pk?: Row; values?: Record<string, string | null> };

/* view state carried in a shared link (Copy link). The hash keeps "?f=" (one AND group, read by older pages too) and adds
   g = OR groups when there are several, s = sort, h = hidden columns, q = search. Read once when this table opens. */
type LinkState = { groups?: FilterGroups; sort?: SortKey[]; hidden?: string[]; q?: string };
function linkState(schema: string, name: string): LinkState {
  const [path, query = ""] = location.hash.split("?");
  if (path !== tableHash(schema, name) || !query) return {};
  const sp = new URLSearchParams(query);
  const json = (k: string) => {
    try {
      return JSON.parse(sp.get(k) || "null");
    } catch {
      return null;
    }
  };
  const out: LinkState = {};
  const g = json("g");
  if (Array.isArray(g)) out.groups = g.filter(Array.isArray).map((grp) => hashFilters(new URLSearchParams({ f: JSON.stringify(grp) }).toString())).filter((grp) => grp.length);
  const s = json("s");
  if (Array.isArray(s)) out.sort = s.filter((k) => k && typeof k.col === "string" && (k.dir === "asc" || k.dir === "desc")).map((k) => ({ col: k.col, dir: k.dir }));
  const h = json("h");
  if (Array.isArray(h)) out.hidden = h.filter((x) => typeof x === "string");
  if (sp.has("q")) out.q = sp.get("q") || "";
  return out;
}
function linkHash(schema: string, name: string, v: ViewState) {
  const sp = new URLSearchParams();
  const groups = v.groups.filter((g) => g.length);
  if (groups.length === 1) sp.set("f", JSON.stringify(groups[0]));
  if (groups.length > 1) sp.set("g", JSON.stringify(groups));
  if (v.sort.length) sp.set("s", JSON.stringify(v.sort));
  if (v.hidden.length) sp.set("h", JSON.stringify(v.hidden));
  if (v.q.trim()) sp.set("q", v.q);
  const qs = sp.toString();
  return tableHash(schema, name) + (qs ? "?" + qs : "");
}

export function TableView(props: { ctx: Ctx; schema: string; name: string; initialFilters?: Filter[] }) {
  const { ctx, schema, name } = props;
  const [meta, setMeta] = useState<Meta | null>(null);
  const [tab, setTab] = useState("Data");
  const [limit, setLimit] = useState(() => Number(localStorage.getItem("dbc-limit")) || 50);
  const [page, setPage] = useState(1);
  const [link] = useState(() => linkState(schema, name));
  const [sort, setSort] = useState<SortKey[]>(link.sort || []);
  const [groups, setGroups] = useState<FilterGroups>(() => link.groups || groupsOf(props.initialFilters || []));
  const [exact, setExact] = useState(false); // count every row even when the server would estimate
  const [q, setQ] = useState(link.q || ""); // applied search (debounced)
  const [qText, setQText] = useState(link.q || "");
  const [prefs, setPrefs] = useColPrefs("dbc-cols:" + schema + "." + name, link.hidden);
  const filtersId = useId();
  const [importing, setImporting] = useState(false);
  const [mocking, setMocking] = useState(false);
  const [copying, setCopying] = useState(false);
  const [data, setData] = useState<Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [showFilters, setShowFilters] = useState(!!props.initialFilters?.length || !!link.groups?.length);
  const [drawer, setDrawer] = useState<{ row: Row | null; focus?: string; copyOf?: Row } | null>(null);
  const [recordView, setRecordView] = useState(false);
  const [recIndex, setRecIndex] = useState(0);
  const [empty, setEmpty] = useState<{ empty: string[]; sampled: boolean } | null>(null);
  const [pasted, setPasted] = useState<{ cols: string[]; rows: string[][]; header: boolean; busy?: boolean; error?: string } | null>(null);
  const [bulk, setBulk] = useState(false);
  const [viewing, setViewing] = useState<{ col: string; type: string; value: string } | null>(null);
  const [tick, setTick] = useState(0);
  const reload = () => setTick((t) => t + 1);
  const [stage, setStage] = useState(() => localStorage.getItem("dbc-stage") === "1");
  const [pending, setPending] = useState<Record<string, Pending>>({});
  useEffect(() => {
    const k = schema + "." + name, n = Object.keys(pending).length;
    if (n) dirtyTables.set(k, n);
    else dirtyTables.delete(k);
  }, [pending]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => () => void dirtyTables.delete(schema + "." + name), []); // eslint-disable-line react-hooks/exhaustive-deps
  /* the address bar follows the view (filters, sort, hidden columns, search) while this table is the one showing:
     replaceState fires no hashchange, so Studio doesn't remount. A bare #/t/… (tab or sidebar click) gets the
     current state; a hash with its own query is a link being opened, so leave it to the tab it opens. */
  const liveHash = useRef("");
  liveHash.current = linkHash(schema, name, { groups, sort, hidden: prefs.hidden, q });
  useEffect(() => {
    const sync = (bareOnly: boolean) => {
      const [path, query] = location.hash.split("?");
      if (path !== tableHash(schema, name) || (bareOnly && query)) return;
      if (location.hash !== liveHash.current) history.replaceState(history.state, "", liveHash.current);
    };
    sync(false);
    const onHash = () => sync(true);
    addEventListener("hashchange", onHash);
    return () => removeEventListener("hashchange", onHash);
  }, [liveHash.current]); // eslint-disable-line react-hooks/exhaustive-deps
  const [review, setReview] = useState<{ sql: string[] | null; error?: string } | null>(null);
  const [committing, setCommitting] = useState(false);
  const nPending = Object.keys(pending).length;
  useEffect(() => {
    if (!nPending) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault(); // unsaved staged changes
    addEventListener("beforeunload", warn);
    return () => removeEventListener("beforeunload", warn);
  }, [nPending]);

  useEffect(() => {
    let live = true;
    setLoading(true);
    setError(null);
    (async () => {
      try {
        const m = meta || (await api<Meta>("meta", { schema, name }));
        if (!live) return;
        setMeta(m);
        if (tab === "Data") {
          const d = await api<RowsResponse>("rows", { schema, name, limit, offset: (page - 1) * limit, sort, groups, q, count: exact ? "exact" : "auto" });
          if (!live) return;
          setData(d);
          setSelected(new Set());
        }
      } catch (e: any) {
        if (live) setError(e);
      }
      if (live) setLoading(false);
    })();
    return () => {
      live = false;
    };
  }, [schema, name, tab, limit, page, sort, groups, q, exact, tick]); // eslint-disable-line react-hooks/exhaustive-deps

  /* hide empty columns: asked once per table while the option is on */
  useEffect(() => {
    if (!prefs.hideEmpty) return setEmpty(null);
    let live = true;
    api<{ empty: string[]; sampled: boolean }>("emptycols", { schema, name })
      .then((r) => live && setEmpty(r))
      .catch((e) => live && ctx.toast({ title: "Couldn’t check for empty columns", message: e.message, tone: "danger" }));
    return () => {
      live = false;
    };
  }, [schema, name, prefs.hideEmpty]); // eslint-disable-line react-hooks/exhaustive-deps

  const keyOf = (r: Row) => JSON.stringify(meta!.primaryKey.map((k) => r[k]));
  const pkOf = (r: Row) => Object.fromEntries(meta!.primaryKey.map((k) => [k, r[k]]));
  const replaceRow = (old: Row, next: Row) => setData((d) => d && { ...d, rows: d.rows.map((r) => (r === old ? next : r)) });
  /* staged edits are drawn over the loaded rows; `loadedKey` maps a drawn row back to the row it came from */
  const loadedKey = new WeakMap<Row, string>();
  const shownRows = (data?.rows || []).map((r) => {
    if (!meta?.editable) return r;
    const k = keyOf(r);
    const p = pending[k];
    const out = p && Object.keys(p.values).length ? { ...r, ...p.values } : r;
    loadedKey.set(out, k);
    return out;
  });
  const keyOfShown = (r: Row) => loadedKey.get(r) ?? keyOf(r);
  const pkFromKey = (k: string) => Object.fromEntries(meta!.primaryKey.map((c, i) => [c, JSON.parse(k)[i]]));
  function stageEdit(row: Row, values: Record<string, string | null>) {
    const k = keyOfShown(row);
    setPending((p) => ({ ...p, [k]: { pk: p[k]?.pk || pkFromKey(k), values: { ...p[k]?.values, ...values }, del: p[k]?.del } }));
  }
  function offerUndo(title: string, undo: Op[] | undefined) {
    if (!undo?.length) return ctx.toast({ title });
    ctx.toast({
      title,
      action: {
        label: "Undo",
        onClick: async () => {
          try {
            await api("batch", { schema, name, ops: undo });
            ctx.toast({ title: "Undone" });
          } catch (e: any) {
            ctx.toast({ title: "Couldn’t undo", message: e.message, tone: "danger" });
          }
          reload();
        },
      },
    });
  }
  const pendingOps = (): Op[] =>
    Object.values(pending).map((p) => (p.del ? { kind: "delete", pk: p.pk } : { kind: "update", pk: p.pk, values: p.values }));
  async function commit() {
    setCommitting(true);
    try {
      const r = await api<{ undo: Op[] }>("batch", { schema, name, ops: pendingOps() });
      setPending({});
      setReview(null);
      offerUndo(`Saved ${nPending} change${nPending === 1 ? "" : "s"}`, r.undo);
      reload();
    } catch (e: any) {
      if (!cancelled(e)) setReview({ sql: review?.sql || null, error: e.message });
    }
    setCommitting(false);
  }
  async function openReview() {
    setReview({ sql: null });
    try {
      setReview({ sql: (await api<{ sql: string[] }>("batch", { schema, name, ops: pendingOps(), dryRun: true })).sql });
    } catch (e: any) {
      setReview({ sql: [], error: e.message });
    }
  }

  async function remove(keys: string[]) {
    const n = keys.length, s = n === 1 ? "" : "s";
    if (stage) {
      setPending((p) => {
        const next = { ...p };
        for (const k of keys) next[k] = { pk: p[k]?.pk || pkFromKey(k), values: p[k]?.values || {}, del: true };
        return next;
      });
      setSelected(new Set());
      return true;
    }
    if (!(await ctx.confirm(`Delete ${n} row${s}?`, `This deletes ${n} row${s} from ${schema}.${name}. You can undo it right after.`, "Delete"))) return false;
    try {
      const r = await api<{ deleted: number; undo: Op[] }>("delete", { schema, name, pks: keys.map(pkFromKey) });
      offerUndo(`Deleted ${r.deleted} row${r.deleted === 1 ? "" : "s"}`, r.undo);
      reload();
      return true;
    } catch (e: any) {
      if (!cancelled(e)) ctx.toast({ title: "Delete failed", message: e.message, tone: "danger" });
      return false;
    }
  }
  const lastUndo = useRef<Op[] | undefined>(undefined);
  async function exportAll(kind: "csv" | "json") {
    try {
      const d = await api<Data>("rows", { schema, name, limit: 50000, offset: 0, sort, groups, q, count: "exact" });
      const fields = meta!.columns.map((c) => c.name);
      const base = `${schema}.${name}-${stamp()}`;
      if (kind === "csv") browserSave(ctx, base + ".csv", toCsv([fields, ...d.rows.map((r) => fields.map((f) => r[f]))]));
      else browserSave(ctx, base + ".json", JSON.stringify(d.rows, null, 2));
      if (d.total > d.rows.length) ctx.toast({ title: `Export capped at 50,000 of ${fmtN(d.total)} rows`, tone: "info" });
    } catch (e: any) {
      ctx.toast({ title: "Export failed", message: e.message, tone: "danger" });
    }
  }

  if (!meta)
    return (
      <>
        <Header schema={schema} name={name} />
        {error ? (
          <V.StateView kind="error" title="Couldn’t load this table" action={<V.Button icon="refresh" onClick={reload}>Try again</V.Button>}>{error.message}</V.StateView>
        ) : (
          <div className="dbc-center"><V.Spinner size={20} label="Loading table" showLabel /></div>
        )}
      </>
    );

  const m = meta;
  const isPinned = (c: Column) => prefs.pinned.includes(c.name);
  const shownCols = [...m.columns.filter(isPinned), ...m.columns.filter((c) => !isPinned(c))].filter((c) => !prefs.hidden.includes(c.name));
  const visibleCols = shownCols.filter((c) => !(empty && empty.empty.includes(c.name)));
  const nFilters = filterCount(groups);
  const narrowed = nFilters > 0 || q.trim() !== "";
  const selRows = selected.size ? shownRows.filter((r) => selected.has(keyOfShown(r))) : [];
  const copyRows = selRows.length ? selRows : shownRows;
  const view: ViewState = { groups, sort, hidden: prefs.hidden, q };
  const blocked = writeBlock(ctx);
  const canLoad = !blocked && (m.kind === "r" || m.kind === "p");
  async function copyLink() {
    history.replaceState(history.state, "", linkHash(schema, name, view));
    try {
      await navigator.clipboard.writeText(location.href);
      ctx.toast({ title: "Copied a link to this view", message: "Filters, sort, search and hidden columns are in it." });
    } catch {
      ctx.toast({ title: "Couldn’t copy", message: "The address bar now holds the link: copy it from there.", tone: "info" });
    }
  }
  const textLike = (t: string) => /^(text|character|varchar|char|citext|name|bpchar)/.test(t);

  /* clipboard text pasted on the grid → preview of rows to insert (header row maps columns, else the visible order) */
  function onPasteText(text: string) {
    const p = parsePaste(text, m.columns.map((c) => c.name));
    if (!p.rows.length) return ctx.toast({ title: "Nothing to paste", tone: "info" });
    if (p.rows.length > 1000) return ctx.toast({ title: "Paste at most 1,000 rows at a time", message: `The clipboard holds ${fmtN(p.rows.length)} rows. Use Import for more.`, tone: "info" });
    const order = p.header || visibleCols.map((c) => c.name);
    const cols = order.map((n) => {
      const c = m.columns.find((x) => x.name === n);
      return c && !c.generated ? n : "";
    });
    setPasted({ cols, rows: p.rows, header: !!p.header });
  }
  async function insertPasted() {
    if (!pasted) return;
    const colOf = new Map(m.columns.map((c) => [c.name, c]));
    /* an empty cell is "" in text columns; elsewhere NULL when allowed (copies write NULL as empty), else the default */
    const ops: Op[] = pasted.rows.map((r) => {
      const values: Record<string, string | null> = {};
      pasted.cols.forEach((n, i) => {
        if (!n || i >= r.length) return;
        const c = colOf.get(n)!;
        if (r[i] !== "") values[n] = r[i];
        else if (textLike(c.type)) values[n] = "";
        else if (c.nullable) values[n] = null;
      });
      return { kind: "insert", values };
    });
    setPasted({ ...pasted, busy: true, error: undefined });
    try {
      const r = await api<{ undo: Op[] }>("batch", { schema, name, ops });
      setPasted(null);
      offerUndo(`Inserted ${fmtN(ops.length)} row${ops.length === 1 ? "" : "s"}`, r.undo);
      reload();
    } catch (e: any) {
      setPasted({ ...pasted, busy: false, error: cancelled(e) ? undefined : e.message + (e.detail ? " — " + e.detail : "") });
    }
  }
  /* one value into a column of every selected row: staged in review mode, else one batch with Undo */
  async function applyBulk(col: string, value: string | null) {
    const keys = [...selected];
    const n = keys.length, s = n === 1 ? "" : "s";
    if (stage) {
      setPending((p) => {
        const next = { ...p };
        for (const k of keys) next[k] = { pk: p[k]?.pk || pkFromKey(k), values: { ...p[k]?.values, [col]: value }, del: p[k]?.del };
        return next;
      });
    } else {
      const r = await api<{ undo: Op[] }>("batch", { schema, name, ops: keys.map((k) => ({ kind: "update", pk: pkFromKey(k), values: { [col]: value } })) });
      offerUndo(`Updated ${col} in ${n} row${s}`, r.undo);
      reload();
    }
    setBulk(false);
    setSelected(new Set());
  }
  return (
    <>
      <Header schema={schema} name={name} meta={m} />
      <div className="dbc-tabs">
        <V.Tabs tabs={[{ label: "Data" }, { label: "Structure" }]} value={tab} onChange={setTab} label="Table views" />
      </div>
      {tab === "Structure" ? (
        <Structure
          meta={m}
          ctx={ctx}
          onChanged={() => {
            setMeta(null);
            setData(null);
            reload();
          }}
        />
      ) : (
        <>
          <div className="dbc-toolbar">
            <V.Button icon="filter" aria-expanded={showFilters} aria-controls={filtersId} onClick={() => setShowFilters(!showFilters)}>
              <span className="dbc-hide-sm">Filter</span>
              {nFilters ? <V.CountBadge count={nFilters} /> : null}
            </V.Button>
            <V.Popover
              triggerClassName="vl-btn vl-btn-secondary vl-btn-md"
              trigger={
                <>
                  <V.Icon name="arrow-up-down" size={14} />
                  <span className="dbc-hide-sm">Sort</span>
                  {sort.length ? <V.CountBadge count={sort.length} /> : null}
                </>
              }
              title="Sort"
            >
              {() => (
                <SortEditor
                  meta={m}
                  sort={sort}
                  onChange={(s) => {
                    setSort(s);
                    setPage(1);
                  }}
                />
              )}
            </V.Popover>
            {m.editable ? (
              <V.Button icon="plus" onClick={() => setDrawer({ row: null })}>
                <span className="dbc-hide-sm">Insert row</span>
              </V.Button>
            ) : null}
            {canLoad ? (
              <V.Button icon="upload" onClick={() => setImporting(true)} title="Rows from CSV, TSV or JSON, or an SQL script">
                <span className="dbc-hide-sm">Import</span>
              </V.Button>
            ) : null}
            {m.editable && selected.size ? (
              <V.Button icon="edit" onClick={() => setBulk(true)} title="Set one column in every selected row">
                Edit {selected.size}
              </V.Button>
            ) : null}
            {m.editable && selected.size ? (
              <V.Button variant="danger" icon="trash" onClick={() => remove([...selected])}>
                Delete {selected.size}
              </V.Button>
            ) : null}
            {m.editable ? (
              <span title="Edits and deletes wait in a list; you review the SQL and save them together">
                <V.Checkbox
                  label="Review before saving"
                  checked={stage}
                  onChange={(v: boolean) => {
                    if (!v && nPending) return ctx.toast({ title: "Save or discard the staged changes first", tone: "info" });
                    localStorage.setItem("dbc-stage", v ? "1" : "0");
                    setStage(v);
                  }}
                />
              </span>
            ) : null}
            <span className="dbc-grow" />
            <V.SearchInput
              className="dbc-search"
              value={qText}
              onChange={setQText}
              onSearch={(v: string) => {
                setQ(v);
                setPage(1);
              }}
              placeholder="Search all columns"
              label="Search all columns"
              debounce={300}
            />
            <V.Popover
              triggerClassName="vl-btn vl-btn-secondary vl-btn-md"
              trigger={
                <>
                  <V.Icon name="columns" size={14} />
                  <span className="dbc-hide-sm">Columns</span>
                  {prefs.hidden.length || empty?.empty.length ? <V.CountBadge count={m.columns.length - visibleCols.length} /> : null}
                </>
              }
              title="Columns"
              align="end"
            >
              {() => (
                <div className="dbc-colmenu">
                  <V.Checkbox label="Hide empty columns" checked={!!prefs.hideEmpty} onChange={(on: boolean) => setPrefs((p) => ({ ...p, hideEmpty: on }))} />
                  {prefs.hideEmpty && empty ? (
                    <p className="dbc-faint">
                      {empty.empty.length ? `${empty.empty.length} hidden: every value is NULL or empty` : "No empty columns"}
                      {empty.sampled ? " (checked on a 5% sample)" : ""}.
                    </p>
                  ) : null}
                  <ul>
                    {m.columns.map((c) => (
                      <li key={c.name}>
                        <V.Checkbox label={c.name} checked={!prefs.hidden.includes(c.name)} onChange={() => setPrefs((p) => ({ ...p, hidden: toggleIn(p.hidden, c.name) }))} />
                        <V.IconButton
                          icon="pin"
                          size="sm"
                          label={(isPinned(c) ? "Unpin " : "Pin ") + c.name}
                          pressed={isPinned(c)}
                          onClick={() => setPrefs((p) => ({ ...p, pinned: toggleIn(p.pinned, c.name) }))}
                        />
                      </li>
                    ))}
                  </ul>
                  <p className="dbc-faint">Drag a column’s right edge to resize it; double-click the edge to reset.</p>
                  <V.Button variant="ghost" size="sm" onClick={() => setPrefs(() => NO_PREFS)}>Reset layout</V.Button>
                </div>
              )}
            </V.Popover>
            <SavedViews
              schema={schema}
              name={name}
              current={view}
              onApply={(v) => {
                setGroups(v.groups);
                setSort(v.sort);
                setPrefs((p) => ({ ...p, hidden: v.hidden.filter((h) => m.columns.some((c) => c.name === h)) }));
                setQ(v.q);
                setQText(v.q);
                setPage(1);
                if (filterCount(v.groups)) setShowFilters(true);
              }}
            />
            <CopyMenu
              meta={m}
              cols={visibleCols.map((c) => c.name)}
              rows={copyRows}
              disabled={!copyRows.length}
              onCopied={(what) => ctx.toast({ title: "Copied " + what })}
            />
            <V.IconButton
              icon="list"
              variant="secondary"
              label="Record view"
              pressed={recordView}
              onClick={() => {
                setRecordView(!recordView);
                setRecIndex(0);
                if (!recordView) setTimeout(() => (document.querySelector(".dbc-record") as HTMLElement | null)?.focus(), 50);
              }}
            />
            <V.IconButton icon="refresh" label="Refresh" variant="secondary" onClick={reload} />
            <V.IconButton icon="link" label="Copy link to this view" variant="secondary" onClick={copyLink} />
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
                  <V.Button variant="ghost" icon="download" onClick={() => (close(), exportAll("csv"))}>All matching rows as CSV</V.Button>
                  <V.Button variant="ghost" icon="download" onClick={() => (close(), exportAll("json"))}>All matching rows as JSON</V.Button>
                  <V.Button
                    variant="ghost"
                    icon="download"
                    title="pg_dump; ignores search and filters"
                    onClick={() => {
                      close();
                      downloadDump(ctx, `/api/backup?scope=data&inserts=1&tables=${encodeURIComponent(schema + "." + name)}`).catch((e) => ctx.toast({ title: "Export failed", message: e.message, tone: "danger" }));
                    }}
                  >
                    Every row as INSERT statements
                  </V.Button>
                </div>
              )}
            </V.Popover>
            <V.Popover
              triggerClassName="vl-btn vl-btn-secondary vl-btn-md"
              trigger={
                <>
                  <V.Icon name="ellipsis" size={14} />
                  <span className="dbc-hide-sm">More</span>
                </>
              }
              title="More actions"
              align="end"
            >
              {(close: () => void) => (
                <div className="dbc-menu-list">
                  <V.Button variant="ghost" icon="sparkles" disabled={!canLoad} onClick={() => (close(), setMocking(true))}>Generate data…</V.Button>
                  <V.Button variant="ghost" icon="copy" disabled={!!blocked} onClick={() => (close(), setCopying(true))}>Copy to…</V.Button>
                  <V.Button variant="ghost" icon="link" onClick={() => (close(), copyLink())}>Copy link</V.Button>
                  {blocked ? <p className="dbc-faint dbc-menu-note">{blocked}</p> : !canLoad ? <p className="dbc-faint dbc-menu-note">Generating rows needs a table, not a {KIND[m.kind] || m.kind}.</p> : null}
                </div>
              )}
            </V.Popover>
          </div>
          {showFilters ? (
            <FilterPanel
              id={filtersId}
              key={JSON.stringify(groups)}
              meta={m}
              groups={groups}
              onApply={(g) => {
                setGroups(g);
                setPage(1);
                if (!g.length) {
                  setShowFilters(false);
                  /* the panel closes with its Clear button: focus the Filter button that opened it (F4) */
                  requestAnimationFrame(() => document.querySelector<HTMLElement>(`[aria-controls="${filtersId}"]`)?.focus());
                }
              }}
            />
          ) : null}
          {!m.editable && !ctx.session.readOnly && (m.kind === "r" || m.kind === "p") ? (
            <V.Alert tone="info" className="dbc-note">This table has no primary key, so rows are shown read-only. Use the SQL editor to change them.</V.Alert>
          ) : null}
          <div className="dbc-gridwrap" aria-busy={loading}>
            {loading ? <div className="dbc-loadbar" role="progressbar" aria-label="Loading rows" /> : null}
            {error ? (
              <V.StateView kind="error" size="sm" title="Couldn’t load rows" action={<V.Button icon="refresh" onClick={reload}>Try again</V.Button>}>{error.message}</V.StateView>
            ) : data ? (
              recordView && data.rows.length ? (
                <RecordView meta={m} rows={shownRows} index={Math.min(recIndex, shownRows.length - 1)} onIndex={setRecIndex} onEdit={m.editable ? (row) => setDrawer({ row }) : undefined} />
              ) : (
              <>
                <Grid
                  meta={m}
                  cols={visibleCols}
                  pinned={prefs.pinned}
                  widths={prefs.widths}
                  onResize={(col, w) => setPrefs((p) => {
                    const widths = { ...p.widths };
                    if (w == null) delete widths[col];
                    else widths[col] = w;
                    return { ...p, widths };
                  })}
                  rows={shownRows}
                  rowBase={(page - 1) * limit}
                  total={data.total}
                  marks={pending}
                  sort={sort}
                  onSort={(s) => {
                    setSort(s);
                    setPage(1);
                  }}
                  onPage={(d) => {
                    const last = Math.max(1, Math.ceil(data.total / limit));
                    const next = Math.min(last, Math.max(1, page + d));
                    if (next !== page) setPage(next);
                    return next !== page;
                  }}
                  onPasteText={m.editable ? onPasteText : undefined}
                  onCopied={() => ctx.toast({ title: "Copied the cell" })}
                  selected={selected}
                  onSelect={setSelected}
                  keyOf={keyOfShown}
                  onOpen={(row, focus) => setDrawer({ row, focus })}
                  onView={(col, type, value) => setViewing({ col, type, value })}
                  onSave={async (row, col, value) => {
                    if (stage) return stageEdit(row, { [col]: value });
                    const r = await api<{ row: Row; undo: Op[] }>("update", { schema, name, pk: pkOf(row), values: { [col]: value } });
                    replaceRow(row, r.row);
                    offerUndo("Saved " + col, r.undo);
                  }}
                  onError={(e) => !cancelled(e) && ctx.toast({ title: "Save failed", message: e.message, tone: "danger" })}
                />
                {!data.rows.length ? (
                  <V.StateView
                    kind={narrowed ? "no-results" : "empty"}
                    size="sm"
                    title={narrowed ? "No rows match" : "This table is empty"}
                    action={
                      narrowed ? (
                        <V.Button onClick={() => { setGroups([]); setQ(""); setQText(""); }}>Clear search and filters</V.Button>
                      ) : m.editable ? (
                        <V.Button variant="primary" icon="plus" onClick={() => setDrawer({ row: null })}>Insert the first row</V.Button>
                      ) : null
                    }
                  >
                    {narrowed ? "Change or clear the search and filters to see rows." : "Rows you insert will appear here."}
                  </V.StateView>
                ) : null}
              </>
              )
            ) : null}
          </div>
          {selRows.length ? <Aggregates cols={visibleCols} rows={selRows} /> : null}
          {nPending ? (
            <div className="dbc-pending" role="region" aria-label="Staged changes">
              <span className="dbc-badge is-signal">{nPending} staged</span>
              <span className="dbc-muted dbc-hide-sm">
                {[[Object.values(pending).filter((p) => p.del).length, "to delete"], [Object.values(pending).filter((p) => !p.del).length, "edited"]]
                  .filter(([n]) => n)
                  .map(([n, w]) => n + " " + w)
                  .join(" · ")}
                . Nothing is saved yet.
              </span>
              <span className="dbc-grow" />
              <V.Button size="sm" variant="ghost" onClick={async () => (await ctx.confirm(`Discard ${nPending} staged change${nPending === 1 ? "" : "s"}?`, "The rows go back to what is in the database.", "Discard")) && setPending({})}>Discard</V.Button>
              <V.Button size="sm" icon="code" onClick={openReview}>Review SQL</V.Button>
              <V.Button size="sm" variant="primary" icon="save" loading={committing} onClick={commit}>Save changes</V.Button>
            </div>
          ) : null}
          <div className="dbc-foot">
            {selected.size ? <span className="dbc-badge is-signal">{selected.size} selected</span> : null}
            {data?.estimated ? (
              <span className="dbc-estimate">
                <span className="dbc-badge" title="Planner estimate; counting every row of a big table takes a while">~{fmtN(data.total)} rows</span>
                <V.Button size="sm" variant="ghost" onClick={() => setExact(true)}>Count exactly</V.Button>
              </span>
            ) : null}
            <V.Pagination
              page={page}
              total={data ? data.total : 0}
              pageSize={limit}
              pageSizes={[50, 100, 500]}
              onChange={setPage}
              onPageSizeChange={(n) => {
                localStorage.setItem("dbc-limit", String(n));
                setLimit(n);
                setPage(1);
              }}
              label="Rows pages"
            />
          </div>
        </>
      )}

      <RowDrawer
        open={!!drawer}
        meta={m}
        row={drawer?.row || null}
        copyOf={drawer?.copyOf}
        pk={drawer?.row && m.primaryKey.length ? pkFromKey(keyOfShown(drawer.row)) : null}
        focus={drawer?.focus}
        onDuplicate={(row) => setDrawer({ row: null, copyOf: row })}
        onClose={() => setDrawer(null)}
        onSaved={(insert) => {
          setDrawer(null);
          if (stage && !insert) return; // staged: drawn over the grid already
          offerUndo(insert ? "Row inserted" : "Row saved", lastUndo.current);
          reload();
        }}
        onDelete={async (row) => {
          if (await remove([keyOf(row)])) setDrawer(null);
        }}
        save={async (insert, row, values) => {
          if (stage && !insert) return stageEdit(row!, values);
          const r = await (insert ? api("insert", { schema, name, values }) : api("update", { schema, name, pk: pkOf(loadedKey.has(row!) ? pkFromKey(keyOfShown(row!)) : row!), values }));
          lastUndo.current = r.undo;
        }}
      />
      <V.Modal
        open={!!review}
        title={`Review ${nPending} staged change${nPending === 1 ? "" : "s"}`}
        onClose={() => setReview(null)}
        width="var(--modal-width-lg)"
        footer={
          <>
            <V.Button onClick={() => setReview(null)}>Keep editing</V.Button>
            <V.Button variant="primary" icon="save" loading={committing} disabled={!review?.sql || !!review?.error} onClick={commit}>Save changes</V.Button>
          </>
        }
      >
        {review?.error ? <V.Alert tone="error" title="These changes can’t be saved as they are">{review.error}</V.Alert> : null}
        {!review?.sql ? (
          <V.Spinner size={16} label="Checking the changes" showLabel />
        ) : review.sql.length ? (
          <>
            <p className="dbc-muted">One transaction: all of these apply, or none. Checked against the database and rolled back.</p>
            <pre className="dbc-pre dbc-review">{review.sql.join(";\n") + ";"}</pre>
          </>
        ) : null}
      </V.Modal>
      <ImportDialog
        ctx={ctx}
        open={importing}
        meta={m}
        onClose={() => setImporting(false)}
        onDone={(title, message) => {
          setImporting(false);
          ctx.toast({ title, message });
          reload();
        }}
      />
      <MockDialog
        ctx={ctx}
        open={mocking}
        meta={m}
        onClose={() => setMocking(false)}
        onDone={(n) => {
          setMocking(false);
          ctx.toast({ title: `Generated ${fmtN(n)} row${n === 1 ? "" : "s"}` });
          reload();
        }}
      />
      <CopyTableDialog ctx={ctx} open={copying} meta={m} onClose={() => setCopying(false)} />
      <V.Drawer
        open={!!viewing}
        title={viewing?.col || ""}
        mono
        onClose={() => setViewing(null)}
        footer={viewing ? <V.CopyButton text={prettyAny(viewing.value)} /> : null}
      >
        {viewing ? (
          <ValueViewer column={m.columns.find((c) => c.name === viewing.col) || { name: viewing.col, type: viewing.type, nullable: true, default: null, identity: false, generated: false, pk: false }} value={viewing.value} />
        ) : null}
      </V.Drawer>
      <V.Modal
        open={!!pasted}
        title={pasted ? `Insert ${fmtN(pasted.rows.length)} pasted row${pasted.rows.length === 1 ? "" : "s"}?` : ""}
        onClose={() => setPasted(null)}
        width="var(--modal-width-lg)"
        footer={
          <>
            <V.Button onClick={() => setPasted(null)}>Cancel</V.Button>
            <V.Button variant="primary" icon="plus" loading={!!pasted?.busy} disabled={!pasted?.cols.some(Boolean)} onClick={insertPasted}>
              Insert {pasted ? fmtN(pasted.rows.length) : ""} row{pasted?.rows.length === 1 ? "" : "s"}
            </V.Button>
          </>
        }
      >
        {pasted ? (
          <div className="dbc-paste">
            {pasted.error ? <V.Alert tone="error" title="Nothing was inserted">{pasted.error}</V.Alert> : null}
            <p className="dbc-muted">
              Columns are matched {pasted.header ? "by the header row" : "to the grid’s visible columns, left to right"}. Empty cells become NULL (empty text in text columns); greyed columns are skipped. All rows go in one transaction, and you can undo it right after.
            </p>
            <div className="dbc-gridwrap is-boxed">
              <table className="dbc-grid">
                <thead>
                  <tr>
                    {pasted.cols.map((c, i) => (
                      <th key={i} scope="col" className={c ? undefined : "is-skip"}>
                        <span className="dbc-col">{c || "skipped"}</span>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {pasted.rows.slice(0, 5).map((r, i) => (
                    <tr key={i}>
                      {pasted.cols.map((c, j) => (
                        <td key={j} className={(r[j] ?? "") === "" ? "is-null" : c ? undefined : "is-skip"}>{(r[j] ?? "") === "" ? "empty" : r[j]}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {pasted.rows.length > 5 ? <p className="dbc-faint">and {fmtN(pasted.rows.length - 5)} more.</p> : null}
          </div>
        ) : null}
      </V.Modal>
      <BulkEdit open={bulk} meta={m} count={selected.size} staged={stage} onClose={() => setBulk(false)} onApply={applyBulk} />
    </>
  );
}

function Header(props: { schema: string; name: string; meta?: Meta }) {
  const m = props.meta;
  return (
    <div className="dbc-ph">
      <h2>
        <span className="dbc-faint">{props.schema}.</span>
        {props.name}
      </h2>
      {m ? (
        <div className="dbc-meta">
          <span className="dbc-badge">{KIND[m.kind] || m.kind}</span>
          <span className="dbc-badge">{m.size}</span>
          {m.primaryKey.length ? (
            <span className="dbc-badge" title="Primary key">
              <V.Icon name="key" size={12} /> {m.primaryKey.join(", ")}
            </span>
          ) : null}
          {m.editable ? <span className="dbc-badge is-ok">editable</span> : null}
        </div>
      ) : null}
      {m?.comment ? <p className="dbc-tcomment">{m.comment}</p> : null}
    </div>
  );
}

/* count / sum / avg / min / max of the selected rows, per visible numeric column */
function Aggregates(props: { cols: Column[]; rows: Row[] }) {
  // ponytail: Number() loses precision past 2^53 (big bigint/numeric sums); fine for a glance, use SQL for exact sums
  const fmt = (n: number) => fmtN(Math.round(n * 1000) / 1000);
  const stats = props.cols
    .filter((c) => NUMERIC.test(c.type))
    .map((c) => {
      const xs = props.rows.map((r) => r[c.name]).filter((v) => v != null && v !== "").map(Number).filter((n) => Number.isFinite(n));
      if (!xs.length) return null;
      const sum = xs.reduce((a, b) => a + b, 0);
      return { col: c.name, n: xs.length, sum, avg: sum / xs.length, min: Math.min(...xs), max: Math.max(...xs) };
    })
    .filter(Boolean) as { col: string; n: number; sum: number; avg: number; min: number; max: number }[];
  if (!stats.length) return null;
  return (
    <div className="dbc-agg" role="region" aria-label={`Totals of ${props.rows.length} selected rows`}>
      {stats.map((s) => (
        <dl key={s.col}>
          <dt>{s.col}</dt>
          <dd><span className="dbc-faint">n</span> {fmtN(s.n)}</dd>
          <dd><span className="dbc-faint">sum</span> {fmt(s.sum)}</dd>
          <dd><span className="dbc-faint">avg</span> {fmt(s.avg)}</dd>
          <dd><span className="dbc-faint">min</span> {fmt(s.min)}</dd>
          <dd><span className="dbc-faint">max</span> {fmt(s.max)}</dd>
        </dl>
      ))}
    </div>
  );
}

/* set one column to one value (or NULL) in every selected row */
function BulkEdit(props: { open: boolean; meta: Meta; count: number; staged: boolean; onClose: () => void; onApply: (col: string, value: string | null) => Promise<void> }) {
  const cols = props.meta.columns.filter((c) => !c.generated);
  const [col, setCol] = useState("");
  const [value, setValue] = useState("");
  const [nul, setNul] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!props.open) return;
    setCol(cols.find((c) => !c.pk)?.name || cols[0]?.name || "");
    setValue("");
    setNul(false);
    setErr("");
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps
  const c = cols.find((x) => x.name === col);
  const n = props.count, s = n === 1 ? "" : "s";
  async function apply(e?: React.FormEvent) {
    e?.preventDefault();
    if (!c) return;
    setBusy(true);
    setErr("");
    try {
      await props.onApply(c.name, nul ? null : value);
    } catch (x: any) {
      if (!cancelled(x)) setErr(x.message + (x.detail ? " — " + x.detail : ""));
    }
    setBusy(false);
  }
  return (
    <V.Modal
      open={props.open}
      title={`Edit ${n} row${s}`}
      onClose={props.onClose}
      footer={
        <>
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant="primary" type="submit" form="dbc-bulkform" loading={busy} disabled={!c}>
            {props.staged ? "Stage" : "Update"} {n} row{s}
          </V.Button>
        </>
      }
    >
      <form id="dbc-bulkform" className="dbc-rowform" onSubmit={apply}>
        {err ? <V.Alert tone="error" title="Nothing was changed">{err}</V.Alert> : null}
        <div className="dbc-field">
          <span className="dbc-flabel"><b>Column</b></span>
          <V.Select ariaLabel="Column" options={cols.map((x) => ({ value: x.name, label: x.name + "  " + x.type }))} value={col} onChange={(v: string) => (setCol(v), setNul(false))} filterable={cols.length > 8} />
        </div>
        <div className="dbc-field">
          <label className="dbc-flabel" htmlFor="dbc-bulkval"><b>New value</b>{c ? <span className="dbc-type">{c.type}</span> : null}</label>
          <V.Input icon={false} id="dbc-bulkval" className="dbc-mono" value={value} disabled={nul} onChange={(e) => setValue(e.target.value)} />
          {c?.nullable ? <div className="dbc-fopts"><V.Checkbox label="NULL" checked={nul} onChange={setNul} /></div> : null}
        </div>
        {c?.pk ? <V.Alert tone="warning">This is a primary key column: rows that point at these keys may break.</V.Alert> : null}
        <p className="dbc-faint">{props.staged ? "The change joins the staged list; nothing is saved until you save it." : "One transaction for all rows; you can undo it right after."}</p>
      </form>
    </V.Modal>
  );
}

/* rows in other tables whose foreign keys point at this row */
function ReferencedBy(props: { schema: string; name: string; pk: Row }) {
  const [refs, setRefs] = useState<Referencing[] | null>(null);
  const [failed, setFailed] = useState(false);
  const pkJson = JSON.stringify(props.pk);
  useEffect(() => {
    let live = true;
    setRefs(null);
    setFailed(false);
    api<{ refs: Referencing[] }>("referencing", { schema: props.schema, name: props.name, pk: props.pk })
      .then((r) => live && setRefs(r.refs))
      .catch(() => live && setFailed(true)); // older server or no access: the section just stays away
    return () => {
      live = false;
    };
  }, [props.schema, props.name, pkJson]); // eslint-disable-line react-hooks/exhaustive-deps
  if (failed || (refs && !refs.length)) return null;
  return (
    <section className="dbc-refby" aria-label="Referenced by">
      <h4>Referenced by</h4>
      {!refs ? (
        <V.Spinner size={14} label="Looking for rows that point here" />
      ) : (
        <ul>
          {refs.map((r) => (
            <li key={r.schema + "." + r.name + "." + r.fkName}>
              <a href={tableHash(r.schema, r.name, r.filters)} className={r.count ? undefined : "is-none"}>
                <span>
                  {r.schema !== props.schema ? <span className="dbc-faint">{r.schema}.</span> : null}
                  {r.name}
                </span>
                <span className="dbc-faint dbc-mono">{r.columns.join(", ")}</span>
                <span className="dbc-badge">{r.count > 1000 ? "1000+" : fmtN(r.count)}</span>
              </a>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/* first column of each foreign key → link to the referenced row */
function fkLink(fk: ForeignKey, row: Row) {
  const vals = fk.columns.map((c) => row[c]);
  if (vals.some((v) => v == null)) return null;
  return tableHash(fk.refSchema, fk.refTable, fk.refColumns.map((rc, i) => ({ col: rc, op: "=", value: vals[i] as string })));
}

function Grid(props: {
  meta: Meta; cols: Column[]; pinned: string[]; widths: Record<string, number>; onResize: (col: string, w: number | null) => void;
  rows: Row[]; rowBase: number; total: number; sort: SortKey[]; onSort: (s: SortKey[]) => void; onPage: (delta: number) => boolean;
  selected: Set<string>; onSelect: (s: Set<string>) => void; keyOf: (r: Row) => string;
  onOpen: (r: Row, focus?: string) => void; onView: (col: string, type: string, v: string) => void;
  onSave: (r: Row, col: string, v: string) => Promise<void>; onError: (e: Error) => void;
  onPasteText?: (text: string) => void; onCopied: () => void;
  marks?: Record<string, Pending>;
}) {
  const keysId = useId();
  const { meta: m, rows, sort, selected } = props;
  /* roving focus: one cell (row r, data column c) is in the tab order; arrows move it */
  const tableRef = useRef<HTMLTableElement>(null);
  const [act, setAct] = useState({ r: 0, c: 0 });
  const ar = Math.max(0, Math.min(act.r, rows.length - 1)), ac = Math.max(0, Math.min(act.c, props.cols.length - 1));
  const cellAt = (r: number, c: number) => tableRef.current?.querySelector<HTMLElement>(`td[data-r="${r}"][data-c="${c}"]`);
  const refocus = useRef(false);
  function moveTo(r: number, c: number) {
    r = Math.max(0, Math.min(r, rows.length - 1));
    c = Math.max(0, Math.min(c, props.cols.length - 1));
    setAct({ r, c });
    cellAt(r, c)?.focus();
  }
  /* after PageUp/PageDown: rows is a new array on every render, so wait until the new page's cells replaced the
     focused one (focus fell to <body> or is still in the table), then focus the same position */
  useEffect(() => {
    if (!refocus.current) return;
    const el = cellAt(ar, ac), now = document.activeElement;
    if (!el || el === now) return;
    refocus.current = false;
    if (!now || now === document.body || tableRef.current?.contains(now)) el.focus();
  }, [rows]); // eslint-disable-line react-hooks/exhaustive-deps
  /* the focused cell (not an editor) of this grid, if any */
  const focusedCell = () => {
    const el = document.activeElement as HTMLElement | null;
    return el && el.matches("td[data-r]") && tableRef.current?.contains(el) ? el : null;
  };
  /* clipboard events go to the document when no editable element has focus, so listen there */
  useEffect(() => {
    const onCopy = (e: ClipboardEvent) => {
      const td = focusedCell();
      if (!td || !getSelection()?.isCollapsed) return;
      const v = rows[+td.dataset.r!]?.[props.cols[+td.dataset.c!]?.name];
      e.clipboardData?.setData("text/plain", v == null ? "" : v);
      e.preventDefault();
      props.onCopied();
    };
    const onPaste = (e: ClipboardEvent) => {
      if (!props.onPasteText || !focusedCell()) return;
      e.preventDefault();
      props.onPasteText(e.clipboardData?.getData("text/plain") || "");
    };
    document.addEventListener("copy", onCopy);
    document.addEventListener("paste", onPaste);
    return () => {
      document.removeEventListener("copy", onCopy);
      document.removeEventListener("paste", onPaste);
    };
  });
  function onKey(e: React.KeyboardEvent) {
    const td = e.target as HTMLElement;
    if (!td.matches || !td.matches("td[data-r]")) return; // editing input, link, checkbox: leave the keys alone
    const r = +td.dataset.r!, c = +td.dataset.c!;
    const mod = e.ctrlKey || e.metaKey;
    let done = true;
    switch (e.key) {
      case "ArrowUp": moveTo(r - 1, c); break;
      case "ArrowDown": moveTo(r + 1, c); break;
      case "ArrowLeft": moveTo(r, c - 1); break;
      case "ArrowRight": moveTo(r, c + 1); break;
      case "Home": moveTo(mod ? 0 : r, 0); break;
      case "End": moveTo(mod ? rows.length - 1 : r, props.cols.length - 1); break;
      case "PageUp":
      case "PageDown":
        if (props.onPage(e.key === "PageUp" ? -1 : 1)) refocus.current = true;
        break;
      case " ":
        if (m.editable) toggle(keys[r], !selected.has(keys[r]));
        break;
      case "Enter":
        if (e.shiftKey && m.editable) props.onOpen(rows[r]);
        else if (mod) (td.querySelector("a.dbc-fk") as HTMLElement | null)?.click();
        else done = false; // plain Enter: the cell starts editing
        break;
      default:
        done = false;
    }
    if (done) e.preventDefault();
  }
  const fkOf = new Map(m.foreignKeys.map((fk) => [fk.columns[0], fk]));
  const [live, setLive] = useState<{ col: string; w: number } | null>(null); // width while dragging
  const widthOf = (c: string) => (live && live.col === c ? live.w : props.widths[c]);
  const sized = (c: string) => {
    const w = widthOf(c);
    return w ? { width: w, minWidth: w, maxWidth: w } : undefined;
  };
  /* pinned columns come first and stick where they were rendered (right of the select/open columns) */
  const thRefs = useRef<Record<string, HTMLTableCellElement | null>>({});
  const [offsets, setOffsets] = useState<Record<string, number>>({});
  useLayoutEffect(() => {
    const next: Record<string, number> = {};
    for (const c of props.cols) {
      if (!props.pinned.includes(c.name)) break;
      next[c.name] = thRefs.current[c.name]?.offsetLeft || 0;
    }
    if (JSON.stringify(next) !== JSON.stringify(offsets)) setOffsets(next);
  });
  const pinStyle = (c: string) => (c in offsets ? { position: "sticky" as const, left: offsets[c], ...sized(c) } : sized(c));
  function startResize(e: React.PointerEvent, col: string) {
    e.preventDefault();
    e.stopPropagation();
    const th = thRefs.current[col];
    const x0 = e.clientX, w0 = th ? th.offsetWidth : 120;
    let w = w0;
    const move = (ev: PointerEvent) => setLive({ col, w: (w = Math.max(60, Math.round(w0 + ev.clientX - x0))) });
    const up = () => {
      removeEventListener("pointermove", move);
      removeEventListener("pointerup", up);
      setLive(null);
      props.onResize(col, w);
    };
    addEventListener("pointermove", move);
    addEventListener("pointerup", up);
  }
  const keys = m.editable ? rows.map(props.keyOf) : [];
  const allSel = keys.length > 0 && keys.every((k) => selected.has(k));
  const toggle = (k: string, on: boolean) => {
    const n = new Set(selected);
    on ? n.add(k) : n.delete(k);
    props.onSelect(n);
  };
  return (
    <table
      ref={tableRef}
      className="dbc-grid"
      role="grid"
      aria-label={m.name + " rows"}
      aria-rowcount={props.total + 1}
      aria-colcount={props.cols.length}
      aria-describedby={keysId}
      onKeyDown={onKey}
    >
      <caption id={keysId} className="vl-sr">
        Arrow keys move between cells. Enter or F2 edits, Escape cancels, Space selects the row, Shift+Enter opens it, Ctrl+Enter follows a foreign key, Page Up and Page Down change page, Ctrl+C copies the cell{props.onPasteText ? ", Ctrl+V inserts pasted rows" : ""}.
      </caption>
      <thead>
        <tr aria-rowindex={1}>
          {m.editable ? (
            <th className="dbc-sel" scope="col">
              <input type="checkbox" aria-label="Select all rows on this page" checked={allSel} ref={(el) => el && (el.indeterminate = !allSel && keys.some((k) => selected.has(k)))} onChange={(e) => props.onSelect(new Set(e.target.checked ? keys : []))} />
            </th>
          ) : null}
          {m.editable ? <th className="dbc-sel" scope="col"><span className="vl-sr">Open row</span></th> : null}
          {props.cols.map((c, ci) => {
            const at = sort.findIndex((s) => s.col === c.name);
            const dir = at >= 0 ? sort[at].dir : null;
            return (
              <th
                key={c.name}
                ref={(el) => (thRefs.current[c.name] = el)}
                scope="col"
                className={c.name in offsets ? "dbc-pin" : undefined}
                style={pinStyle(c.name)}
                aria-colindex={ci + 1}
                aria-sort={dir ? (dir === "asc" ? "ascending" : "descending") : undefined}
              >
                <button
                  type="button"
                  className="dbc-sort"
                  title={(c.comment ? c.comment + "\n\n" : "") + "Sort by " + c.name + " (Shift+click adds it to the sort)"}
                  onClick={(e) => {
                    const next: SortKey["dir"] | null = !dir ? "asc" : dir === "asc" ? "desc" : null;
                    if (e.shiftKey) {
                      /* add to (or step through) a multi-column sort */
                      if (at < 0) props.onSort([...sort, { col: c.name, dir: "asc" as const }].slice(0, 5));
                      else props.onSort(next ? sort.map((s, i) => (i === at ? { col: c.name, dir: next } : s)) : sort.filter((_, i) => i !== at));
                    } else if (sort.length === 1 && at === 0) props.onSort(next ? [{ col: c.name, dir: next }] : []); // asc → desc → off
                    else props.onSort([{ col: c.name, dir: "asc" }]);
                  }}
                >
                  <span className="dbc-col">
                    {c.pk ? <V.Icon name="key" size={12} /> : null}
                    {c.name}
                    {c.comment ? <><V.Icon name="message" size={12} className="dbc-cnote" /><span className="vl-sr">(has a comment)</span></> : null}
                    {dir ? <V.Icon name={dir === "asc" ? "chevron-up" : "chevron-down"} size={12} className="dbc-arrow" /> : null}
                    {dir && sort.length > 1 ? <span className="dbc-sortn" aria-label={"sort key " + (at + 1)}>{at + 1}</span> : null}
                  </span>
                  <span className="dbc-type">{c.type}</span>
                </button>
                <span
                  className="dbc-resize"
                  aria-hidden="true"
                  title="Drag to resize, double-click to reset"
                  onPointerDown={(e) => startResize(e, c.name)}
                  onDoubleClick={() => props.onResize(c.name, null)}
                />
              </th>
            );
          })}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => {
          const k = m.editable ? keys[i] : String(i);
          const sel = m.editable && selected.has(k);
          const mark = props.marks?.[k];
          return (
            <tr key={k} aria-rowindex={props.rowBase + i + 2} aria-selected={m.editable ? sel : undefined} className={mark?.del ? "is-doomed" : undefined} title={mark?.del ? "Staged for deletion" : undefined}>
              {/* row tools stay out of the tab order: Space selects, Shift+Enter opens (see the caption) */}
              {m.editable ? (
                <td className="dbc-sel">
                  <input type="checkbox" tabIndex={-1} aria-label="Select row" checked={sel} onChange={(e) => toggle(k, e.target.checked)} />
                </td>
              ) : null}
              {m.editable ? (
                <td className="dbc-sel">
                  <V.IconButton className="dbc-open" icon="maximize" label="Open row" size="sm" tabIndex={-1} onClick={() => props.onOpen(row)} />
                </td>
              ) : null}
              {props.cols.map((c, ci) => {
                const fk = fkOf.get(c.name);
                return (
                  <Cell
                    key={c.name}
                    r={i}
                    c={ci}
                    active={i === ar && ci === ac}
                    onFocus={() => (act.r !== i || act.c !== ci) && setAct({ r: i, c: ci })}
                    row={row}
                    col={c}
                    editable={m.editable && !c.generated}
                    style={pinStyle(c.name)}
                    pinned={c.name in offsets}
                    dirty={!!mark && c.name in mark.values}
                    fk={fk ? { href: fkLink(fk, row), table: fk.refSchema + "." + fk.refTable } : undefined}
                    onOpen={props.onOpen}
                    onView={props.onView}
                    onSave={props.onSave}
                    onError={props.onError}
                  />
                );
              })}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function Cell(props: {
  row: Row; col: Column; editable: boolean; style?: React.CSSProperties; pinned?: boolean; dirty?: boolean; fk?: { href: string | null; table: string };
  r: number; c: number; active: boolean; onFocus: () => void;
  onOpen: (r: Row, f?: string) => void; onView: (c: string, t: string, v: string) => void; onSave: (r: Row, c: string, v: string) => Promise<void>; onError: (e: Error) => void }) {
  const { row, col: c } = props;
  const v = row[c.name];
  const [editing, setEditing] = useState(false);
  const [saving, setSaving] = useState<string | null>(null);
  const tdRef = useRef<HTMLTableCellElement>(null);
  const done = useRef(false); // Enter/Escape and the blur that follows must finish only once
  const big = isJson(c.type) || isLong(v);

  function start() {
    done.current = false;
    if (props.editable) big ? props.onOpen(row, c.name) : setEditing(true);
    else if (v != null && big) props.onView(c.name, c.type, v);
  }
  async function finish(save: boolean, val: string) {
    if (done.current) return;
    done.current = true;
    setEditing(false);
    if (!save || val === (v == null ? "" : v)) return requestAnimationFrame(() => tdRef.current?.focus());
    setSaving(val);
    try {
      await props.onSave(row, c.name, val);
    } catch (e: any) {
      props.onError(e);
    }
    setSaving(null);
  }

  if (editing)
    return (
      <td className={"is-editing" + (props.pinned ? " dbc-pin" : "")} style={props.style} aria-colindex={props.c + 1}>
        <input
          autoFocus
          aria-label={"Edit " + c.name}
          defaultValue={v == null ? "" : v}
          onFocus={(e) => e.target.select()}
          onKeyDown={(e) => {
            if (e.key === "Enter") finish(true, e.currentTarget.value);
            else if (e.key === "Escape") {
              e.stopPropagation();
              finish(false, "");
            }
          }}
          onBlur={(e) => finish(true, e.currentTarget.value)}
        />
      </td>
    );
  const shown = saving != null ? saving : v;
  return (
    <td
      ref={tdRef}
      className={(shown == null ? "is-null " : "") + (props.editable ? "is-edit " : "") + (saving != null ? "is-saving " : "") + (props.dirty ? "is-dirty " : "") + (props.pinned ? "dbc-pin" : "")}
      style={props.style}
      title={shown == null ? "NULL" : shown.slice(0, 500)}
      data-r={props.r}
      data-c={props.c}
      aria-colindex={props.c + 1}
      tabIndex={props.active ? 0 : -1}
      onFocus={props.onFocus}
      onDoubleClick={start}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return;
        if ((e.key === "Enter" && !e.shiftKey && !e.ctrlKey && !e.metaKey) || e.key === "F2") {
          e.preventDefault();
          start();
        }
      }}
    >
      {props.fk?.href && saving == null ? (
        <a className="dbc-fk" tabIndex={-1} href={props.fk.href} title={"Open the referenced row in " + props.fk.table} aria-label={"Open " + shown + " in " + props.fk.table} onDoubleClick={(e) => e.stopPropagation()}>
          <V.Icon name="link" size={12} />
        </a>
      ) : null}
      {shown == null ? "NULL" : shown}
    </td>
  );
}

type StructForm = null | "column" | "index" | "fk" | "check" | "unique" | "rename" | "duplicate" | "reorder" | "partition";
function Structure(props: { meta: Meta; ctx: Ctx; onChanged: () => void }) {
  const { meta: m, ctx } = props;
  const conType: Record<string, string> = { p: "primary key", f: "foreign key", u: "unique", c: "check", x: "exclusion", t: "trigger" };
  const isTable = m.kind === "r" || m.kind === "p";
  const canEdit = !ctx.session.readOnly && isTable;
  const objKind = m.kind === "v" ? "view" : m.kind === "m" ? "materialized view" : "table";
  const ddl = useDdl(ctx);
  const [form, setForm] = useState<StructForm>(null);
  const [col, setCol] = useState<Column | null>(null);
  const [trunc, setTrunc] = useState<{ restartIdentity: boolean; cascade: boolean; busy?: boolean; error?: string } | null>(null);
  const [deps, setDeps] = useState<Deps | string | null>(null);
  const [def, setDef] = useState<{ sql?: string; error?: string } | "loading" | null>(null);
  const base = { schema: m.schema, name: m.name };
  useEffect(() => {
    let live = true;
    setDeps(null);
    setDef(null);
    api<Deps>("deps", { kind: objKind, ...base }).then(
      (d) => live && setDeps({ dependsOn: d.dependsOn || [], dependents: d.dependents || [] }),
      (e) => live && setDeps(e.message || "failed"),
    );
    return () => void (live = false);
  }, [m]); // eslint-disable-line react-hooks/exhaustive-deps
  async function showDef() {
    if (def && def !== "loading") return setDef(null);
    setDef("loading");
    try {
      setDef({ sql: (await api<{ sql: string }>("definition", { kind: objKind, ...base })).sql });
    } catch (e: any) {
      setDef({ error: e.message });
    }
  }
  async function truncate() {
    if (!trunc) return;
    setTrunc({ ...trunc, busy: true, error: undefined });
    try {
      await api("truncate", { ...base, restartIdentity: trunc.restartIdentity, cascade: trunc.cascade }); // 428 → the page asks to confirm
      setTrunc(null);
      ctx.toast({ title: `Emptied ${m.name}` });
      props.onChanged();
    } catch (e: any) {
      setTrunc({ ...trunc, busy: false, error: cancelled(e) ? undefined : e.message });
    }
  }
  const after = props.onChanged;
  const close = () => setForm(null);
  const drop = (title: string, op: Record<string, any>) => ddl.open({ title, danger: true, ops: [{ ...base, ...op } as any], after });
  const goTo = async (to: string) => {
    await ctx.refreshTables();
    location.hash = tableHash(m.schema, to);
  };
  const p = m.partitioning;
  return (
    <div className="dbc-structure">
      {canEdit && /^vl_/.test(m.name) ? (
        <V.Alert tone="warning">VAPTLens owns this table. Schema changes here can break the app; back up first (Database → Download backup).</V.Alert>
      ) : null}
      <section>
        <h3>
          Columns <span className="dbc-faint">{m.columns.length}</span>
          {canEdit ? (
            <span className="dbc-h3acts">
              {m.columns.length > 1 ? <V.Button size="sm" variant="ghost" onClick={() => setForm("reorder")}>Reorder</V.Button> : null}
              <V.Button size="sm" icon="plus" onClick={() => (setCol(null), setForm("column"))}>Add column</V.Button>
            </span>
          ) : null}
        </h3>
        <div className="dbc-gridwrap is-boxed">
          <table className="dbc-grid">
            <thead>
              <tr>{["Column", "Type", "Nullable", "Default", "", ...(canEdit ? ["Actions"] : [])].map((t) => <th key={t} scope="col"><span className={t === "Actions" ? "vl-sr" : "dbc-col"}>{t}</span></th>)}</tr>
            </thead>
            <tbody>
              {m.columns.map((c) => (
                <tr key={c.name}>
                  <td>
                    {c.pk ? <><V.Icon name="key" size={12} /> </> : null}{c.name}
                    {c.comment ? <div className="dbc-ccomment">{c.comment}</div> : null}
                  </td>
                  <td className="dbc-faint">{c.type}</td>
                  <td>{c.nullable ? "yes" : "no"}</td>
                  <td className={c.default == null ? "is-null" : ""} title={c.default || ""}>{c.default ?? "—"}</td>
                  <td>
                    {c.identity ? <span className="dbc-badge">identity{c.identityKind ? " " + c.identityKind : ""}</span> : null}
                    {c.generated ? <span className="dbc-badge" title={c.generatedExpr || undefined}>generated</span> : null}
                  </td>
                  {canEdit ? (
                    <td className="dbc-rowactions">
                      <V.IconButton icon="edit" size="sm" label={"Edit column " + c.name} onClick={() => (setCol(c), setForm("column"))} />
                      <V.IconButton icon="trash" size="sm" label={"Drop column " + c.name} onClick={() => drop("Drop column " + c.name, { op: "drop_column", column: c.name })} />
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section>
        <h3>
          Indexes <span className="dbc-faint">{m.indexes.length}</span>
          {canEdit ? <V.Button size="sm" icon="plus" onClick={() => setForm("index")}>Add index</V.Button> : null}
        </h3>
        {m.indexes.length ? (
          <ul className="dbc-deflist">
            {m.indexes.map((i) => (
              <li key={i.name}>
                <div className="dbc-defname">
                  {i.name}{i.primary ? <span className="dbc-badge is-signal">primary</span> : i.unique ? <span className="dbc-badge">unique</span> : null}
                  {canEdit && !i.primary && !m.constraints.some((c) => c.name === i.name) ? (
                    <V.IconButton icon="trash" size="sm" label={"Drop index " + i.name} onClick={() => drop("Drop index " + i.name, { op: "drop_index", index: i.name })} />
                  ) : null}
                </div>
                <code>{i.def}</code>
              </li>
            ))}
          </ul>
        ) : <p className="dbc-faint">No indexes.</p>}
      </section>
      <section>
        <h3>
          Constraints <span className="dbc-faint">{m.constraints.length}</span>
          {canEdit ? (
            <span className="dbc-h3acts">
              <V.Button size="sm" variant="ghost" icon="plus" onClick={() => setForm("check")}>Check</V.Button>
              <V.Button size="sm" variant="ghost" icon="plus" onClick={() => setForm("unique")}>Unique</V.Button>
              <V.Button size="sm" icon="link" onClick={() => setForm("fk")}>Foreign key</V.Button>
            </span>
          ) : null}
        </h3>
        {m.constraints.length ? (
          <ul className="dbc-deflist">
            {m.constraints.map((c) => {
              const notValid = /\bNOT VALID\b/i.test(c.def);
              return (
                <li key={c.name}>
                  <div className="dbc-defname">
                    {c.name}<span className="dbc-badge">{conType[c.type] || c.type}</span>
                    {notValid ? <span className="dbc-badge" title="Existing rows haven’t been checked yet">not valid</span> : null}
                    {canEdit && notValid ? (
                      <V.Button size="sm" variant="ghost" onClick={() => ddl.open({ title: "Validate " + c.name, ops: [{ op: "validate_constraint", ...base, constraint: c.name }], after })}>Validate</V.Button>
                    ) : null}
                    {canEdit ? <V.IconButton icon="trash" size="sm" label={"Drop constraint " + c.name} onClick={() => drop("Drop constraint " + c.name, { op: "drop_constraint", constraint: c.name })} /> : null}
                  </div>
                  <code>{c.def}</code>
                </li>
              );
            })}
          </ul>
        ) : <p className="dbc-faint">No constraints.</p>}
      </section>
      {p || m.partitionOf ? (
        <section>
          <h3>
            Partitions {p ? <span className="dbc-faint">{p.partitions.length}</span> : null}
            {canEdit && p ? <V.Button size="sm" icon="plus" onClick={() => setForm("partition")}>Add partition</V.Button> : null}
          </h3>
          {m.partitionOf ? (
            <p className="dbc-muted">
              Partition of <a className="dbc-mono" href={tableHash(m.partitionOf.schema, m.partitionOf.name)}>{m.partitionOf.schema}.{m.partitionOf.name}</a> <code className="dbc-mono">{m.partitionOf.bound}</code>
            </p>
          ) : null}
          {p ? (
            <>
              <p className="dbc-muted">Partitioned by {p.strategy} on <code className="dbc-mono">{p.key}</code></p>
              {p.partitions.length ? (
                <ul className="dbc-deflist">
                  {p.partitions.map((x) => (
                    <li key={x.schema + "." + x.name}>
                      <div className="dbc-defname">
                        <a href={tableHash(x.schema, x.name)}>{x.schema === m.schema ? x.name : x.schema + "." + x.name}</a>
                        {canEdit ? (
                          <V.Button size="sm" variant="ghost" onClick={() => ddl.open({ title: "Detach partition " + x.name, danger: true, ops: [{ op: "detach_partition", ...base, partition: x.name }], after })}>Detach</V.Button>
                        ) : null}
                      </div>
                      <code>{x.bound}</code>
                    </li>
                  ))}
                </ul>
              ) : <p className="dbc-faint">No partitions yet: inserts fail until one takes the row.</p>}
            </>
          ) : null}
        </section>
      ) : null}
      <section>
        <h3>Dependencies</h3>
        {!deps ? <V.Spinner size={16} label="Loading dependencies" showLabel /> : typeof deps === "string" ? (
          <p className="dbc-faint">Couldn’t load dependencies: {deps}</p>
        ) : (
          <div className="dbc-depcols">
            <div>
              <b>Uses</b>
              <DepList items={deps.dependsOn} empty="Nothing." />
            </div>
            <div>
              <b>Used by</b>
              <DepList items={deps.dependents} empty="Nothing refers to it." />
            </div>
          </div>
        )}
      </section>
      <section>
        <h3>{isTable ? "Table" : "Object"}</h3>
        <div className="dbc-danger">
          <div>
            <p><b>Comment</b>Shown under the title and in the diagram.</p>
            {canEdit ? (
              <V.InlineEdit
                value={m.comment || ""}
                label={"Comment on " + m.name}
                placeholder="Add a comment"
                onSave={(v: string) => ddl.open({ title: "Comment on " + m.name, ops: [{ op: "comment", ...base, target: "table", text: v || null }], after })}
              />
            ) : <span className={m.comment ? "" : "dbc-faint"}>{m.comment || "None"}</span>}
          </div>
          <div className="dbc-defrow">
            <p><b>Definition</b>The SQL that creates it.</p>
            <V.Button icon="code" aria-expanded={!!def} loading={def === "loading"} onClick={showDef}>{def && def !== "loading" ? "Hide SQL" : "Show SQL"}</V.Button>
            {def && def !== "loading" ? (
              def.error ? <V.Alert tone="error">Couldn’t load the definition: {def.error}</V.Alert> : (
                <div className="dbc-defsql">
                  <pre className="dbc-pre">{def.sql}</pre>
                  <V.CopyButton text={def.sql || ""} label="Copy SQL" />
                </div>
              )
            ) : null}
          </div>
          {canEdit ? (
            <>
              <div>
                <p><b>Duplicate</b>A new table with the same columns, constraints and indexes, empty or with a copy of the rows.</p>
                <V.Button icon="copy" onClick={() => setForm("duplicate")}>Duplicate table</V.Button>
              </div>
              <div>
                <p><b>Rename</b>Views, indexes and foreign keys follow; queries and function code that use the old name stop working.</p>
                <V.Button icon="edit" onClick={() => setForm("rename")}>Rename table</V.Button>
              </div>
              <div>
                <p><b>Empty</b>Deletes every row but keeps the table, its columns and indexes (TRUNCATE). This can’t be undone; download a backup first.</p>
                <V.Button className="dbc-btn-danger" icon="trash" onClick={() => setTrunc({ restartIdentity: false, cascade: false })}>Empty table</V.Button>
              </div>
              <div>
                <p><b>Drop</b>Deletes the table and every row in it. This can’t be undone; download a backup first.</p>
                <V.Button
                  className="dbc-btn-danger"
                  icon="trash"
                  onClick={() =>
                    ddl.open({
                      title: "Drop table " + m.name,
                      danger: true,
                      confirmName: m.name,
                      ops: [{ op: "drop_table", ...base }],
                      after: async () => {
                        await ctx.refreshTables();
                        location.hash = "#/db";
                      },
                    })
                  }
                >
                  Drop table
                </V.Button>
              </div>
            </>
          ) : null}
        </div>
      </section>
      {canEdit ? (
        <>
          <ColumnDialog meta={m} column={col} open={form === "column"} onClose={close} review={ddl.open} after={after} />
          <IndexDialog meta={m} open={form === "index"} onClose={close} review={ddl.open} after={after} />
          <ForeignKeyDialog meta={m} open={form === "fk"} onClose={close} review={ddl.open} after={after} />
          <CheckDialog meta={m} open={form === "check"} onClose={close} review={ddl.open} after={after} />
          <UniqueDialog meta={m} open={form === "unique"} onClose={close} review={ddl.open} after={after} />
          <ReorderDialog meta={m} open={form === "reorder"} onClose={close} review={ddl.open} after={after} />
          {p ? <PartitionDialog meta={m} open={form === "partition"} onClose={close} review={ddl.open} after={async () => (await ctx.refreshTables(), after())} /> : null}
          <DuplicateDialog meta={m} open={form === "duplicate"} onClose={close} review={ddl.open} after={goTo} />
          <RenameTableDialog meta={m} open={form === "rename"} onClose={close} review={ddl.open} after={goTo} />
          {ddl.modal}
          <V.Modal
            open={!!trunc}
            title={"Empty table " + m.name}
            onClose={() => setTrunc(null)}
            footer={
              <>
                <V.Button onClick={() => setTrunc(null)}>Cancel</V.Button>
                <V.Button variant="danger" icon="trash" loading={!!trunc?.busy} onClick={truncate}>Empty table</V.Button>
              </>
            }
          >
            {trunc ? (
              <div className="dbc-rowform">
                {trunc.error ? <V.Alert tone="error" title="The table wasn’t emptied">{trunc.error}</V.Alert> : null}
                <p className="dbc-muted">Every row in {m.schema}.{m.name} is deleted at once. You’ll be asked to confirm next.</p>
                <V.Checkbox label="Restart identity: number new rows from the start again" checked={trunc.restartIdentity} onChange={(v: boolean) => setTrunc({ ...trunc, restartIdentity: v })} />
                <V.Checkbox label="Cascade: also empty tables whose foreign keys point here" checked={trunc.cascade} onChange={(v: boolean) => setTrunc({ ...trunc, cascade: v })} />
              </div>
            ) : null}
          </V.Modal>
        </>
      ) : null}
    </div>
  );
}

/* insert (row = null) or edit one row; only changed fields are sent on edit, blanks are left to the database on insert */
function RowDrawer(props: {
  open: boolean; meta: Meta; row: Row | null; focus?: string; onClose: () => void; onSaved: (insert: boolean) => void;
  copyOf?: Row; pk: Row | null; onDuplicate: (r: Row) => void;
  onDelete: (r: Row) => void; save: (insert: boolean, row: Row | null, values: Record<string, string | null>) => Promise<unknown>;
}) {
  const { meta: m, row } = props;
  const insert = !row;
  const src = row || props.copyOf || null;
  type F = { value: string; nul: boolean; def: boolean };
  /* a duplicate keeps every value except identity/generated columns and keys the database fills in */
  const fresh = (c: Column) => c.identity || c.generated || (c.pk && c.default != null);
  const init = (): Record<string, F> =>
    Object.fromEntries(
      m.columns.map((c) => {
        const v = src && !(props.copyOf && fresh(c)) ? src[c.name] : null;
        const hasDefault = c.default != null || c.identity;
        const copied = !row && props.copyOf && !fresh(c);
        return [c.name, { value: v == null ? "" : pretty(v, c.type), nul: row || copied ? v == null : false, def: insert && hasDefault && !copied }];
      }),
    );
  const [f, setF] = useState(init);
  const [picking, setPicking] = useState<string | null>(null);
  const fkOf = new Map(m.foreignKeys.filter((fk) => fk.columns.length === 1).map((fk) => [fk.columns[0], fk]));
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!props.open) return;
    setF(init());
    setErr("");
    setPicking(null);
    if (props.focus) setTimeout(() => (document.getElementById("dbc-f-" + props.focus) as HTMLElement | null)?.focus({ preventScroll: true }), 50);
  }, [props.open, row, props.copyOf]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (k: string, patch: Partial<F>) => setF((s) => ({ ...s, [k]: { ...s[k], ...patch } }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const values: Record<string, string | null> = {};
    const start = init();
    for (const c of m.columns) {
      const st = f[c.name];
      if (c.generated || st.def) continue;
      if (isJson(c.type) && !st.nul && st.value !== "" && !checkJson(st.value).ok) {
        setErr(`${c.name} isn’t valid JSON. Fix it or set it to NULL.`);
        return;
      }
      if (insert) {
        if (st.nul) values[c.name] = null;
        else if (st.value !== "") values[c.name] = st.value;
      } else if (st.nul !== start[c.name].nul || (!st.nul && st.value !== start[c.name].value)) values[c.name] = st.nul ? null : st.value;
    }
    if (!insert && !Object.keys(values).length) return props.onClose();
    setBusy(true);
    setErr("");
    try {
      await props.save(insert, row, values);
      props.onSaved(insert);
    } catch (x: any) {
      setErr(x.message + (x.detail ? " — " + x.detail : ""));
    }
    setBusy(false);
  }

  return (
    <V.Drawer
      open={props.open}
      title={insert ? `Insert into ${m.name}${props.copyOf ? " (copy)" : ""}` : `Row in ${m.name}`}
      onClose={props.onClose}
      footer={
        <>
          {!insert ? <V.Button variant="danger" icon="trash" onClick={() => props.onDelete(row!)}>Delete</V.Button> : null}
          {!insert ? <V.Button icon="copy" onClick={() => props.onDuplicate(row!)} title="Insert a new row with these values">Duplicate</V.Button> : null}
          <span className="dbc-grow" />
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant="primary" type="submit" form="dbc-rowform" loading={busy}>{insert ? "Insert row" : "Save changes"}</V.Button>
        </>
      }
    >
      <form id="dbc-rowform" className="dbc-rowform" onSubmit={submit}>
        {err ? <V.Alert tone="error">{err}</V.Alert> : null}
        {m.columns.map((c) => {
          const st = f[c.name];
          if (!st) return null;
          const hasDefault = c.default != null || c.identity;
          const off = st.nul || st.def || c.generated;
          const id = "dbc-f-" + c.name;
          const long = isJson(c.type) || isLong(row ? row[c.name] : null); // from the stored value: typing never swaps the control
          return (
            <div className="dbc-field" key={c.name}>
              <label className="dbc-flabel" htmlFor={id}>
                <b>{c.name}</b>
                <span className="dbc-type">{c.type}</span>
                {c.pk ? <span className="dbc-badge is-signal">PK</span> : null}
                {!c.nullable && !hasDefault && !c.generated ? <span className="dbc-badge">required</span> : null}
                {c.generated ? <span className="dbc-badge">generated</span> : null}
                {insert && hasDefault ? <span className="dbc-faint dbc-default" title={c.default || "identity"}>default {c.default || "identity"}</span> : null}
              </label>
              {c.type === "boolean" ? (
                <select id={id} className="dbc-native" value={st.value === "t" ? "true" : st.value === "f" ? "false" : st.value || "true"} disabled={off} onChange={(e) => set(c.name, { value: e.target.value })}>
                  <option value="true">true</option>
                  <option value="false">false</option>
                </select>
              ) : isJson(c.type) ? (
                <div id={id} className="dbc-jsonfield">
                  <JsonEditor label={c.name} value={off ? null : st.value} readOnly={off} onChange={(v) => set(c.name, { value: v ?? "" })} />
                </div>
              ) : long ? (
                <textarea id={id} className="vl-textarea dbc-mono" rows={isJson(c.type) ? 8 : 4} value={st.value} disabled={off} onChange={(e) => set(c.name, { value: e.target.value })} />
              ) : (
                <V.Input icon={false} id={id} className="dbc-mono" value={st.value} disabled={off} onChange={(e) => set(c.name, { value: e.target.value })} />
              )}
              <div className="dbc-fopts">
                {fkOf.has(c.name) && !c.generated ? (
                  <V.Button size="sm" variant="ghost" icon="link" aria-expanded={picking === c.name} onClick={() => setPicking(picking === c.name ? null : c.name)}>
                    Pick from {fkOf.get(c.name)!.refTable}
                  </V.Button>
                ) : null}
                {c.nullable && !c.generated ? <V.Checkbox label="NULL" checked={st.nul} onChange={(on) => set(c.name, { nul: on, def: on ? false : st.def })} /> : null}
                {insert && hasDefault && !c.generated ? <V.Checkbox label="Use default" checked={st.def} onChange={(on) => set(c.name, { def: on, nul: on ? false : st.nul })} /> : null}
              </div>
              {picking === c.name ? (
                <FkPicker
                  fk={fkOf.get(c.name)!}
                  onPick={(v) => {
                    set(c.name, { value: v, nul: false, def: false });
                    setPicking(null);
                  }}
                />
              ) : null}
            </div>
          );
        })}
      </form>
      {!insert && props.pk && props.open ? <ReferencedBy schema={m.schema} name={m.name} pk={props.pk} /> : null}
    </V.Drawer>
  );
}

/* search the referenced table and pick a key value */
function FkPicker(props: { fk: ForeignKey; onPick: (v: string) => void }) {
  const { fk } = props;
  const ref = fk.refColumns[0];
  const [text, setText] = useState("");
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<Row[] | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    api<Data>("rows", { schema: fk.refSchema, name: fk.refTable, q, limit: 20 })
      .then((d) => live && (setRows(d.rows), setErr("")))
      .catch((e) => live && setErr(e.message));
    return () => {
      live = false;
    };
  }, [fk, q]);
  return (
    <div className="dbc-fkpick">
      <V.SearchInput value={text} onChange={setText} onSearch={setQ} placeholder={"Search " + fk.refTable} label={"Search " + fk.refTable} debounce={250} />
      {err ? <p className="dbc-faint">{err}</p> : rows == null ? <V.Spinner size={14} label="Searching" /> : rows.length ? (
        <ul>
          {rows.map((r, i) => {
            const rest = Object.entries(r).filter(([k, v]) => k !== ref && v != null).slice(0, 3).map(([, v]) => String(v).slice(0, 40));
            return (
              <li key={i}>
                <button type="button" onClick={() => props.onPick(String(r[ref]))}>
                  <b>{r[ref] ?? "NULL"}</b>
                  <span className="dbc-faint">{rest.join(" · ")}</span>
                </button>
              </li>
            );
          })}
        </ul>
      ) : <p className="dbc-faint">No match in {fk.refTable}.</p>}
    </div>
  );
}

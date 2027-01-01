/* Filters, sort and saved views for the table grid. OWNER: filters agent (Phase 3). Contract: docs/dbconsole-phase3-contract.md */
import React, { useEffect, useState } from "react";
import * as V from "@/ui";
import { api, NO_VALUE_OPS, OPS } from "./api";
import type { Filter, FilterGroups, ForeignKey, Meta, SortKey } from "./api";

/* the whole browse state a saved view keeps */
export type ViewState = { groups: FilterGroups; sort: SortKey[]; hidden: string[]; q: string };

/* readable operator names; the contract's op string is what gets sent */
const OP_LABEL: Record<string, string> = {
  "=": "equals",
  "!=": "does not equal",
  ">": "greater than",
  ">=": "greater or equal",
  "<": "less than",
  "<=": "less or equal",
  like: "matches pattern",
  ilike: "matches pattern, any case",
  "not like": "doesn't match pattern",
  "not ilike": "doesn't match, any case",
  in: "is one of",
  "not in": "is not one of",
  between: "is between",
  "is null": "is null",
  "is not null": "is not null",
  "is empty": "is empty",
  "is not empty": "is not empty",
  "json path": "matches JSON path",
  sql: "SQL condition",
};
const OP_OPTIONS = OPS.map((o) => ({ value: o, label: OP_LABEL[o] || o, description: OP_LABEL[o] && !OP_LABEL[o].includes(o) ? o : undefined }));
const placeholder = (op: string) =>
  op.includes("like") ? "%text%" : op === "in" || op === "not in" ? "a, b, c" : op === "json path" ? "$.key ? (@ == 1)" : "value";
const REF = "ref:"; // column-select value prefix for "through a foreign key"

/* single-column foreign keys by local column: the only ones the server filters through */
const fkMap = (m: Meta) => new Map<string, ForeignKey>(m.foreignKeys.filter((fk) => fk.columns.length === 1).map((fk) => [fk.columns[0], fk]));
const refTable = (fk: ForeignKey) => fk.refSchema + "." + fk.refTable;

/* what Apply sends: drop fields the operator doesn't use, empty SQL conditions and empty groups */
function clean(groups: FilterGroups): FilterGroups {
  return groups
    .map((g) =>
      g
        .filter((f) => f.op !== "sql" || f.value.trim())
        .map((f) => {
          const out: Filter = { col: f.col, op: f.op, value: NO_VALUE_OPS.includes(f.op) ? "" : f.value };
          if (f.op === "between") out.value2 = f.value2 || "";
          if (f.ref && f.op !== "sql") out.ref = f.ref;
          return out;
        }),
    )
    .filter((g) => g.length);
}

/* Filter editor: OR of AND-groups, every operator in OPS, foreign-key filters, raw SQL. Calls onApply with the
   groups to send (empty array = no filters). */
export function FilterPanel(props: { meta: Meta; groups: FilterGroups; onApply: (groups: FilterGroups) => void; id?: string }) {
  const m = props.meta;
  const fks = fkMap(m);
  const blank = (): Filter => ({ col: m.columns[0]?.name || "", op: "=", value: "" });
  const [draft, setDraft] = useState<FilterGroups>(() => (props.groups.length ? props.groups.map((g) => g.map((f) => ({ ...f }))) : [[blank()]]));
  const [refMeta, setRefMeta] = useState<Record<string, Meta | "loading" | "error">>({});

  /* load the referenced table's columns for every foreign-key condition */
  const wanted = [...new Set(draft.flat().filter((f) => f.ref).map((f) => f.ref!.table))];
  useEffect(() => {
    for (const t of wanted) {
      if (refMeta[t]) continue;
      const fk = [...fks.values()].find((k) => refTable(k) === t);
      if (!fk) continue;
      setRefMeta((r) => ({ ...r, [t]: "loading" }));
      api<Meta>("meta", { schema: fk.refSchema, name: fk.refTable })
        .then((rm) => setRefMeta((r) => ({ ...r, [t]: rm })))
        .catch(() => setRefMeta((r) => ({ ...r, [t]: "error" })));
    }
  }, [wanted.join("\n")]);

  const set = (gi: number, i: number, patch: Partial<Filter>) =>
    setDraft((d) => d.map((g, a) => (a !== gi ? g : g.map((f, b) => (b === i ? { ...f, ...patch } : f)))));
  const remove = (gi: number, i: number) => setDraft((d) => d.map((g, a) => (a === gi ? g.filter((_, b) => b !== i) : g)).filter((g) => g.length));
  const apply = () => props.onApply(clean(draft));

  const colOptions = [
    ...m.columns.map((c) => ({ value: c.name, label: c.name, description: c.type })),
    ...[...fks.values()].map((fk) => ({ value: REF + fk.columns[0], label: fk.columns[0] + " → " + fk.refTable, description: "through foreign key" })),
  ];
  function pickCol(gi: number, i: number, v: string) {
    if (!v.startsWith(REF)) return set(gi, i, { col: v, ref: undefined });
    const fk = fks.get(v.slice(REF.length))!;
    set(gi, i, { col: fk.columns[0], ref: { table: refTable(fk), col: fk.refColumns[0] } });
  }

  return (
    <form
      id={props.id || "dbc-filters"}
      className="dbc-filters dbc-fpanel"
      aria-label="Filters"
      onSubmit={(e) => {
        e.preventDefault();
        apply();
      }}
    >
      {draft.length ? null : <p className="dbc-faint dbc-fempty">No conditions. Apply to show every row.</p>}
      {draft.map((g, gi) => (
        <React.Fragment key={gi}>
          {gi ? (
            <div className="dbc-for" aria-hidden="true">
              <span>or</span>
            </div>
          ) : null}
          <fieldset className="dbc-fgroup">
            <legend className="dbc-fgroup-head">
              {draft.length > 1 ? "Group " + (gi + 1) + ": " : ""}match all of
            </legend>
            {g.map((f, i) => {
              const n = `Condition ${i + 1}${draft.length > 1 ? " of group " + (gi + 1) : ""}`;
              const noVal = NO_VALUE_OPS.includes(f.op);
              const isSql = f.op === "sql";
              const rm = f.ref ? refMeta[f.ref.table] : undefined;
              const refCols =
                rm && typeof rm === "object" ? rm.columns.map((c) => ({ value: c.name, label: c.name, description: c.type })) : f.ref ? [{ value: f.ref.col, label: f.ref.col }] : [];
              return (
                <div className={"dbc-fcond" + (isSql ? " is-sql" : "")} key={i} role="group" aria-label={n}>
                  {isSql ? null : (
                    <div className="dbc-fcol">
                      <V.Select
                        ariaLabel={n + " column"}
                        options={colOptions}
                        value={f.ref ? REF + f.col : f.col}
                        onChange={(v: string) => pickCol(gi, i, v)}
                        filterable={colOptions.length > 8}
                      />
                      {f.ref ? (
                        <V.Select
                          className="dbc-fref"
                          ariaLabel={n + " column of " + f.ref.table}
                          label="→"
                          options={refCols}
                          value={f.ref.col}
                          onChange={(v: string) => set(gi, i, { ref: { table: f.ref!.table, col: v } })}
                          filterable={refCols.length > 8}
                          disabled={rm === "loading"}
                        />
                      ) : null}
                      {rm === "error" ? <span className="dbc-faint dbc-fnote">Couldn’t load {f.ref!.table}</span> : null}
                    </div>
                  )}
                  <V.Select className="dbc-fop" ariaLabel={n + " operator"} options={OP_OPTIONS} value={f.op} onChange={(v: string) => set(gi, i, { op: v })} />
                  <div className="dbc-fvalue">
                    {isSql ? (
                      <>
                        <textarea
                          className="vl-textarea dbc-mono dbc-fsql"
                          aria-label={n + " SQL condition"}
                          aria-describedby={`dbc-fsql-${gi}-${i}`}
                          rows={2}
                          placeholder={`"status" = 'open' and "created_at" > now() - interval '7 days'`}
                          value={f.value}
                          onChange={(e) => set(gi, i, { value: e.target.value })}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" && !e.shiftKey) {
                              e.preventDefault();
                              apply();
                            }
                          }}
                        />
                        <span className="dbc-faint dbc-fnote" id={`dbc-fsql-${gi}-${i}`}>
                          A WHERE fragment. Runs in a read-only transaction with a 10 s limit. Shift+Enter for a new line.
                        </span>
                      </>
                    ) : noVal ? null : f.op === "between" ? (
                      <div className="dbc-fbetween">
                        <V.Input icon={false} aria-label={n + " from"} placeholder="from" value={f.value} onChange={(e: any) => set(gi, i, { value: e.target.value })} />
                        <span className="dbc-faint">and</span>
                        <V.Input icon={false} aria-label={n + " to"} placeholder="to" value={f.value2 || ""} onChange={(e: any) => set(gi, i, { value2: e.target.value })} />
                      </div>
                    ) : (
                      <V.Input
                        icon={false}
                        className={f.op === "json path" ? "dbc-mono" : undefined}
                        aria-label={n + " value"}
                        placeholder={placeholder(f.op)}
                        value={f.value}
                        onChange={(e: any) => set(gi, i, { value: e.target.value })}
                      />
                    )}
                  </div>
                  <V.IconButton className="dbc-fx" icon="x" label={"Remove " + n.toLowerCase()} onClick={() => remove(gi, i)} />
                </div>
              );
            })}
            <div className="dbc-fgroup-foot">
              <V.Button variant="ghost" size="sm" icon="plus" onClick={() => setDraft((d) => d.map((x, a) => (a === gi ? [...x, blank()] : x)))}>
                Add condition
              </V.Button>
              {draft.length > 1 ? (
                <V.Button variant="ghost" size="sm" icon="trash" onClick={() => setDraft((d) => d.filter((_, a) => a !== gi))}>
                  Remove group
                </V.Button>
              ) : null}
            </div>
          </fieldset>
        </React.Fragment>
      ))}
      <div className="dbc-factions">
        <V.Button variant="ghost" icon="plus" onClick={() => setDraft((d) => [...d, [blank()]])}>
          {draft.length ? "Add OR group" : "Add condition"}
        </V.Button>
        <span className="dbc-grow" />
        {props.groups.length ? (
          <V.Button
            variant="ghost"
            onClick={() => {
              setDraft([[blank()]]);
              props.onApply([]);
            }}
          >
            Clear
          </V.Button>
        ) : null}
        <V.Button variant="primary" type="submit">Apply</V.Button>
      </div>
    </form>
  );
}

const MAX_SORT = 5;

/* Multi-column sort editor (popover content): ordered list of columns with asc/desc; onChange with the new list. */
export function SortEditor(props: { meta: Meta; sort: SortKey[]; onChange: (sort: SortKey[]) => void }) {
  const { sort, onChange } = props;
  const used = new Set(sort.map((s) => s.col));
  const free = props.meta.columns.filter((c) => !used.has(c.name)).map((c) => ({ value: c.name, label: c.name, description: c.type }));
  const move = (i: number, d: number) => {
    const n = sort.slice();
    [n[i], n[i + d]] = [n[i + d], n[i]];
    onChange(n);
  };
  return (
    <div className="dbc-sorted">
      {sort.length ? (
        <ol className="dbc-sortlist">
          {sort.map((s, i) => {
            const opts = [{ value: s.col, label: s.col }, ...free];
            const dirName = s.dir === "asc" ? "ascending" : "descending";
            return (
              <li key={s.col}>
                <span className="dbc-faint dbc-sortn" aria-hidden="true">{i + 1}</span>
                <V.Select
                  className="dbc-sortcol"
                  ariaLabel={"Sort key " + (i + 1)}
                  options={opts}
                  value={s.col}
                  onChange={(v: string) => onChange(sort.map((k, j) => (j === i ? { ...k, col: v } : k)))}
                  filterable={opts.length > 8}
                />
                <V.Button
                  size="sm"
                  variant="ghost"
                  className="dbc-sortdir"
                  icon={s.dir === "asc" ? "arrow-up" : "arrow-down"}
                  aria-label={`${s.col}: ${dirName}. Switch direction`}
                  onClick={() => onChange(sort.map((k, j) => (j === i ? { ...k, dir: k.dir === "asc" ? "desc" : "asc" } : k)))}
                >
                  {s.dir === "asc" ? "Asc" : "Desc"}
                </V.Button>
                <V.IconButton icon="chevron-up" size="sm" label={"Move " + s.col + " up"} disabled={i === 0} onClick={() => move(i, -1)} />
                <V.IconButton icon="chevron-down" size="sm" label={"Move " + s.col + " down"} disabled={i === sort.length - 1} onClick={() => move(i, 1)} />
                <V.IconButton icon="x" size="sm" label={"Remove sort on " + s.col} onClick={() => onChange(sort.filter((_, j) => j !== i))} />
              </li>
            );
          })}
        </ol>
      ) : (
        <p className="dbc-faint">Default order: primary key.</p>
      )}
      <div className="dbc-sortfoot">
        <V.Select
          ariaLabel="Add sort column"
          placeholder={sort.length >= MAX_SORT ? "Up to " + MAX_SORT + " columns" : "Add sort column…"}
          options={free}
          value={null}
          disabled={sort.length >= MAX_SORT || !free.length}
          onChange={(v: string) => onChange([...sort, { col: v, dir: "asc" }])}
          filterable={free.length > 8}
        />
        {sort.length ? (
          <V.Button
            size="sm"
            variant="ghost"
            onClick={(e: any) => {
              /* the button goes away with the sort: focus the column picker beside it (F4) */
              const box = (e.currentTarget as HTMLElement).closest(".dbc-sortfoot");
              onChange([]);
              requestAnimationFrame(() => box?.querySelector<HTMLElement>("button, input")?.focus());
            }}
          >
            Reset
          </V.Button>
        ) : null}
      </div>
    </div>
  );
}

type Saved = { name: string; state: ViewState; at: string };
const viewsKey = (schema: string, name: string) => "dbc-views:" + schema + "." + name;
function readViews(key: string): Saved[] {
  try {
    const v = JSON.parse(localStorage.getItem(key) || "[]");
    return Array.isArray(v) ? v.filter((x) => x && typeof x.name === "string" && x.state) : [];
  } catch {
    return [];
  }
}
function summary(s: ViewState) {
  const n = filterCount(s.groups || []);
  const bits = [
    n ? n + (n === 1 ? " condition" : " conditions") : "",
    s.sort && s.sort.length ? "sorted by " + s.sort.map((k) => k.col + (k.dir === "desc" ? " ↓" : "")).join(", ") : "",
    s.q ? "search “" + s.q + "”" : "",
    s.hidden && s.hidden.length ? s.hidden.length + " hidden" : "",
  ].filter(Boolean);
  return bits.join(" · ") || "All rows, default order";
}

/* Saved views for one table, kept in localStorage under "dbc-views:" + schema.name. Shows a menu to apply,
   save the current state under a name, rename and delete. */
export function SavedViews(props: { schema: string; name: string; current: ViewState; onApply: (v: ViewState) => void }) {
  const key = viewsKey(props.schema, props.name);
  const [views, setViews] = useState<Saved[]>(() => readViews(key));
  const [label, setLabel] = useState("");
  const [clash, setClash] = useState(false);
  useEffect(() => {
    setViews(readViews(key));
    setLabel("");
    setClash(false);
  }, [key]);
  const store = (next: Saved[]) => {
    setViews(next);
    try {
      localStorage.setItem(key, JSON.stringify(next));
    } catch {
      /* storage full or blocked: the list still works for this page */
    }
  };
  const trimmed = label.trim();
  function save(replace: boolean) {
    if (!trimmed) return;
    if (!replace && views.some((v) => v.name === trimmed)) return setClash(true);
    const entry: Saved = { name: trimmed, state: JSON.parse(JSON.stringify(props.current)), at: new Date().toISOString() };
    store([...views.filter((v) => v.name !== trimmed), entry].sort((a, b) => a.name.localeCompare(b.name)));
    setLabel("");
    setClash(false);
  }
  return (
    <V.Popover
      triggerClassName="vl-btn vl-btn-secondary vl-btn-md"
      trigger={
        <>
          <V.Icon name="bookmark" size={14} />
          <span className="dbc-hide-sm">Views</span>
          {views.length ? <V.CountBadge count={views.length} /> : null}
        </>
      }
      title="Saved views"
      align="end"
    >
      {(close: () => void) => (
        <div className="dbc-views">
          {views.length ? (
            <ul className="dbc-viewlist">
              {views.map((v) => (
                <li key={v.name}>
                  <button
                    type="button"
                    onClick={() => {
                      props.onApply(v.state);
                      close();
                    }}
                  >
                    <b>{v.name}</b>
                    <span className="dbc-faint">{summary(v.state)}</span>
                  </button>
                  <V.IconButton icon="trash" size="sm" label={"Delete view " + v.name} onClick={() => store(views.filter((x) => x.name !== v.name))} />
                </li>
              ))}
            </ul>
          ) : (
            <p className="dbc-faint dbc-pad">Save filters, sort, search and hidden columns to come back to them. Views stay in this browser.</p>
          )}
          <form
            className="dbc-viewsave"
            onSubmit={(e) => {
              e.preventDefault();
              save(false);
            }}
          >
            <label className="dbc-flabel" htmlFor="dbc-viewname">Save current view…</label>
            <div className="dbc-viewrow">
              <V.Input
                id="dbc-viewname"
                icon={false}
                placeholder="View name"
                maxLength={80}
                value={label}
                aria-describedby={clash ? "dbc-viewclash" : undefined}
                onChange={(e: any) => {
                  setLabel(e.target.value);
                  setClash(false);
                }}
              />
              <V.Button type="submit" size="sm" disabled={!trimmed}>Save</V.Button>
            </div>
            <p className="dbc-faint dbc-viewsum">{summary(props.current)}</p>
            {clash ? (
              <div className="dbc-viewclash" id="dbc-viewclash" role="alert">
                <span>“{trimmed}” already exists.</span>
                <V.Button size="sm" variant="danger" onClick={() => save(true)}>Replace</V.Button>
                <V.Button size="sm" variant="ghost" onClick={() => setClash(false)}>Cancel</V.Button>
              </div>
            ) : null}
          </form>
        </div>
      )}
    </V.Popover>
  );
}

/* count of conditions across groups, for the Filter button badge */
export const filterCount = (groups: FilterGroups) => groups.reduce((n, g) => n + g.length, 0);
/* a single AND group from an old-style filter list (hash links from FK cells) */
export const groupsOf = (filters: Filter[]): FilterGroups => (filters.length ? [filters] : []);

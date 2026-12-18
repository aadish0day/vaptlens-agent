/* Sidebar: global object search, pinned and recent tables. OWNER: sidebar agent (Phase 3). Contract: docs/dbconsole-phase3-contract.md */
import React, { useCallback, useEffect, useState } from "react";
import * as V from "@/ui";
import { api, fmtN, tableHash, type SearchHit, type TableInfo } from "./api";

/* a localStorage-backed list of "schema.name" keys; bad JSON or blocked storage = empty list */
function useStoredList(key: string): [string[], (next: string[]) => void] {
  const [list, setList] = useState<string[]>(() => {
    try {
      const v = JSON.parse(localStorage.getItem(key) || "[]");
      return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
    } catch {
      return [];
    }
  });
  const save = useCallback(
    (next: string[]) => {
      setList(next);
      try {
        localStorage.setItem(key, JSON.stringify(next));
      } catch {}
    },
    [key],
  );
  return [list, save];
}

/* pinned tables (localStorage "dbc-pinned", array of "schema.name"); the setter toggles one key */
export function usePinned(): [string[], (key: string) => void] {
  const [list, save] = useStoredList("dbc-pinned");
  return [list, (key: string) => save(list.includes(key) ? list.filter((k) => k !== key) : [...list, key])];
}
/* recent tables (localStorage "dbc-recent", newest first, max 8); call touchRecent when a table opens */
export function useRecent(): [string[], (key: string) => void] {
  const [list, save] = useStoredList("dbc-recent");
  const touch = (key: string) => {
    if (list[0] !== key) save([key, ...list.filter((k) => k !== key)].slice(0, 8));
  };
  return [list, touch];
}

/* one sidebar table link with its pin toggle (a sibling button: buttons can't live inside links) */
export function TableRow(props: { t: TableInfo; current: boolean; pinned: boolean; onPin: (key: string) => void }) {
  const { t } = props;
  const key = t.schema + "." + t.name;
  return (
    <div className={"dbc-trow" + (props.pinned ? " is-pinned" : "")}>
      <a href={tableHash(t.schema, t.name)} aria-current={props.current ? "page" : undefined} title={key}>
        <V.Icon name={t.kind === "v" || t.kind === "m" ? "eye" : "database"} size={14} />
        <span className="dbc-tname">{t.name}</span>
        {t.est != null ? <span className="dbc-est" title="Estimated rows (from the last ANALYZE)">~{fmtN(t.est)}</span> : null}
      </a>
      <V.IconButton className="dbc-pin" icon="pin" size="sm" label={(props.pinned ? "Unpin " : "Pin ") + key} pressed={props.pinned} onClick={() => props.onPin(key)} />
    </div>
  );
}

const byKey = (tables: TableInfo[]) => new Map(tables.map((t) => [t.schema + "." + t.name, t]));

/* "Pinned" and "Recent" sections above the schema groups; keys of dropped tables are skipped */
export function PinnedRecent(props: { tables: TableInfo[]; current: string | null; pinned: string[]; recent: string[]; onPin: (key: string) => void }) {
  const map = byKey(props.tables);
  const section = (title: string, keys: string[]) => {
    const rows = keys.map((k) => map.get(k)).filter(Boolean) as TableInfo[];
    if (!rows.length) return null;
    return (
      <div role="group" aria-label={title}>
        <div className="dbc-schema">{title}</div>
        {rows.map((t) => {
          const k = t.schema + "." + t.name;
          return <TableRow key={k} t={t} current={props.current === k} pinned={props.pinned.includes(k)} onPin={props.onPin} />;
        })}
      </div>
    );
  };
  return (
    <>
      {section("Pinned", props.pinned)}
      {section("Recent", props.recent.filter((k) => !props.pinned.includes(k)))}
    </>
  );
}

const GROUPS: { label: string; kinds: SearchHit["kind"][]; icon: string }[] = [
  { label: "Columns", kinds: ["column"], icon: "columns" },
  { label: "Functions", kinds: ["function"], icon: "code" },
  { label: "Indexes", kinds: ["index"], icon: "layers" },
  { label: "Constraints", kinds: ["constraint"], icon: "key" },
  { label: "Triggers", kinds: ["trigger"], icon: "zap" },
  { label: "Enums", kinds: ["enum"], icon: "list" },
  { label: "Sequences", kinds: ["sequence"], icon: "hash" },
  { label: "Views", kinds: ["view", "matview"], icon: "eye" },
];
function hitHref(h: SearchHit) {
  if (h.kind === "column" && h.table) return tableHash(h.schema, h.table);
  if (h.kind === "table" || h.kind === "view" || h.kind === "matview") return tableHash(h.schema, h.name);
  return "#/db/objects";
}

/* results of GET /api/search?q= under the sidebar search when the query is 2+ characters.
   Table hits are left out: the matching tables are already listed above. */
export function GlobalSearch(props: { q: string; onPick: () => void }) {
  const q = props.q.trim();
  const [state, setState] = useState<{ q: string; hits?: SearchHit[]; error?: string } | null>(null);
  useEffect(() => {
    setState(null);
    if (q.length < 2) return;
    let stale = false; // a newer query (or unmount) ignores this response
    const timer = setTimeout(async () => {
      setState({ q }); // loading
      try {
        const data = await api<{ results: SearchHit[] }>("search?q=" + encodeURIComponent(q));
        if (!stale) setState({ q, hits: (data.results || []).filter((h) => h.kind !== "table") });
      } catch (e: any) {
        if (!stale) setState(e.status === 404 ? null : { q, error: e.message }); // 404: server without the route, show nothing extra
      }
    }, 250);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [q]);

  if (!state) return null;
  const hits = state.hits;
  return (
    <div className="dbc-gsearch" role="group" aria-label="Other objects">
      <div className="dbc-schema">Other objects</div>
      <p className="dbc-side-note" role="status">
        {state.error ? state.error : !hits ? <V.Spinner size={12} label="Searching" /> : !hits.length ? `No columns, functions or other objects match “${q}”.` : null}
      </p>
      {hits
        ? GROUPS.map((g) => {
            const list = hits.filter((h) => g.kinds.includes(h.kind));
            if (!list.length) return null;
            return (
              <div key={g.label} role="group" aria-label={g.label}>
                <div className="dbc-ghead">{g.label}</div>
                {list.map((h, i) => {
                  const ctx = h.schema + (h.table ? "." + h.table : "");
                  return (
                    <a key={i} className="dbc-hit" href={hitHref(h)} onClick={props.onPick} title={`${ctx}.${h.name}${h.detail ? " " + h.detail : ""}`}>
                      <V.Icon name={g.icon} size={14} />
                      <span className="dbc-tname">{h.name}</span>
                      <span className="dbc-hctx">{ctx}</span>
                    </a>
                  );
                })}
              </div>
            );
          })
        : null}
    </div>
  );
}

import React, { useMemo, useState } from "react";
import * as V from "@/ui";
import { fmtN } from "./api";

/* one run of the SQL editor; older versions stored plain strings */
export type HistEntry = { sql: string; at: number; ok: boolean; rows?: number | null; ms?: number; error?: string };

const KEY = "dbc-history", MAX = 50;

export function loadHistory(): HistEntry[] {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) || "[]");
    return Array.isArray(raw) ? raw.map((h) => (typeof h === "string" ? { sql: h, at: 0, ok: true } : h)).filter((h) => h && h.sql) : [];
  } catch {
    return [];
  }
}
/* newest first; running the same text again moves it to the top instead of adding a copy */
export function addHistory(e: HistEntry): HistEntry[] {
  const next = [e, ...loadHistory().filter((h) => h.sql !== e.sql)].slice(0, MAX);
  localStorage.setItem(KEY, JSON.stringify(next));
  return next;
}
function store(list: HistEntry[]) {
  localStorage.setItem(KEY, JSON.stringify(list));
  return list;
}

const day = (t: number) => new Date(t).toDateString();
export function groupLabel(t: number) {
  if (!t) return "Earlier";
  const today = new Date();
  if (day(t) === today.toDateString()) return "Today";
  if (day(t) === new Date(today.getTime() - 864e5).toDateString()) return "Yesterday";
  return new Date(t).toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" });
}
export const clock = (t: number) => (t ? new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) : "");
export const dur = (ms?: number) => (ms == null ? "" : ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`);

export function HistoryDrawer(props: {
  open: boolean;
  list: HistEntry[];
  onChange: (l: HistEntry[]) => void;
  onOpen: (sql: string) => void;
  onClose: () => void;
  confirm: (title: string, text: string, ok?: string) => Promise<boolean>;
}) {
  const [q, setQ] = useState("");
  const shown = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return ql ? props.list.filter((h) => h.sql.toLowerCase().includes(ql)) : props.list;
  }, [q, props.list]);
  const groups = useMemo(() => {
    const m = new Map<string, HistEntry[]>();
    for (const h of shown) {
      const g = groupLabel(h.at);
      (m.get(g) || m.set(g, []).get(g)!).push(h);
    }
    return [...m];
  }, [shown]);

  return (
    <V.Drawer
      open={props.open}
      title="Query history"
      meta={props.list.length ? `${props.list.length} ${props.list.length === 1 ? "query" : "queries"} · kept in this browser` : undefined}
      onClose={props.onClose}
      footer={
        props.list.length ? (
          <V.Button
            variant="ghost"
            icon="trash"
            className="dbc-btn-danger"
            onClick={async () => {
              if (await props.confirm("Clear query history?", "Removes every query from this browser’s history. Saved queries stay.", "Clear history")) props.onChange(store([]));
            }}
          >
            Clear history
          </V.Button>
        ) : null
      }
    >
      {props.list.length ? (
        <div className="dbc-hist">
          <V.SearchInput value={q} onChange={setQ} placeholder="Search history" label="Search history" debounce={0} />
          {groups.length ? (
            groups.map(([label, items]) => (
              <section key={label} aria-label={label}>
                <h3 className="dbc-hist-day">{label}</h3>
                <ul>
                  {items.map((h) => (
                    <li key={h.sql} className={h.ok ? "" : "is-err"}>
                      <button type="button" className="dbc-hist-open" onClick={() => props.onOpen(h.sql)} title="Open in the editor">
                        <code>{h.sql}</code>
                        <span className="dbc-hist-meta">
                          <span className="dbc-hist-dot" aria-hidden="true" />
                          {clock(h.at) ? <span>{clock(h.at)}</span> : null}
                          {h.ok ? (
                            <>
                              {h.rows != null ? <span>{fmtN(h.rows)} {h.rows === 1 ? "row" : "rows"}</span> : null}
                              {h.ms != null ? <span>{dur(h.ms)}</span> : null}
                            </>
                          ) : (
                            <span className="dbc-hist-error" title={h.error}>{h.error || "Failed"}</span>
                          )}
                        </span>
                      </button>
                      <span className="dbc-hist-actions">
                        <V.CopyButton text={h.sql} iconOnly label="Copy query" />
                        <V.IconButton icon="trash" size="sm" label="Remove from history" onClick={() => props.onChange(store(props.list.filter((x) => x.sql !== h.sql)))} />
                      </span>
                    </li>
                  ))}
                </ul>
              </section>
            ))
          ) : (
            <p className="dbc-faint">No query in your history contains “{q}”.</p>
          )}
        </div>
      ) : (
        <V.StateView kind="empty" size="sm" title="No queries yet">
          Queries you run appear here, newest first, with how long they took.
        </V.StateView>
      )}
    </V.Drawer>
  );
}

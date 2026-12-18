/* Command palette (Ctrl+K) + keyboard shortcut help (?) (Phase 8, items 95, 96). OWNER: shell agent. Contract: docs/dbconsole-phase8-contract.md
   Mount both only while open ({open ? <CommandPalette …/> : null}): unmounting skips the exit animation, so the
   focus goes back where it was before a dialog opened by an action takes it. */
import React, { useEffect, useMemo, useState } from "react";
import * as V from "@/ui";
import { api, tableHash, type SearchHit, type TableInfo } from "./api";
import type { Ctx } from "./Studio";
import { MIGRATE_TABS } from "./Migrations";
import { HEALTH_TABS } from "./Health";
import { MONITOR_TABS } from "./Monitor";
import { SECURITY_TABS } from "./Security";

export type PaletteAction = { id: string; label: string; icon: string; keys?: string[]; run: () => void };
type Item = { id: string; group: string; label: string; detail?: string; icon: string; keys?: string[]; href?: string; run?: () => void };

const sub = (base: string, tabs: readonly string[], title: string) =>
  tabs.map((t, i) => ({ id: base + i, group: "Pages", label: title + " · " + t, icon: "", href: "#/" + base + "/" + encodeURIComponent(t.toLowerCase()) }));
const PAGES: Item[] = [
  { id: "p-sql", group: "Pages", label: "SQL editor", icon: "terminal", href: "#/sql" },
  { id: "p-db", group: "Pages", label: "Database · Overview", icon: "activity", href: "#/db" },
  { id: "p-dbo", group: "Pages", label: "Database · Objects", icon: "activity", href: "#/db/objects" },
  { id: "p-dbb", group: "Pages", label: "Database · Backups", icon: "activity", href: "#/db/backups" },
  { id: "p-dba", group: "Pages", label: "Database · Activity", icon: "activity", href: "#/db/activity" },
  { id: "p-diagram", group: "Pages", label: "Diagram", icon: "workflow", href: "#/diagram" },
  ...sub("migrate", MIGRATE_TABS, "Migrations").map((x) => ({ ...x, icon: "git-branch" })),
  ...sub("health", HEALTH_TABS, "Health").map((x) => ({ ...x, icon: "shield-check" })),
  ...sub("monitor", MONITOR_TABS, "Monitor").map((x) => ({ ...x, icon: "gauge" })),
  ...sub("security", SECURITY_TABS, "Security").map((x) => ({ ...x, icon: "lock" })),
  { id: "p-settings", group: "Pages", label: "Settings", icon: "settings", href: "#/settings" },
];
const HIT_ICON: Record<string, string> = { column: "columns", function: "code", index: "layers", constraint: "key", trigger: "zap", enum: "list", sequence: "hash", view: "eye", matview: "eye" };
function hitHref(h: SearchHit) {
  if (h.kind === "column" && h.table) return tableHash(h.schema, h.table);
  if (h.kind === "view" || h.kind === "matview") return tableHash(h.schema, h.name);
  return "#/db/objects";
}

/* case-insensitive match: a substring wins (earlier and at a word start is better), else the letters in order.
   Returns the matched character positions for highlighting, or null. */
export function fuzzy(q: string, text: string): { score: number; idx: number[] } | null {
  if (!q) return { score: 0, idx: [] };
  const t = text.toLowerCase();
  const at = t.indexOf(q);
  if (at >= 0) return { score: 1000 - at * 2 - t.length / 10 + (at === 0 || /[\s._/·-]/.test(t[at - 1]) ? 50 : 0), idx: Array.from({ length: q.length }, (_, i) => at + i) };
  const idx: number[] = [];
  for (let k = 0, j = 0; k < t.length && j < q.length; k++) if (t[k] === q[j]) idx.push(k), j++;
  if (idx.length < q.length) return null;
  return { score: 500 - (idx[idx.length - 1] - idx[0]) - t.length / 10, idx };
}

function Marked(props: { text: string; idx: number[] }) {
  if (!props.idx.length) return <>{props.text}</>;
  const set = new Set(props.idx);
  const out: React.ReactNode[] = [];
  let i = 0;
  while (i < props.text.length) {
    const on = set.has(i);
    let j = i;
    while (j < props.text.length && set.has(j) === on) j++;
    const s = props.text.slice(i, j);
    out.push(on ? <mark key={i} className="dbc-pal-hit">{s}</mark> : s);
    i = j;
  }
  return <>{out}</>;
}

export function CommandPalette(props: { ctx: Ctx; open: boolean; onClose: () => void; tables?: TableInfo[]; recent?: string[]; actions?: PaletteAction[] }) {
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const [hits, setHits] = useState<SearchHit[]>([]);
  const query = q.trim().toLowerCase();

  /* columns, functions and other objects from /api/search (as the sidebar does); a 404 or error just adds nothing */
  useEffect(() => {
    setHits([]);
    if (query.length < 2) return;
    let stale = false;
    const timer = setTimeout(async () => {
      try {
        const data = await api<{ results: SearchHit[] }>("search?q=" + encodeURIComponent(query));
        if (!stale) setHits((data.results || []).filter((h) => h.kind !== "table").slice(0, 30));
      } catch {}
    }, 250);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [query]);

  const groups = useMemo(() => {
    const recent = props.recent || [];
    const tables = (props.tables || []).map((t) => {
      const key = t.schema + "." + t.name;
      return { id: "t-" + key, group: recent.includes(key) ? "Recent tables" : "Tables", label: key, detail: t.kind === "v" || t.kind === "m" ? "view" : undefined, icon: t.kind === "v" || t.kind === "m" ? "eye" : "database", href: tableHash(t.schema, t.name), rank: recent.indexOf(key) } as Item & { rank: number };
    });
    const actions: Item[] = (props.actions || []).map((a) => ({ id: "a-" + a.id, group: "Actions", label: a.label, icon: a.icon, keys: a.keys, run: a.run }));
    const objects: Item[] = hits.map((h, i) => ({ id: "o-" + i, group: "Objects", label: h.name, detail: h.kind + " · " + h.schema + (h.table ? "." + h.table : ""), icon: HIT_ICON[h.kind] || "search", href: hitHref(h) }));
    const order = ["Recent tables", "Tables", "Pages", "Actions", "Objects"];
    const scored = [...tables, ...PAGES, ...actions, ...objects]
      .map((it) => ({ it, m: it.group === "Objects" ? { score: 0, idx: [] } : fuzzy(query, it.label) }))
      .filter((x) => x.m) as { it: Item & { rank?: number }; m: { score: number; idx: number[] } }[];
    return order
      .map((g) => {
        let list = scored.filter((x) => x.it.group === g);
        if (query) list.sort((a, b) => b.m.score - a.m.score);
        else if (g === "Recent tables") list.sort((a, b) => a.it.rank! - b.it.rank!);
        return { name: g, list: list.slice(0, g === "Tables" && !query ? 20 : 50) };
      })
      .filter((g) => g.list.length);
  }, [query, hits, props.tables, props.recent, props.actions]);
  const flat = groups.flatMap((g) => g.list);
  const cur = Math.min(active, Math.max(0, flat.length - 1));
  const activeId = flat[cur] ? "dbc-pal-" + flat[cur].it.id : undefined;
  useEffect(() => setActive(0), [query]);
  useEffect(() => {
    if (activeId) document.getElementById(activeId)?.scrollIntoView({ block: "nearest" });
  }, [activeId]);

  if (!props.open) return null;
  const pick = (it: Item) => {
    props.onClose();
    if (it.href) location.assign(it.href);
    else it.run?.();
  };
  let n = -1;
  return (
    <V.Modal open title="Go to" onClose={props.onClose} width="var(--modal-width-sm)">
      <div className="dbc-pal">
        <V.Input
          icon="search"
          autoFocus
          role="combobox"
          aria-label="Search tables, pages and actions"
          aria-expanded="true"
          aria-controls="dbc-pal-list"
          aria-autocomplete="list"
          aria-activedescendant={activeId}
          data-esc-closes=""
          placeholder="Tables, pages, actions, columns…"
          spellCheck={false}
          autoComplete="off"
          value={q}
          onChange={(e: any) => setQ(e.target.value)}
          onKeyDown={(e: React.KeyboardEvent) => {
            if (e.key === "ArrowDown" || e.key === "ArrowUp") {
              e.preventDefault();
              if (flat.length) setActive((cur + (e.key === "ArrowDown" ? 1 : flat.length - 1)) % flat.length);
            } else if (e.key === "Enter" && flat[cur]) {
              e.preventDefault();
              pick(flat[cur].it);
            }
          }}
        />
        <div className="dbc-pal-list" id="dbc-pal-list" role="listbox" aria-label="Results">
          {groups.map((g) => (
            <div key={g.name} role="group" aria-labelledby={"dbc-pal-g-" + g.name.replace(/\s/g, "")}>
              <div className="dbc-pal-group" id={"dbc-pal-g-" + g.name.replace(/\s/g, "")} role="presentation">{g.name}</div>
              {g.list.map(({ it, m }) => {
                n++;
                const on = n === cur;
                const i = n;
                return (
                  <div key={it.id} id={"dbc-pal-" + it.id} role="option" aria-selected={on} className={"dbc-pal-item" + (on ? " is-active" : "")} onMouseMove={() => i !== cur && setActive(i)} onClick={() => pick(it)}>
                    {it.icon ? <V.Icon name={it.icon} size={14} /> : null}
                    <span className="dbc-pal-label"><Marked text={it.label} idx={m.idx} /></span>
                    {it.detail ? <span className="dbc-pal-detail">{it.detail}</span> : null}
                    {it.keys ? <V.Kbd keys={it.keys} /> : null}
                  </div>
                );
              })}
            </div>
          ))}
          {!flat.length ? <p className="dbc-pal-empty" role="status">Nothing matches “{q.trim()}”.</p> : null}
        </div>
        <p className="dbc-pal-foot dbc-hide-sm" aria-hidden="true">
          <V.Kbd keys={["↑", "↓"]} /> move <V.Kbd keys={["Enter"]} /> open <V.Kbd keys={["Esc"]} /> close
        </p>
      </div>
    </V.Modal>
  );
}

/* every key the console handles, by area: keep in sync with the components named in the comments */
type Row = [keys: string[][], what: string];
const SHORTCUTS: { area: string; rows: Row[] }[] = [
  {
    area: "Everywhere",
    rows: [
      [[["mod", "K"]], "Command palette: tables, pages, actions"],
      [[["?"]], "This list of shortcuts"],
      [[["/"]], "Search the table list"],
      [[["Esc"]], "Close a dialog (in a field with text, the first Esc leaves the field)"],
    ],
  },
  {
    area: "Table grid", // TableView.tsx Grid onKey, Cell, Filters.tsx
    rows: [
      [[["↑"], ["↓"], ["←"], ["→"]], "Move between cells"],
      [[["Home"], ["End"]], "First or last cell of the row"],
      [[["mod", "Home"], ["mod", "End"]], "First or last cell of the page"],
      [[["PageUp"], ["PageDown"]], "Previous or next page"],
      [[["Enter"], ["F2"]], "Edit the cell (or double-click)"],
      [[["Enter"]], "While editing: save the cell"],
      [[["Esc"]], "While editing: cancel"],
      [[["Space"]], "Select or clear the row"],
      [[["Shift", "Enter"]], "Open the row in the editor"],
      [[["mod", "Enter"]], "Follow the foreign key in the cell"],
      [[["mod", "C"]], "Copy the cell"],
      [[["mod", "V"]], "Insert pasted rows (tab or comma separated)"],
      [[["Enter"]], "SQL filter condition: apply"],
      [[["Shift", "Enter"]], "SQL filter condition: new line"],
    ],
  },
  {
    area: "Record view", // Cells.tsx RecordView
    rows: [[[["←"], ["→"]], "Previous or next record"], [[["["], ["]"]], "Previous or next record"]],
  },
  {
    area: "SQL editor", // SqlEditor.tsx keymap + CodeMirror basicSetup, SqlView.tsx, Results.tsx
    rows: [
      [[["mod", "Enter"]], "Run the statement at the cursor"],
      [[["mod", "Shift", "Enter"]], "Run all statements"],
      [[["Esc"]], "Cancel the running query"],
      [[["Shift", "Alt", "F"]], "Format SQL"],
      [[["mod", "F"]], "Find"],
      [[["mod", "H"]], "Find and replace"],
      [[["mod", "D"]], "Select the next occurrence"],
      [[["Ctrl", "Space"]], "Autocomplete"],
      [[["Alt", "Click"]], "Add a cursor"],
      [[["Shift", "Alt", "Drag"]], "Select a column of text"],
      [[["mod", "/"]], "Comment or uncomment lines"],
      [[["←"], ["→"], ["Home"], ["End"]], "Result tabs: switch (when a result tab has focus)"],
      [[["Enter"], ["Esc"]], "Query tab name: save or cancel the rename"],
    ],
  },
  {
    area: "Diagram", // Diagram.tsx (canvas focused)
    rows: [
      [[["+"], ["="]], "Zoom in"],
      [[["-"]], "Zoom out"],
      [[["0"]], "Fit to screen"],
      [[["↑"], ["↓"], ["←"], ["→"]], "Pan"],
      [[["Esc"]], "Clear the highlighted table"],
      [[["Wheel"]], "Zoom at the pointer"],
      [[["Shift", "Wheel"]], "Pan sideways"],
    ],
  },
];

export function ShortcutHelp(props: { open: boolean; onClose: () => void }) {
  if (!props.open) return null;
  return (
    <V.Modal open title="Keyboard shortcuts" subtitle="Ctrl is ⌘ on a Mac" onClose={props.onClose}>
      <div className="dbc-keys">
        {SHORTCUTS.map((s) => (
          <section key={s.area} aria-labelledby={"dbc-keys-" + s.area.replace(/\s/g, "")}>
            <h3 className="dbc-keys-area" id={"dbc-keys-" + s.area.replace(/\s/g, "")}>{s.area}</h3>
            <dl>
              {s.rows.map(([keys, what], i) => (
                <div key={i} className="dbc-keys-row">
                  <dt>
                    {keys.map((k, j) => (
                      <React.Fragment key={j}>
                        {j ? <span className="dbc-faint"> / </span> : null}
                        <V.Kbd keys={k} />
                      </React.Fragment>
                    ))}
                  </dt>
                  <dd>{what}</dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </V.Modal>
  );
}

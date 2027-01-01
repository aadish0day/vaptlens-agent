import React, { useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence } from "motion/react";
import * as V from "@/ui";
import { api, dirtyTables, fmtN, hashFilters, tableHash, whenConfirmNeeded, whenSignedOut, type Confirm, type Filter, type Session, type TableInfo, type Toast } from "./api";
import { ConfirmWrite, SettingsView } from "./Settings";
import { MigrationsView, MIGRATE_TABS, type MigrateTab } from "./Migrations";
import { HealthView, HEALTH_TABS, type HealthTab } from "./Health";
import { MonitorView, MONITOR_TABS, type MonitorTab, AlertBanner } from "./Monitor";
import { SecurityView, SECURITY_TABS, type SecurityTab } from "./Security";
import { TableView } from "./TableView";
import { SqlView } from "./SqlView";
import { DatabaseView, type DbTab } from "./Database";
import { DiagramView } from "./Diagram";
import { NewTableDialog, useDdl } from "./Schema";
import { GlobalSearch, PinnedRecent, TableRow, usePinned, useRecent } from "./Search";
import { CommandPalette, ShortcutHelp, type PaletteAction } from "./Palette";
import { clearPrefs, flushPrefs, hydratePrefs, startPrefSync, takeBootSession } from "./prefs";

export type Ctx = {
  session: Session;
  toast: (t: Toast) => void;
  confirm: (title: string, text: string, ok?: string) => Promise<boolean>;
  refreshTables: () => Promise<void>;
  refreshSession: () => Promise<void>;
};
const PAGES = [
  { type: "sql", href: "#/sql", icon: "terminal", label: "SQL editor" },
  { type: "db", href: "#/db", icon: "activity", label: "Database" },
  { type: "diagram", href: "#/diagram", icon: "workflow", label: "Diagram" },
  { type: "migrate", href: "#/migrate", icon: "git-branch", label: "Migrations" },
  { type: "health", href: "#/health", icon: "shield-check", label: "Health" },
  { type: "monitor", href: "#/monitor", icon: "gauge", label: "Monitor" },
  { type: "security", href: "#/security", icon: "lock", label: "Security" },
  { type: "settings", href: "#/settings", icon: "settings", label: "Settings" },
] as const;
type Route = { type: "table"; schema: string; name: string; filters: Filter[]; key: string } | { type: "sql" } | { type: "diagram" } | { type: "settings" } | { type: "db"; tab: DbTab } | { type: "migrate"; tab: MigrateTab } | { type: "health"; tab: HealthTab } | { type: "monitor"; tab: MonitorTab } | { type: "security"; tab: SecurityTab } | null;

function parseHash(): Route {
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const p = path.split("/").map(decodeURIComponent);
  if (p[0] === "t" && p[1] && p[2]) return { type: "table", schema: p[1], name: p[2], filters: hashFilters(query), key: location.hash };
  if (p[0] === "sql") return { type: "sql" };
  if (p[0] === "diagram") return { type: "diagram" };
  if (p[0] === "settings") return { type: "settings" };
  if (p[0] === "migrate") return { type: "migrate", tab: MIGRATE_TABS.find((t) => t.toLowerCase() === p[1]) || "Diff" };
  const pick = <T extends string>(tabs: readonly T[]) => tabs.find((t) => t.toLowerCase() === p[1]) || tabs[0];
  if (p[0] === "health") return { type: "health", tab: pick(HEALTH_TABS) };
  if (p[0] === "monitor") return { type: "monitor", tab: pick(MONITOR_TABS) };
  if (p[0] === "security") return { type: "security", tab: pick(SECURITY_TABS) };
  if (p[0] === "db") return { type: "db", tab: p[1] === "objects" ? "Objects" : p[1] === "backups" ? "Backups" : p[1] === "activity" ? "Activity" : "Overview" };
  return null;
}

/* ---------- theme: data-vt drives tokens.css; unset = follow the OS ---------- */
const prefersLight = () => matchMedia("(prefers-color-scheme: light)").matches;
const currentTheme = () => document.documentElement.getAttribute("data-vt") || (prefersLight() ? "light" : "dark");

/* ---------- table tabs (item 97): open tables stay mounted while their tab is open ---------- */
type OpenTab = { id: string; schema: string; name: string; hash: string; at: number }; // id "schema.name"; hash keeps the filters it was opened with
const OPEN_KEY = "dbc-open-tabs", MAX_TABS = 8;
function readTabs(): OpenTab[] {
  try {
    const v = JSON.parse(localStorage.getItem(OPEN_KEY) || "[]");
    return Array.isArray(v)
      ? v
          .filter((t) => t && typeof t.schema === "string" && typeof t.name === "string")
          .map((t) => ({ id: t.schema + "." + t.name, schema: t.schema, name: t.name, hash: typeof t.hash === "string" && t.hash.startsWith("#/t/") ? t.hash : tableHash(t.schema, t.name), at: 0 }))
          .slice(0, MAX_TABS)
      : [];
  } catch {
    return [];
  }
}
/* adds an empty query tab to the SQL editor's stored tabs (SqlView reads "dbc-tabs" on mount, as Health's openInSql does) */
function addQueryTab() {
  let st: { tabs: { id: number; name: string; sql: string }[]; active: number } | null = null;
  try {
    st = JSON.parse(localStorage.getItem("dbc-tabs") || "null");
  } catch {}
  if (!st?.tabs?.length) {
    const old = localStorage.getItem("dbc-sql");
    st = { tabs: old != null ? [{ id: 1, name: "Query 1", sql: old }] : [], active: 1 };
  }
  const id = Math.max(0, ...st.tabs.map((t) => t.id)) + 1;
  st.tabs.push({ id, name: "Query " + id, sql: "" });
  st.active = id;
  localStorage.setItem("dbc-tabs", JSON.stringify(st));
}

export function Studio() {
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  const [loginMsg, setLoginMsg] = useState("");

  const load = useCallback(async () => {
    const boot = takeBootSession(); // asked once already by hydratePrefs before the first render
    if (boot !== undefined) {
      if (boot?.user) return setSession(boot);
      if (boot === null) return setSession(null);
    }
    try {
      setSession(await api<Session>("session"));
    } catch (e: any) {
      setSession(null);
      if (e.status !== 401) setLoginMsg(e.message);
    }
  }, []);
  useEffect(() => {
    whenSignedOut((why) => {
      setLoginMsg(why && why !== "Sign in first" ? why : "");
      clearPrefs(); // session gone (idle, revoked): too late to push; the next user here starts clean
      setSession(null);
    });
    load();
  }, [load]);

  if (session === undefined) return <div className="dbc-center"><V.Spinner size={20} label="Connecting" /></div>;
  if (!session)
    return (
      <Login
        message={loginMsg}
        onDone={async () => {
          setLoginMsg("");
          await hydratePrefs(); // this user's prefs before the views read localStorage
          load();
        }}
      />
    );
  return <Shell session={session} onSignOut={() => setSession(null)} reload={load} />;
}

function Login(props: { message: string; onDone: () => void }) {
  const [user, setUser] = useState(() => localStorage.getItem("dbc-user") || "admin");
  const [pw, setPw] = useState("");
  const [code, setCode] = useState("");
  const [needCode, setNeedCode] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <div className="dbc-login">
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setErr("");
          try {
            await api("login", { username: user.trim(), password: pw, code: needCode ? code : undefined });
            localStorage.setItem("dbc-user", user.trim().toLowerCase());
            props.onDone();
          } catch (x: any) {
            if (x.totp && !needCode) setNeedCode(true);
            else setErr(x.message);
            if (x.totp) setCode("");
            setBusy(false);
          }
        }}
      >
        <V.Logo size={28} />
        <h1>DB Studio</h1>
        {needCode ? (
          <>
            <p className="dbc-muted">Enter the 6-digit code from your authenticator app for <b>{user}</b>.</p>
            <div className="dbc-field">
              <label className="dbc-flabel" htmlFor="dbc-login-code"><b>Code</b></label>
              <V.Input icon={false} id="dbc-login-code" className="dbc-mono dbc-code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} autoFocus required aria-invalid={!!err} aria-describedby={err ? "dbc-login-err" : undefined} />
              {err ? <p className="dbc-err" id="dbc-login-err" role="alert">{err}</p> : null}
            </div>
            <V.Button variant="primary" type="submit" loading={busy} disabled={code.length !== 6}>Verify</V.Button>
            <V.Button variant="ghost" onClick={() => { setNeedCode(false); setPw(""); setErr(""); }}>Back</V.Button>
          </>
        ) : (
          <>
            <p className="dbc-muted">Browse, edit and query the VAPTLens database.</p>
            {props.message && !err ? <V.Alert tone="info">{props.message}</V.Alert> : null}
            <div className="dbc-field">
              <label className="dbc-flabel" htmlFor="dbc-login-user"><b>Username</b></label>
              <V.Input icon={false} id="dbc-login-user" autoComplete="username" autoCapitalize="none" spellCheck={false} value={user} onChange={(e) => setUser(e.target.value)} required />
            </div>
            <V.PasswordInput label="Password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} error={err || undefined} autoFocus required />
            <V.Button variant="primary" type="submit" loading={busy}>Sign in</V.Button>
          </>
        )}
      </form>
    </div>
  );
}

function Shell(props: { session: Session; onSignOut: () => void; reload: () => Promise<void> }) {
  const { session } = props;
  const [tables, setTables] = useState<TableInfo[]>([]);
  const [tablesLoaded, setTablesLoaded] = useState(false);
  const [route, setRoute] = useState<Route>(parseHash);
  const [q, setQ] = useState("");
  const [newTable, setNewTable] = useState(false);
  const [sideOpen, setSideOpen] = useState(false);
  const [pinned, togglePin] = usePinned();
  const [recent, touchRecent] = useRecent();
  const routeKey = route?.type === "table" ? route.schema + "." + route.name : null;
  useEffect(() => {
    if (routeKey) touchRecent(routeKey);
  }, [routeKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const [theme, setTheme] = useState(currentTheme);
  const [pal, setPal] = useState(false);
  const [help, setHelp] = useState(false);
  const [sqlKey, setSqlKey] = useState(0); // remounts the SQL editor after "New query tab" changed its stored tabs
  const [tabs, setTabs] = useState<OpenTab[]>(readTabs);
  const visited = useRef(new Set<string>()); // tabs whose view was shown this page load (restored ones mount on first visit)
  useEffect(() => startPrefSync(), []);
  /* Ctrl/Cmd+K anywhere (capture: before the SQL editor sees it); "?" when not typing and no dialog is open */
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        e.stopPropagation();
        setHelp(false);
        setPal((p) => !p);
      } else if (e.key === "?" && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const t = e.target as HTMLElement;
        if (t.closest?.("input, textarea, select, [contenteditable='true'], .cm-editor") || document.querySelector("[aria-modal='true']")) return;
        e.preventDefault();
        setHelp(true);
      }
    };
    addEventListener("keydown", onKey, true);
    return () => removeEventListener("keydown", onKey, true);
  }, []);
  const [toasts, setToasts] = useState<(Toast & { id: number })[]>([]);
  const [ask, setAsk] = useState<{ title: string; text: string; ok: string; resolve: (v: boolean) => void } | null>(null);
  const [write, setWrite] = useState<{ c: Confirm; resolve: (v: { confirmed: true; reauth?: string } | null) => void } | null>(null);
  useEffect(() => {
    whenConfirmNeeded((c) => new Promise((resolve) => setWrite({ c, resolve })));
  }, []);
  const tid = useRef(0);
  const shown = useRef(ask); // keeps the text on screen while the modal animates out
  if (ask) shown.current = ask;

  const toast = useCallback((t: Toast) => {
    if (t.tone === "danger" && t.message === "Cancelled") return; // the person said no to a confirmation
    const id = ++tid.current;
    setToasts((ts) => [...ts.slice(-3), { ...t, id }]);
    setTimeout(() => setToasts((ts) => ts.filter((x) => x.id !== id)), t.tone === "danger" ? 7000 : t.action ? 9000 : 3500);
  }, []);
  const confirm = useCallback((title: string, text: string, ok = "Confirm") => new Promise<boolean>((resolve) => setAsk({ title, text, ok, resolve })), []);
  const answer = (v: boolean) => {
    ask?.resolve(v);
    setAsk(null);
  };
  const refreshTables = useCallback(async () => {
    try {
      const list = (await api<{ tables: TableInfo[] }>("tables")).tables;
      setTables(list);
      const have = new Set(list.map((t) => t.schema + "." + t.name));
      setTabs((ts) => (ts.every((t) => have.has(t.id)) ? ts : ts.filter((t) => have.has(t.id)))); // dropped, renamed, or another database
    } catch (e: any) {
      toast({ title: "Couldn't list tables", message: e.message, tone: "danger" });
    }
    setTablesLoaded(true);
  }, [toast]);

  useEffect(() => {
    refreshTables();
    const onHash = () => {
      setRoute(parseHash());
      setSideOpen(false);
    };
    addEventListener("hashchange", onHash);
    return () => removeEventListener("hashchange", onHash);
  }, [refreshTables]);

  /* no route yet: open the first public table, or the SQL editor on an empty database */
  useEffect(() => {
    if (route || !tables.length) return;
    const first = tables.find((t) => t.schema === "public") || tables[0];
    location.replace(tableHash(first.schema, first.name));
  }, [route, tables]);

  /* a table route opens or focuses its tab; a link with filters (?f=…) reloads that tab with them */
  const prevTab = useRef<string | null>(null);
  useEffect(() => {
    const was = prevTab.current;
    prevTab.current = route?.type === "table" ? route.schema + "." + route.name : null;
    if (route?.type !== "table") return;
    const id = route.schema + "." + route.name;
    const at = Date.now();
    /* only a link arriving from elsewhere reloads the tab; a hash the open table writes about itself doesn't */
    const adopt = was !== id && route.key.includes("?");
    setTabs((ts) => {
      if (ts.some((t) => t.id === id)) return ts.map((t) => (t.id === id ? { ...t, at, hash: adopt ? route.key : t.hash } : t));
      let next = [...ts, { id, schema: route.schema, name: route.name, hash: route.key, at }];
      /* past the cap the least recently used tab closes, never one with staged changes (all dirty: allow 1 over) */
      while (next.length > MAX_TABS) {
        const lru = next.filter((t) => t.id !== id && !dirtyTables.has(t.id)).sort((a, b) => a.at - b.at)[0];
        if (!lru) break;
        next = next.filter((t) => t !== lru);
      }
      return next;
    });
  }, [route]);
  useEffect(() => {
    try {
      localStorage.setItem(OPEN_KEY, JSON.stringify(tabs.map((t) => ({ schema: t.schema, name: t.name, hash: t.hash }))));
    } catch {}
  }, [tabs]);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-vt", next);
    localStorage.setItem("dbc-theme", next);
    setTheme(next);
  };
  const signOut = async () => {
    await flushPrefs(); // last changes up before the session ends
    await api("logout", {}).catch(() => {});
    clearPrefs();
    props.onSignOut();
  };
  const ctx: Ctx = { session, toast, confirm, refreshTables, refreshSession: props.reload };
  const ddl = useDdl(ctx);
  const ql = q.toLowerCase();
  const list = tables.filter((t) => !ql || (t.schema + "." + t.name).toLowerCase().includes(ql));
  const groups: Record<string, TableInfo[]> = {};
  for (const t of list) (groups[t.schema] = groups[t.schema] || []).push(t);
  /* no route yet: the effect above is about to open the first table; an empty database lands in the SQL editor */
  const view = route || (tablesLoaded && !tables.length ? { type: "sql" as const } : null);
  const db = session.database;
  const curKey = view?.type === "table" ? view.schema + "." + view.name : null;
  if (curKey) visited.current.add(curKey);
  /* the current table shows before the effect above has added its tab (and after a refresh dropped it) */
  const shownTabs = view?.type === "table" && !tabs.some((t) => t.id === curKey) ? [...tabs, { id: curKey!, schema: view.schema, name: view.name, hash: view.key, at: 0 }] : tabs;
  const closeTab = async (id: string) => {
    const n = dirtyTables.get(id);
    if (n && !(await confirm("Discard staged changes?", `${id} has ${n} staged change${n === 1 ? "" : "s"} that aren’t saved yet. Closing the tab discards them.`, "Discard and close"))) return;
    dirtyTables.delete(id);
    const i = shownTabs.findIndex((t) => t.id === id);
    const rest = shownTabs.filter((t) => t.id !== id);
    setTabs((ts) => ts.filter((t) => t.id !== id));
    visited.current.delete(id);
    if (id === curKey) {
      const next = rest[Math.min(i, rest.length - 1)];
      location.assign(next ? tableHash(next.schema, next.name) : "#/sql");
    };
    /* keyboard: the closed tab's button is gone, so focus the tab that took its place (or SQL) */
    setTimeout(() => {
      const links = document.querySelectorAll<HTMLElement>(".dbc-tabstrip a");
      links[Math.min(i + 1, links.length - 1)]?.focus();
    }, 50);
  };
  const actions: PaletteAction[] = [
    { id: "query", label: "New query tab", icon: "file-plus", run: () => { addQueryTab(); setSqlKey((k) => k + 1); location.assign("#/sql"); } },
    ...(!session.readOnly ? [{ id: "table", label: "New table", icon: "plus", run: () => setNewTable(true) }] : []),
    { id: "theme", label: theme === "dark" ? "Switch to light theme" : "Switch to dark theme", icon: theme === "dark" ? "sun" : "moon", run: toggleTheme },
    { id: "keys", label: "Keyboard shortcuts", icon: "help-circle", keys: ["?"], run: () => setHelp(true) },
    { id: "out", label: "Sign out", icon: "log-out", run: signOut },
  ];

  return (
    <div className="dbc-shell">
      {/* U07: one Tab to the page instead of passing every table in the sidebar; a button, the hash is the route */}
      <button type="button" className="dbc-skip" onClick={() => document.getElementById("dbc-main")?.focus()}>
        Skip to main content
      </button>
      <header className="dbc-top">
        <V.IconButton className="dbc-menu" icon="menu" label={sideOpen ? "Hide tables" : "Show tables"} pressed={sideOpen} onClick={() => setSideOpen(!sideOpen)} />
        <a className="dbc-brand" href="#/sql" aria-label="DB Studio home">
          <V.Logo size={20} />
          <span className="dbc-hide-sm">DB Studio</span>
        </a>
        <span className="dbc-db" title={`${db.usr}@${db.db} · PostgreSQL ${db.ver}`}>
          {db.db}
          <span className="dbc-hide-sm"> · {db.usr} · PG {db.ver}</span>
        </span>
        {session.readOnly ? <span className="dbc-badge is-signal" title={session.envReadOnly ? "Writes are disabled (DBCONSOLE_READONLY)" : "Your account is a viewer"}>read-only</span> : null}
        {session.branch ? (
          <a className="dbc-badge is-signal" href="#/db/backups" title={`Working on the branch ${session.branch}, a copy of ${session.mainDb}. Open ${session.mainDb} again under Database → Backups.`}>
            <V.Icon name="git-branch" size={12} />
            {session.branch}
          </a>
        ) : null}
        {session.tx.open ? <a className="dbc-badge is-signal" href="#/sql" title="A transaction is open in the SQL editor: commit or roll it back">transaction open</a> : null}
        {!session.readOnly && session.safeMode !== "off" ? <a className="dbc-badge" href="#/settings" title="Changes are confirmed first (Settings → Safe mode)"><V.Icon name="shield" size={12} />safe mode</a> : null}
        <span className="dbc-grow" />
        <button type="button" className="dbc-palbtn" onClick={() => setPal(true)} aria-label="Command palette" aria-keyshortcuts="Control+K Meta+K" title="Go to a table, page or action">
          <V.Icon name="search" size={14} />
          <span className="dbc-hide-sm">Go to…</span>
          <span className="dbc-hide-sm"><V.Kbd keys={["mod", "K"]} /></span>
        </button>
        <a className="dbc-user" href="#/settings" title={`Signed in as ${session.user.name} (${session.user.role})`}>
          <V.Icon name="user" size={14} />
          <span className="dbc-hide-sm">{session.user.name}</span>
          <span className="dbc-badge dbc-hide-sm">{session.user.role}</span>
        </a>
        <V.IconButton
          icon={theme === "dark" ? "sun" : "moon"}
          label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          onClick={toggleTheme}
        />
        <V.Button variant="ghost" icon="log-out" onClick={signOut}>
          <span className="dbc-hide-sm">Sign out</span>
        </V.Button>
      </header>

      <aside className={"dbc-side" + (sideOpen ? " is-open" : "")} id="dbc-side" aria-label="Tables">
        <nav className="dbc-pages" aria-label="Pages">
          {PAGES.map((pg) => (
            <a key={pg.type} href={pg.href} aria-current={view?.type === pg.type ? "page" : undefined}>
              <V.Icon name={pg.icon} size={16} />
              {pg.label}
            </a>
          ))}
        </nav>
        <div className="dbc-side-head">
          <V.SearchInput value={q} onChange={setQ} placeholder="Search tables" label="Search tables" shortcut debounce={0} />
          {!session.readOnly ? <V.IconButton icon="plus" variant="secondary" label="New table" title="New table" onClick={() => setNewTable(true)} /> : null}
        </div>
        <nav className="dbc-tables" aria-label="Table list">
          {!q ? <PinnedRecent tables={tables} current={curKey} pinned={pinned} recent={recent} onPin={togglePin} /> : null}
          {Object.keys(groups).map((schema) => (
            <div key={schema} role="group" aria-label={"Schema " + schema}>
              <div className="dbc-schema">{schema}</div>
              {groups[schema].map((t) => (
                <TableRow key={t.name} t={t} current={curKey === t.schema + "." + t.name} pinned={pinned.includes(t.schema + "." + t.name)} onPin={togglePin} />
              ))}
            </div>
          ))}
          {!list.length ? <p className="dbc-side-empty">{tables.length ? `No table matches “${q}”.` : "No tables yet."}</p> : null}
          <GlobalSearch q={q} onPick={() => setSideOpen(false)} />
        </nav>
      </aside>
      {sideOpen ? <div className="dbc-scrim" onClick={() => setSideOpen(false)} /> : null}

      <main className="dbc-main" id="dbc-main" tabIndex={-1}>
        <AlertBanner ctx={ctx} />
        <nav className="dbc-tabstrip" aria-label="Open tabs">
          <a className="dbc-otab" href="#/sql" aria-current={view?.type === "sql" ? "page" : undefined}>
            <V.Icon name="terminal" size={14} />
            SQL
          </a>
          {shownTabs.map((t) => (
            <span key={t.id} className="dbc-otab">
              <a
                href={tableHash(t.schema, t.name)}
                title={t.id + " (middle-click closes)"}
                aria-current={t.id === curKey ? "page" : undefined}
                onMouseDown={(e) => e.button === 1 && e.preventDefault()}
                onAuxClick={(e) => {
                  if (e.button !== 1) return;
                  e.preventDefault();
                  closeTab(t.id);
                }}
              >
                <V.Icon name="database" size={14} />
                {t.schema !== "public" ? <span className="dbc-faint">{t.schema}.</span> : null}
                {t.name}
              </a>
              <button type="button" className="dbc-otab-x" aria-label={"Close " + t.id} title="Close" onClick={() => closeTab(t.id)}>
                <V.Icon name="x" size={12} />
              </button>
            </span>
          ))}
        </nav>
        {shownTabs.map((t) =>
          t.id === curKey || visited.current.has(t.id) ? (
            <div key={t.id} className="dbc-tabpane" hidden={t.id !== curKey}>
              <TableView key={t.hash} ctx={ctx} schema={t.schema} name={t.name} initialFilters={hashFilters(t.hash.split("?")[1] || "")} />
            </div>
          ) : null,
        )}
        {!view ? (
          <div className="dbc-center"><V.Spinner size={20} label="Opening" /></div>
        ) : view.type === "table" ? null : view.type === "db" ? (
          <DatabaseView ctx={ctx} tab={view.tab} />
        ) : view.type === "diagram" ? (
          <DiagramView tables={tables} />
        ) : view.type === "migrate" ? (
          <MigrationsView ctx={ctx} tab={view.tab} />
        ) : view.type === "health" ? (
          <HealthView ctx={ctx} tab={view.tab} />
        ) : view.type === "monitor" ? (
          <MonitorView ctx={ctx} tab={view.tab} />
        ) : view.type === "security" ? (
          <SecurityView ctx={ctx} tab={view.tab} />
        ) : view.type === "settings" ? (
          <SettingsView ctx={ctx} onSession={props.reload} />
        ) : (
          <SqlView key={sqlKey} ctx={ctx} />
        )}
      </main>

      <div className="dbc-toasts" aria-live="polite">
        <AnimatePresence>
          {toasts.map((t) => (
            <V.Toast
              key={t.id}
              title={t.title}
              message={t.message}
              tone={t.tone || "ok"}
              action={t.action && { label: t.action.label, onClick: () => { setToasts((ts) => ts.filter((x) => x.id !== t.id)); t.action!.onClick(); } }}
              onClose={() => setToasts((ts) => ts.filter((x) => x.id !== t.id))}
            />
          ))}
        </AnimatePresence>
      </div>

      {pal ? <CommandPalette ctx={ctx} open onClose={() => setPal(false)} tables={tables} recent={recent} actions={actions} /> : null}
      {help ? <ShortcutHelp open onClose={() => setHelp(false)} /> : null}
      <NewTableDialog ctx={ctx} schemas={tables.map((t) => t.schema)} open={newTable} onClose={() => setNewTable(false)} review={ddl.open} />
      {ddl.modal}
      <V.Modal
        open={!!ask}
        title={shown.current?.title}
        onClose={() => answer(false)}
        width="var(--modal-width-sm)"
        footer={
          <>
            <V.Button onClick={() => answer(false)}>Cancel</V.Button>
            <V.Button variant="danger" onClick={() => answer(true)}>{shown.current?.ok}</V.Button>
          </>
        }
      >
        <p className="dbc-muted">{shown.current?.text}</p>
      </V.Modal>
      <ConfirmWrite
        ask={write?.c || null}
        onAnswer={(v) => {
          write?.resolve(v);
          setWrite(null);
        }}
      />
    </div>
  );
}

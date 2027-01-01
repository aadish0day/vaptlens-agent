import React, { useEffect, useRef, useState } from "react";
import * as V from "@/ui";
import { HistoryDrawer, addHistory, loadHistory } from "./History";
import { statementAt, statements } from "../../dbconsole/sqlguard.mjs";
import { api, cancelled, fmtN, prettyAny, type ApiError, type SqlResult, type StatementResult, type TxState } from "./api";
import type { Ctx } from "./Studio";
import * as Ed from "./SqlEditor";
import { SqlEditor, type EditorHandle, type SqlSchema } from "./SqlEditor";
import { PlanView, type Plan } from "./Plan";
import { SavedPanel, ServerHistoryDrawer } from "./Library";
import { QueryBuilder } from "./Builder";
import { ChartView, DownloadMenu, ParamsDialog, ResultGrid, ResultTabs, findParams } from "./Results";

const SQL_KEY = "dbc-sql", TABS_KEY = "dbc-tabs";
type Tab = { id: number; name: string; sql: string };
type EdH = EditorHandle;
const SnippetMenu = Ed.SnippetMenu;
type RunMode = "all" | "statement";
const readJson = <T,>(key: string, fallback: T): T => {
  try {
    return JSON.parse(localStorage.getItem(key) || "null") ?? fallback;
  } catch {
    return fallback;
  }
};
const DEFAULT_SQL = "select table_schema, table_name\nfrom information_schema.tables\nwhere table_schema not in ('pg_catalog', 'information_schema')\norder by 1, 2;";
/* tabs: the old single editor (dbc-sql) becomes tab 1 */
function loadTabs(): { tabs: Tab[]; active: number } {
  const t = readJson<{ tabs: Tab[]; active: number } | null>(TABS_KEY, null);
  if (t && t.tabs?.length) return t;
  return { tabs: [{ id: 1, name: "Query 1", sql: localStorage.getItem(SQL_KEY) ?? DEFAULT_SQL }], active: 1 };
}
/* results stay per tab while you visit other pages */
type Out = {
  result: SqlResult | null;
  error: ApiError | null;
  plan: Plan | null;
  ran: string;
  offset: number;
  results?: StatementResult[]; // one per statement (62); the server's list, or the single result
  active?: number;
  view?: "grid" | "chart";
  params?: (string | null)[];
  which?: string; // "statement 2 of 4" when only the statement at the cursor ran
};
const outs = new Map<number, Out>();
const NO_OUT: Out = { result: null, error: null, plan: null, ran: "", offset: 0 };
const newRunId = () => Math.random().toString(36).slice(2, 12) + Date.now().toString(36);
let schemaCache: SqlSchema | null = null;

export function SqlView(props: { ctx: Ctx }) {
  const { ctx } = props;
  const [state, setState] = useState(loadTabs);
  const tab = state.tabs.find((t) => t.id === state.active) || state.tabs[0];
  const sql = tab.sql;
  const [out, setOutState] = useState<Out>(() => outs.get(tab.id) || NO_OUT);
  const { result, error, plan } = out;
  const [running, setRunning] = useState<"" | "run" | "explain">("");
  const [elapsed, setElapsed] = useState(0);
  const [history, setHistory] = useState(loadHistory);
  const [histOpen, setHistOpen] = useState<"" | "server" | "local">("");
  const [savedOpen, setSavedOpen] = useState(false);
  const [builderOpen, setBuilderOpen] = useState(false);
  const [ask, setAsk] = useState<{ names: string[]; tab: number; resolve: (v: (string | null)[] | null) => void } | null>(null);
  const runId = useRef("");
  const [analyze, setAnalyze] = useState(false);
  const [tx, setTx] = useState<TxState>(ctx.session.tx);
  const [txBusy, setTxBusy] = useState(false);
  const [timeout, setTimeoutSecs] = useState(() => localStorage.getItem("dbc-timeout") || "30");
  const [renaming, setRenaming] = useState<number | null>(null);
  const [schema, setSchema] = useState<SqlSchema | null>(schemaCache);
  const [viewing, setViewing] = useState<{ col: string; value: string } | null>(null);
  const ed = useRef<EdH>(null);

  useEffect(() => {
    localStorage.setItem(TABS_KEY, JSON.stringify(state));
  }, [state]);
  useEffect(() => {
    setOutState(outs.get(tab.id) || NO_OUT);
  }, [tab.id]);
  useEffect(() => {
    if (!result && !error) ed.current?.focus();
    if (!schemaCache)
      api<{ tables: { schema: string; name: string; columns: { name: string }[] }[] }>("schema").then((s) => {
        const m: SqlSchema = {};
        for (const t of s.tables) (m[t.schema] ||= {})[t.name] = t.columns.map((c) => c.name);
        setSchema((schemaCache = m));
      }, () => {});
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const setOut = (o: Out) => {
    outs.set(tab.id, o);
    setOutState(o);
  };
  const setSql = (v: string) => setState((s) => ({ ...s, tabs: s.tabs.map((t) => (t.id === s.active ? { ...t, sql: v } : t)) }));
  function newTab(text = "", name?: string) {
    setState((s) => {
      const id = Math.max(0, ...s.tabs.map((t) => t.id)) + 1;
      return { tabs: [...s.tabs, { id, name: name || "Query " + id, sql: text }], active: id };
    });
  }
  function closeTab(id: number) {
    outs.delete(id);
    setState((s) => {
      const tabs = s.tabs.filter((t) => t.id !== id);
      if (!tabs.length) return { tabs: [{ id: 1, name: "Query 1", sql: "" }], active: 1 };
      const i = s.tabs.findIndex((t) => t.id === id);
      return { tabs, active: s.active === id ? tabs[Math.max(0, i - 1)].id : s.active };
    });
  }
  /* an empty tab takes it; never overwrite work in progress */
  function openSql(q: string, name?: string) {
    if (!sql.trim() || sql.trim() === q.trim()) setSql(q);
    else newTab(q, name);
    setTimeout(() => ed.current?.focus());
  }
  function insertSql(text: string, asSnippet = false) {
    if (ed.current) ed.current.insert(text, asSnippet);
    else setSql(sql.trim() ? sql.replace(/\s*$/, "\n\n") + text : text);
    setTimeout(() => ed.current?.focus());
  }
  /* server history, or the browser's list when the route is not there */
  async function openHistory() {
    try {
      await api("history?limit=1");
      setHistOpen("server");
    } catch {
      setHistOpen("local");
    }
  }

  /* the selection if there is one, else the whole tab */
  function target() {
    const sel = ed.current?.selection();
    return sel && sel.text.trim() ? { text: sel.text, offset: sel.from } : { text: sql, offset: 0 };
  }
  function showError(e: any, text: string, offset: number) {
    setOut({ result: null, error: e, plan: null, ran: text, offset });
    if (e.position) ed.current?.select(offset + e.position - 1, offset + e.position);
  }
  async function busy<T>(kind: "run" | "explain", fn: () => Promise<T>) {
    setRunning(kind);
    setElapsed(0); /* a new run starts at 0, not at the last run's time */
    const t0 = performance.now();
    const timer = setInterval(() => setElapsed((performance.now() - t0) / 1000), 100);
    try {
      return await fn();
    } finally {
      clearInterval(timer);
      setRunning("");
    }
  }

  /* selection first; else "statement" runs the one at the cursor (Ctrl+Enter), "all" the whole tab */
  async function run(mode: RunMode = "all") {
    let { text, offset } = target();
    let which = "";
    const sel = ed.current?.selection();
    if (mode === "statement" && offset === 0 && !sel?.text.trim()) {
      const list = statements(sql);
      if (list.length > 1) {
        const st = statementAt(sql, sel ? sel.cursor : 0)!;
        text = sql.slice(st.from, st.to);
        offset = st.from;
        which = `statement ${list.findIndex((s) => s.from === st.from) + 1} of ${list.length}`;
      }
    }
    if (running) return;
    if (!text.trim()) return ctx.toast({ title: "Write a query first", tone: "info" });
    /* 63: placeholders → a Parameters dialog; one statement only */
    const p = findParams(text);
    if (p.error) return ctx.toast({ title: "Parameters", message: p.error, tone: "danger" });
    let params: (string | null)[] | undefined;
    if (p.names.length) {
      if (statements(text).length > 1) return ctx.toast({ title: "Parameters work with one statement", message: "Select the statement, or put the cursor in it and press Ctrl+Enter.", tone: "danger" });
      params = (await new Promise<(string | null)[] | null>((resolve) => setAsk({ names: p.names, tab: tab.id, resolve }))) || undefined;
      setAsk(null);
      if (!params) return;
    }
    const sent = p.names.length ? p.text : text;
    const id = (runId.current = newRunId());
    await busy("run", async () => {
      try {
        const r = await api<SqlResult & { tx: TxState }>("sql", { sql: sent.trim(), timeout: Number(timeout), runId: id, ...(params ? { params } : {}) });
        const results: StatementResult[] = r.results?.length ? r.results : [{ ...r, sql: sent.trim() }];
        setOut({ result: r, error: null, plan: null, ran: text, offset, results, active: results.length - 1, view: "grid", params, which });
        syncTx(r.tx);
        setHistory(addHistory({ sql: text.trim(), at: Date.now(), ok: true, rows: r.fields.length ? r.rows.length : r.rowCount, ms: r.ms }));
        if (/\b(create|drop|alter)\b/i.test(text)) {
          ctx.refreshTables(); // keep the sidebar and autocomplete in step with DDL
          schemaCache = null;
        }
      } catch (e: any) {
        if (cancelled(e) && e.code !== "57014") return; // the 428 confirmation was declined; a server cancel is shown
        if (e.tx) syncTx(e.tx);
        setHistory(addHistory({ sql: text.trim(), at: Date.now(), ok: false, error: String(e.message || e).split("\n")[0].slice(0, 200) }));
        showError(e, text.trim(), offset + (text.length - text.trimStart().length));
      }
    });
    runId.current = "";
  }
  /* 64: stop the running statement on the server */
  function cancelRun() {
    if (runId.current) api("sql/cancel", { runId: runId.current }).catch((e) => ctx.toast({ title: "Not cancelled", message: e.message, tone: "danger" }));
  }
  useEffect(() => {
    if (running !== "run") return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented) cancelRun();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [running]); // eslint-disable-line react-hooks/exhaustive-deps
  /* transaction: the server keeps one connection open for this session until commit or rollback */
  function syncTx(next: TxState) {
    if (!next) return;
    if (next.open !== tx.open) ctx.refreshSession(); // the header shows an open transaction on every page
    setTx(next);
  }
  async function txDo(action: "begin" | "commit" | "rollback") {
    setTxBusy(true);
    try {
      const r = await api<{ tx: TxState }>("tx", { action });
      syncTx(r.tx);
      if (action !== "begin") ctx.toast({ title: action === "commit" ? "Committed" : "Rolled back" });
    } catch (e: any) {
      ctx.toast({ title: action === "commit" ? "Not committed" : "Transaction", message: e.message, tone: "danger" });
      syncTx({ open: false });
    }
    setTxBusy(false);
  }
  async function explain() {
    let { text, offset } = target();
    /* no selection and several statements: explain the one the cursor is in */
    const sel = ed.current?.selection();
    if (offset === 0 && !sel?.text.trim() && statements(sql).length > 1) {
      const st = statementAt(sql, sel ? sel.cursor : 0)!;
      text = sql.slice(st.from, st.to);
      offset = st.from;
    }
    if (running) return;
    if (!text.trim()) return ctx.toast({ title: "Write a query first", tone: "info" });
    await busy("explain", async () => {
      try {
        const r = await api<{ plan: Plan; analyze: boolean }>("explain", { sql: text.trim(), analyze });
        setOut({ result: null, error: null, plan: r.plan, ran: text, offset });
      } catch (e: any) {
        showError(e, text.trim(), offset + (text.length - text.trimStart().length));
      }
    });
  }

  const results = out.results || (result ? [{ ...result, sql: out.ran.trim() }] : []);
  const ai = Math.min(out.active ?? results.length - 1, results.length - 1);
  const cur: StatementResult | null = results[ai] || null;
  const view = cur && cur.fields.length ? out.view || "grid" : "grid";
  const patchOut = (p: Partial<Out>) => setOut({ ...out, ...p });

  const status = running
    ? `${running === "explain" ? "Explaining" : "Running"}… ${elapsed.toFixed(1)}s`
    : error
      ? error.code === "57014" ? "Cancelled" : "Error"
      : plan
        ? `Plan${plan["Execution Time"] != null ? ` · ran in ${plan["Execution Time"].toFixed(1)} ms, rolled back` : " · estimate only"}`
        : result && cur
          ? [
              out.which || "",
              cur.command || "OK",
              cur.fields.length ? `${fmtN(cur.rows.length)} row${cur.rows.length === 1 ? "" : "s"}` : cur.rowCount != null ? `${fmtN(cur.rowCount)} affected` : "",
              `${cur.ms ?? result.ms} ms`,
              result.statements > 1 && results.length < 2 ? `${result.statements} statements` : "",
              cur.capped ? "capped at 50,000" : "",
            ].filter(Boolean).join(" · ")
          : "Ready";

  /* secondary actions: inline on wide screens, in "More" on phones */
  const secondary = (close?: () => void) => {
    const done = (fn: () => void) => () => (fn(), close?.());
    return (
      <>
        <V.Button size="sm" variant="ghost" icon="history" onClick={done(openHistory)} aria-haspopup="dialog">History</V.Button>
        <V.Button size="sm" variant="ghost" icon="bookmark" onClick={done(() => setSavedOpen(true))} aria-haspopup="dialog">Saved</V.Button>
        <V.Button size="sm" variant="ghost" icon="layers" onClick={done(() => setBuilderOpen(true))} aria-haspopup="dialog">Query builder</V.Button>
      </>
    );
  };

  return (
    <>
      <div className="dbc-ph"><h2>SQL editor</h2></div>
      <div className="dbc-qtabs" role="tablist" aria-label="Query tabs">
        {state.tabs.map((t) => (
          <div key={t.id} className={"dbc-qtab" + (t.id === tab.id ? " is-active" : "")}>
            {renaming === t.id ? (
              <input
                autoFocus
                aria-label="Tab name"
                defaultValue={t.name}
                onFocus={(e) => e.target.select()}
                onBlur={(e) => {
                  const name = e.target.value.trim() || t.name;
                  setState((s) => ({ ...s, tabs: s.tabs.map((x) => (x.id === t.id ? { ...x, name } : x)) }));
                  setRenaming(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") e.currentTarget.blur();
                  if (e.key === "Escape") setRenaming(null);
                }}
              />
            ) : (
              <button
                type="button"
                role="tab"
                aria-selected={t.id === tab.id}
                title="Double-click to rename"
                onClick={() => setState((s) => ({ ...s, active: t.id }))}
                onDoubleClick={() => setRenaming(t.id)}
              >
                {t.name}
              </button>
            )}
            <V.IconButton icon="x" size="sm" label={"Close " + t.name} onClick={() => closeTab(t.id)} />
          </div>
        ))}
        <V.IconButton icon="plus" size="sm" label="New query tab" onClick={() => newTab()} />
      </div>
      <div className="dbc-edbar" role="toolbar" aria-label="Editor">
        <SnippetMenu onPick={(b) => insertSql(b, true)} />
        <V.Button size="sm" variant="ghost" icon="sparkles" onClick={() => ed.current?.format()} title="Format the selection or the whole query (Shift+Alt+F)">
          <span className="dbc-hide-sm">Format</span>
        </V.Button>
        <span className="dbc-grow" />
        <span className="dbc-rs-wide">{secondary()}</span>
        <span className="dbc-rs-more">
          <V.Popover triggerClassName="vl-btn vl-btn-ghost vl-btn-sm" trigger={<><V.Icon name="ellipsis" size={14} />More</>} title="More" align="end">
            {(close: () => void) => <div className="dbc-moremenu">{secondary(close)}</div>}
          </V.Popover>
        </span>
      </div>
      <div className="dbc-editor">
        <SqlEditor ref={ed} value={sql} onChange={setSql} onRun={(mode) => run(mode)} schema={schema} label="SQL query" />
      </div>
      <div className="dbc-runbar">
        {running === "run" ? (
          <V.Button variant="danger" icon="square" onClick={cancelRun} title="Stop the running statement on the server (Esc)">Cancel</V.Button>
        ) : (
          <V.SplitButton
            variant="primary"
            icon="play"
            label="Run"
            menuLabel="Run options"
            disabled={!!running}
            onClick={() => run("all")}
            items={[
              { label: "Run statement at cursor", icon: "play", hint: "Ctrl+Enter", onSelect: () => run("statement") },
              { label: "Run all", icon: "play", hint: "Ctrl+Shift+Enter", onSelect: () => run("all") },
            ]}
          />
        )}
        <span className="dbc-hide-sm"><V.Kbd keys={["mod", "Enter"]} /></span>
        <V.Button icon="activity" loading={running === "explain"} onClick={explain} title="Shows the plan for the statement at the cursor (or the selection); nothing is kept">Explain</V.Button>
        <V.Checkbox label="Analyze" checked={analyze} onChange={setAnalyze} />
        <div className={"dbc-tx" + (tx.open ? " is-open" : "") + (tx.failed ? " is-failed" : "")} role="group" aria-label="Transaction">
          {tx.open ? (
            <>
              <span className="dbc-txstate" title={tx.failed ? "A statement failed: Postgres ignores everything until you roll back" : "Statements run inside one transaction until you commit or roll back"}>
                <span className="dbc-dot" />
                {tx.failed ? "Transaction failed" : "In transaction"}
              </span>
              <V.Button size="sm" variant="primary" icon="check" loading={txBusy} disabled={tx.failed} onClick={() => txDo("commit")}>Commit</V.Button>
              <V.Button size="sm" icon="rotate-ccw" disabled={txBusy} onClick={() => txDo("rollback")}>Roll back</V.Button>
            </>
          ) : (
            <V.Button size="sm" variant="ghost" icon="git-branch" loading={txBusy} onClick={() => txDo("begin")} title="Start a transaction: what you run stays uncommitted until you commit or roll back">
              Begin<span className="dbc-hide-sm"> transaction</span>
            </V.Button>
          )}
        </div>
        <V.Select
          className="dbc-timeout"
          ariaLabel="Statement timeout"
          options={["5", "30", "60", "300", "600"].map((v) => ({ value: v, label: Number(v) < 60 ? v + " s limit" : Number(v) / 60 + " min limit" }))}
          value={timeout}
          onChange={(v: string) => {
            localStorage.setItem("dbc-timeout", v);
            setTimeoutSecs(v);
          }}
        />
        {/* a query past one second is slow work: the pixel-grid loader with the same start (owner, 31 Dec) */}
        {running && elapsed >= 1 ? (
          <V.LoadingState
            className="dbc-status"
            label={running === "explain" ? "Explaining the query" : "Running the query"}
            since={Date.now() - elapsed * 1000}
          />
        ) : (
          <span className={"dbc-status" + (running ? " is-run" : error ? " is-err" : result ? " is-ok" : "")} aria-live="polite">
            <span className="dbc-dot" />
            {status}
          </span>
        )}
      </div>
      {error ? <pre className="dbc-sqlerr" role="alert">{errorText(error, out.ran)}</pre> : null}
      {!error && !plan && cur ? (
        <div className="dbc-resbar">
          {results.length > 1 ? <ResultTabs results={results} active={ai} onPick={(i) => patchOut({ active: i })} /> : null}
          <span className="dbc-grow" />
          {cur.fields.length ? (
            <>
              <V.SegmentedControl label="Result view" options={["Grid", "Chart"]} value={view === "chart" ? "Chart" : "Grid"} onChange={(v: string) => patchOut({ view: v === "Chart" ? "chart" : "grid" })} />
              <DownloadMenu ctx={ctx} r={cur} params={out.params} />
            </>
          ) : null}
        </div>
      ) : null}
      <div className="dbc-gridwrap">
        {running ? <div className="dbc-loadbar" role="progressbar" aria-label="Running query" /> : null}
        {error ? null : plan ? (
          <PlanView plan={plan} />
        ) : cur ? (
          view === "chart" ? (
            <ChartView key={tab.id + ":" + ai + ":" + cur.fields.join(",")} r={cur} />
          ) : (
            <ResultGrid r={cur} onView={(col, value) => setViewing({ col, value })} />
          )
        ) : (
          <V.StateView kind="empty" size="sm" title="Write a query and press Run">
            {ctx.session.readOnly
              ? "Read-only mode: one statement at a time, nothing is written."
              : "Ctrl+Enter runs the statement at the cursor, Ctrl+Shift+Enter all of them (one result tab each). Each statement commits on its own. Use :name or $1 for parameters."}
          </V.StateView>
        )}
      </div>
      <HistoryDrawer
        open={histOpen === "local"}
        list={history}
        onChange={setHistory}
        confirm={ctx.confirm}
        onClose={() => setHistOpen("")}
        onOpen={(q) => {
          openSql(q);
          setHistOpen("");
        }}
      />
      <ServerHistoryDrawer
        ctx={ctx}
        open={histOpen === "server"}
        onClose={() => setHistOpen("")}
        onOpen={(q) => {
          openSql(q);
          setHistOpen("");
        }}
      />
      <SavedPanel
        ctx={ctx}
        open={savedOpen}
        onClose={() => setSavedOpen(false)}
        currentSql={sql}
        currentName={tab.name}
        onOpen={(q, name) => {
          openSql(q, name);
          setSavedOpen(false);
        }}
      />
      <QueryBuilder
        ctx={ctx}
        open={builderOpen}
        onClose={() => setBuilderOpen(false)}
        onInsert={(q) => {
          openSql(q, "Built query"); // an empty tab takes it, else a new tab: never glued onto work in progress
          setBuilderOpen(false);
        }}
      />
      <ParamsDialog ask={ask} onDone={(v) => ask?.resolve(v)} />
      <V.Drawer open={!!viewing} title={viewing?.col || ""} mono onClose={() => setViewing(null)} footer={viewing ? <V.CopyButton text={prettyAny(viewing.value)} /> : null}>
        {viewing ? <pre className="dbc-pre">{prettyAny(viewing.value)}</pre> : null}
      </V.Drawer>
    </>
  );
}

function errorText(e: ApiError, sql: string) {
  let s = e.message;
  if (e.position) {
    const before = sql.slice(0, e.position - 1);
    const line = before.split("\n").length, col = before.length - before.lastIndexOf("\n");
    s += `\nLine ${line}, column ${col}:\n  ${sql.split("\n")[line - 1] || ""}\n  ${" ".repeat(Math.max(0, col - 1))}^`;
  }
  if (e.detail) s += "\nDetail: " + e.detail;
  if (e.hint) s += "\nHint: " + e.hint;
  return s;
}

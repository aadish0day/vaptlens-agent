import React, { useEffect, useImperativeHandle, useRef, forwardRef } from "react";
import { EditorView, basicSetup } from "codemirror";
import { keymap } from "@codemirror/view";
import { Compartment, EditorSelection, EditorState, Prec } from "@codemirror/state";
import { HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { PostgreSQL, sql } from "@codemirror/lang-sql";
import { completeFromList, snippet, snippetCompletion } from "@codemirror/autocomplete";
import { openSearchPanel } from "@codemirror/search";
import { tags as t } from "@lezer/highlight";
import * as V from "@/ui";
import { formatSql } from "./sqlformat";

/* CodeMirror 6 with the Postgres dialect; colours come from design tokens (dbconsole.css .dbc-cm-*, css/sqled.css) */
const highlight = HighlightStyle.define([
  { tag: t.keyword, class: "dbc-cm-kw" },
  { tag: [t.string, t.special(t.string)], class: "dbc-cm-str" },
  { tag: [t.number, t.bool, t.null], class: "dbc-cm-num" },
  { tag: [t.lineComment, t.blockComment], class: "dbc-cm-comment" },
  { tag: [t.typeName, t.standard(t.name)], class: "dbc-cm-type" },
  { tag: [t.operator, t.punctuation], class: "dbc-cm-op" },
  { tag: t.special(t.name), class: "dbc-cm-ident" },
]);

/* item 69: snippet bodies use CodeMirror snippet syntax (${name} = a field, Tab moves to the next one; equal names are edited together) */
export const SNIPPETS: { label: string; detail: string; body: string }[] = [
  { label: "sel", detail: "SELECT * FROM …", body: "SELECT *\nFROM ${table}\nLIMIT 100;" },
  { label: "selw", detail: "SELECT … WHERE … ORDER BY … LIMIT", body: "SELECT ${columns}\nFROM ${table}\nWHERE ${condition}\nORDER BY ${column}\nLIMIT 100;" },
  { label: "ins", detail: "INSERT INTO … VALUES", body: "INSERT INTO ${table} (${columns})\nVALUES (${values})\nRETURNING *;" },
  { label: "upd", detail: "UPDATE … SET … WHERE", body: "UPDATE ${table}\nSET ${column} = ${value}\nWHERE ${condition}\nRETURNING *;" },
  { label: "del", detail: "DELETE FROM … WHERE", body: "DELETE FROM ${table}\nWHERE ${condition}\nRETURNING *;" },
  { label: "joinfk", detail: "JOIN on a foreign key", body: "SELECT *\nFROM ${table} a\nJOIN ${other_table} b ON b.${fk_column} = a.id\nLIMIT 100;" },
  { label: "ctab", detail: "CREATE TABLE", body: "CREATE TABLE ${name} (\n  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,\n  ${column} text NOT NULL,\n  created_at timestamptz NOT NULL DEFAULT now()\n);" },
  { label: "cidx", detail: "CREATE INDEX", body: "CREATE INDEX ${index_name} ON ${table} (${column});" },
  { label: "explain", detail: "EXPLAIN ANALYZE (runs the query)", body: "EXPLAIN (ANALYZE, BUFFERS)\n${query};" },
  { label: "cte", detail: "WITH … (CTE)", body: "WITH ${name} AS (\n  SELECT ${columns}\n  FROM ${table}\n)\nSELECT *\nFROM ${name};" },
  { label: "upsert", detail: "INSERT … ON CONFLICT DO UPDATE", body: "INSERT INTO ${table} (${key}, ${column})\nVALUES (${key_value}, ${value})\nON CONFLICT (${key}) DO UPDATE\nSET ${column} = EXCLUDED.${column};" },
  { label: "groupcount", detail: "GROUP BY … count(*)", body: "SELECT ${column}, count(*) AS n\nFROM ${table}\nGROUP BY ${column}\nORDER BY n DESC;" },
  { label: "window", detail: "Window function (row_number)", body: "SELECT *,\n  row_number() OVER (PARTITION BY ${group_column} ORDER BY ${order_column}) AS rn\nFROM ${table};" },
];
const snippetSource = completeFromList(SNIPPETS.map((s) => snippetCompletion(s.body, { label: s.label, detail: s.detail, type: "text", boost: -1 })));

export type SqlSchema = Record<string, Record<string, string[]>>; // schema → table → columns
export type EditorHandle = {
  focus: () => void;
  select: (from: number, to: number) => void;
  selection: () => { text: string; from: number; cursor: number };
  format: () => void; // the selection, or the whole text; one undo step
  insert: (text: string, asSnippet?: boolean) => void; // at the cursor, replacing the selection; with asSnippet, ${name} fields become tab stops
  openSearch: () => void;
  value: () => string;
};

function formatView(v: EditorView) {
  const r = v.state.selection.main;
  const from = r.empty ? 0 : r.from,
    to = r.empty ? v.state.doc.length : r.to;
  const text = v.state.sliceDoc(from, to);
  const out = formatSql(text);
  if (out === text) return;
  v.dispatch({
    changes: { from, to, insert: out },
    selection: r.empty ? { anchor: Math.min(r.head, out.length) } : { anchor: from, head: from + out.length },
    scrollIntoView: true,
    userEvent: "input.format",
  });
}

export const SqlEditor = forwardRef(function SqlEditor(
  props: { value: string; onChange: (v: string) => void; onRun?: (mode: "all" | "statement") => void; schema: SqlSchema | null; label: string },
  ref: React.Ref<EditorHandle>,
) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const lang = useRef(new Compartment());
  const cb = useRef(props);
  cb.current = props;

  useEffect(() => {
    const run = (mode: "all" | "statement") => () => (cb.current.onRun ? (cb.current.onRun(mode), true) : false);
    const v = new EditorView({
      parent: host.current!,
      state: EditorState.create({
        doc: props.value,
        extensions: [
          basicSetup, // includes search (Mod-f, replace in the same panel), Mod-d select next occurrence, Mod-click extra cursors, Alt-drag column selection
          EditorView.cspNonce.of(document.querySelector<HTMLMetaElement>('meta[name="csp-nonce"]')?.content || ""), // CSP: style-src nonce from the server
          lang.current.of(sql({ dialect: PostgreSQL, upperCaseKeywords: false })),
          PostgreSQL.language.data.of({ autocomplete: snippetSource }),
          syntaxHighlighting(highlight),
          Prec.highest(
            keymap.of([
              { key: "Mod-Enter", run: run("statement") },
              { key: "Mod-Shift-Enter", run: run("all") },
              { key: "Shift-Alt-f", run: (ev) => (formatView(ev), true) },
              { key: "Mod-h", run: openSearchPanel },
            ]),
          ),
          /* Alt+click adds a cursor (VS Code style); Shift+Alt+drag still selects a column */
          Prec.highest(
            EditorView.domEventHandlers({
              mousedown(e, ev) {
                if (!e.altKey || e.shiftKey || e.ctrlKey || e.metaKey || e.button !== 0) return false;
                const pos = ev.posAtCoords({ x: e.clientX, y: e.clientY });
                if (pos == null) return false;
                e.preventDefault();
                ev.dispatch({ selection: ev.state.selection.addRange(EditorSelection.cursor(pos)) });
                ev.focus();
                return true;
              },
            }),
          ),
          EditorView.lineWrapping,
          EditorView.contentAttributes.of({ "aria-label": props.label }),
          EditorView.updateListener.of((u) => {
            if (u.docChanged) cb.current.onChange(u.state.doc.toString());
          }),
        ],
      }),
    });
    view.current = v;
    return () => v.destroy();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  /* outside changes (switching tabs, picking history) replace the text */
  useEffect(() => {
    const v = view.current;
    if (v && v.state.doc.toString() !== props.value) v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: props.value } });
  }, [props.value]);

  useEffect(() => {
    if (props.schema)
      view.current?.dispatch({ effects: lang.current.reconfigure(sql({ dialect: PostgreSQL, upperCaseKeywords: false, schema: props.schema, defaultSchema: "public" })) });
  }, [props.schema]);

  useImperativeHandle(ref, () => ({
    focus: () => view.current?.focus(),
    select(from, to) {
      const v = view.current;
      if (!v) return;
      const n = v.state.doc.length;
      v.dispatch({ selection: { anchor: Math.min(from, n), head: Math.min(to, n) }, scrollIntoView: true });
      v.focus();
    },
    selection() {
      const v = view.current;
      if (!v) return { text: "", from: 0, cursor: 0 };
      const r = v.state.selection.main;
      return { text: v.state.sliceDoc(r.from, r.to), from: r.from, cursor: r.head };
    },
    format() {
      if (view.current) formatView(view.current);
    },
    insert(text, asSnippet) {
      const v = view.current;
      if (!v) return;
      const r = v.state.selection.main;
      // snippet() also unescapes \{ \}: only use it when there are fields, so plain SQL goes in exactly as given
      if (asSnippet && /[$#]\{/.test(text)) snippet(text)(v, null, r.from, r.to);
      else v.dispatch({ changes: { from: r.from, to: r.to, insert: text }, selection: { anchor: r.from + text.length }, scrollIntoView: true, userEvent: "input" });
      v.focus();
    },
    openSearch() {
      if (view.current) openSearchPanel(view.current);
    },
    value: () => view.current?.state.doc.toString() ?? cb.current.value,
  }));

  return <div ref={host} className="dbc-cm" />;
});

/* toolbar menu of SNIPPETS; onPick gets the body (pass it to EditorHandle.insert) */
export function SnippetMenu(props: { onPick: (body: string) => void }) {
  return (
    <V.Popover
      triggerClassName="vl-btn vl-btn-ghost vl-btn-sm"
      trigger={
        <>
          <V.Icon name="file-code" size={14} />
          <span className="dbc-hide-sm">Snippets</span>
        </>
      }
      title="Insert a snippet"
      align="end"
    >
      {(close: () => void) => (
        <div className="dbc-snippets">
          <ul>
            {SNIPPETS.map((s) => (
              <li key={s.label}>
                <button type="button" title={s.body.replace(/\$\{(\w*)\}/g, "$1")} onClick={() => (props.onPick(s.body), close())}>
                  <span>{s.detail}</span>
                  <kbd>{s.label}</kbd>
                </button>
              </li>
            ))}
          </ul>
          <p className="dbc-snippets-hint">Tab moves to the next field. Typing the short name in the editor offers it too.</p>
        </div>
      )}
    </V.Popover>
  );
}

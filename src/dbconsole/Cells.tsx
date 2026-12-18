/* Cell value tools for the table grid. OWNER: cells agent (Phase 3). Contract: docs/dbconsole-phase3-contract.md */
import React, { useEffect, useMemo, useRef, useState } from "react";
import * as V from "@/ui";
import { toCsv } from "@/app/lib/save";
import type { Column, Meta, Row } from "./api";

/* ---------- pure helpers (exported for checks) ---------- */

export const isJsonType = (t: string) => /^jsonb?$/i.test((t || "").trim());
export const isGeoType = (t: string) => /\b(geometry|geography)\b/i.test(t || "");
const isByteaType = (t: string) => /^bytea$/i.test((t || "").trim());

/* JSON.parse with a readable error: "line 2, column 5: Unexpected token". */
export function checkJson(text: string): { ok: true; value: any } | { ok: false; error: string } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (e: any) {
    const msg = String(e?.message || e);
    let line = 0, col = 0;
    const lc = msg.match(/line (\d+) column (\d+)/);
    const pos = msg.match(/position (\d+)/);
    if (lc) { line = +lc[1]; col = +lc[2]; }
    else if (pos) {
      const before = text.slice(0, +pos[1]).split("\n");
      line = before.length; col = before[before.length - 1].length + 1;
    } else if (/end of (JSON )?input/i.test(msg)) {
      const all = text.split("\n");
      line = all.length; col = all[all.length - 1].length + 1;
    }
    const clean = msg.replace(/^JSON\.parse: /, "").replace(/ in JSON at position \d+.*$/, "").replace(/ \(line \d+ column \d+\)$/, "");
    return { ok: false, error: line ? `Line ${line}, column ${col}: ${clean}` : clean };
  }
}

/* Text that looks like a JSON object/array and parses. */
function jsonish(s: string | null): any {
  if (s == null) return undefined;
  const t = s.trim();
  if (!(t.startsWith("{") || t.startsWith("["))) return undefined;
  const r = checkJson(t);
  return r.ok && r.value !== null && typeof r.value === "object" ? r.value : undefined;
}

/* Postgres bytea hex text form (`\x89504e47…`) → byte count and the first `max` bytes. */
export function byteaInfo(s: string | null, max: number): { size: number; bytes: Uint8Array } | null {
  if (s == null || !/^\\x[0-9a-fA-F]*$/.test(s) || s.length % 2) return null;
  const size = (s.length - 2) / 2;
  const n = Math.min(size, max);
  const bytes = new Uint8Array(n);
  for (let i = 0; i < n; i++) bytes[i] = parseInt(s.substr(2 + i * 2, 2), 16);
  return { size, bytes };
}

/* Image type from magic bytes, or null. */
export function imageMime(b: Uint8Array): string | null {
  const at = (i: number, ...xs: number[]) => xs.every((x, j) => b[i + j] === x);
  if (at(0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return "image/png";
  if (at(0, 0xff, 0xd8, 0xff)) return "image/jpeg";
  if (at(0, 0x47, 0x49, 0x46, 0x38) && (b[4] === 0x37 || b[4] === 0x39) && b[5] === 0x61) return "image/gif";
  if (at(0, 0x52, 0x49, 0x46, 0x46) && at(8, 0x57, 0x45, 0x42, 0x50)) return "image/webp";
  return null;
}

export function hexDump(b: Uint8Array): string {
  const out: string[] = [];
  for (let off = 0; off < b.length; off += 16) {
    const chunk = Array.from(b.subarray(off, off + 16));
    const hex = chunk.map((x) => x.toString(16).padStart(2, "0"));
    const left = hex.slice(0, 8).join(" "), right = hex.slice(8).join(" ");
    const ascii = chunk.map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : ".")).join("");
    out.push(off.toString(16).padStart(8, "0") + "  " + (left + "  " + right).padEnd(49) + " |" + ascii + "|");
  }
  return out.join("\n");
}

function toBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, Array.from(b.subarray(i, i + 0x8000)));
  return btoa(s);
}

export function fmtBytes(n: number): string {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 ** 3) return (n / 1024 ** 2).toFixed(1) + " MB";
  if (n < 1024 ** 4) return (n / 1024 ** 3).toFixed(1) + " GB";
  return (n / 1024 ** 4).toFixed(1) + " TB";
}

const IMG_MAX = 5 * 1024 * 1024;
const HEX_MAX = 4096;
const Null = () => <span className="dbc-null">NULL</span>;

/* ---------- JSON ---------- */

/* JSON / JSONB: collapsible tree, with an edit mode (text with validation). onChange only in edit mode. */
export function JsonEditor(props: { value: string | null; onChange?: (v: string | null) => void; readOnly?: boolean; label?: string }) {
  const { value, onChange, readOnly, label = "JSON" } = props;
  const editable = !!onChange && !readOnly;
  const [mode, setMode] = useState<"tree" | "text">("tree");
  const [draft, setDraft] = useState(value ?? "");
  const emitted = useRef<string | null | undefined>(undefined);
  const errId = React.useId();

  /* external value change (not our own echo) resets the draft */
  useEffect(() => {
    if (value !== emitted.current && value != null) setDraft(value);
  }, [value]);

  const parsed = useMemo(() => (value == null ? null : checkJson(value)), [value]);
  const check = useMemo(() => (draft.trim() ? checkJson(draft) : { ok: false as const, error: "Empty. Enter JSON, or tick NULL." }), [draft]);

  function emit(v: string | null) {
    emitted.current = v;
    onChange!(v);
  }

  const tree =
    value == null ? (
      <Null />
    ) : parsed && parsed.ok && parsed.value !== null && typeof parsed.value === "object" ? (
      <V.JsonViewer value={parsed.value} title={label} defaultExpanded={2} className="dbc-json" />
    ) : (
      <>
        {parsed && !parsed.ok ? <p className="dbc-faint dbc-cells-note">Stored value is not valid JSON; shown as text.</p> : null}
        <pre className="dbc-pre">{value}</pre>
      </>
    );

  if (!editable) return <div className="dbc-cells-json">{tree}</div>;

  const isNull = value == null;
  return (
    <div className="dbc-cells-json">
      <div className="dbc-cells-bar">
        <span className="dbc-cells-seg" role="group" aria-label={label + " view"}>
          <V.Button size="sm" variant={mode === "tree" ? "secondary" : "ghost"} aria-pressed={mode === "tree"} onClick={() => setMode("tree")}>Tree</V.Button>
          <V.Button size="sm" variant={mode === "text" ? "secondary" : "ghost"} aria-pressed={mode === "text"} onClick={() => setMode("text")}>Edit</V.Button>
        </span>
        <span className="dbc-grow" />
        {mode === "text" ? (
          <V.Button
            size="sm"
            variant="ghost"
            disabled={isNull || !check.ok}
            onClick={() => {
              if (!check.ok) return;
              const pretty = JSON.stringify(check.value, null, 2);
              setDraft(pretty);
              emit(pretty);
            }}
          >
            Format
          </V.Button>
        ) : null}
        <V.Checkbox label="NULL" checked={isNull} onChange={(on: boolean) => {
            const next = draft.trim() ? draft : "{}";
            if (!on) setDraft(next);
            emit(on ? null : next);
          }} />
      </div>
      {mode === "tree" ? (
        tree
      ) : (
        <>
          <textarea
            className="dbc-cells-text"
            aria-label={label}
            aria-invalid={!isNull && !check.ok}
            aria-describedby={errId}
            spellCheck={false}
            disabled={isNull}
            rows={Math.min(20, Math.max(4, draft.split("\n").length + 1))}
            value={isNull ? "" : draft}
            placeholder={isNull ? "NULL" : undefined}
            onChange={(e) => {
              setDraft(e.target.value);
              emit(e.target.value);
            }}
          />
          <p id={errId} className={"dbc-cells-status" + (!isNull && !check.ok ? " is-error" : "")} aria-live="polite">
            {isNull ? "Value is NULL." : check.ok ? "Valid JSON." : (check as any).error}
          </p>
        </>
      )}
    </div>
  );
}

/* ---------- value viewer ---------- */

function TextView(props: { value: string }) {
  const [wrap, setWrap] = useState(true);
  const lines = props.value.split("\n").length;
  return (
    <div className="dbc-cells-textview">
      <div className="dbc-cells-bar">
        <span className="dbc-faint">
          {props.value.length.toLocaleString()} characters · {lines.toLocaleString()} {lines === 1 ? "line" : "lines"}
        </span>
        <span className="dbc-grow" />
        <V.Checkbox label="Wrap lines" checked={wrap} onChange={(on: boolean) => setWrap(on)} />
      </div>
      <pre className={"dbc-pre dbc-cells-pre" + (wrap ? "" : " is-nowrap")} tabIndex={0}>{props.value}</pre>
    </div>
  );
}

function ByteaView(props: { value: string; name: string }) {
  const view = useMemo(() => {
    const head = byteaInfo(props.value, 16);
    if (!head) return null;
    const mime = imageMime(head.bytes);
    if (mime && head.size <= IMG_MAX) {
      const all = byteaInfo(props.value, IMG_MAX)!;
      return { size: head.size, mime, src: "data:" + mime + ";base64," + toBase64(all.bytes), dump: "" };
    }
    return { size: head.size, mime, src: "", dump: hexDump(byteaInfo(props.value, HEX_MAX)!.bytes) };
  }, [props.value]);
  if (!view) return <TextView value={props.value} />;
  const kind = view.mime ? view.mime.replace("image/", "").toUpperCase() : "";
  return (
    <div className="dbc-cells-bytea">
      <p className="dbc-faint dbc-cells-note">
        {fmtBytes(view.size)}
        {kind ? " · " + kind + " image" : ""}
        {view.mime && !view.src ? " · too big to preview (over 5 MB)" : ""}
        {!view.src && view.size > HEX_MAX ? " · showing the first 4 KB" : ""}
      </p>
      {view.src ? (
        <img className="dbc-cells-img" src={view.src} alt={`${props.name}: ${kind} image, ${fmtBytes(view.size)}`} />
      ) : view.size ? (
        <pre className="dbc-pre dbc-cells-pre is-nowrap dbc-cells-hex" tabIndex={0} aria-label={props.name + " hex dump"}>{view.dump}</pre>
      ) : (
        <p className="dbc-muted">Empty (0 bytes).</p>
      )}
    </div>
  );
}

/* Full value viewer for one cell: picks a viewer by type and content (JSON tree, image from bytea, hex dump,
   long text with wrap toggle, plain). Read-only. */
export function ValueViewer(props: { column: Column; value: string | null }) {
  const { column, value } = props;
  const [asText, setAsText] = useState(false);
  if (value == null) return <div className="dbc-cells-view"><Null /></div>;
  if (isJsonType(column.type)) return <JsonEditor value={value} readOnly label={column.name} />;
  if (isByteaType(column.type)) return <ByteaView value={value} name={column.name} />;
  if (isGeoType(column.type))
    return (
      <div className="dbc-cells-view">
        <p className="dbc-faint dbc-cells-note">Map previews aren’t available: DB Studio loads no external map tiles.</p>
        <TextView value={value} />
      </div>
    );
  const obj = jsonish(value);
  if (obj !== undefined)
    return (
      <div className="dbc-cells-view">
        <div className="dbc-cells-bar">
          <span className="dbc-faint">Text that parses as JSON</span>
          <span className="dbc-grow" />
          <V.Button size="sm" variant="ghost" aria-pressed={asText} onClick={() => setAsText(!asText)}>
            {asText ? "Show as tree" : "Show as text"}
          </V.Button>
        </div>
        {asText ? <TextView value={value} /> : <V.JsonViewer value={obj} title={column.name} defaultExpanded={2} className="dbc-json" />}
      </div>
    );
  return <TextView value={value} />;
}

/* ---------- record view ---------- */

const isLong = (c: Column, v: string | null) =>
  v != null && (v.length > 120 || v.includes("\n") || isJsonType(c.type) || isByteaType(c.type) || isGeoType(c.type));

/* Record (form) view: one row at a time with previous/next over `rows`, read-only fields with ValueViewer for
   long values. `index` is controlled. */
export function RecordView(props: { meta: Meta; rows: Row[]; index: number; onIndex: (i: number) => void; onEdit?: (row: Row) => void }) {
  const { meta, rows, index, onIndex, onEdit } = props;
  const row = rows[index];
  const n = rows.length;
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  const box = useRef<HTMLElement>(null);
  /* at either end the pressed button becomes disabled and drops focus: keep it in the record so ←/→ still work */
  const go = (i: number) => {
    if (i < 0 || i >= n) return;
    onIndex(i);
    if (i === 0 || i === n - 1) box.current?.focus();
  };

  function onKey(e: React.KeyboardEvent) {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const t = e.target as HTMLElement;
    if (t.closest("input, textarea, select, [contenteditable='true'], [role='tree']")) return;
    if (e.key === "ArrowLeft" || e.key === "[") { e.preventDefault(); go(index - 1); }
    else if (e.key === "ArrowRight" || e.key === "]") { e.preventDefault(); go(index + 1); }
  }

  if (!row) return <p className="dbc-muted dbc-pad">No rows on this page.</p>;
  return (
    <section ref={box} className="dbc-record" aria-label={`Record ${index + 1} of ${n}`} tabIndex={-1} onKeyDown={onKey}>
      <div className="dbc-cells-bar dbc-record-bar">
        <V.IconButton icon="chevron-left" label="Previous record" disabled={index <= 0} onClick={() => go(index - 1)} />
        <span className="dbc-record-pos" aria-live="polite">
          {(index + 1).toLocaleString()} of {n.toLocaleString()}
        </span>
        <V.IconButton icon="chevron-right" label="Next record" disabled={index >= n - 1} onClick={() => go(index + 1)} />
        <span className="dbc-faint dbc-hide-sm">
          <V.Kbd>←</V.Kbd> <V.Kbd>→</V.Kbd>
        </span>
        <span className="dbc-grow" />
        {onEdit && meta.editable ? (
          <V.Button size="sm" icon="edit" onClick={() => onEdit(row)}>Edit</V.Button>
        ) : null}
      </div>
      <dl className="dbc-record-list">
        {meta.columns.map((c) => {
          const v = row[c.name] ?? null;
          return (
            <div className="dbc-record-field" key={c.name}>
              <dt className="dbc-flabel">
                <b>{c.name}</b>
                <span className="dbc-faint dbc-type">{c.type}</span>
                {c.pk ? <span className="dbc-badge">PK</span> : null}
              </dt>
              <dd>
                {v == null ? (
                  <Null />
                ) : isLong(c, v) ? (
                  <details
                    className="dbc-record-more"
                    open={open.has(c.name)}
                    onToggle={(e) => {
                      const on = (e.currentTarget as HTMLDetailsElement).open;
                      if (on !== open.has(c.name)) setOpen((s) => { const x = new Set(s); on ? x.add(c.name) : x.delete(c.name); return x; });
                    }}
                  >
                    <summary>
                      <span className="dbc-record-preview">{v.slice(0, 100).replace(/\s+/g, " ")}</span>
                      <span className="dbc-faint"> · {fmtLen(c, v)}</span>
                    </summary>
                    {open.has(c.name) ? <ValueViewer column={c} value={v} /> : null}
                  </details>
                ) : (
                  <span className="dbc-record-val">{v === "" ? <span className="dbc-faint">(empty)</span> : v}</span>
                )}
              </dd>
            </div>
          );
        })}
      </dl>
    </section>
  );
}

function fmtLen(c: Column, v: string) {
  const b = isByteaType(c.type) ? byteaInfo(v, 0) : null;
  return b ? fmtBytes(b.size) : v.length.toLocaleString() + " chars";
}

/* ---------- copy ---------- */

/* Copy formats for rows (pure). Columns in the given order. */
export type CopyFormat = "tsv" | "csv" | "json" | "insert" | "markdown";
const qIdent = (s: string) => '"' + s.replace(/"/g, '""') + '"';
const qLit = (v: string | null) => (v == null ? "null" : "'" + v.replace(/'/g, "''") + "'");
const tsvCell = (v: string | null) => (v == null ? "" : /[\t\r\n"]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v);
const mdCell = (v: string | null) => (v == null ? "" : v.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, "<br>"));

export function formatRows(meta: Meta, cols: string[], rows: Row[], format: CopyFormat): string {
  const cell = (r: Row, c: string) => r[c] ?? null;
  switch (format) {
    case "tsv":
      return [cols.map(tsvCell), ...rows.map((r) => cols.map((c) => tsvCell(cell(r, c))))].map((l) => l.join("\t")).join("\n");
    case "csv":
      return toCsv([cols, ...rows.map((r) => cols.map((c) => cell(r, c)))]);
    case "json": {
      const json = new Set(meta.columns.filter((c) => isJsonType(c.type)).map((c) => c.name));
      return JSON.stringify(
        rows.map((r) =>
          Object.fromEntries(
            cols.map((c) => {
              const v = cell(r, c);
              if (v != null && json.has(c)) { const p = checkJson(v); if (p.ok) return [c, p.value]; }
              return [c, v];
            }),
          ),
        ),
        null,
        2,
      );
    }
    case "insert": {
      const head = `insert into ${qIdent(meta.schema)}.${qIdent(meta.name)} (${cols.map(qIdent).join(", ")}) values `;
      return rows.map((r) => head + "(" + cols.map((c) => qLit(cell(r, c))).join(", ") + ");").join("\n");
    }
    case "markdown":
      return [
        "| " + cols.map(mdCell).join(" | ") + " |",
        "|" + cols.map(() => " --- |").join(""),
        ...rows.map((r) => "| " + cols.map((c) => mdCell(cell(r, c))).join(" | ") + " |"),
      ].join("\n");
  }
  return "";
}

const FORMATS: { f: CopyFormat; label: string; hint: string }[] = [
  { f: "tsv", label: "TSV", hint: "for spreadsheets" },
  { f: "csv", label: "CSV", hint: "with header" },
  { f: "json", label: "JSON", hint: "array of objects" },
  { f: "insert", label: "SQL INSERT", hint: "one statement per row" },
  { f: "markdown", label: "Markdown", hint: "table" },
];

/* Menu button offering the formats; copies to the clipboard and calls onCopied(label). */
export function CopyMenu(props: { meta: Meta; cols: string[]; rows: Row[]; onCopied: (what: string) => void; disabled?: boolean }) {
  const { meta, cols, rows, onCopied, disabled } = props;
  const [err, setErr] = useState("");
  const what = rows.length === 1 ? "1 row" : rows.length.toLocaleString() + " rows";
  if (disabled || !rows.length)
    return <V.Button icon="copy" disabled>Copy</V.Button>;
  return (
    <V.Popover
      triggerClassName="vl-btn vl-btn-secondary vl-btn-md"
      trigger={
        <>
          <V.Icon name="copy" size={14} />
          <span className="dbc-hide-sm">Copy</span>
        </>
      }
      title={"Copy " + what + " as"}
      align="end"
    >
      {(close: () => void) => (
        <div className="dbc-copymenu">
          {FORMATS.map((x) => (
            <button
              key={x.f}
              type="button"
              className="vl-menu-item"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(formatRows(meta, cols, rows, x.f));
                  setErr("");
                  close();
                  onCopied(what + " as " + x.label);
                } catch (e: any) {
                  setErr("Couldn’t copy: " + (e?.message || "clipboard unavailable"));
                }
              }}
            >
              <span>{x.label}</span>
              <span className="dbc-faint">{x.hint}</span>
            </button>
          ))}
          {err ? <p className="dbc-cells-status is-error" role="alert">{err}</p> : null}
        </div>
      )}
    </V.Popover>
  );
}

/* ---------- paste ---------- */

/* Parse pasted spreadsheet text (TSV, or CSV when there are no tabs) into rows of strings; first row = header
   when every cell matches a column name. Returns { header: string[] | null, rows: string[][] }. */
export function parsePaste(text: string, columnNames: string[]): { header: string[] | null; rows: string[][] } {
  text = (text || "").replace(/^﻿/, "");
  const d = text.includes("\t") ? "\t" : ",";
  const out: string[][] = [];
  let row: string[] = [], f = "", i = 0, quoted = false, atStart = true;
  while (i < text.length) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') { f += '"'; i += 2; continue; }
        quoted = false; i++; continue;
      }
      f += ch; i++; continue;
    }
    if (ch === '"' && atStart) { quoted = true; atStart = false; i++; continue; }
    if (ch === d) { row.push(f); f = ""; atStart = true; i++; continue; }
    if (ch === "\r" || ch === "\n") {
      row.push(f); out.push(row); row = []; f = ""; atStart = true;
      i += ch === "\r" && text[i + 1] === "\n" ? 2 : 1;
      continue;
    }
    f += ch; atStart = false; i++;
  }
  if (f !== "" || row.length) { row.push(f); out.push(row); }
  /* blank lines are empty values in a one-column paste, stray lines otherwise; trailing ones always go */
  const blank = (r: string[]) => r.length === 1 && r[0] === "";
  const wide = out.some((r) => r.length > 1);
  let rows = wide ? out.filter((r) => !blank(r)) : out;
  while (rows.length && blank(rows[rows.length - 1])) rows = rows.slice(0, -1);
  const names = new Set(columnNames);
  const first = rows[0];
  if (first && first.every((c) => c.trim() !== "" && names.has(c.trim())))
    return { header: first.map((c) => c.trim()), rows: rows.slice(1) };
  return { header: null, rows };
}

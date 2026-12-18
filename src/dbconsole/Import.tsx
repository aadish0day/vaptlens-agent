/* Import into a table: CSV/TSV/JSON/NDJSON rows (mapped, optional upsert + coercion) or a .sql script for the whole database (Phase 8, items 92, 93) */
import React, { useState } from "react";
import Papa from "papaparse";
import * as V from "@/ui";
import { api, cancelled, fmtN, type Meta } from "./api";
import type { Ctx } from "./Studio";
import { errText } from "./DataTools";

const SKIP = "";
const MAX_ROWS = 50000; // same cap as the server
const MAX_SQL = 20 * 1024 * 1024;
type Cell = string | null;
type Parsed = { name: string; header: string[]; rows: Cell[][] };
type SqlFile = { name: string; text: string };

/* JSON: an array of objects, {rows: [...]}, or one object per line (NDJSON); objects become a header (keys in first-seen order) + rows */
export function parseJsonRows(text: string): { header: string[]; rows: Cell[][] } {
  let list: any[];
  try {
    const v = JSON.parse(text);
    list = Array.isArray(v) ? v : v && Array.isArray(v.rows) ? v.rows : [v];
  } catch {
    list = text.split(/\r?\n/).filter((l) => l.trim()).map((l, i) => {
      try {
        return JSON.parse(l);
      } catch {
        throw new Error(`Line ${i + 1} isn’t valid JSON.`);
      }
    });
  }
  if (list.some((o) => !o || typeof o !== "object" || Array.isArray(o))) throw new Error("Expected JSON objects, one per row.");
  const header: string[] = [];
  const seen = new Set<string>();
  for (const o of list) for (const k of Object.keys(o)) if (!seen.has(k)) (seen.add(k), header.push(k));
  const cell = (v: any): Cell => (v == null ? null : typeof v === "object" ? JSON.stringify(v) : String(v));
  return { header, rows: list.map((o) => header.map((k) => cell(o[k]))) };
}

/* unique keys a row can conflict on: the primary key and unique indexes over plain columns */
function uniqueKeys(m: Meta): string[][] {
  const keys: string[][] = m.primaryKey.length ? [m.primaryKey] : [];
  for (const ix of m.indexes) {
    if (!ix.unique || ix.primary || / WHERE /i.test(ix.def)) continue;
    const cols = /USING \w+ \(([^()]*)\)/.exec(ix.def)?.[1];
    if (!cols) continue; // expression index
    const list = cols.split(",").map((s) => s.trim().replace(/^"(.*)"$/, "$1").replace(/ (ASC|DESC|NULLS \w+)$/gi, ""));
    if (!keys.some((k) => k.join() === list.join())) keys.push(list);
  }
  return keys;
}

export function ImportDialog(props: { ctx: Ctx; open: boolean; meta: Meta; onClose: () => void; onDone: (title: string, message?: string) => void }) {
  const { meta: m, ctx } = props;
  const [file, setFile] = useState<Parsed | null>(null);
  const [sql, setSql] = useState<SqlFile | null>(null);
  const [map, setMap] = useState<string[]>([]); // file column i → table column, or SKIP
  const [emptyNull, setEmptyNull] = useState(true);
  const [trim, setTrim] = useState(false);
  const [booleans, setBooleans] = useState(false);
  const [numbers, setNumbers] = useState(false);
  const [decimalComma, setDecimalComma] = useState(false); // "1,5" = 1.5; excludes the comma-thousands rule
  const [dates, setDates] = useState("");
  const [upsert, setUpsert] = useState(false);
  const [target, setTarget] = useState(0);
  const [action, setAction] = useState<"Skip" | "Update">("Skip");
  const [update, setUpdate] = useState<string[] | null>(null); // null = every imported non-key column
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const cols = m.columns.filter((c) => !c.generated);
  const options = [{ value: SKIP, label: "Skip" }, ...cols.map((c) => ({ value: c.name, label: c.name + " · " + c.type }))];
  const keys = uniqueKeys(m);

  function reset() {
    setFile(null);
    setSql(null);
    setMap([]);
    setErr("");
    setUpdate(null);
  }
  function close() {
    reset();
    props.onClose();
  }
  function takeRows(name: string, header: string[], rows: Cell[][]) {
    if (!header.length || !rows.length) return setErr("The file has no data rows.");
    if (rows.length > MAX_ROWS) return setErr(`The file has ${fmtN(rows.length)} rows; import at most ${fmtN(MAX_ROWS)} at a time.`);
    const byName = new Map(cols.map((c) => [c.name.toLowerCase(), c.name]));
    setMap(header.map((h) => byName.get(h.trim().toLowerCase()) || SKIP));
    setFile({ name, header, rows });
  }
  async function pick(f: File | undefined) {
    if (!f) return;
    setErr("");
    const ext = (/\.([a-z]+)$/i.exec(f.name)?.[1] || "").toLowerCase();
    if (ext === "sql") {
      if (f.size > MAX_SQL) return setErr("SQL files can be at most 20 MB here. Use Database → Backups → Restore for bigger dumps.");
      return setSql({ name: f.name, text: await f.text() });
    }
    if (ext === "json" || ext === "ndjson" || ext === "jsonl") {
      try {
        const p = parseJsonRows(await f.text());
        return takeRows(f.name, p.header, p.rows);
      } catch (e: any) {
        return setErr("Couldn’t read the JSON: " + e.message);
      }
    }
    Papa.parse<string[]>(f, {
      skipEmptyLines: "greedy",
      delimiter: ext === "tsv" ? "\t" : "", // "" = detect
      complete: (res) => {
        const [header, ...rows] = res.data;
        takeRows(f.name, header || [], rows);
      },
      error: (e) => setErr(e.message),
    });
  }
  const used = map.filter((x) => x !== SKIP);
  const dup = used.find((x, i) => used.indexOf(x) !== i);
  const key = keys[target] || [];
  const keyMissing = upsert && key.filter((k) => !used.includes(k));
  const updatable = used.filter((c) => !key.includes(c));

  async function run() {
    setBusy(true);
    setErr("");
    try {
      if (sql) {
        if (!(await ctx.confirm(`Run ${sql.name}?`, `Runs the whole script on ${ctx.session.database.db} in one transaction: if one statement fails, nothing changes. It can touch any table, not just ${m.name}.`, "Run script"))) return;
        const r = await api<{ statements: number; ms: number }>("import/sql", { sql: sql.text });
        await ctx.refreshTables();
        reset();
        props.onDone(`Ran ${fmtN(r.statements)} statement${r.statements === 1 ? "" : "s"}`, sql.name + " · " + fmtN(r.ms) + " ms");
        return;
      }
      if (!file) return;
      const idx = map.map((x, i) => (x === SKIP ? -1 : i)).filter((i) => i >= 0);
      const rows = file.rows.map((r) => idx.map((i) => (r[i] == null || (emptyNull && r[i] === "") ? null : r[i])));
      const coerce = trim || booleans || numbers || decimalComma || dates ? { trim: trim || undefined, emptyAsNull: emptyNull || undefined, booleans: booleans || undefined, numbers: numbers || undefined, decimalComma: decimalComma || undefined, dates: dates || undefined } : undefined;
      const onConflict = upsert ? { target: key, action: action === "Update" ? "update" : "nothing", update: action === "Update" && update ? update : undefined } : undefined;
      const r = await api<{ inserted?: number; imported?: number; updated?: number; skipped?: number }>("import", { schema: m.schema, name: m.name, columns: idx.map((i) => map[i]), rows, onConflict, coerce });
      const n = r.inserted ?? r.imported ?? 0;
      const extra = [r.updated ? fmtN(r.updated) + " updated" : "", r.skipped ? fmtN(r.skipped) + " skipped (already there)" : ""].filter(Boolean).join(" · ");
      reset();
      props.onDone(`Imported ${fmtN(n)} row${n === 1 ? "" : "s"}`, extra || undefined);
    } catch (e: any) {
      if (!cancelled(e)) setErr(errText(e));
    } finally {
      setBusy(false);
    }
  }

  const canRun = sql ? true : !!file && !!used.length && !dup && !(keyMissing && keyMissing.length) && !(upsert && action === "Update" && update && !update.length);
  return (
    <V.Modal
      open={props.open}
      title={sql ? "Run an SQL script" : "Import into " + m.name}
      onClose={close}
      width="var(--modal-width-lg)"
      footer={
        <>
          {file || sql ? <V.Button variant="ghost" onClick={reset}>Choose another file</V.Button> : null}
          <span className="dbc-grow" />
          <V.Button onClick={close}>Cancel</V.Button>
          <V.Button variant="primary" icon={sql ? "play" : "upload"} loading={busy} disabled={!canRun} onClick={run}>
            {sql ? "Run script" : file ? `Import ${fmtN(file.rows.length)} rows` : "Import"}
          </V.Button>
        </>
      }
    >
      <div className="dbc-import">
        {err ? <V.Alert tone="error">{err}</V.Alert> : null}
        {sql ? (
          <>
            <p className="dbc-faint">
              <b>{sql.name}</b> · {fmtN(sql.text.length)} characters. Runs on the whole database <b>{ctx.session.database.db}</b>, in one transaction. pg_dump files with <span className="dbc-mono">COPY … FROM stdin</span> go through Database → Backups → Restore instead.
            </p>
            <pre className="dbc-pre dbc-import-sql">{sql.text.slice(0, 4000)}{sql.text.length > 4000 ? "\n…" : ""}</pre>
          </>
        ) : !file ? (
          <label className="dbc-drop">
            <V.Icon name="upload" size={20} />
            <b>Choose a CSV, TSV, JSON or SQL file</b>
            <span className="dbc-faint">CSV/TSV: the first row holds column names. JSON: an array of objects, {"{rows: […]}"} or one object per line. Rows go in as one transaction: if one fails, none are kept. SQL scripts run against the whole database.</span>
            <input type="file" accept=".csv,.tsv,.txt,.json,.ndjson,.jsonl,.sql,text/csv,application/json" onChange={(e) => pick(e.target.files?.[0])} />
          </label>
        ) : (
          <>
            <p className="dbc-faint">
              <b>{file.name}</b> · {fmtN(file.rows.length)} rows. Match each file column to a table column; skipped columns get their default.
            </p>
            {dup ? <V.Alert tone="error">{dup} is chosen for more than one file column.</V.Alert> : null}
            <div className="dbc-gridwrap is-boxed">
              <table className="dbc-grid">
                <thead>
                  <tr>
                    {file.header.map((h, i) => (
                      <th key={i} scope="col">
                        <span className="dbc-col">{h || `column ${i + 1}`}</span>
                        <V.Select ariaLabel={"Table column for " + (h || `column ${i + 1}`)} options={options} value={map[i]} onChange={(v) => setMap((mp) => mp.map((x, j) => (j === i ? v : x)))} filterable={options.length > 8} />
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {file.rows.slice(0, 5).map((r, i) => (
                    <tr key={i}>
                      {file.header.map((_, j) => (
                        <td key={j} className={map[j] === SKIP || r[j] == null ? "is-null" : ""}>{r[j] ?? "NULL"}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <fieldset className="dbc-import-opts">
              <legend>Values</legend>
              <V.Checkbox label="Treat empty cells as NULL" checked={emptyNull} onChange={setEmptyNull} />
              <V.Checkbox label="Trim spaces" checked={trim} onChange={setTrim} />
              <V.Checkbox label="Read yes/no, on/off, 1/0 as booleans" checked={booleans} onChange={setBooleans} />
              <V.Checkbox label="Strip thousands separators (1,234)" checked={numbers} onChange={(v: boolean) => (setNumbers(v), v && setDecimalComma(false))} />
              <V.Checkbox label="Decimal comma (1,5 is 1.5; 1.234,5 is 1234.5)" checked={decimalComma} onChange={(v: boolean) => (setDecimalComma(v), v && setNumbers(false))} />
              <V.Select
                ariaLabel="Date order"
                value={dates}
                onChange={setDates}
                options={[{ value: "", label: "Dates as written" }, { value: "auto", label: "Dates: detect order" }, { value: "dmy", label: "Dates: day/month/year" }, { value: "mdy", label: "Dates: month/day/year" }, { value: "ymd", label: "Dates: year/month/day" }]}
              />
            </fieldset>
            <fieldset className="dbc-import-opts">
              <legend>Existing rows</legend>
              {keys.length ? (
                <>
                  <V.Checkbox label="Match rows that already exist (upsert)" checked={upsert} onChange={setUpsert} />
                  {upsert ? (
                    <>
                      <V.Select ariaLabel="Match on" value={String(target)} onChange={(v: string) => (setTarget(Number(v)), setUpdate(null))} options={keys.map((k, i) => ({ value: String(i), label: "Match on " + k.join(", ") + (i === 0 && m.primaryKey.length ? " (primary key)" : "") }))} />
                      <V.SegmentedControl label="When a row matches" options={["Skip", "Update"]} value={action} onChange={setAction} />
                      {action === "Update" ? (
                        <V.MultiSelect label="Columns to update" placeholder="All imported columns" options={updatable} value={update || updatable} onChange={(v: string[]) => setUpdate(v.length === updatable.length ? null : v)} />
                      ) : null}
                    </>
                  ) : null}
                  {keyMissing && keyMissing.length ? <V.Alert tone="error">Map {keyMissing.join(", ")} to match existing rows.</V.Alert> : null}
                </>
              ) : (
                <p className="dbc-faint">This table has no primary key or unique index, so every row is inserted as new.</p>
              )}
            </fieldset>
          </>
        )}
      </div>
    </V.Modal>
  );
}

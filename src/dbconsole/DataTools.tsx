/* Mock data generator + copy table dialogs (Phase 8, items 91, 94). OWNER: data agent. Contract: docs/dbconsole-phase8-contract.md */
import React, { useEffect, useState } from "react";
import * as V from "@/ui";
import { api, cancelled, fmtN, tableHash, type Meta, type Row } from "./api";
import type { Ctx } from "./Studio";
import { Field, Text } from "./Schema";

/* a route the server doesn't have yet answers 404 "Not found": say so instead of a raw error */
export const errText = (e: any) =>
  e.status === 404 && e.message === "Not found" ? "This DB Studio server doesn’t support this yet: update it." : e.message + (e.detail ? " — " + e.detail : "");
/* who may change data: editors and admins, outside a read-only session */
export function writeBlock(ctx: Ctx): string {
  if (ctx.session.readOnly) return "This session is read-only.";
  if (ctx.session.user.role === "viewer") return "Viewers can’t change data.";
  return "";
}

/* generator names from dbconsole/mockgen.mjs GENERATORS; "" = let the server infer from type and name */
const GENERATORS: [string, string][] = [
  ["name", "Full name"], ["first_name", "First name"], ["last_name", "Last name"], ["email", "Email"], ["phone", "Phone"],
  ["company", "Company"], ["city", "City"], ["country", "Country"], ["address", "Address"], ["url", "URL"], ["ipv4", "IPv4"],
  ["ipv6", "IPv6"], ["uuid", "UUID"], ["word", "Word"], ["sentence", "Sentence"], ["paragraph", "Paragraph"], ["int", "Integer"],
  ["float", "Decimal"], ["money", "Money"], ["bool", "Boolean"], ["date", "Date"], ["timestamp", "Timestamp"], ["json", "JSON"],
  ["hex", "Hex"], ["cve", "CVE id"], ["severity", "Severity"],
];

export function MockDialog(props: { ctx: Ctx; open: boolean; meta: Meta; onClose: () => void; onDone: (n: number) => void }) {
  const { meta: m } = props;
  const [count, setCount] = useState(100);
  const [seed, setSeed] = useState("");
  const [gen, setGen] = useState<Record<string, string>>({});
  const [picks, setPicks] = useState<Record<string, string>>({});
  const [preview, setPreview] = useState<Row[] | null>(null);
  const [busy, setBusy] = useState<"" | "preview" | "run">("");
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!props.open) return;
    /* identity, generated and defaulted columns keep their default; the rest are inferred by the server */
    setGen(Object.fromEntries(m.columns.map((c) => [c.name, c.generated || c.identity || c.default != null ? "default" : ""])));
    setPicks({});
    setPreview(null);
    setErr("");
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps

  const options = (nullable: boolean) => [
    { value: "", label: "Automatic" },
    { value: "default", label: "Column default" },
    ...(nullable ? [{ value: "null", label: "Always NULL" }] : []),
    ...GENERATORS.map(([value, label]) => ({ value, label })),
    { value: "pick", label: "Pick from a list…" },
  ];
  const listOf = (c: string) => (picks[c] || "").split(",").map((s) => s.trim()).filter(Boolean);
  const badPick = m.columns.find((c) => gen[c.name] === "pick" && !listOf(c.name).length);
  const seedN = seed.trim() === "" ? undefined : Number(seed);
  const valid = count >= 1 && count <= 100000 && !badPick && (seedN === undefined || Number.isInteger(seedN));

  function body(dryRun: boolean) {
    const columns: Record<string, any> = {};
    for (const c of m.columns) {
      const g = gen[c.name];
      if (g === "pick") columns[c.name] = { pick: listOf(c.name) };
      else if (g) columns[c.name] = g;
    }
    return { schema: m.schema, name: m.name, count, seed: seedN, columns, dryRun: dryRun || undefined };
  }
  async function run(dryRun: boolean) {
    setBusy(dryRun ? "preview" : "run");
    setErr("");
    try {
      if (dryRun) setPreview((await api<{ preview: Row[] }>("mock", body(true))).preview || []);
      else {
        const r = await api<{ inserted: number }>("mock", body(false));
        props.onDone(r.inserted);
      }
    } catch (e: any) {
      if (!cancelled(e)) setErr(errText(e));
    }
    setBusy("");
  }
  const pcols = preview && preview.length ? Object.keys(preview[0]) : [];

  return (
    <V.Modal
      open={props.open}
      title={"Generate data for " + m.name}
      onClose={props.onClose}
      width="var(--modal-width-lg)"
      footer={
        <>
          <V.Button icon="eye" loading={busy === "preview"} disabled={!valid || !!busy} onClick={() => run(true)}>Preview</V.Button>
          <span className="dbc-grow" />
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant="primary" icon="sparkles" loading={busy === "run"} disabled={!valid || !!busy} onClick={() => run(false)}>
            Insert {fmtN(count)} row{count === 1 ? "" : "s"}
          </V.Button>
        </>
      }
    >
      <div className="dbc-import">
        {err ? <V.Alert tone="error">{err}</V.Alert> : null}
        <div className="dbc-mock-opts">
          <V.NumberInput label="Rows" value={count} min={1} max={100000} step={100} onChange={(n: number) => setCount(Math.round(Number(n) || 0))} />
          <Field label="Seed" id="dbc-mock-seed" hint="same seed, same rows">
            <V.Input icon={false} id="dbc-mock-seed" inputMode="numeric" value={seed} placeholder="random" onChange={(e) => setSeed(e.target.value)} />
          </Field>
        </div>
        <p className="dbc-faint">All rows go in one transaction. Foreign keys take existing values from the referenced table; unique columns get unique values.</p>
        <div className="dbc-mock-cols" role="group" aria-label="Generator per column">
          {m.columns.map((c) => (
            <div key={c.name} className="dbc-mock-col">
              <span className="dbc-mono" title={c.type}>
                {c.name} <span className="dbc-faint">{c.type}</span>
              </span>
              {c.generated ? (
                <span className="dbc-faint">Generated by the database</span>
              ) : (
                <V.Select
                  ariaLabel={"Generator for " + c.name}
                  options={options(c.nullable)}
                  value={gen[c.name] || ""}
                  onChange={(v: string) => setGen((g) => ({ ...g, [c.name]: v }))}
                  filterable
                />
              )}
              {gen[c.name] === "pick" ? (
                <V.Input icon={false} aria-label={"Values for " + c.name + ", comma-separated"} placeholder="a, b, c" value={picks[c.name] || ""} onChange={(e) => setPicks((p) => ({ ...p, [c.name]: e.target.value }))} />
              ) : null}
            </div>
          ))}
        </div>
        {badPick ? <V.Alert tone="info">Enter at least one value for {badPick.name}.</V.Alert> : null}
        {preview ? (
          preview.length ? (
            <>
              <p className="dbc-faint">Preview of {preview.length} rows (nothing inserted yet).</p>
              <div className="dbc-gridwrap is-boxed dbc-mock-preview">
                <table className="dbc-grid">
                  <thead>
                    <tr>{pcols.map((c) => <th key={c} scope="col"><span className="dbc-col">{c}</span></th>)}</tr>
                  </thead>
                  <tbody>
                    {preview.map((r, i) => (
                      <tr key={i}>
                        {pcols.map((c) => {
                          const v = (r as any)[c];
                          return <td key={c} className={v == null ? "is-null" : undefined}>{v == null ? "NULL" : typeof v === "object" ? JSON.stringify(v) : String(v)}</td>;
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : <p className="dbc-faint">The preview is empty.</p>
        ) : null}
      </div>
    </V.Modal>
  );
}

type Branches = { main: string; current: string; branches: { name: string }[] };
const MODES = [
  { value: "create", label: "Create a new table", description: "Fails if the target table already exists." },
  { value: "append", label: "Append to an existing table", description: "Adds the rows; columns are matched by name." },
  { value: "replace", label: "Replace an existing table’s rows", description: "Empties the target first. This can’t be undone." },
];

export function CopyTableDialog(props: { ctx: Ctx; open: boolean; meta: Meta; onClose: () => void }) {
  const { ctx, meta: m } = props;
  const [dbs, setDbs] = useState<Branches | null>(null);
  const [db, setDb] = useState("");
  const [schema, setSchema] = useState("");
  const [name, setName] = useState("");
  const [mode, setMode] = useState("create");
  const [withData, setWithData] = useState(true);
  const [withIndexes, setWithIndexes] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!props.open) return;
    setSchema(m.schema);
    setName(m.name + "_copy");
    setMode("create");
    setWithData(true);
    setWithIndexes(true);
    setErr("");
    let live = true;
    api<Branches>("branches")
      .then((b) => {
        if (!live) return;
        setDbs(b);
        setDb(b.current);
      })
      .catch((e) => {
        if (!live) return;
        /* without the branch list the copy stays in this database */
        const cur = ctx.session.branch || ctx.session.mainDb;
        setDbs({ main: ctx.session.mainDb, current: cur, branches: [] });
        setDb(cur);
        setErr("Couldn’t list branch databases: " + errText(e));
      });
    return () => {
      live = false;
    };
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps

  const current = dbs?.current || ctx.session.branch || ctx.session.mainDb;
  const dbOptions = dbs ? [dbs.main, ...dbs.branches.map((b) => b.name).filter((n) => n !== dbs.main)].map((n) => ({ value: n, label: n === dbs.main ? n + " (main)" : n + (n === current ? " (open)" : "") })) : [];
  const same = db === current && schema === m.schema && name === m.name;

  async function submit() {
    setBusy(true);
    setErr("");
    try {
      const r = await api<{ rows: number }>("copytable", {
        from: { database: current, schema: m.schema, name: m.name },
        to: { database: db, schema: schema.trim(), name: name.trim() },
        mode,
        withData,
        withIndexes: mode === "create" ? withIndexes : undefined,
      });
      const here = db === current;
      if (here) await ctx.refreshTables();
      props.onClose();
      ctx.toast({
        title: `Copied to ${here ? "" : db + " · "}${schema}.${name}`,
        message: withData ? `${fmtN(r.rows)} row${r.rows === 1 ? "" : "s"}` : "Structure only",
        action: here ? { label: "Open", onClick: () => location.assign(tableHash(schema.trim(), name.trim())) } : undefined,
      });
    } catch (e: any) {
      if (!cancelled(e)) setErr(errText(e));
    }
    setBusy(false);
  }

  return (
    <V.Modal
      open={props.open}
      title={"Copy " + m.name + " to…"}
      onClose={props.onClose}
      width="var(--modal-width-sm)"
      footer={
        <>
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant="primary" type="submit" form="dbc-copyform" icon="copy" loading={busy} disabled={!dbs || !schema.trim() || !name.trim() || same}>Copy</V.Button>
        </>
      }
    >
      <form
        id="dbc-copyform"
        className="dbc-rowform"
        onSubmit={(e) => {
          e.preventDefault();
          if (!busy) submit();
        }}
      >
        {err ? <V.Alert tone="error">{err}</V.Alert> : null}
        <Field label="Database" id="dbc-copy-db" hint="main or a branch">
          {dbs ? <V.Select ariaLabel="Target database" options={dbOptions} value={db} onChange={setDb} /> : <V.Spinner size={16} label="Loading databases" showLabel />}
        </Field>
        <Field label="Schema" id="dbc-copy-schema"><Text id="dbc-copy-schema" value={schema} set={setSchema} required /></Field>
        <Field label="Table" id="dbc-copy-name"><Text id="dbc-copy-name" value={name} set={setName} required /></Field>
        {same ? <V.Alert tone="info">Pick another name, schema or database: this is the table itself.</V.Alert> : null}
        <V.RadioGroup name="dbc-copy-mode" label="Mode" value={mode} onChange={setMode} options={MODES} />
        <V.Checkbox label="Copy the rows" checked={withData} onChange={setWithData} />
        {mode === "create" ? <V.Checkbox label="Copy indexes" checked={withIndexes} onChange={setWithIndexes} /> : null}
        <p className="dbc-faint">One transaction on the target. Triggers and foreign keys pointing at other tables are not copied.</p>
      </form>
    </V.Modal>
  );
}

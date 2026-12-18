import React, { useEffect, useState } from "react";
import * as V from "@/ui";
import { api, tableHash, type Column, type DepItem, type Meta } from "./api";
import type { Ctx } from "./Studio";

/* schema editing: every change goes form → preview (the server runs it and rolls back) → apply */

export type Op = Record<string, any> & { op: string };
const TYPES = ["text", "varchar(255)", "integer", "bigint", "smallint", "numeric", "real", "double precision", "boolean", "date", "timestamptz", "timestamp", "time", "interval", "uuid", "jsonb", "json", "bytea", "inet", "text[]", "integer[]"];
const ON_DELETE = ["no action", "restrict", "cascade", "set null", "set default"].map((v) => ({ value: v, label: "on delete " + v }));

export function TypeList() {
  return (
    <datalist id="dbc-types">
      {TYPES.map((t) => <option key={t} value={t} />)}
    </datalist>
  );
}

/* run: another route with the same preview/apply shape (reorder); note: shown above the SQL (rename impact) */
export type Review = {
  ops: Op[]; title: string; sql?: string; error?: string; untested?: boolean; danger?: boolean; confirmName?: string; after?: (ops: Op[]) => void;
  run?: (dryRun: boolean) => Promise<{ sql: string; untested?: boolean }>; note?: React.ReactNode;
};

/* the preview + apply modal, shared by every form */
export function useDdl(ctx: Ctx) {
  const [review, setReview] = useState<Review | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const send = (r: Review, dryRun: boolean) => (r.run ? r.run(dryRun) : api<{ sql: string; untested?: boolean }>("ddl", { schema: r.ops[0].schema, name: r.ops[0].name, ops: r.ops, dryRun }));

  async function open(r: Review) {
    setTyped("");
    setReview({ ...r });
    try {
      const res = await send(r, true);
      setReview({ ...r, sql: res.sql, untested: !!res.untested });
    } catch (e: any) {
      setReview({ ...r, sql: e.sql, error: e.message + (e.detail ? "\n" + e.detail : "") + (e.hint ? "\n" + e.hint : "") });
    }
  }
  async function apply() {
    if (!review) return;
    setBusy(true);
    try {
      await send(review, false);
      ctx.toast({ title: review.title + ": done" });
      const r = review;
      setReview(null);
      r.after?.(r.ops);
    } catch (e: any) {
      setReview({ ...review, error: e.message + (e.detail ? "\n" + e.detail : "") });
    }
    setBusy(false);
  }
  const blocked = !review?.sql || !!review.error || (!!review.confirmName && typed !== review.confirmName);
  const modal = (
    <V.Modal
      open={!!review}
      title={review?.title || ""}
      width="var(--modal-width)"
      onClose={() => setReview(null)}
      footer={
        <>
          <V.Button onClick={() => setReview(null)}>Cancel</V.Button>
          <V.Button variant={review?.danger ? "danger" : "primary"} loading={busy} disabled={blocked} onClick={apply}>Apply</V.Button>
        </>
      }
    >
      {review ? (
        <div className="dbc-import">
          {review.note}
          {review.error ? <V.Alert tone="error"><span className="dbc-prewrap">{review.error}</span></V.Alert> : null}
          {review.sql ? (
            <>
              <p className="dbc-faint">
                {review.error ? "This SQL failed when tried and rolled back:" : review.untested ? "Can’t be tried first: it runs outside a transaction. Apply runs exactly this:" : "Checked against the database and rolled back. Apply runs exactly this:"}
              </p>
              <pre className="dbc-pre dbc-sqlpreview">{review.sql}</pre>
            </>
          ) : !review.error ? <V.Spinner size={16} label="Checking" showLabel /> : null}
          {review.confirmName && !review.error ? (
            <V.Input icon={false} aria-label={"Type " + review.confirmName + " to confirm"} placeholder={"Type " + review.confirmName + " to confirm"} value={typed} onChange={(e) => setTyped(e.target.value)} />
          ) : null}
        </div>
      ) : null}
    </V.Modal>
  );
  return { open, modal };
}

/* small form modal: fields + "Preview SQL" (exported: Objects.tsx uses it too; keep the signature) */
export function FormDialog(props: { open: boolean; title: string; onClose: () => void; onSubmit: () => void; ok?: string; children: React.ReactNode; wide?: boolean }) {
  return (
    <V.Modal
      open={props.open}
      title={props.title}
      width={props.wide ? "var(--modal-width-lg)" : "var(--modal-width-sm)"}
      onClose={props.onClose}
      footer={
        <>
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant="primary" type="submit" form="dbc-ddlform">{props.ok || "Preview SQL"}</V.Button>
        </>
      }
    >
      <form
        id="dbc-ddlform"
        className="dbc-rowform"
        onSubmit={(e) => {
          e.preventDefault();
          props.onSubmit();
        }}
      >
        {props.children}
      </form>
    </V.Modal>
  );
}
export function Field(props: { label: string; id: string; children: React.ReactNode; hint?: string }) {
  return (
    <div className="dbc-field">
      <label className="dbc-flabel" htmlFor={props.id}><b>{props.label}</b>{props.hint ? <span className="dbc-faint">{props.hint}</span> : null}</label>
      {props.children}
    </div>
  );
}
export const Text = (p: { id: string; value: string; set: (v: string) => void; list?: string; placeholder?: string; required?: boolean }) => (
  <V.Input icon={false} id={p.id} className="dbc-mono" value={p.value} list={p.list} placeholder={p.placeholder} required={p.required} onChange={(e) => p.set(e.target.value)} />
);

/* ---------- what refers to an object: dependencies and rename impact ---------- */
const LINKABLE = ["table", "partitioned table", "view", "materialized view"];
export function DepList(props: { items: DepItem[]; empty: string }) {
  if (!props.items.length) return <p className="dbc-faint">{props.empty}</p>;
  return (
    <ul className="dbc-deps">
      {props.items.map((d, i) => {
        const full = (d.schema ? d.schema + "." : "") + d.name;
        return (
          <li key={i}>
            <span className="dbc-badge">{d.kind}</span>
            {d.schema && LINKABLE.includes(d.kind) ? <a className="dbc-mono" href={tableHash(d.schema, d.name)}>{full}</a> : <span className="dbc-mono">{full}</span>}
            {d.detail ? <span className="dbc-faint">{d.detail}</span> : null}
          </li>
        );
      })}
    </ul>
  );
}
/* shown in the review before a rename is applied */
export function Impact(props: { schema: string; name: string; column?: string; to: string }) {
  const [res, setRes] = useState<{ follows: DepItem[]; breaks: DepItem[] } | string | null>(null);
  useEffect(() => {
    api<{ follows: DepItem[]; breaks: DepItem[] }>("impact", { schema: props.schema, name: props.name, column: props.column, to: props.to }).then(
      (r) => setRes({ follows: r.follows || [], breaks: r.breaks || [] }),
      (e) => setRes(e.message || "failed"),
    );
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  if (!res) return <V.Spinner size={16} label="Checking what refers to it" showLabel />;
  if (typeof res === "string") return <p className="dbc-faint">Couldn’t check what refers to it: {res}</p>;
  return (
    <div className="dbc-impact">
      {res.breaks.length ? (
        <V.Alert tone="warning" title="These refer to the old name by text and will break">
          <DepList items={res.breaks} empty="" />
        </V.Alert>
      ) : null}
      <div>
        <b>Updates automatically</b>
        <DepList items={res.follows} empty="Nothing else refers to it." />
      </div>
    </div>
  );
}

/* ---------- column add / edit ---------- */
type ColDraft = { name: string; type: string; default: string; nullable: boolean; unique?: boolean };
type ColForm = ColDraft & { ident: string; gen: string; note: string };
const IDENTITY = [
  { value: "", label: "No identity" },
  { value: "by default", label: "Identity, by default", description: "numbers new rows; an explicit value is still allowed" },
  { value: "always", label: "Identity, always", description: "numbers new rows; explicit values are refused" },
];
export function ColumnDialog(props: { meta: Meta; column: Column | null; open: boolean; onClose: () => void; review: (r: Review) => void; after: () => void }) {
  const { meta: m, column: c } = props;
  const identOf = (c: Column) => c.identityKind || (c.identity ? "by default" : "");
  const init = (): ColForm =>
    c
      ? { name: c.name, type: c.type, default: c.default || "", nullable: c.nullable, ident: identOf(c), gen: c.generatedExpr || "", note: c.comment || "" }
      : { name: "", type: "text", default: "", nullable: true, unique: false, ident: "", gen: "", note: "" };
  const [d, setD] = useState(init);
  useEffect(() => {
    if (props.open) setD(init());
  }, [props.open, c]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (p: Partial<ColForm>) => setD((x) => ({ ...x, ...p }));
  const base = { schema: m.schema, name: m.name };
  const generated = c ? c.generated : !!d.gen.trim();

  function submit() {
    props.onClose();
    if (!c) {
      const { ident, gen, note, ...col } = d;
      const ops: Op[] = [
        { op: "add_column", ...base, column: { ...col, default: ident || gen.trim() ? null : d.default || null, identity: ident || undefined, generated: gen.trim() || undefined } },
      ];
      if (note.trim()) ops.push({ op: "comment", ...base, target: "column", column: d.name, text: note.trim() });
      return props.review({ title: "Add column " + d.name, ops, after: props.after });
    }
    const ops: Op[] = [];
    if (d.type !== c.type) ops.push({ op: "alter_type", ...base, column: c.name, type: d.type });
    if (!d.ident && !c.generated && d.default !== (c.default || "")) ops.push({ op: "set_default", ...base, column: c.name, default: d.default });
    if (d.nullable !== c.nullable) ops.push({ op: "set_nullable", ...base, column: c.name, nullable: d.nullable });
    if (d.ident && !identOf(c) && c.default) ops.push({ op: "set_default", ...base, column: c.name, default: "" }); // Postgres refuses identity on a column with a default
    if (d.ident !== identOf(c)) ops.push({ op: "set_identity", ...base, column: c.name, identity: d.ident || "none", had: !!identOf(c) });
    if (d.note.trim() !== (c.comment || "")) ops.push({ op: "comment", ...base, target: "column", column: c.name, text: d.note.trim() || null });
    if (d.name !== c.name) ops.push({ op: "rename_column", ...base, column: c.name, to: d.name }); // last: the others use the old name
    if (ops.length)
      props.review({ title: "Change column " + c.name, ops, after: props.after, note: d.name !== c.name ? <Impact schema={m.schema} name={m.name} column={c.name} to={d.name} /> : undefined });
  }
  return (
    <FormDialog open={props.open} title={c ? "Edit column " + c.name : "Add column to " + m.name} onClose={props.onClose} onSubmit={submit}>
      <Field label="Name" id="dbc-c-name"><Text id="dbc-c-name" value={d.name} set={(v) => set({ name: v })} required /></Field>
      <Field label="Type" id="dbc-c-type" hint={c ? "existing values are cast with ::type" : undefined}><Text id="dbc-c-type" value={d.type} set={(v) => set({ type: v })} list="dbc-types" required /></Field>
      {c && c.generated ? (
        <Field label="Generated as" id="dbc-c-gen" hint="fixed: drop and re-add the column to change it"><code id="dbc-c-gen" className="dbc-mono">{c.generatedExpr || "?"}</code></Field>
      ) : !c ? (
        <Field label="Generated as" id="dbc-c-gen" hint="optional: an expression over other columns, stored; can’t be added to an existing column later">
          <Text id="dbc-c-gen" value={d.gen} set={(v) => set({ gen: v, ident: v.trim() ? "" : d.ident })} placeholder="e.g. price * quantity" />
        </Field>
      ) : null}
      {!generated ? (
        <Field label="Identity" id="dbc-c-ident">
          <V.Select ariaLabel="Identity" options={IDENTITY} value={d.ident} onChange={(v: string) => set({ ident: v })} />
        </Field>
      ) : null}
      {!generated && !d.ident ? (
        <Field label="Default" id="dbc-c-def" hint="SQL expression, e.g. now() or 'text'"><Text id="dbc-c-def" value={d.default} set={(v) => set({ default: v })} placeholder="none" /></Field>
      ) : null}
      <Field label="Comment" id="dbc-c-note" hint="optional"><V.Input icon={false} id="dbc-c-note" value={d.note} onChange={(e) => set({ note: e.target.value })} /></Field>
      <div className="dbc-fopts">
        <V.Checkbox label="Allow NULL" checked={d.nullable} onChange={(on) => set({ nullable: on })} />
        {!c ? <V.Checkbox label="Unique" checked={!!d.unique} onChange={(on) => set({ unique: on })} /> : null}
      </div>
      <TypeList />
    </FormDialog>
  );
}

/* ---------- index ---------- */
const METHODS = [
  { value: "btree", label: "btree", description: "equality, ranges, sorting (the default)" },
  { value: "hash", label: "hash", description: "equality only, one column" },
  { value: "gin", label: "gin", description: "jsonb, arrays, full-text search" },
  { value: "gist", label: "gist", description: "geometry, ranges, nearest neighbour" },
  { value: "spgist", label: "spgist", description: "partitioned search trees (points, text prefixes)" },
  { value: "brin", label: "brin", description: "tiny; huge tables sorted on disk (time series)" },
];
const ORDER = [{ value: "asc", label: "ascending" }, { value: "desc", label: "descending" }];
type IdxPart = { col?: string; expr?: string; desc: boolean };
export function IndexDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: () => void }) {
  const { meta: m } = props;
  const first = (): IdxPart[] => [{ col: m.columns[0]?.name || "", desc: false }];
  const [parts, setParts] = useState<IdxPart[]>(first);
  const [method, setMethod] = useState("btree");
  const [include, setInclude] = useState<string[]>([]);
  const [where, setWhere] = useState("");
  const [unique, setUnique] = useState(false);
  const [conc, setConc] = useState(false);
  const [name, setName] = useState("");
  useEffect(() => {
    if (props.open) (setParts(first()), setMethod("btree"), setInclude([]), setWhere(""), setUnique(false), setConc(false), setName(""));
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps
  const setPart = (i: number, p: Partial<IdxPart>) => setParts((x) => x.map((q, j) => (j === i ? { ...q, ...p } : q)));
  const move = (i: number, by: number) => setParts((x) => moved(x, i, by));
  const btree = method === "btree";
  const canInclude = btree || method === "gist" || method === "spgist";
  const colOpts = m.columns.map((c) => ({ value: c.name, label: c.name + " · " + c.type }));
  return (
    <FormDialog
      open={props.open}
      title={"Add index on " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        const cols = parts.filter((p) => (p.expr != null ? p.expr.trim() : p.col)).map((p) => (p.expr != null ? { expr: p.expr.trim() } : btree && p.desc ? { name: p.col, desc: true } : p.col));
        if (!cols.length) return;
        props.onClose();
        props.review({
          title: "Create index",
          ops: [{
            op: "create_index", schema: m.schema, name: m.name, columns: cols, index: name || undefined,
            method: btree ? undefined : method, unique: btree && unique, include: canInclude && include.length ? include : undefined,
            where: where.trim() || undefined, concurrently: conc || undefined,
          }],
          after: props.after,
        });
      }}
    >
      <Field label="Method" id="dbc-i-m"><V.Select ariaLabel="Index method" options={METHODS} value={method} onChange={setMethod} /></Field>
      <fieldset className="dbc-parts">
        <legend><b>Columns</b> <span className="dbc-faint">in index order</span></legend>
        {parts.map((p, i) => (
          <div key={i} className="dbc-part">
            {p.expr != null ? (
              <V.Input icon={false} className="dbc-mono" aria-label={"Expression " + (i + 1)} placeholder="e.g. lower(email)" value={p.expr} onChange={(e) => setPart(i, { expr: e.target.value })} />
            ) : (
              <V.Select ariaLabel={"Column " + (i + 1)} options={colOpts} value={p.col} onChange={(v: string) => setPart(i, { col: v })} />
            )}
            {btree ? <V.Select ariaLabel={"Order of part " + (i + 1)} options={ORDER} value={p.desc ? "desc" : "asc"} onChange={(v: string) => setPart(i, { desc: v === "desc" })} /> : null}
            <PartButtons i={i} n={parts.length} what={"part " + (i + 1)} move={move} remove={() => setParts((x) => x.filter((_, j) => j !== i))} />
          </div>
        ))}
        <div className="dbc-fopts">
          <V.Button size="sm" variant="ghost" icon="plus" onClick={() => setParts((x) => [...x, { col: m.columns[0]?.name || "", desc: false }])}>Column</V.Button>
          <V.Button size="sm" variant="ghost" icon="plus" onClick={() => setParts((x) => [...x, { expr: "", desc: false }])}>Expression</V.Button>
        </div>
      </fieldset>
      {canInclude ? (
        <fieldset className="dbc-checks">
          <legend><b>Include</b> <span className="dbc-faint">optional: stored in the index, not searched (index-only scans)</span></legend>
          {m.columns.map((c) => <V.Checkbox key={c.name} label={c.name} checked={include.includes(c.name)} onChange={(on) => setInclude((x) => (on ? [...x, c.name] : x.filter((n) => n !== c.name)))} />)}
        </fieldset>
      ) : null}
      <Field label="Only rows where" id="dbc-i-where" hint="optional: a partial index"><Text id="dbc-i-where" value={where} set={setWhere} placeholder="e.g. deleted_at is null" /></Field>
      <div className="dbc-rowform">
        {btree ? <V.Checkbox label="Unique" checked={unique} onChange={setUnique} /> : null}
        <V.Checkbox label="Build without locking writes (concurrently)" checked={conc} onChange={setConc} />
        {conc ? <p className="dbc-faint">Slower, and it can’t be tried first: it runs outside a transaction. If it fails it leaves an invalid index to drop.</p> : null}
      </div>
      <Field label="Name" id="dbc-i-name" hint="optional"><Text id="dbc-i-name" value={name} set={setName} placeholder={`${m.name}_${parts.map((p) => p.col || "expr").join("_") || "col"}_idx`} /></Field>
    </FormDialog>
  );
}
const moved = <T,>(x: T[], i: number, by: number) => {
  const j = i + by;
  if (j < 0 || j >= x.length) return x;
  const y = [...x];
  [y[i], y[j]] = [y[j], y[i]];
  return y;
};
function PartButtons(props: { i: number; n: number; what: string; move: (i: number, by: number) => void; remove?: () => void }) {
  return (
    <span className="dbc-partbtns">
      <V.IconButton icon="arrow-up" size="sm" label={"Move " + props.what + " up"} disabled={props.i === 0} onClick={() => props.move(props.i, -1)} />
      <V.IconButton icon="arrow-down" size="sm" label={"Move " + props.what + " down"} disabled={props.i === props.n - 1} onClick={() => props.move(props.i, 1)} />
      {props.remove ? <V.IconButton icon="x" size="sm" label={"Remove " + props.what} disabled={props.n === 1} onClick={props.remove} /> : null}
    </span>
  );
}

/* ---------- foreign key (one or more column pairs) ---------- */
type SchemaT = { tables: { schema: string; name: string; kind: string; columns: { name: string; type: string; pk: boolean }[] }[] };
type Pair = { col: string; refCol: string };
export function ForeignKeyDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: () => void }) {
  const { meta: m } = props;
  const [all, setAll] = useState<SchemaT["tables"]>([]);
  const [ref, setRef] = useState("");
  const [pairs, setPairs] = useState<Pair[]>([{ col: m.columns[0]?.name || "", refCol: "" }]);
  const [onDelete, setOnDelete] = useState("no action");
  useEffect(() => {
    if (props.open) api<SchemaT>("schema").then((s) => setAll(s.tables.filter((t) => t.kind === "r" || t.kind === "p")), () => setAll([]));
  }, [props.open]);
  const target = all.find((t) => t.schema + "." + t.name === ref);
  useEffect(() => {
    /* start from the referenced primary key: one pair per key column, local column guessed by name */
    const keys = target ? target.columns.filter((c) => c.pk) : [];
    const refs = keys.length ? keys : target?.columns.slice(0, 1) || [];
    const guess = (n: string) => (m.columns.some((c) => c.name === n) ? n : m.columns[0]?.name || "");
    setPairs(refs.length ? refs.map((r) => ({ col: guess(r.name === "id" && target ? target.name + "_id" : r.name), refCol: r.name })) : [{ col: m.columns[0]?.name || "", refCol: "" }]);
  }, [ref, all]); // eslint-disable-line react-hooks/exhaustive-deps
  const setPair = (i: number, p: Partial<Pair>) => setPairs((x) => x.map((q, j) => (j === i ? { ...q, ...p } : q)));
  const refOpts = (target?.columns || []).map((c) => ({ value: c.name, label: c.name + " · " + c.type + (c.pk ? " · PK" : "") }));
  return (
    <FormDialog
      open={props.open}
      title={"Add foreign key on " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        if (!target || pairs.some((p) => !p.col || !p.refCol)) return;
        props.onClose();
        props.review({
          title: "Add foreign key",
          ops: [{ op: "add_fk", schema: m.schema, name: m.name, columns: pairs.map((p) => p.col), refSchema: target.schema, refTable: target.name, refColumns: pairs.map((p) => p.refCol), onDelete }],
          after: props.after,
        });
      }}
    >
      <Field label="References table" id="dbc-fk-t"><V.Select ariaLabel="Referenced table" options={all.map((t) => ({ value: t.schema + "." + t.name, label: t.schema + "." + t.name }))} value={ref} onChange={setRef} filterable placeholder="Choose a table" /></Field>
      <fieldset className="dbc-parts">
        <legend><b>Columns</b> <span className="dbc-faint">this table → referenced table</span></legend>
        {pairs.map((p, i) => (
          <div key={i} className="dbc-part">
            <V.Select ariaLabel={"Column " + (i + 1)} options={m.columns.map((c) => ({ value: c.name, label: c.name + " · " + c.type }))} value={p.col} onChange={(v: string) => setPair(i, { col: v })} />
            <V.Icon name="arrow-right" size={14} />
            <V.Select ariaLabel={"Referenced column " + (i + 1)} options={refOpts} value={p.refCol} onChange={(v: string) => setPair(i, { refCol: v })} placeholder="Column" />
            <V.IconButton icon="x" size="sm" label={"Remove pair " + (i + 1)} disabled={pairs.length === 1} onClick={() => setPairs((x) => x.filter((_, j) => j !== i))} />
          </div>
        ))}
        <div>
          <V.Button size="sm" variant="ghost" icon="plus" onClick={() => setPairs((x) => [...x, { col: m.columns[0]?.name || "", refCol: "" }])}>Column pair</V.Button>
        </div>
      </fieldset>
      <Field label="When the referenced row is deleted" id="dbc-fk-del"><V.Select ariaLabel="On delete" options={ON_DELETE} value={onDelete} onChange={setOnDelete} /></Field>
    </FormDialog>
  );
}

/* ---------- check / unique constraints ---------- */
export function CheckDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: () => void }) {
  const { meta: m } = props;
  const [check, setCheck] = useState("");
  const [name, setName] = useState("");
  const [notValid, setNotValid] = useState(false);
  useEffect(() => {
    if (props.open) (setCheck(""), setName(""), setNotValid(false));
  }, [props.open]);
  return (
    <FormDialog
      open={props.open}
      title={"Add check on " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        props.onClose();
        props.review({ title: "Add check", ops: [{ op: "add_check", schema: m.schema, name: m.name, check: check.trim(), constraint: name || undefined, notValid: notValid || undefined }], after: props.after });
      }}
    >
      <Field label="Rows must satisfy" id="dbc-ck-x" hint="SQL expression"><Text id="dbc-ck-x" value={check} set={setCheck} required placeholder="e.g. price >= 0" /></Field>
      <Field label="Name" id="dbc-ck-n" hint="optional"><Text id="dbc-ck-n" value={name} set={setName} placeholder={m.name + "_check"} /></Field>
      <V.Checkbox label="Skip existing rows for now (NOT VALID): only new and changed rows are checked until you validate it" checked={notValid} onChange={setNotValid} />
    </FormDialog>
  );
}
export function UniqueDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: () => void }) {
  const { meta: m } = props;
  const [cols, setCols] = useState<string[]>([]);
  const [name, setName] = useState("");
  useEffect(() => {
    if (props.open) (setCols([]), setName(""));
  }, [props.open]);
  return (
    <FormDialog
      open={props.open}
      title={"Add unique constraint on " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        if (!cols.length) return;
        props.onClose();
        props.review({ title: "Add unique constraint", ops: [{ op: "add_unique", schema: m.schema, name: m.name, columns: cols, constraint: name || undefined }], after: props.after });
      }}
    >
      <fieldset className="dbc-checks">
        <legend><b>Columns</b> <span className="dbc-faint">unique together, in this order</span></legend>
        {m.columns.map((c) => (
          <V.Checkbox key={c.name} label={c.name + (cols.includes(c.name) ? " · " + (cols.indexOf(c.name) + 1) : "")} checked={cols.includes(c.name)} onChange={(on) => setCols((x) => (on ? [...x, c.name] : x.filter((n) => n !== c.name)))} />
        ))}
      </fieldset>
      <Field label="Name" id="dbc-uq-n" hint="optional"><Text id="dbc-uq-n" value={name} set={setName} placeholder={`${m.name}_${cols.join("_") || "col"}_key`} /></Field>
    </FormDialog>
  );
}

/* ---------- table: rename, duplicate, reorder, partitions ---------- */
export function RenameTableDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: (to: string) => void }) {
  const { meta: m } = props;
  const [to, setTo] = useState(m.name);
  useEffect(() => {
    if (props.open) setTo(m.name);
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <FormDialog
      open={props.open}
      title={"Rename " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        props.onClose();
        if (to === m.name) return;
        props.review({ title: "Rename table", ops: [{ op: "rename_table", schema: m.schema, name: m.name, to }], after: () => props.after(to), note: <Impact schema={m.schema} name={m.name} to={to} /> });
      }}
    >
      <Field label="New name" id="dbc-rn"><Text id="dbc-rn" value={to} set={setTo} required /></Field>
    </FormDialog>
  );
}
export function DuplicateDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: (to: string) => void }) {
  const { meta: m } = props;
  const [to, setTo] = useState("");
  const [withData, setWithData] = useState(false);
  useEffect(() => {
    if (props.open) (setTo(m.name + "_copy"), setWithData(false));
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <FormDialog
      open={props.open}
      title={"Duplicate " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        props.onClose();
        props.review({ title: "Duplicate table", ops: [{ op: "duplicate_table", schema: m.schema, name: m.name, to, withData, columns: withData && m.columns.some((c) => c.generated) ? m.columns.filter((c) => !c.generated).map((c) => c.name) : undefined }], after: () => props.after(to) });
      }}
    >
      <Field label="New table" id="dbc-dup" hint={"in " + m.schema}><Text id="dbc-dup" value={to} set={setTo} required /></Field>
      <p className="dbc-faint">Copies columns, defaults, constraints, indexes and comments. Foreign keys pointing elsewhere and triggers are not copied.</p>
      <V.Checkbox label="Copy the rows too" checked={withData} onChange={setWithData} />
    </FormDialog>
  );
}
export function ReorderDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: () => void }) {
  const { meta: m } = props;
  const [cols, setCols] = useState<string[]>([]);
  useEffect(() => {
    if (props.open) setCols(m.columns.map((c) => c.name));
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps
  const move = (i: number, by: number) => setCols((x) => moved(x, i, by));
  return (
    <FormDialog
      open={props.open}
      title={"Reorder columns of " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        props.onClose();
        if (cols.join("\n") === m.columns.map((c) => c.name).join("\n")) return;
        const body = { schema: m.schema, name: m.name, columns: cols };
        props.review({
          title: "Reorder columns",
          danger: true,
          ops: [],
          run: (dryRun) => api<{ sql: string }>("reorder", { ...body, dryRun }),
          note: <p className="dbc-faint">Postgres can’t move columns, so the table is rebuilt in one transaction: rows, defaults, identity, constraints, indexes, comments and grants are carried over.</p>,
          after: props.after,
        });
      }}
    >
      <ol className="dbc-reorder" aria-label="Column order">
        {cols.map((c, i) => (
          <li key={c}>
            <span className="dbc-mono">{c}</span>
            <PartButtons i={i} n={cols.length} what={c} move={move} />
          </li>
        ))}
      </ol>
    </FormDialog>
  );
}
const BOUND_HINT: Record<string, string> = {
  range: "from ('2025-01-01') to ('2026-01-01')",
  list: "in ('eu', 'us')",
  hash: "with (modulus 4, remainder 0)",
};
export function PartitionDialog(props: { meta: Meta; open: boolean; onClose: () => void; review: (r: Review) => void; after: () => void }) {
  const { meta: m } = props;
  const strategy = m.partitioning?.strategy || "range";
  const [name, setName] = useState("");
  const [bound, setBound] = useState("");
  const [isDefault, setIsDefault] = useState(false);
  useEffect(() => {
    if (props.open) (setName(m.name + "_p" + ((m.partitioning?.partitions.length || 0) + 1)), setBound(""), setIsDefault(false));
  }, [props.open]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <FormDialog
      open={props.open}
      title={"Add partition to " + m.name}
      onClose={props.onClose}
      onSubmit={() => {
        props.onClose();
        props.review({ title: "Add partition", ops: [{ op: "create_partition", schema: m.schema, name: m.name, partition: name, bound: isDefault ? "default" : bound.trim() }], after: props.after });
      }}
    >
      <Field label="Name" id="dbc-pt-n" hint={"in " + m.schema}><Text id="dbc-pt-n" value={name} set={setName} required /></Field>
      {strategy !== "hash" ? <V.Checkbox label="Default partition: rows no other partition takes" checked={isDefault} onChange={setIsDefault} /> : null}
      {!isDefault ? (
        <Field label="For values" id="dbc-pt-b" hint={strategy + " on " + (m.partitioning?.key || "?")}>
          <Text id="dbc-pt-b" value={bound} set={setBound} required placeholder={BOUND_HINT[strategy]} />
        </Field>
      ) : null}
    </FormDialog>
  );
}

/* ---------- new table ---------- */
type NewCol = ColDraft & { pk: boolean; identity: boolean };
const idCol = (): NewCol => ({ name: "id", type: "bigint", default: "", nullable: false, pk: true, identity: true });
export function NewTableDialog(props: { ctx: Ctx; schemas: string[]; open: boolean; onClose: () => void; review: (r: Review) => void }) {
  const [schema, setSchema] = useState("public");
  const [name, setName] = useState("");
  const [cols, setCols] = useState<NewCol[]>([idCol()]);
  useEffect(() => {
    if (props.open) (setName(""), setCols([idCol(), { name: "created_at", type: "timestamptz", default: "now()", nullable: false, pk: false, identity: false }]));
  }, [props.open]);
  const set = (i: number, p: Partial<NewCol>) => setCols((cs) => cs.map((c, j) => (j === i ? { ...c, ...p } : c)));
  const schemas = [...new Set(["public", ...props.schemas])].map((s) => ({ value: s, label: s }));
  return (
    <FormDialog
      wide
      open={props.open}
      title="New table"
      onClose={props.onClose}
      onSubmit={() => {
        props.onClose();
        props.review({
          title: "Create table " + name,
          ops: [{ op: "create_table", schema, name, columns: cols.map((c) => ({ ...c, default: c.identity ? null : c.default || null })) }],
          after: async () => {
            await props.ctx.refreshTables();
            location.hash = tableHash(schema, name);
          },
        });
      }}
    >
      <div className="dbc-ntrow">
        <Field label="Schema" id="dbc-nt-s"><V.Select ariaLabel="Schema" options={schemas} value={schema} onChange={setSchema} /></Field>
        <Field label="Name" id="dbc-nt-n"><Text id="dbc-nt-n" value={name} set={setName} required placeholder="e.g. customers" /></Field>
      </div>
      <table className="dbc-coltable">
        <thead>
          <tr>{["Column", "Type", "Default", "NULL", "PK", ""].map((h) => <th key={h} scope="col">{h}</th>)}</tr>
        </thead>
        <tbody>
          {cols.map((c, i) => (
            <tr key={i}>
              <td><V.Input icon={false} aria-label={"Column " + (i + 1) + " name"} className="dbc-mono" value={c.name} required onChange={(e) => set(i, { name: e.target.value })} /></td>
              <td><V.Input icon={false} aria-label={"Column " + (i + 1) + " type"} className="dbc-mono" list="dbc-types" value={c.type} required onChange={(e) => set(i, { type: e.target.value })} /></td>
              <td>
                {c.identity ? <span className="dbc-faint">identity</span> : (
                  <V.Input icon={false} aria-label={"Column " + (i + 1) + " default"} className="dbc-mono" value={c.default} placeholder="none" onChange={(e) => set(i, { default: e.target.value })} />
                )}
              </td>
              <td><input type="checkbox" aria-label={"Column " + (i + 1) + " allows NULL"} checked={c.nullable} disabled={c.pk} onChange={(e) => set(i, { nullable: e.target.checked })} /></td>
              <td><input type="checkbox" aria-label={"Column " + (i + 1) + " is primary key"} checked={c.pk} onChange={(e) => set(i, { pk: e.target.checked, nullable: e.target.checked ? false : c.nullable, identity: e.target.checked && c.identity })} /></td>
              <td><V.IconButton icon="x" size="sm" label={"Remove column " + (i + 1)} disabled={cols.length === 1} onClick={() => setCols((cs) => cs.filter((_, j) => j !== i))} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div>
        <V.Button variant="ghost" icon="plus" onClick={() => setCols((cs) => [...cs, { name: "", type: "text", default: "", nullable: true, pk: false, identity: false }])}>Add column</V.Button>
      </div>
      {!cols.some((c) => c.pk) ? <V.Alert tone="warning">Without a primary key, DB Studio shows this table read-only.</V.Alert> : null}
      <TypeList />
    </FormDialog>
  );
}

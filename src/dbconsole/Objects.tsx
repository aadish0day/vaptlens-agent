/* Database → Objects: browse and edit schemas, views, functions, triggers, types, sequences (Phase 4). OWNER: objects agent.
   Every change goes through useDdl (preview, rolled back, then apply) → POST /api/ddl. Roles and extensions are read-only. */
import React, { useEffect, useState } from "react";
import * as V from "@/ui";
import { api, tableHash, type Deps, type DepItem } from "./api";
import type { Ctx } from "./Studio";
import { useDdl, FormDialog, Field, Text, TypeList, type Op } from "./Schema";
import { CodeCell, Failed, Grid, Loading, useLoad } from "./Database";

type Viewing = { title: string; text: string };
type Cmt = { comment?: string | null };
type Fn = Cmt & { schema: string; name: string; args: string; returns: string; language: string; def: string | null; kind?: string };
type Trg = Cmt & { schema: string; table: string; name: string; enabled: boolean; def: string };
type ObjectsData = {
  roles: { name: string; superuser: boolean; login: boolean; createdb: boolean; createrole: boolean; replication: boolean; bypassrls: boolean; connlimit: number; valid_until: string | null; member_of: string[] }[];
  extensions: { name: string; version: string; schema: string; comment: string | null }[];
  available: { name: string; version: string; comment: string | null }[];
  functions: Fn[];
  triggers: Trg[];
  views: (Cmt & { schema: string; name: string; kind: string; def: string })[];
  enums: (Cmt & { schema: string; name: string; labels: string[] })[];
  /* Phase 4 additions: absent on an older server */
  schemas?: (Cmt & { name: string; owner: string; tables: number | string })[];
  sequences?: (Cmt & { schema: string; name: string; last_value: string | null; increment: string; start: string; ownedBy: string | null })[];
  domains?: (Cmt & { schema: string; name: string; type: string; notNull: boolean; default: string | null; checks: string[] })[];
  composites?: (Cmt & { schema: string; name: string; fields: { name: string; type: string }[] })[];
};
const TABS = ["Schemas", "Views", "Functions", "Triggers", "Types", "Sequences", "Extensions", "Roles"];

/* what /api/definition, /api/deps and the comment op need to address one object */
type Ref = { kind: string; target: string; schema: string; name: string; args?: string; table?: string; comment?: string | null; local?: string };
const fnKind = (f: Fn) => f.kind || (["procedure", "aggregate", "window"].includes(f.returns) ? f.returns : "function");
const isMat = (kind: string) => /^mat/.test(kind);
const qual = (s: string, n: string) => s + "." + n;
const linkable = (k: string) => /table|view|partitioned|foreign/.test(k);
const FN_TEMPLATE = "create or replace function public.fn()\nreturns trigger\nlanguage plpgsql\nas $$\nbegin\n  return new;\nend\n$$";

type Dlg = { t: string; o?: any } | null;
type Act = { label: string; onSelect: () => void; danger?: boolean };
type Panel = { ref: Ref; own: Act[]; data?: Deps; error?: string };

export function ObjectsView(props: { ctx: Ctx; view: (v: Viewing) => void }) {
  const { ctx } = props;
  const ro = ctx.session.readOnly;
  const { data: d, error, load } = useLoad<ObjectsData>("objects");
  const [tab, setTab] = useState("Schemas");
  const [dlg, setDlg] = useState<Dlg>(null);
  const [panel, setPanel] = useState<Panel | null>(null);
  const ddl = useDdl(ctx);
  if (!d) return error ? <Failed error={error} retry={load} /> : <Loading label="Loading objects" />;

  const close = () => setDlg(null);
  const after = () => {
    load();
    ctx.refreshTables();
  };
  const run = (title: string, ops: Op[], extra?: { danger?: boolean; confirmName?: string }) => {
    setDlg(null);
    ddl.open({ title, ops, after, ...extra });
  };
  const schemaNames = d.schemas?.length ? d.schemas.map((s) => s.name) : [...new Set(["public", ...d.views.map((v) => v.schema), ...d.functions.map((f) => f.schema), ...d.enums.map((e) => e.schema)])];

  async function definition(r: Ref) {
    try {
      const res = await api<{ sql: string }>("definition", { kind: r.kind, schema: r.schema, name: r.name, args: r.args, table: r.table });
      props.view({ title: qual(r.schema, r.name), text: res.sql });
    } catch (e: any) {
      if (r.local) props.view({ title: qual(r.schema, r.name), text: r.local }); // older server: show what the list already has
      else ctx.toast({ title: "Couldn’t load the definition", message: e.message, tone: "danger" });
    }
  }
  async function openPanel(ref: Ref, own: Act[]) {
    setPanel({ ref, own });
    try {
      const data = await api<Deps>("deps", { kind: ref.kind, schema: ref.schema, name: ref.name, args: ref.args, table: ref.table });
      setPanel((cur) => (cur && cur.ref === ref ? { ...cur, data } : cur));
    } catch (e: any) {
      setPanel((cur) => (cur && cur.ref === ref ? { ...cur, error: e.message } : cur));
    }
  }
  /* the last cell of a row: opens the object panel (definition, dependencies, comment, the kind's own actions).
     A side panel, not a dropdown: menus inside the scrolling grid box get clipped. */
  const actions = (r: Ref, own: Act[] = []) => (
    <td className="dbc-obj-act">
      <V.IconButton icon="ellipsis" size="sm" label={"Actions for " + r.name} onClick={() => openPanel(r, ro ? [] : own)} />
    </td>
  );
  const drops = (what: string, make: (cascade: boolean) => Op, confirmName?: string): Act[] => [
    { label: "Drop…", danger: true, onSelect: () => run("Drop " + what, [make(false)], { danger: true, confirmName }) },
    { label: "Drop with cascade…", danger: true, onSelect: () => run("Drop " + what + " (cascade)", [make(true)], { danger: true, confirmName }) },
  ];
  const name = (schema: string, n: string, c?: string | null, link?: boolean) => (
    <td>
      {link ? <a href={tableHash(schema, n)}><span className="dbc-faint">{schema}.</span>{n}</a> : <><span className="dbc-faint">{schema}.</span>{n}</>}
      {c ? <div className="dbc-faint dbc-obj-cmt">{c}</div> : null}
    </td>
  );
  const head = (title: string, n: number, newLabel?: string, onNew?: () => void) => (
    <h3>
      {title} <span className="dbc-faint">{n}</span>
      {!ro && onNew ? <V.Button size="sm" icon="plus" onClick={onNew}>{newLabel}</V.Button> : null}
    </h3>
  );
  const none = (what: string) => <p className="dbc-faint">No {what} outside the system schemas.</p>;
  const missing = (what: string) => <p className="dbc-faint">This server doesn’t list {what} yet.</p>;

  let body: React.ReactNode;
  if (tab === "Schemas") {
    body = (
      <section>
        {head("Schemas", d.schemas?.length || 0, "New schema", () => setDlg({ t: "schema" }))}
        {!d.schemas ? missing("schemas") : d.schemas.length ? (
          <Grid head={["Schema", "Owner", "Tables", ""]} num={[2]}>
            {d.schemas.map((s) => (
              <tr key={s.name}>
                <td>{s.name}{s.comment ? <div className="dbc-faint dbc-obj-cmt">{s.comment}</div> : null}</td>
                <td className="dbc-faint">{s.owner}</td>
                <td className="dbc-num">{s.tables}</td>
                {actions({ kind: "schema", target: "schema", schema: s.name, name: s.name, comment: s.comment }, [
                  { label: "Rename…", onSelect: () => setDlg({ t: "schema", o: s }) },
                  ...drops("schema " + s.name, (cascade) => ({ op: "drop_schema", schema: s.name, cascade }), s.name),
                ])}
              </tr>
            ))}
          </Grid>
        ) : <p className="dbc-faint">No user schemas.</p>}
      </section>
    );
  } else if (tab === "Views") {
    body = (
      <section>
        {head("Views", d.views.length, "New view", () => setDlg({ t: "view" }))}
        {d.views.length ? (
          <Grid head={["View", "Kind", "Definition", ""]}>
            {d.views.map((v) => {
              const mat = isMat(v.kind);
              const kind = mat ? "materialized view" : "view";
              return (
                <tr key={v.schema + v.name}>
                  {name(v.schema, v.name, v.comment, true)}
                  <td>{v.kind}</td>
                  <CodeCell text={v.def} title={qual(v.schema, v.name)} view={props.view} />
                  {actions({ kind, target: kind, schema: v.schema, name: v.name, comment: v.comment, local: v.def }, [
                    ...(mat ? [{ label: "Refresh…", onSelect: () => setDlg({ t: "refresh", o: v }) }] : []),
                    { label: mat ? "Edit (drop and re-create)…" : "Edit…", onSelect: () => setDlg({ t: "view", o: v }) },
                    ...drops(kind + " " + v.name, (cascade) => ({ op: "drop_view", schema: v.schema, name: v.name, materialized: mat, cascade })),
                  ])}
                </tr>
              );
            })}
          </Grid>
        ) : none("views")}
      </section>
    );
  } else if (tab === "Functions") {
    body = (
      <section>
        {head("Functions", d.functions.length, "New function", () => setDlg({ t: "function" }))}
        {d.functions.length ? (
          <Grid head={["Function", "Returns", "Language", "Definition", ""]}>
            {d.functions.map((f, i) => {
              const kind = fnKind(f);
              const editable = (kind === "function" || kind === "procedure") && !!f.def;
              return (
                <tr key={i}>
                  <td><span className="dbc-faint">{f.schema}.</span>{f.name}({f.args}){f.comment ? <div className="dbc-faint dbc-obj-cmt">{f.comment}</div> : null}</td>
                  <td>{f.returns}</td>
                  <td>{f.language}</td>
                  {f.def ? <CodeCell text={f.def} title={qual(f.schema, f.name)} view={props.view} /> : <td className="dbc-faint">—</td>}
                  {actions(
                    { kind: kind === "procedure" ? "procedure" : "function", target: kind === "procedure" ? "procedure" : "function", schema: f.schema, name: f.name, args: f.args, comment: f.comment, local: f.def || undefined },
                    editable
                      ? [
                          { label: "Edit…", onSelect: () => setDlg({ t: "function", o: f }) },
                          ...drops(kind + " " + f.name, (cascade) => ({ op: "drop_function", schema: f.schema, function: f.name, args: f.args, kind, cascade })),
                        ]
                      : [],
                  )}
                </tr>
              );
            })}
          </Grid>
        ) : none("functions")}
      </section>
    );
  } else if (tab === "Triggers") {
    body = (
      <section>
        {head("Triggers", d.triggers.length, "New trigger", () => setDlg({ t: "trigger" }))}
        {d.triggers.length ? (
          <Grid head={["Trigger", "Table", "Enabled", "Definition", ""]}>
            {d.triggers.map((t) => {
              const base = { schema: t.schema, name: t.table, trigger: t.name };
              return (
                <tr key={t.schema + t.table + t.name}>
                  <td>{t.name}{t.comment ? <div className="dbc-faint dbc-obj-cmt">{t.comment}</div> : null}</td>
                  <td><a href={tableHash(t.schema, t.table)}><span className="dbc-faint">{t.schema}.</span>{t.table}</a></td>
                  <td>{t.enabled ? "yes" : <span className="dbc-badge is-signal">disabled</span>}</td>
                  <CodeCell text={t.def} title={t.name} view={props.view} />
                  {actions({ kind: "trigger", target: "trigger", schema: t.schema, name: t.name, table: t.table, comment: t.comment, local: t.def }, [
                    { label: t.enabled ? "Disable…" : "Enable…", onSelect: () => run((t.enabled ? "Disable" : "Enable") + " trigger " + t.name, [{ op: "enable_trigger", ...base, enabled: !t.enabled }]) },
                    { label: "Drop…", danger: true, onSelect: () => run("Drop trigger " + t.name, [{ op: "drop_trigger", ...base }], { danger: true }) },
                  ])}
                </tr>
              );
            })}
          </Grid>
        ) : none("triggers")}
      </section>
    );
  } else if (tab === "Types") {
    const dropType = (s: string, n: string, kind: "type" | "domain") => drops(kind + " " + n, (cascade) => ({ op: "drop_type", schema: s, name: n, kind, cascade }));
    body = (
      <>
        <section>
          {head("Enums", d.enums.length, "New enum", () => setDlg({ t: "enum" }))}
          {d.enums.length ? (
            <Grid head={["Type", "Values", ""]}>
              {d.enums.map((e) => (
                <tr key={e.schema + e.name}>
                  {name(e.schema, e.name, e.comment)}
                  <td>{e.labels.map((l) => <span key={l} className="dbc-badge">{l}</span>)}</td>
                  {actions({ kind: "enum", target: "type", schema: e.schema, name: e.name, comment: e.comment }, [
                    { label: "Add value…", onSelect: () => setDlg({ t: "enumAdd", o: e }) },
                    { label: "Rename value…", onSelect: () => setDlg({ t: "enumRename", o: e }) },
                    ...dropType(e.schema, e.name, "type"),
                  ])}
                </tr>
              ))}
            </Grid>
          ) : none("enum types")}
        </section>
        <section>
          {head("Domains", d.domains?.length || 0, "New domain", () => setDlg({ t: "domain" }))}
          {!d.domains ? missing("domains") : d.domains.length ? (
            <Grid head={["Domain", "Type", "Not null", "Default", "Checks", ""]}>
              {d.domains.map((x) => (
                <tr key={x.schema + x.name}>
                  {name(x.schema, x.name, x.comment)}
                  <td className="dbc-mono">{x.type}</td>
                  <td>{x.notNull ? "yes" : "no"}</td>
                  <td className="dbc-mono dbc-faint">{x.default || "—"}</td>
                  <td className="dbc-mono">{x.checks.join(" · ") || "—"}</td>
                  {actions({ kind: "domain", target: "domain", schema: x.schema, name: x.name, comment: x.comment }, dropType(x.schema, x.name, "domain"))}
                </tr>
              ))}
            </Grid>
          ) : none("domains")}
        </section>
        <section>
          {head("Composite types", d.composites?.length || 0, "New composite", () => setDlg({ t: "composite" }))}
          {!d.composites ? missing("composite types") : d.composites.length ? (
            <Grid head={["Type", "Fields", ""]}>
              {d.composites.map((x) => (
                <tr key={x.schema + x.name}>
                  {name(x.schema, x.name, x.comment)}
                  <td className="dbc-mono">{x.fields.map((f) => f.name + " " + f.type).join(", ")}</td>
                  {actions({ kind: "type", target: "type", schema: x.schema, name: x.name, comment: x.comment }, dropType(x.schema, x.name, "type"))}
                </tr>
              ))}
            </Grid>
          ) : none("composite types")}
        </section>
      </>
    );
  } else if (tab === "Sequences") {
    body = (
      <section>
        {head("Sequences", d.sequences?.length || 0, "New sequence", () => setDlg({ t: "sequence" }))}
        {!d.sequences ? missing("sequences") : d.sequences.length ? (
          <Grid head={["Sequence", "Last value", "Increment", "Start", "Owned by", ""]} num={[1, 2, 3]}>
            {d.sequences.map((s) => {
              const owner = s.ownedBy ? s.ownedBy.slice(0, s.ownedBy.lastIndexOf(".")) : "";
              return (
                <tr key={s.schema + s.name}>
                  {name(s.schema, s.name, s.comment)}
                  <td className="dbc-num">{s.last_value ?? <span className="dbc-faint">not used</span>}</td>
                  <td className="dbc-num">{s.increment}</td>
                  <td className="dbc-num">{s.start}</td>
                  <td>{s.ownedBy ? <a href={tableHash(s.schema, owner)}>{s.ownedBy}</a> : <span className="dbc-faint">—</span>}</td>
                  {actions({ kind: "sequence", target: "sequence", schema: s.schema, name: s.name, comment: s.comment }, [
                    { label: "Set value…", onSelect: () => setDlg({ t: "setval", o: s }) },
                    {
                      label: "Reset to start…",
                      danger: true,
                      onSelect: () => run("Reset " + s.name + " to " + s.start, [{ op: "set_sequence", schema: s.schema, sequence: s.name, value: String(s.start), isCalled: false }], { danger: true }),
                    },
                    ...drops("sequence " + s.name, (cascade) => ({ op: "drop_sequence", schema: s.schema, sequence: s.name, cascade })),
                  ])}
                </tr>
              );
            })}
          </Grid>
        ) : none("sequences")}
      </section>
    );
  } else if (tab === "Extensions") {
    body = (
      <section>
        <h3>Extensions <span className="dbc-faint">{d.extensions.length}</span></h3>
        {d.extensions.length ? (
          <Grid head={["Extension", "Version", "Schema", "Description"]}>
            {d.extensions.map((e) => (
              <tr key={e.name}><td>{e.name}</td><td>{e.version}</td><td>{e.schema}</td><td className="dbc-faint">{e.comment || ""}</td></tr>
            ))}
          </Grid>
        ) : <p className="dbc-faint">No extensions installed.</p>}
        <details className="dbc-details">
          <summary>Available to install <span className="dbc-faint">{d.available.length}</span></summary>
          <p className="dbc-faint">Install with <code>CREATE EXTENSION name;</code> in the SQL editor (needs the right privileges).</p>
          <Grid head={["Extension", "Version", "Description"]}>
            {d.available.map((e) => <tr key={e.name}><td>{e.name}</td><td>{e.version}</td><td className="dbc-faint">{e.comment || ""}</td></tr>)}
          </Grid>
        </details>
      </section>
    );
  } else {
    body = (
      <section>
        <h3>Roles <span className="dbc-faint">{d.roles.length}</span></h3>
        <Grid head={["Role", "Rights", "Member of", "Connection limit", "Valid until"]}>
          {d.roles.map((r) => (
            <tr key={r.name}>
              <td>{r.name}</td>
              <td>
                {r.superuser ? <span className="dbc-badge is-signal">superuser</span> : null}
                {[["login", r.login], ["create db", r.createdb], ["create role", r.createrole], ["replication", r.replication], ["bypass RLS", r.bypassrls]]
                  .filter((x) => x[1])
                  .map((x) => <span key={x[0] as string} className="dbc-badge">{x[0]}</span>)}
              </td>
              <td className="dbc-faint">{r.member_of.join(", ") || "—"}</td>
              <td>{r.connlimit < 0 ? "unlimited" : r.connlimit}</td>
              <td className="dbc-faint">{r.valid_until || "—"}</td>
            </tr>
          ))}
        </Grid>
      </section>
    );
  }

  const dp = { o: dlg?.o, close, run, schemas: schemaNames };
  return (
    <div className="dbc-structure">
      <div className="dbc-obj-tabs">
        <V.SegmentedControl options={TABS} value={tab} onChange={setTab} label="Object type" />
      </div>
      {body}
      {dlg?.t === "comment" ? <CommentDialog {...dp} /> : null}
      {dlg?.t === "schema" ? <SchemaDialog {...dp} /> : null}
      {dlg?.t === "view" ? <ViewDialog {...dp} /> : null}
      {dlg?.t === "refresh" ? <RefreshDialog {...dp} /> : null}
      {dlg?.t === "function" ? <FunctionDialog {...dp} /> : null}
      {dlg?.t === "trigger" ? <TriggerDialog {...dp} functions={d.functions.filter((f) => f.returns === "trigger")} /> : null}
      {dlg?.t === "enum" ? <EnumDialog {...dp} /> : null}
      {dlg?.t === "enumAdd" ? <EnumAddDialog {...dp} /> : null}
      {dlg?.t === "enumRename" ? <EnumRenameDialog {...dp} /> : null}
      {dlg?.t === "domain" ? <DomainDialog {...dp} /> : null}
      {dlg?.t === "composite" ? <CompositeDialog {...dp} /> : null}
      {dlg?.t === "sequence" ? <SequenceDialog {...dp} /> : null}
      {dlg?.t === "setval" ? <SetValDialog {...dp} /> : null}
      {ddl.modal}
      <V.Drawer open={!!panel} title={panel ? qual(panel.ref.schema, panel.ref.name) : ""} eyebrow={panel?.ref.kind} mono onClose={() => setPanel(null)}>
        {panel ? (
          <PanelBody
            panel={panel}
            ro={ro}
            act={(fn) => {
              setPanel(null);
              fn();
            }}
            definition={() => definition(panel.ref)}
            comment={() => setDlg({ t: "comment", o: panel.ref })}
          />
        ) : null}
      </V.Drawer>
    </div>
  );
}

/* ---------- dependencies ---------- */
function DepList(props: { items: DepItem[]; empty: string }) {
  if (!props.items.length) return <p className="dbc-faint">{props.empty}</p>;
  return (
    <ul className="dbc-deps">
      {props.items.map((it, i) => (
        <li key={i}>
          <span className="dbc-badge">{it.kind}</span>
          {it.schema && linkable(it.kind) ? (
            <a href={tableHash(it.schema, it.name)}><span className="dbc-faint">{it.schema}.</span>{it.name}</a>
          ) : (
            <span>{it.schema ? <span className="dbc-faint">{it.schema}.</span> : null}{it.name}</span>
          )}
          {it.detail ? <span className="dbc-faint">{it.detail}</span> : null}
        </li>
      ))}
    </ul>
  );
}
function PanelBody(props: { panel: Panel; ro: boolean; act: (fn: () => void) => void; definition: () => void; comment: () => void }) {
  const { ref, own, data, error } = props.panel;
  const safe = own.filter((a) => !a.danger);
  const danger = own.filter((a) => a.danger);
  return (
    <div className="dbc-rowform">
      {ref.comment ? <p className="dbc-obj-note">{ref.comment}</p> : null}
      <div className="dbc-obj-btns">
        <V.Button size="sm" icon="code" onClick={() => props.act(props.definition)}>Definition</V.Button>
        {props.ro ? null : <V.Button size="sm" onClick={() => props.act(props.comment)}>{ref.comment ? "Edit comment" : "Add comment"}</V.Button>}
        {safe.map((a) => <V.Button key={a.label} size="sm" onClick={() => props.act(a.onSelect)}>{a.label}</V.Button>)}
      </div>
      <section>
        <h3 className="dbc-deps-h">Uses</h3>
        {error ? <V.Alert tone="error">{error}</V.Alert> : !data ? <V.Spinner size={16} label="Loading dependencies" showLabel /> : <DepList items={data.dependsOn} empty="Doesn’t depend on other objects." />}
      </section>
      <section>
        <h3 className="dbc-deps-h">Used by</h3>
        {error ? null : !data ? null : <DepList items={data.dependents} empty="Nothing depends on it." />}
      </section>
      {danger.length ? (
        <div className="dbc-obj-btns">
          {danger.map((a) => <V.Button key={a.label} size="sm" variant="danger" onClick={() => props.act(a.onSelect)}>{a.label}</V.Button>)}
        </div>
      ) : null}
    </div>
  );
}

/* ---------- dialogs: each mounts fresh when opened, so its state starts from the object ---------- */
type DP = { o?: any; close: () => void; run: (title: string, ops: Op[], extra?: { danger?: boolean; confirmName?: string }) => void; schemas: string[] };

function SchemaPick(props: { schemas: string[]; value: string; set: (v: string) => void }) {
  return (
    <Field label="Schema" id="dbc-o-schema">
      <V.Select ariaLabel="Schema" options={props.schemas.map((s) => ({ value: s, label: s }))} value={props.value} onChange={props.set} />
    </Field>
  );
}
function Code(props: { id: string; value: string; set: (v: string) => void; rows?: number; required?: boolean; placeholder?: string }) {
  return (
    <V.Textarea id={props.id} className="dbc-obj-code" rows={props.rows || 10} spellCheck={false} value={props.value} required={props.required} placeholder={props.placeholder} onChange={(e: any) => props.set(e.target.value)} />
  );
}
/* schema + name for a new object; first schema defaults to public */
function useTarget(schemas: string[]) {
  const [schema, setSchema] = useState(schemas.includes("public") ? "public" : schemas[0] || "public");
  const [name, setName] = useState("");
  const fields = (placeholder: string) => (
    <div className="dbc-ntrow">
      <SchemaPick schemas={schemas} value={schema} set={setSchema} />
      <Field label="Name" id="dbc-o-name"><Text id="dbc-o-name" value={name} set={setName} required placeholder={placeholder} /></Field>
    </div>
  );
  return { schema, name, fields };
}

function CommentDialog(p: DP) {
  const r: Ref = p.o;
  const [text, setText] = useState(r.comment || "");
  return (
    <FormDialog
      open
      title={"Comment on " + r.name}
      onClose={p.close}
      onSubmit={() =>
        p.run("Comment on " + r.target + " " + r.name, [
          { op: "comment", schema: r.schema, target: r.target, name: r.name, args: r.args, table: r.table, text: text.trim() ? text : null },
        ])
      }
    >
      <Field label="Comment" id="dbc-o-cmt" hint="empty removes it"><V.Textarea id="dbc-o-cmt" rows={4} value={text} onChange={(e: any) => setText(e.target.value)} /></Field>
    </FormDialog>
  );
}

function SchemaDialog(p: DP) {
  const old: string | undefined = p.o?.name;
  const [name, setName] = useState(old || "");
  return (
    <FormDialog
      open
      title={old ? "Rename schema " + old : "New schema"}
      onClose={p.close}
      onSubmit={() => {
        if (!old) return p.run("Create schema " + name, [{ op: "create_schema", schema: name }]);
        if (name === old) return p.close();
        p.run("Rename schema " + old, [{ op: "rename_schema", schema: old, to: name }]);
      }}
    >
      <Field label={old ? "New name" : "Name"} id="dbc-o-sname"><Text id="dbc-o-sname" value={name} set={setName} required /></Field>
    </FormDialog>
  );
}

const stripSemi = (s: string) => s.trim().replace(/;\s*$/, "");
function ViewDialog(p: DP) {
  const v = p.o;
  const vMat = !!v && isMat(v.kind);
  const t = useTarget(p.schemas);
  const [mat, setMat] = useState(false);
  const [withData, setWithData] = useState(true);
  const [query, setQuery] = useState(v ? stripSemi(v.def) : "select ");
  return (
    <FormDialog
      wide
      open
      title={v ? "Edit " + (vMat ? "materialized view " : "view ") + v.name : "New view"}
      onClose={p.close}
      onSubmit={() => {
        if (v && vMat)
          /* Postgres can't replace a materialized view: drop and re-create in one transaction (its indexes and grants go with it) */
          return p.run("Re-create materialized view " + v.name, [
            { op: "drop_view", schema: v.schema, name: v.name, materialized: true },
            { op: "create_view", schema: v.schema, name: v.name, query: stripSemi(query), materialized: true, withData },
          ], { danger: true });
        if (v) return p.run("Replace view " + v.name, [{ op: "create_view", schema: v.schema, name: v.name, query: stripSemi(query), replace: true }]);
        p.run("Create " + (mat ? "materialized view " : "view ") + t.name, [
          { op: "create_view", schema: t.schema, name: t.name, query: stripSemi(query), materialized: mat, ...(mat ? { withData } : {}) },
        ]);
      }}
    >
      {vMat ? (
        <V.Alert tone="warning">A materialized view can’t be replaced: this drops it and creates it again with the new query. Its indexes, grants and comment are lost; anything depending on it makes the drop fail.</V.Alert>
      ) : v ? <p className="dbc-faint">Runs <code>create or replace view</code>: the new query must keep the existing columns (names, types, order); it may add columns at the end.</p> : t.fields("e.g. active_users")}
      {vMat ? <V.Checkbox label="Fill it now (with data)" checked={withData} onChange={setWithData} /> : null}
      {!v ? (
        <div className="dbc-fopts">
          <V.Checkbox label="Materialized" checked={mat} onChange={setMat} />
          {mat ? <V.Checkbox label="Fill it now (with data)" checked={withData} onChange={setWithData} /> : null}
        </div>
      ) : null}
      <Field label="Query" id="dbc-o-q" hint="one select, with or values statement"><Code id="dbc-o-q" value={query} set={setQuery} required /></Field>
    </FormDialog>
  );
}

function RefreshDialog(p: DP) {
  const v = p.o;
  const [conc, setConc] = useState(false);
  return (
    <FormDialog open title={"Refresh " + v.name} onClose={p.close} onSubmit={() => p.run("Refresh " + v.name, [{ op: "refresh_matview", schema: v.schema, name: v.name, concurrently: conc }])}>
      <p className="dbc-faint">Re-runs the view’s query and replaces its stored rows.</p>
      <V.Checkbox label="Concurrently (reads keep working; needs a unique index on the view)" checked={conc} onChange={setConc} />
    </FormDialog>
  );
}

function FunctionDialog(p: DP) {
  const f: Fn | undefined = p.o;
  const [text, setText] = useState(f?.def ? f.def.trim() : FN_TEMPLATE);
  return (
    <FormDialog
      wide
      open
      title={f ? "Edit " + fnKind(f) + " " + f.name : "New function"}
      onClose={p.close}
      onSubmit={() => {
        /* schema from "create … function schema.name(" so the server's checks see the right one */
        const m = /^\s*create\s+(?:or\s+replace\s+)?(?:function|procedure)\s+("(?:[^"]|"")+"|[\w$]+)\s*\./i.exec(text);
        const schema = f ? f.schema : m ? m[1].replace(/^"|"$/g, "").replace(/""/g, '"') : "public";
        p.run(f ? "Replace " + f.name : "Create function", [{ op: "create_function", schema, definition: stripSemi(text) }]);
      }}
    >
      <p className="dbc-faint">The full <code>create or replace function</code> or <code>procedure</code> statement. Changing the arguments creates a separate overload; drop the old one yourself.</p>
      <Field label="Definition" id="dbc-o-fn"><Code id="dbc-o-fn" value={text} set={setText} rows={16} required /></Field>
    </FormDialog>
  );
}

type SchemaT = { tables: { schema: string; name: string; kind: string; columns: { name: string; type: string }[] }[] };
const EVENTS = ["insert", "update", "delete", "truncate"];
function TriggerDialog(p: DP & { functions: Fn[] }) {
  const [tables, setTables] = useState<SchemaT["tables"]>([]);
  const [table, setTable] = useState("");
  const [trigger, setTrigger] = useState("");
  const [timing, setTiming] = useState("before");
  const [events, setEvents] = useState<string[]>(["insert"]);
  const [cols, setCols] = useState<string[]>([]);
  const [each, setEach] = useState("row");
  const [when, setWhen] = useState("");
  const [tried, setTried] = useState(false);
  const [fn, setFn] = useState(p.functions[0] ? qual(p.functions[0].schema, p.functions[0].name) : "");
  useEffect(() => {
    api<SchemaT>("schema").then((s) => setTables(s.tables), () => setTables([]));
  }, []);
  const t = tables.find((x) => qual(x.schema, x.name) === table);
  const fnObj = p.functions.find((f) => qual(f.schema, f.name) === fn);
  return (
    <FormDialog
      wide
      open
      title="New trigger"
      onClose={p.close}
      onSubmit={() => {
        if (!t || !fnObj || !events.length) return setTried(true);
        p.run("Create trigger " + trigger, [
          {
            op: "create_trigger", schema: t.schema, name: t.name, trigger, timing, events, forEach: each,
            ...(events.includes("update") && cols.length ? { updateOf: cols } : {}),
            ...(when.trim() ? { when: when.trim() } : {}),
            function: { schema: fnObj.schema, name: fnObj.name },
          },
        ]);
      }}
    >
      <div className="dbc-ntrow">
        <Field label="Table" id="dbc-o-tt">
          <V.Select ariaLabel="Table" filterable placeholder="Choose a table" options={tables.map((x) => ({ value: qual(x.schema, x.name), label: qual(x.schema, x.name) }))} value={table} onChange={(v: string) => (setTable(v), setCols([]))} />
        </Field>
        <Field label="Trigger name" id="dbc-o-tn"><Text id="dbc-o-tn" value={trigger} set={setTrigger} required placeholder="e.g. set_updated_at" /></Field>
      </div>
      <div className="dbc-ntrow">
        <Field label="When" id="dbc-o-tim">
          <V.Select ariaLabel="Timing" options={["before", "after", "instead of"].map((v) => ({ value: v, label: v }))} value={timing} onChange={setTiming} />
        </Field>
        <Field label="For each" id="dbc-o-each">
          <V.Select ariaLabel="For each" options={[{ value: "row", label: "row" }, { value: "statement", label: "statement" }]} value={each} onChange={setEach} />
        </Field>
      </div>
      <fieldset className="dbc-checks">
        <legend><b>Events</b></legend>
        {EVENTS.map((ev) => <V.Checkbox key={ev} label={ev} checked={events.includes(ev)} onChange={(on: boolean) => setEvents((x) => (on ? [...x, ev] : x.filter((y) => y !== ev)))} />)}
      </fieldset>
      {events.includes("update") && t ? (
        <fieldset className="dbc-checks">
          <legend><b>Update of</b> <span className="dbc-faint">optional; none = any column</span></legend>
          {t.columns.map((c) => <V.Checkbox key={c.name} label={c.name} checked={cols.includes(c.name)} onChange={(on: boolean) => setCols((x) => (on ? [...x, c.name] : x.filter((y) => y !== c.name)))} />)}
        </fieldset>
      ) : null}
      <Field label="Only when" id="dbc-o-when" hint="optional condition, e.g. new.status <> old.status"><Text id="dbc-o-when" value={when} set={setWhen} placeholder="none" /></Field>
      <Field label="Function" id="dbc-o-tf" hint="functions returning trigger">
        {p.functions.length ? (
          <V.Select ariaLabel="Trigger function" options={p.functions.map((f) => ({ value: qual(f.schema, f.name), label: qual(f.schema, f.name) + "()" }))} value={fn} onChange={setFn} />
        ) : <V.Alert tone="info">No trigger functions yet: create one in Functions first (returns trigger).</V.Alert>}
      </Field>
      {tried && (!t || !fnObj || !events.length) ? <V.Alert tone="warning">Choose a table, at least one event and a function.</V.Alert> : null}
    </FormDialog>
  );
}

function EnumDialog(p: DP) {
  const t = useTarget(p.schemas);
  const [labels, setLabels] = useState("");
  const list = labels.split("\n").map((s) => s.trim()).filter(Boolean);
  return (
    <FormDialog open title="New enum" onClose={p.close} onSubmit={() => list.length && p.run("Create enum " + t.name, [{ op: "create_enum", schema: t.schema, name: t.name, labels: list }])}>
      {t.fields("e.g. status")}
      <Field label="Values" id="dbc-o-labels" hint="one per line, in order"><Code id="dbc-o-labels" value={labels} set={setLabels} rows={6} required placeholder={"open\nclosed"} /></Field>
    </FormDialog>
  );
}

function EnumAddDialog(p: DP) {
  const e = p.o;
  const [value, setValue] = useState("");
  const [pos, setPos] = useState("");
  const opts = [{ value: "", label: "at the end" }, ...e.labels.flatMap((l: string) => [{ value: "before:" + l, label: "before " + l }, { value: "after:" + l, label: "after " + l }])];
  return (
    <FormDialog
      open
      title={"Add value to " + e.name}
      onClose={p.close}
      onSubmit={() => {
        const [where, ref] = [pos.slice(0, pos.indexOf(":")), pos.slice(pos.indexOf(":") + 1)];
        p.run("Add value to " + e.name, [{ op: "add_enum_value", schema: e.schema, name: e.name, value, ...(pos ? { [where]: ref } : {}) }]);
      }}
    >
      <Field label="Value" id="dbc-o-ev"><Text id="dbc-o-ev" value={value} set={setValue} required /></Field>
      <Field label="Position" id="dbc-o-epos"><V.Select ariaLabel="Position" options={opts} value={pos} onChange={setPos} /></Field>
    </FormDialog>
  );
}

function EnumRenameDialog(p: DP) {
  const e = p.o;
  const [from, setFrom] = useState(e.labels[0] || "");
  const [to, setTo] = useState("");
  return (
    <FormDialog open title={"Rename a value of " + e.name} onClose={p.close} onSubmit={() => p.run("Rename value " + from, [{ op: "rename_enum_value", schema: e.schema, name: e.name, from, to }])}>
      <Field label="Value" id="dbc-o-efrom"><V.Select ariaLabel="Value to rename" options={e.labels.map((l: string) => ({ value: l, label: l }))} value={from} onChange={setFrom} /></Field>
      <Field label="New name" id="dbc-o-eto"><Text id="dbc-o-eto" value={to} set={setTo} required /></Field>
    </FormDialog>
  );
}

function DomainDialog(p: DP) {
  const t = useTarget(p.schemas);
  const [type, setType] = useState("text");
  const [notNull, setNotNull] = useState(false);
  const [def, setDef] = useState("");
  const [check, setCheck] = useState("");
  return (
    <FormDialog
      open
      title="New domain"
      onClose={p.close}
      onSubmit={() =>
        p.run("Create domain " + t.name, [{ op: "create_domain", schema: t.schema, name: t.name, type, notNull, ...(def.trim() ? { default: def.trim() } : {}), ...(check.trim() ? { check: check.trim() } : {}) }])
      }
    >
      {t.fields("e.g. email")}
      <Field label="Base type" id="dbc-o-dt"><Text id="dbc-o-dt" value={type} set={setType} list="dbc-types" required /></Field>
      <Field label="Default" id="dbc-o-dd" hint="SQL expression"><Text id="dbc-o-dd" value={def} set={setDef} placeholder="none" /></Field>
      <Field label="Check" id="dbc-o-dc" hint="use VALUE, e.g. VALUE ~ '@'"><Text id="dbc-o-dc" value={check} set={setCheck} placeholder="none" /></Field>
      <V.Checkbox label="Not null" checked={notNull} onChange={setNotNull} />
      <TypeList />
    </FormDialog>
  );
}

function CompositeDialog(p: DP) {
  const t = useTarget(p.schemas);
  const [fields, setFields] = useState([{ name: "", type: "text" }]);
  const set = (i: number, f: Partial<{ name: string; type: string }>) => setFields((xs) => xs.map((x, j) => (j === i ? { ...x, ...f } : x)));
  return (
    <FormDialog wide open title="New composite type" onClose={p.close} onSubmit={() => p.run("Create type " + t.name, [{ op: "create_composite", schema: t.schema, name: t.name, fields }])}>
      {t.fields("e.g. address")}
      <table className="dbc-coltable">
        <thead><tr>{["Field", "Type", ""].map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
        <tbody>
          {fields.map((f, i) => (
            <tr key={i}>
              <td><V.Input icon={false} aria-label={"Field " + (i + 1) + " name"} className="dbc-mono" value={f.name} required onChange={(e) => set(i, { name: e.target.value })} /></td>
              <td><V.Input icon={false} aria-label={"Field " + (i + 1) + " type"} className="dbc-mono" list="dbc-types" value={f.type} required onChange={(e) => set(i, { type: e.target.value })} /></td>
              <td><V.IconButton icon="x" size="sm" label={"Remove field " + (i + 1)} disabled={fields.length === 1} onClick={() => setFields((xs) => xs.filter((_, j) => j !== i))} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div><V.Button variant="ghost" icon="plus" onClick={() => setFields((xs) => [...xs, { name: "", type: "text" }])}>Add field</V.Button></div>
      <TypeList />
    </FormDialog>
  );
}

const INT = /^-?\d{1,19}$/;
function SequenceDialog(p: DP) {
  const t = useTarget(p.schemas);
  const [start, setStart] = useState("");
  const [inc, setInc] = useState("");
  const [owned, setOwned] = useState("");
  const bad = [start, inc].some((v) => v.trim() && !INT.test(v.trim())) || (owned.trim() && !owned.includes("."));
  return (
    <FormDialog
      open
      title="New sequence"
      onClose={p.close}
      onSubmit={() => {
        if (bad) return;
        const o = owned.trim();
        p.run("Create sequence " + t.name, [
          {
            op: "create_sequence", schema: t.schema, sequence: t.name,
            ...(start.trim() ? { start: start.trim() } : {}),
            ...(inc.trim() ? { increment: inc.trim() } : {}),
            ...(o ? { ownedBy: { table: o.slice(0, o.lastIndexOf(".")), column: o.slice(o.lastIndexOf(".") + 1) } } : {}),
          },
        ]);
      }}
    >
      {t.fields("e.g. invoice_no")}
      <div className="dbc-ntrow">
        <Field label="Start" id="dbc-o-ss" hint="optional"><Text id="dbc-o-ss" value={start} set={setStart} placeholder="1" /></Field>
        <Field label="Increment" id="dbc-o-si" hint="optional"><Text id="dbc-o-si" value={inc} set={setInc} placeholder="1" /></Field>
      </div>
      <Field label="Owned by" id="dbc-o-so" hint="optional table.column, same schema; dropped with the column"><Text id="dbc-o-so" value={owned} set={setOwned} placeholder="none" /></Field>
      {bad ? <V.Alert tone="warning">Start and increment are whole numbers; owned by is table.column.</V.Alert> : null}
    </FormDialog>
  );
}

function SetValDialog(p: DP) {
  const s = p.o;
  const [value, setValue] = useState(s.last_value ?? s.start ?? "");
  const [called, setCalled] = useState(true);
  const ok = INT.test(String(value).trim());
  return (
    <FormDialog
      open
      title={"Set value of " + s.name}
      onClose={p.close}
      onSubmit={() => ok && p.run("Set " + s.name + " to " + value, [{ op: "set_sequence", schema: s.schema, sequence: s.name, value: String(value).trim(), isCalled: called }], { danger: true })}
    >
      <Field label="Value" id="dbc-o-sv"><Text id="dbc-o-sv" value={String(value)} set={setValue} required /></Field>
      <V.Checkbox label="Already used (next value is value + increment)" checked={called} onChange={setCalled} />
      {!ok ? <V.Alert tone="warning">A whole number, up to 19 digits.</V.Alert> : null}
    </FormDialog>
  );
}

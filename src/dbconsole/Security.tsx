/* Security page (Phase 7, items 85–90): roles, privileges, row security, extensions, connection. OWNER: security agent.
   Route #/security/<tab lower-case>. Contract: docs/dbconsole-phase7-contract.md ("Security UI").
   Every change goes through useDdl (preview in a rolled-back transaction, then apply) → POST /api/ddl. The server only
   lets admins run these ops; others see everything read-only. Passwords never reach a preview: see redact(). */
import React, { useEffect, useState } from "react";
import * as V from "@/ui";
import { api, tableHash } from "./api";
import type { Ctx } from "./Studio";
import { useDdl, FormDialog, Field, Text, type Op } from "./Schema";
import { Failed, Grid, Loading, useLoad } from "./Database";

export const SECURITY_TABS = ["Roles", "Privileges", "Row security", "Extensions", "Connection"] as const;
export type SecurityTab = (typeof SECURITY_TABS)[number];

type RoleRow = { name: string; self?: boolean; superuser: boolean; login: boolean; createdb: boolean; createrole: boolean; replication: boolean; bypassrls: boolean; inherit?: boolean; connlimit: number; valid_until: string | null; member_of: string[] };
type Ext = { name: string; version: string; schema?: string; comment: string | null; default_version?: string };
type ObjectsData = { roles: RoleRow[]; extensions: Ext[]; available: Ext[]; schemas?: { name: string }[] };
type Open = (title: string, ops: Op[], after: () => void, extra?: { danger?: boolean; confirmName?: string; note?: React.ReactNode }) => void;
type P = { ctx: Ctx; admin: boolean; open: Open };

/* PASSWORD '…' (doubled quotes inside) → PASSWORD '***'. Applied to every preview, error and message we show. */
const redact = (s: string) => (s == null ? s : String(s).replace(/PASSWORD\s+'(?:[^']|'')*'/gi, "PASSWORD '***'"));
/* useDdl shows what the server sends back: route it through `run` so the SQL is redacted on success and on failure */
function useSecDdl(ctx: Ctx) {
  const ddl = useDdl(ctx);
  const open: Open = (title, ops, after, extra) =>
    ddl.open({
      title, ops, after, ...extra,
      run: (dryRun) =>
        api<{ sql: string; untested?: boolean }>("ddl", { schema: ops[0].schema, name: ops[0].name, ops, dryRun }).then(
          (r) => ({ ...r, sql: redact(r.sql) }),
          (e) => {
            e.sql = redact(e.sql);
            e.message = redact(e.message);
            e.detail = redact(e.detail);
            throw e;
          },
        ),
    });
  return { open, modal: ddl.modal };
}

const quoteIdent = (c: string) => '"' + c.replace(/"/g, '""') + '"';
const userSchemas = (d: ObjectsData | null, extra: string[] = []) => [...new Set([...(d?.schemas || []).map((s) => s.name), ...extra, "public"])].sort();
/* a missing route (server not updated yet) is an inline note, never a crash */
function LoadError(p: { error: string; retry: () => void }) {
  if (/^not found$/i.test(p.error)) return <V.StateView kind="empty" title="Not available yet">This DB Studio server doesn’t support this yet: update it.</V.StateView>;
  return <Failed error={p.error} retry={p.retry} />;
}
function Checks(p: { label: string; options: string[]; value: string[]; set: (v: string[]) => void; empty?: string }) {
  return (
    <fieldset className="dbc-sec-checks">
      <legend className="dbc-flabel"><b>{p.label}</b></legend>
      {p.options.length ? p.options.map((o) => (
        <V.Checkbox key={o} label={o} checked={p.value.includes(o)} onChange={(on: boolean) => p.set(on ? [...p.value, o] : p.value.filter((x) => x !== o))} />
      )) : <span className="dbc-faint">{p.empty || "None"}</span>}
    </fieldset>
  );
}

export function SecurityView(props: { ctx: Ctx; tab: SecurityTab }) {
  const { ctx, tab } = props;
  const admin = ctx.session.user.role === "admin" && !ctx.session.readOnly;
  const ddl = useSecDdl(ctx);
  const p: P = { ctx, admin, open: ddl.open };
  return (
    <>
      <div className="dbc-ph">
        <h2>Security <span className="dbc-faint">{ctx.session.database.db}</span></h2>
      </div>
      <div className="dbc-tabs">
        <V.Tabs tabs={SECURITY_TABS.map((label) => ({ label }))} value={tab} onChange={(t: SecurityTab) => location.assign("#/security/" + encodeURIComponent(t.toLowerCase()))} label="Security views" />
      </div>
      <div className="dbc-structure dbc-sec">
        {!admin && tab !== "Connection" ? (
          <p className="dbc-sec-note">
            {ctx.session.readOnly ? "Read-only mode: you can look, but changes are off." : "Only admins can change roles, privileges, row security and extensions. You can look at everything here."}
          </p>
        ) : null}
        {tab === "Roles" ? <RolesTab {...p} /> : tab === "Privileges" ? <PrivilegesTab {...p} /> : tab === "Row security" ? <RlsTab {...p} /> : tab === "Extensions" ? <ExtensionsTab {...p} /> : <ConnectionTab />}
      </div>
      {ddl.modal}
    </>
  );
}

/* ---------- Roles (85) ---------- */
const ATTRS = [
  ["superuser", "Superuser", "bypasses every permission check"],
  ["createdb", "Create databases", ""],
  ["createrole", "Create roles", ""],
  ["inherit", "Inherit", "gets the privileges of the roles it’s a member of"],
  ["replication", "Replication", "can start streaming replication"],
  ["bypassrls", "Bypass row security", "ignores every RLS policy"],
] as const;
type RoleForm = { role: string; login: boolean; password: string; clearPw?: boolean; connlimit: string; validUntil: string; inRoles: string[] } & Record<(typeof ATTRS)[number][0], boolean>;

function RolesTab(p: P) {
  const { data: d, error, load } = useLoad<ObjectsData>("objects");
  const [dlg, setDlg] = useState<{ t: "edit" | "drop"; r?: RoleRow } | null>(null);
  if (!d) return error ? <LoadError error={error} retry={load} /> : <Loading label="Loading roles" />;
  const names = d.roles.map((r) => r.name);
  const close = () => setDlg(null);
  const run: Open = (t, ops, after, extra) => {
    setDlg(null);
    p.open(t, ops, after, extra);
  };
  return (
    <section>
      <h3>
        Roles <span className="dbc-faint">{d.roles.length}</span>
        {p.admin ? <V.Button size="sm" icon="plus" onClick={() => setDlg({ t: "edit" })}>New role</V.Button> : null}
      </h3>
      <Grid head={["Role", "Rights", "Member of", "Connection limit", "Valid until", ""]}>
        {d.roles.map((r) => (
          <tr key={r.name}>
            <td className="dbc-mono">{r.name}</td>
            <td className="dbc-sec-rights">
              {r.superuser ? <span className="dbc-badge is-signal">superuser</span> : null}
              {[["login", r.login], ["create db", r.createdb], ["create role", r.createrole], ["replication", r.replication], ["bypass RLS", r.bypassrls]]
                .filter((x) => x[1])
                .map((x) => <span key={x[0] as string} className="dbc-badge">{x[0]}</span>)}
            </td>
            <td className="dbc-faint">{r.member_of.join(", ") || "—"}</td>
            <td>{r.connlimit < 0 ? "unlimited" : r.connlimit}</td>
            <td className="dbc-faint">{r.valid_until || "—"}</td>
            <td className="dbc-obj-act">
              {p.admin ? (
                <span className="dbc-sec-acts">
                  <V.IconButton icon="edit" size="sm" label={"Edit role " + r.name} onClick={() => setDlg({ t: "edit", r })} />
                  {/* the role DB Studio connects as can't be dropped while it's connected: no button that can only fail */}
                  {r.self ? null : <V.IconButton icon="trash" size="sm" label={"Drop role " + r.name} onClick={() => setDlg({ t: "drop", r })} />}
                </span>
              ) : null}
            </td>
          </tr>
        ))}
      </Grid>
      <RoleDialog open={dlg?.t === "edit"} r={dlg?.r} names={names} close={close} run={run} after={load} />
      <DropRoleDialog open={dlg?.t === "drop"} r={dlg?.r} names={names} close={close} run={run} after={load} />
    </section>
  );
}

function RoleDialog(p: { open: boolean; r?: RoleRow; names: string[]; close: () => void; run: Open; after: () => void }) {
  const r = p.r;
  const init = (): RoleForm =>
    r
      ? { role: r.name, login: r.login, password: "", superuser: r.superuser, createdb: r.createdb, createrole: r.createrole, inherit: r.inherit ?? true, replication: r.replication, bypassrls: r.bypassrls, connlimit: r.connlimit < 0 ? "" : String(r.connlimit), validUntil: r.valid_until || "", inRoles: r.member_of }
      : { role: "", login: true, password: "", superuser: false, createdb: false, createrole: false, inherit: true, replication: false, bypassrls: false, connlimit: "", validUntil: "", inRoles: [] };
  const [f, setF] = useState(init);
  useEffect(() => {
    if (p.open) setF(init());
  }, [p.open, r]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (x: Partial<RoleForm>) => setF((o) => ({ ...o, ...x }));
  const limit = (s: string) => (s.trim() === "" ? -1 : Number(s));

  function submit() {
    const role = f.role.trim();
    if (!r) {
      const op: Op = { op: "create_role", role, login: f.login, superuser: f.superuser, createdb: f.createdb, createrole: f.createrole, inherit: f.inherit, replication: f.replication, bypassrls: f.bypassrls, inRoles: f.inRoles };
      if (f.password) op.password = f.password;
      if (f.connlimit.trim()) op.connlimit = limit(f.connlimit);
      if (f.validUntil.trim()) op.validUntil = f.validUntil.trim();
      return p.run("Create role " + role, [op], p.after);
    }
    const was = init();
    const alter: Op = { op: "alter_role", role: r.name };
    for (const k of ["login", ...ATTRS.map((a) => a[0])] as const) if (f[k] !== was[k]) alter[k] = f[k];
    if (f.clearPw) alter.password = null; // null = PASSWORD NULL
    else if (f.password) alter.password = f.password;
    if (f.connlimit !== was.connlimit) alter.connlimit = limit(f.connlimit);
    if (f.validUntil.trim() !== was.validUntil) alter.validUntil = f.validUntil.trim() || "infinity";
    if (role !== r.name) alter.rename = role;
    /* membership first: the rename (if any) comes last so these still use the old name */
    const ops: Op[] = [
      ...f.inRoles.filter((g) => !was.inRoles.includes(g)).map((g) => ({ op: "grant_role", role: g, member: r.name })),
      ...was.inRoles.filter((g) => !f.inRoles.includes(g)).map((g) => ({ op: "revoke_role", role: g, member: r.name })),
      ...(Object.keys(alter).length > 2 ? [alter] : []),
    ];
    if (!ops.length) return p.close();
    p.run("Change role " + r.name, ops, p.after);
  }
  return (
    <FormDialog open={p.open} title={r ? "Edit role " + r.name : "New role"} onClose={p.close} onSubmit={submit} wide>
      <Field label={r ? "Name" : "Role name"} id="dbc-sec-rname">
        <Text id="dbc-sec-rname" value={f.role} set={(v) => set({ role: v })} required />
      </Field>
      <V.Checkbox label="Can log in (a user, not just a group)" checked={f.login} onChange={(v: boolean) => set({ login: v })} />
      <V.PasswordInput label="Password" hint={r ? "Leave empty to keep the current password" : "Optional; needed to log in with password authentication"} autoComplete="new-password" showStrength disabled={!!f.clearPw} value={f.password} onChange={(e: any) => set({ password: e.target.value })} />
      {r ? <V.Checkbox label="Remove the password (password logins stop working)" checked={!!f.clearPw} onChange={(v: boolean) => set({ clearPw: v, password: "" })} /> : null}
      <fieldset className="dbc-sec-checks">
        <legend className="dbc-flabel"><b>Attributes</b></legend>
        {ATTRS.map(([k, label, hint]) => (
          <V.Checkbox key={k} label={hint ? label + " (" + hint + ")" : label} checked={f[k]} onChange={(v: boolean) => set({ [k]: v } as Partial<RoleForm>)} />
        ))}
      </fieldset>
      <div className="dbc-sec-row">
        <Field label="Connection limit" id="dbc-sec-conn" hint="empty = unlimited">
          <V.Input icon={false} id="dbc-sec-conn" type="number" min={-1} value={f.connlimit} onChange={(e) => set({ connlimit: e.target.value })} />
        </Field>
        <Field label="Password valid until" id="dbc-sec-until" hint={r ? "empty = forever" : "optional"}>
          <Text id="dbc-sec-until" value={f.validUntil} set={(v) => set({ validUntil: v })} placeholder="2027-12-31" />
        </Field>
      </div>
      <Checks label="Member of" options={p.names.filter((n) => n !== r?.name)} value={f.inRoles} set={(v) => set({ inRoles: v })} empty="No other roles" />
    </FormDialog>
  );
}

function DropRoleDialog(p: { open: boolean; r?: RoleRow; names: string[]; close: () => void; run: Open; after: () => void }) {
  const [to, setTo] = useState("");
  useEffect(() => {
    if (p.open) setTo("");
  }, [p.open]);
  if (!p.r) return null;
  const role = p.r.name;
  return (
    <FormDialog
      open={p.open}
      title={"Drop role " + role}
      onClose={p.close}
      onSubmit={() => p.run("Drop role " + role, [{ op: "drop_role", role, ...(to ? { reassignTo: to } : {}) }], p.after, { danger: true, confirmName: role })}
    >
      <p className="dbc-faint">A role that owns objects or holds privileges can’t be dropped. Reassign what it owns to another role first, and its remaining privileges are removed in this database.</p>
      <Field label="Reassign owned objects to" id="dbc-sec-reassign">
        <V.Select ariaLabel="Reassign owned objects to" options={[{ value: "", label: "Don’t reassign" }, ...p.names.filter((n) => n !== role).map((n) => ({ value: n, label: n }))]} value={to} onChange={setTo} />
      </Field>
    </FormDialog>
  );
}

/* ---------- Privileges (86, 88) ---------- */
type Grant = { grantee: string; privilege: string; grantable: boolean; column?: string };
const TABLE_PRIVS = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"];
const SCHEMA_PRIVS = ["USAGE", "CREATE"];
const COLUMN_PRIVS = ["SELECT", "INSERT", "UPDATE", "REFERENCES"];
const SCOPES = [
  { value: "table", label: "One table", privs: [...TABLE_PRIVS, "ALL"] },
  { value: "all_tables_in_schema", label: "All tables in the schema", privs: [...TABLE_PRIVS, "ALL"] },
  { value: "schema", label: "The schema itself", privs: [...SCHEMA_PRIVS, "ALL"] },
  { value: "sequence", label: "One sequence", privs: ["USAGE", "SELECT", "UPDATE", "ALL"] },
  { value: "all_sequences_in_schema", label: "All sequences in the schema", privs: ["USAGE", "SELECT", "UPDATE", "ALL"] },
  { value: "function", label: "One function", privs: ["EXECUTE", "ALL"] },
  { value: "all_functions_in_schema", label: "All functions in the schema", privs: ["EXECUTE", "ALL"] },
];
const DEFAULT_ON: Record<string, string[]> = { tables: [...TABLE_PRIVS, "ALL"], sequences: ["USAGE", "SELECT", "UPDATE", "ALL"], functions: ["EXECUTE", "ALL"] };

/* the /api/privileges shape is the server agent's: accept information_schema-style rows or {role, usage, create} rows */
const yes = (v: any) => v === true || v === "YES" || v === "t" || v === "true";
function grantsOf(list: any): Grant[] {
  return (Array.isArray(list) ? list : []).flatMap((g: any): Grant[] => {
    const grantee = String(g.grantee ?? g.role ?? g.name ?? "PUBLIC");
    const column = g.column ?? g.column_name ?? undefined;
    const priv = g.privilege ?? g.privilege_type;
    if (priv) return [{ grantee, privilege: String(priv).toUpperCase(), grantable: yes(g.grantable ?? g.is_grantable), column }];
    if (Array.isArray(g.privileges))
      return g.privileges.map((x: any) => (typeof x === "string" ? { grantee, privilege: x.toUpperCase(), grantable: yes(g.grantable), column } : { grantee, privilege: String(x.privilege ?? x.name).toUpperCase(), grantable: yes(x.grantable), column }));
    return ["usage", "create"].filter((k) => yes(g[k])).map((k) => ({ grantee, privilege: k.toUpperCase(), grantable: yes(g[k + "_grantable"] ?? g.grantable) }));
  });
}
const firstArray = (...xs: any[]) => xs.find(Array.isArray) || [];

function PrivilegesTab(p: P) {
  const { data: objs } = useLoad<ObjectsData>("objects");
  const { data: tl } = useLoad<{ tables: { schema: string; name: string; kind?: string }[] }>("tables");
  const [schema, setSchema] = useState("public");
  const [table, setTable] = useState("");
  const path = "privileges?schema=" + encodeURIComponent(schema) + (table ? "&name=" + encodeURIComponent(table) : "");
  const { data: d, error, load } = useLoad<any>(path);
  const [dlg, setDlg] = useState<"grant" | "default" | null>(null);
  const tables = tl?.tables || [];
  const schemas = userSchemas(objs, tables.map((t) => t.schema));
  const roles = ["PUBLIC", ...(objs?.roles || []).map((r) => r.name)];

  const all = d ? grantsOf(firstArray(d.table, d.tables, d.privileges, d.grants, d.rows, d.schemaPrivileges, d.schema)) : [];
  const colGrants = [...all.filter((g) => g.column), ...grantsOf(firstArray(d?.columns, d?.columnPrivileges)).filter((g) => g.column)];
  const objGrants = all.filter((g) => !g.column);
  const privs = table ? TABLE_PRIVS : SCHEMA_PRIVS;
  const grantees = [...new Set(objGrants.map((g) => g.grantee))].sort();
  const on = table ? "table" : "schema";
  const target = table ? schema + "." + table : "schema " + schema;
  const after = () => load();
  const base = { schema, ...(table ? { name: table } : {}) };
  const revoke = (g: Grant) =>
    p.open("Revoke " + g.privilege + (g.column ? " (" + g.column + ")" : "") + " on " + target + " from " + g.grantee, [{ op: "revoke", privileges: [g.privilege], on, ...base, ...(g.column ? { columns: [g.column] } : {}), from: [g.grantee] }], after, { danger: true });
  const grant = (grantee: string, privilege: string) => p.open("Grant " + privilege + " on " + target + " to " + grantee, [{ op: "grant", privileges: [privilege], on, ...base, to: [grantee] }], after);

  return (
    <section>
      <div className="dbc-sec-pick">
        <Field label="Schema" id="dbc-sec-pschema">
          <V.Select ariaLabel="Schema" filterable options={schemas} value={schema} onChange={(v: string) => { setSchema(v); setTable(""); }} />
        </Field>
        <Field label="Table" id="dbc-sec-ptable">
          <V.Select ariaLabel="Table" filterable options={[{ value: "", label: "Schema privileges" }, ...tables.filter((t) => t.schema === schema).map((t) => ({ value: t.name, label: t.name }))]} value={table} onChange={setTable} />
        </Field>
        {p.admin ? (
          <span className="dbc-obj-btns">
            <V.Button size="sm" icon="plus" onClick={() => setDlg("grant")}>Grant…</V.Button>
            <V.Button size="sm" onClick={() => setDlg("default")}>Default privileges…</V.Button>
          </span>
        ) : null}
      </div>
      {!d ? (error ? <LoadError error={error} retry={load} /> : <Loading label="Loading privileges" />) : (
        <>
          <h3>{table ? <>Table <a href={tableHash(schema, table)} className="dbc-mono">{schema}.{table}</a></> : <>Schema <span className="dbc-mono">{schema}</span></>}</h3>
          {grantees.length ? (
            <Grid head={["Grantee", ...privs]}>
              {grantees.map((who) => (
                <tr key={who}>
                  <th scope="row" className="dbc-mono">{who}</th>
                  {privs.map((pr) => {
                    const g = objGrants.find((x) => x.grantee === who && x.privilege === pr);
                    const label = (g ? "Revoke " : "Grant ") + pr + " " + (g ? "from " : "to ") + who;
                    const mark = g ? <><V.Icon name="check" size={14} />{g.grantable ? <span className="dbc-faint" title="with grant option">+</span> : null}</> : <span className="dbc-faint">—</span>;
                    return (
                      <td key={pr} className="dbc-sec-cell">
                        {p.admin ? <button type="button" className={"dbc-sec-cellbtn" + (g ? " is-on" : "")} aria-label={label} title={label} onClick={() => (g ? revoke(g) : grant(who, pr))}>{mark}</button> : <span aria-label={g ? pr + (g.grantable ? " with grant option" : "") : "no " + pr}>{mark}</span>}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </Grid>
          ) : <p className="dbc-faint">No explicit privileges: only the owner (and superusers) can use it.</p>}
          {table ? (
            <>
              <h3>Column privileges <span className="dbc-faint">{colGrants.length}</span></h3>
              {colGrants.length ? (
                <Grid head={["Grantee", "Column", "Privilege", "Grant option", ""]}>
                  {colGrants.map((g, i) => (
                    <tr key={i}>
                      <td className="dbc-mono">{g.grantee}</td>
                      <td className="dbc-mono">{g.column}</td>
                      <td>{g.privilege}</td>
                      <td>{g.grantable ? "yes" : "no"}</td>
                      <td className="dbc-obj-act">{p.admin ? <V.Button size="sm" variant="ghost" onClick={() => revoke(g)}>Revoke</V.Button> : null}</td>
                    </tr>
                  ))}
                </Grid>
              ) : <p className="dbc-faint">No column-level grants.</p>}
            </>
          ) : null}
          <p className="dbc-faint">Click a cell to grant or revoke one privilege; every change shows its SQL first. “+” means the grantee may grant it on.</p>
        </>
      )}
      <GrantDialog open={dlg === "grant"} schema={schema} table={table} schemas={schemas} roles={roles} close={() => setDlg(null)} run={(t, ops) => { setDlg(null); p.open(t, ops, after); }} />
      <DefaultPrivDialog open={dlg === "default"} schema={schema} schemas={schemas} roles={roles} close={() => setDlg(null)} run={(t, ops) => { setDlg(null); p.open(t, ops, after); }} />
    </section>
  );
}

function GrantDialog(p: { open: boolean; schema: string; table: string; schemas: string[]; roles: string[]; close: () => void; run: (t: string, ops: Op[]) => void }) {
  const init = () => ({ scope: p.table ? "table" : "schema", schema: p.schema, name: p.table, privs: [] as string[], columns: "", to: [] as string[], option: false });
  const [f, setF] = useState(init);
  useEffect(() => {
    if (p.open) setF(init());
  }, [p.open]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (x: Partial<ReturnType<typeof init>>) => setF((o) => ({ ...o, ...x }));
  const scope = SCOPES.find((s) => s.value === f.scope)!;
  const named = ["table", "sequence", "function"].includes(f.scope);
  const colsOk = f.scope === "table" && f.privs.length > 0 && f.privs.every((x) => COLUMN_PRIVS.includes(x));
  function submit() {
    if (!f.privs.length || !f.to.length || (f.option && f.to.includes("PUBLIC"))) return;
    const privileges = f.privs.includes("ALL") ? ["ALL"] : f.privs; // ALL can't be mixed with others
    const fn = f.scope === "function" ? /^\s*([^(]+?)\s*(?:\((.*)\))?\s*$/.exec(f.name) : null; // "fn(integer)" → name + args
    const columns = colsOk ? f.columns.split(",").map((c) => c.trim()).filter(Boolean) : [];
    const op: Op = { op: "grant", privileges, on: f.scope, schema: f.schema, ...(fn ? { name: fn[1], ...(fn[2] != null ? { args: fn[2] } : {}) } : named ? { name: f.name.trim() } : {}), ...(columns.length ? { columns } : {}), to: f.to, ...(f.option ? { withGrantOption: true } : {}) };
    p.run("Grant " + privileges.join(", ") + " to " + f.to.join(", "), [op]);
  }
  return (
    <FormDialog open={p.open} title="Grant privileges" onClose={p.close} onSubmit={submit} wide>
      <div className="dbc-sec-row">
        <Field label="On" id="dbc-sec-gscope">
          <V.Select ariaLabel="Grant on" options={SCOPES} value={f.scope} onChange={(v: string) => set({ scope: v, privs: [] })} />
        </Field>
        <Field label="Schema" id="dbc-sec-gschema">
          <Text id="dbc-sec-gschema" value={f.schema} set={(v) => set({ schema: v })} list="dbc-sec-schemas" required />
        </Field>
        {named ? (
          <Field label={f.scope === "function" ? "Function" : f.scope === "sequence" ? "Sequence" : "Table"} id="dbc-sec-gname" hint={f.scope === "function" ? "with argument types, e.g. fn(integer)" : undefined}>
            <Text id="dbc-sec-gname" value={f.name} set={(v) => set({ name: v })} required />
          </Field>
        ) : null}
      </div>
      <datalist id="dbc-sec-schemas">{p.schemas.map((s) => <option key={s} value={s} />)}</datalist>
      <Checks label="Privileges" options={scope.privs} value={f.privs} set={(v) => set({ privs: v })} />
      {f.scope === "table" ? (
        <Field label="Only these columns" id="dbc-sec-gcols" hint={colsOk ? "optional, comma-separated" : "only for SELECT, INSERT, UPDATE, REFERENCES"}>
          <V.Input icon={false} id="dbc-sec-gcols" className="dbc-mono" disabled={!colsOk} value={f.columns} onChange={(e) => set({ columns: e.target.value })} placeholder="id, name" />
        </Field>
      ) : null}
      <Checks label="To" options={p.roles} value={f.to} set={(v) => set({ to: v })} />
      <V.Checkbox label="With grant option (they may grant it to others)" checked={f.option} onChange={(v: boolean) => set({ option: v })} />
      {!f.privs.length || !f.to.length ? <p className="dbc-faint">Pick at least one privilege and one role.</p> : null}
      {f.privs.includes("ALL") && f.privs.length > 1 ? <p className="dbc-faint">ALL already includes the others: only ALL is granted.</p> : null}
      {f.option && f.to.includes("PUBLIC") ? <p className="dbc-sec-note">The grant option can’t go to PUBLIC: untick one of them.</p> : null}
    </FormDialog>
  );
}

function DefaultPrivDialog(p: { open: boolean; schema: string; schemas: string[]; roles: string[]; close: () => void; run: (t: string, ops: Op[]) => void }) {
  const init = () => ({ schema: p.schema, forRole: "", grant: true, on: "tables", privs: [] as string[], roles: [] as string[] });
  const [f, setF] = useState(init);
  useEffect(() => {
    if (p.open) setF(init());
  }, [p.open]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (x: Partial<ReturnType<typeof init>>) => setF((o) => ({ ...o, ...x }));
  function submit() {
    if (!f.privs.length || !f.roles.length) return;
    const op: Op = { op: "default_privileges", schema: f.schema, ...(f.forRole ? { forRole: f.forRole } : {}), grant: f.grant, privileges: f.privs.includes("ALL") ? ["ALL"] : f.privs, on: f.on, roles: f.roles };
    p.run((f.grant ? "Default grant on new " : "Default revoke on new ") + f.on + " in " + f.schema, [op]);
  }
  return (
    <FormDialog open={p.open} title="Default privileges" onClose={p.close} onSubmit={submit} wide>
      <p className="dbc-faint">Applies to objects created later in this schema (by the chosen role), not to existing ones.</p>
      <div className="dbc-sec-row">
        <Field label="Schema" id="dbc-sec-dschema">
          <Text id="dbc-sec-dschema" value={f.schema} set={(v) => set({ schema: v })} list="dbc-sec-schemas" required />
        </Field>
        <Field label="Objects created by" id="dbc-sec-dfor">
          <V.Select ariaLabel="Objects created by" options={[{ value: "", label: "The console’s database user" }, ...p.roles.filter((r) => r !== "PUBLIC").map((r) => ({ value: r, label: r }))]} value={f.forRole} onChange={(v: string) => set({ forRole: v })} />
        </Field>
      </div>
      <div className="dbc-sec-row">
        <V.SegmentedControl options={["Grant", "Revoke"]} value={f.grant ? "Grant" : "Revoke"} onChange={(v: string) => set({ grant: v === "Grant" })} label="Grant or revoke" />
        <V.SegmentedControl options={["tables", "sequences", "functions"]} value={f.on} onChange={(v: string) => set({ on: v, privs: [] })} label="Object type" />
      </div>
      <Checks label="Privileges" options={DEFAULT_ON[f.on]} value={f.privs} set={(v) => set({ privs: v })} />
      <Checks label={f.grant ? "To" : "From"} options={p.roles} value={f.roles} set={(v) => set({ roles: v })} />
    </FormDialog>
  );
}

/* ---------- Row security (87) ---------- */
/* Copy of ddl.mjs POLICY_TEMPLATES (keep ids and text in sync). "read_all+owner_only" is the UI's read-all, write-own pair. */
type Tpl = { id: string; label: string; description: string; command: string; permissive: boolean; using: string; check: string };
const POLICY_TEMPLATES: Tpl[] = [
  { id: "owner_only", label: "Owner only", description: "Each user sees and changes only rows where {col} is their role name.", command: "ALL", permissive: true, using: "{col} = current_user", check: "{col} = current_user" },
  { id: "read_all", label: "Read all", description: "Everyone may read every row. Add Owner only as well for read-all, write-owner.", command: "SELECT", permissive: true, using: "true", check: "" },
  { id: "tenant", label: "Tenant isolation", description: "Only rows where {col} matches the app.tenant setting (SET app.tenant = '…' per session); fails if it is not set.", command: "ALL", permissive: true, using: "{col} = current_setting('app.tenant')", check: "{col} = current_setting('app.tenant')" },
  { id: "deny_all", label: "Deny all", description: "A restrictive policy that blocks every row, whatever other policies allow.", command: "ALL", permissive: false, using: "false", check: "false" },
  { id: "authenticated_read", label: "Authenticated read", description: "Reading is allowed once the app has set app.user_id for the session.", command: "SELECT", permissive: true, using: "nullif(current_setting('app.user_id', true), '') is not null", check: "" },
];
const READ_ALL_WRITE_OWN = "read_all+owner_only";
const tplOf = (id: string) => (id === READ_ALL_WRITE_OWN ? { ...POLICY_TEMPLATES[0], id, label: "Read all, write own", description: "Everyone reads every row; only the role named in {col} may insert, change or delete it. Creates two policies (Owner only + Read all)." } : POLICY_TEMPLATES.find((x) => x.id === id));
const COMMANDS = ["ALL", "SELECT", "INSERT", "UPDATE", "DELETE"];
type RlsTable = { schema: string; name: string; rls: boolean; force: boolean };
type Policy = { schema: string; table: string; name: string; permissive: boolean; roles: string[]; command: string; using: string | null; check: string | null };

function RlsTab(p: P) {
  const { data: objs } = useLoad<ObjectsData>("objects");
  const [d, setD] = useState<{ tables: RlsTable[]; policies: Policy[] } | null>(null);
  const [error, setError] = useState("");
  const [sel, setSel] = useState<string>("");
  const [q, setQ] = useState("");
  const [dlg, setDlg] = useState<{ pol?: Policy } | null>(null);
  async function load() {
    try {
      setD(await api<{ tables: RlsTable[]; policies: Policy[] }>("rls"));
      setError("");
    } catch (e: any) {
      setError(e.message);
    }
  }
  useEffect(() => {
    load();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  if (!d) return error ? <Failed error={error} retry={load} /> : <Loading label="Loading row security" />;
  const count = (t: RlsTable) => d.policies.filter((x) => x.schema === t.schema && x.table === t.name).length;
  const shown = d.tables.filter((t) => !q || (t.schema + "." + t.name).toLowerCase().includes(q.toLowerCase()));
  const cur = d.tables.find((t) => t.schema + "." + t.name === sel);
  const pols = cur ? d.policies.filter((x) => x.schema === cur.schema && x.table === cur.name) : [];
  const roles = (objs?.roles || []).map((r) => r.name);
  const rls = (t: RlsTable, enabled: boolean, force: boolean) =>
    p.open((enabled ? "Enable" : "Disable") + " row security on " + t.name + (force ? " (forced)" : ""), [{ op: "set_rls", schema: t.schema, name: t.name, enabled, force }], load, enabled ? undefined : { danger: true });

  return (
    <section>
      <div className="dbc-toolbar is-flat">
        <V.SearchInput value={q} onChange={setQ} placeholder="Filter tables" label="Filter tables" debounce={0} />
      </div>
      <Grid head={["Table", "Row security", "Forced", "Policies", ""]} num={[3]}>
        {shown.map((t) => {
          const key = t.schema + "." + t.name;
          const n = count(t);
          return (
            <tr key={key} className={key === sel ? "is-selected" : undefined}>
              <td><a href={tableHash(t.schema, t.name)}><span className="dbc-faint">{t.schema}.</span>{t.name}</a></td>
              <td>{t.rls ? <span className="dbc-badge is-ok">enabled</span> : <span className="dbc-faint">off</span>}</td>
              <td>{t.force ? <span className="dbc-badge">forced</span> : <span className="dbc-faint">—</span>}</td>
              <td className="dbc-num">{n}{t.rls && !n ? <span className="dbc-badge is-signal" title="Only the owner and superusers see rows">no policies</span> : null}</td>
              <td className="dbc-obj-act"><V.Button size="sm" variant="ghost" aria-pressed={key === sel} onClick={() => setSel(key === sel ? "" : key)}>{key === sel ? "Close" : "Policies"}</V.Button></td>
            </tr>
          );
        })}
      </Grid>
      {!shown.length ? <p className="dbc-faint">No tables{q ? " match" : ""}.</p> : null}
      {cur ? (
        <div className="dbc-sec-panel">
          <h3><span className="dbc-mono">{sel}</span></h3>
          <div className="dbc-sec-row">
            <V.Toggle label="Row-level security" checked={cur.rls} disabled={!p.admin} onChange={(v: boolean) => rls(cur, v, cur.force)} />
            <V.Toggle label="Also for the table owner (force)" checked={cur.force} disabled={!p.admin} onChange={(v: boolean) => rls(cur, cur.rls, v)} />
          </div>
          {cur.rls && !pols.length ? <p className="dbc-sec-note">Row security is on with no policies: nobody but the owner and superusers sees any row.</p> : null}
          {!cur.rls && pols.length ? <p className="dbc-sec-note">These policies exist but aren’t enforced until row security is enabled.</p> : null}
          <h3>
            Policies <span className="dbc-faint">{pols.length}</span>
            {p.admin ? <V.Button size="sm" icon="plus" onClick={() => setDlg({})}>New policy</V.Button> : null}
          </h3>
          {pols.length ? (
            <Grid head={["Policy", "Command", "Type", "Roles", "Using", "Check", ""]}>
              {pols.map((x) => (
                <tr key={x.name}>
                  <td className="dbc-mono">{x.name}</td>
                  <td>{x.command}</td>
                  <td>{x.permissive ? "permissive" : <span className="dbc-badge is-signal">restrictive</span>}</td>
                  <td className="dbc-faint">{x.roles.join(", ")}</td>
                  <td className="dbc-sec-expr">{x.using || "—"}</td>
                  <td className="dbc-sec-expr">{x.check || "—"}</td>
                  <td className="dbc-obj-act">
                    {p.admin ? (
                      <span className="dbc-sec-acts">
                        <V.IconButton icon="edit" size="sm" label={"Edit policy " + x.name} onClick={() => setDlg({ pol: x })} />
                        <V.IconButton icon="trash" size="sm" label={"Drop policy " + x.name} onClick={() => p.open("Drop policy " + x.name, [{ op: "drop_policy", schema: cur.schema, name: cur.name, policy: x.name }], load, { danger: true })} />
                      </span>
                    ) : null}
                  </td>
                </tr>
              ))}
            </Grid>
          ) : <p className="dbc-faint">No policies on this table.</p>}
          <PolicyDialog open={!!dlg} t={cur} pol={dlg?.pol} roles={roles} close={() => setDlg(null)} run={(title, ops) => { setDlg(null); p.open(title, ops, load); }} />
        </div>
      ) : null}
    </section>
  );
}

function PolicyDialog(p: { open: boolean; t: RlsTable; pol?: Policy; roles: string[]; close: () => void; run: (t: string, ops: Op[]) => void }) {
  const pol = p.pol;
  const init = () => ({ tpl: "", col: "", name: pol?.name || "", command: pol?.command || "ALL", permissive: pol ? pol.permissive : true, roles: pol ? pol.roles.filter((r) => r !== "public") : [] as string[], using: pol?.using || "", check: pol?.check || "" });
  const [f, setF] = useState(init);
  useEffect(() => {
    if (p.open) setF(init());
  }, [p.open, pol]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (x: Partial<ReturnType<typeof init>>) => setF((o) => ({ ...o, ...x }));
  const tpl = tplOf(f.tpl);
  const fill = (s: string, col: string) => (col.trim() ? s.split("{col}").join(quoteIdent(col.trim())) : s);
  function pick(id: string) {
    const t = tplOf(id);
    if (!t) return set({ tpl: "" });
    set({ tpl: id, command: t.command, permissive: t.permissive, using: fill(t.using, f.col), check: fill(t.check, f.col), name: f.name || p.t.name + "_" + id });
  }
  /* the column fills {col} in the template's expressions */
  function setCol(col: string) {
    set({ col, ...(tpl ? { using: fill(tpl.using, col), check: fill(tpl.check, col) } : {}) });
  }
  const needsCol = !!tpl && /\{col\}/.test(tpl.using + tpl.check);
  const noCheck = f.command === "SELECT" || f.command === "DELETE";
  const noUsing = f.command === "INSERT";
  function submit() {
    if (needsCol && !f.col.trim()) return;
    const base = { schema: p.t.schema, name: p.t.name };
    const roles = f.roles.length ? f.roles : ["PUBLIC"];
    if (pol) {
      const op: Op = { op: "alter_policy", ...base, policy: pol.name };
      if (f.name.trim() !== pol.name) op.rename = f.name.trim();
      if (f.roles.join() !== init().roles.join()) op.roles = f.roles; // [] = TO PUBLIC
      if (!noUsing && f.using !== (pol.using || "")) op.using = f.using;
      if (!noCheck && f.check !== (pol.check || "")) op.check = f.check;
      if (Object.keys(op).length <= 4) return p.close();
      return p.run("Change policy " + pol.name, [op]);
    }
    const ops: Op[] = [{ op: "create_policy", ...base, policy: f.name.trim(), command: f.command, permissive: f.permissive, roles, ...(!noUsing && f.using.trim() ? { using: f.using } : {}), ...(!noCheck && f.check.trim() ? { check: f.check } : {}) }];
    if (f.tpl === READ_ALL_WRITE_OWN) ops.push({ op: "create_policy", ...base, policy: f.name.trim() + "_read", command: "SELECT", permissive: true, roles, using: "true" });
    p.run("Create policy " + f.name.trim(), ops);
  }
  return (
    <FormDialog open={p.open} title={pol ? "Edit policy " + pol.name : "New policy on " + p.t.name} onClose={p.close} onSubmit={submit} wide>
      {!pol ? (
        <div className="dbc-sec-row">
          <Field label="Start from" id="dbc-sec-tpl">
            <V.Select ariaLabel="Policy template" options={[{ value: "", label: "Custom" }, ...[...POLICY_TEMPLATES.map((t) => t.id), READ_ALL_WRITE_OWN].map((id) => { const t = tplOf(id)!; return { value: id, label: t.label, description: t.description.replace(/\{col\}/g, "a column") }; })]} value={f.tpl} onChange={pick} />
          </Field>
          {needsCol ? (
            <Field label="Column" id="dbc-sec-tcol" hint="fills {col}">
              <Text id="dbc-sec-tcol" value={f.col} set={setCol} required />
            </Field>
          ) : null}
        </div>
      ) : null}
      {tpl ? <p className="dbc-faint">{tpl.description.replace(/\{col\}/g, f.col.trim() || "a column")}</p> : null}
      <div className="dbc-sec-row">
        <Field label="Policy name" id="dbc-sec-pname">
          <Text id="dbc-sec-pname" value={f.name} set={(v) => set({ name: v })} required />
        </Field>
        <Field label="Command" id="dbc-sec-pcmd" hint={pol ? "can’t change: drop and recreate" : undefined}>
          {pol ? <V.Input icon={false} id="dbc-sec-pcmd" value={f.command} disabled /> : <V.Select ariaLabel="Command" options={COMMANDS} value={f.command} onChange={(v: string) => set({ command: v })} />}
        </Field>
      </div>
      {!pol ? <V.Checkbox label="Restrictive (must pass in addition to the permissive policies)" checked={!f.permissive} onChange={(v: boolean) => set({ permissive: !v })} /> : null}
      <Checks label="Roles" options={p.roles} value={f.roles} set={(v) => set({ roles: v })} empty="No roles" />
      <p className="dbc-faint">No role ticked = everyone (PUBLIC).</p>
      {!noUsing ? <V.Textarea className="dbc-sec-code" label="Using (which existing rows are visible / affected)" value={f.using} rows={2} onChange={(e: any) => set({ using: e.target.value })} placeholder="owner = current_user" /> : null}
      {!noCheck ? <V.Textarea className="dbc-sec-code" label="With check (which new or changed rows are allowed)" value={f.check} rows={2} onChange={(e: any) => set({ check: e.target.value })} placeholder="owner = current_user" /> : null}
    </FormDialog>
  );
}

/* ---------- Extensions (89) ---------- */
function ExtensionsTab(p: P) {
  const { data: d, error, load } = useLoad<ObjectsData>("objects");
  const [q, setQ] = useState("");
  const [dlg, setDlg] = useState<{ t: "install" | "update" | "drop"; e: Ext } | null>(null);
  if (!d) return error ? <LoadError error={error} retry={load} /> : <Loading label="Loading extensions" />;
  const match = (e: Ext) => !q || (e.name + " " + (e.comment || "")).toLowerCase().includes(q.toLowerCase());
  const avail = d.available.filter(match);
  const run: Open = (t, ops, after, extra) => {
    setDlg(null);
    p.open(t, ops, after, extra);
  };
  return (
    <section>
      <h3>Installed <span className="dbc-faint">{d.extensions.length}</span></h3>
      <Grid head={["Extension", "Version", "Schema", "Description", ""]}>
        {d.extensions.map((e) => (
          <tr key={e.name}>
            <td className="dbc-mono">{e.name}</td>
            <td>{e.version}{e.default_version && e.default_version !== e.version ? <span className="dbc-badge is-signal">{e.default_version} available</span> : null}</td>
            <td className="dbc-faint">{e.schema}</td>
            <td className="dbc-faint">{e.comment || ""}</td>
            <td className="dbc-obj-act">
              {p.admin ? (
                <span className="dbc-sec-acts">
                  {e.default_version && e.default_version !== e.version ? <V.Button size="sm" variant="ghost" onClick={() => setDlg({ t: "update", e })}>Update</V.Button> : null}
                  <V.IconButton icon="trash" size="sm" label={"Drop extension " + e.name} onClick={() => setDlg({ t: "drop", e })} />
                </span>
              ) : null}
            </td>
          </tr>
        ))}
      </Grid>
      <h3>Available <span className="dbc-faint">{d.available.length}</span></h3>
      <div className="dbc-toolbar is-flat">
        <V.SearchInput value={q} onChange={setQ} placeholder="Search extensions" label="Search extensions" debounce={0} />
      </div>
      {avail.length ? (
        <Grid head={["Extension", "Version", "Description", ""]}>
          {avail.map((e) => (
            <tr key={e.name}>
              <td className="dbc-mono">{e.name}</td>
              <td>{e.version}</td>
              <td className="dbc-faint">{e.comment || ""}</td>
              <td className="dbc-obj-act">{p.admin ? <V.Button size="sm" variant="ghost" onClick={() => setDlg({ t: "install", e })}>Install</V.Button> : null}</td>
            </tr>
          ))}
        </Grid>
      ) : <p className="dbc-faint">{q ? "Nothing matches." : "Every available extension is installed."}</p>}
      <ExtDialog dlg={dlg} schemas={userSchemas(d)} close={() => setDlg(null)} run={(t, ops, extra) => run(t, ops, load, extra)} />
    </section>
  );
}

function ExtDialog(p: { dlg: { t: "install" | "update" | "drop"; e: Ext } | null; schemas: string[]; close: () => void; run: (t: string, ops: Op[], extra?: { danger?: boolean; confirmName?: string }) => void }) {
  const [schema, setSchema] = useState("");
  const [version, setVersion] = useState("");
  const [cascade, setCascade] = useState(false);
  useEffect(() => {
    setSchema("");
    setVersion("");
    setCascade(false);
  }, [p.dlg]);
  const t = p.dlg?.t, e = p.dlg?.e;
  function submit() {
    if (!e) return;
    const v = version.trim();
    if (t === "install") p.run("Install " + e.name, [{ op: "create_extension", name: e.name, ...(schema ? { schema } : {}), ...(v ? { version: v } : {}), cascade }]);
    else if (t === "update") p.run("Update " + e.name, [{ op: "update_extension", name: e.name, ...(v ? { version: v } : {}) }]);
    else p.run("Drop extension " + e.name + (cascade ? " (cascade)" : ""), [{ op: "drop_extension", name: e.name, cascade }], { danger: true, confirmName: e.name });
  }
  return (
    <FormDialog open={!!p.dlg} title={(t === "install" ? "Install " : t === "update" ? "Update " : "Drop extension ") + (e?.name || "")} onClose={p.close} onSubmit={submit}>
      {t === "install" ? (
        <Field label="Schema" id="dbc-sec-eschema" hint="empty = the default (usually public)">
          <V.Select ariaLabel="Schema" options={[{ value: "", label: "Default" }, ...p.schemas.map((s) => ({ value: s, label: s }))]} value={schema} onChange={setSchema} />
        </Field>
      ) : null}
      {t !== "drop" ? (
        <Field label="Version" id="dbc-sec-ever" hint={"empty = " + (t === "install" ? e?.version || "default" : "the newest installed on the server")}>
          <Text id="dbc-sec-ever" value={version} set={setVersion} />
        </Field>
      ) : <p className="dbc-faint">Drops the extension’s functions, types and tables. Data stored in them is lost.</p>}
      {t !== "update" ? <V.Checkbox label={t === "install" ? "Also install the extensions it needs (cascade)" : "Cascade: also drop everything that uses it (columns, views, functions)"} checked={cascade} onChange={setCascade} /> : null}
      {t === "drop" && cascade ? <V.Alert tone="warning">Cascade drops columns and objects in your tables that use this extension. The preview lists what goes.</V.Alert> : null}
    </FormDialog>
  );
}

/* ---------- Connection (90) ---------- */
type ConnInfo = { host: string; port: number | string; database: string; user: string; serverVersion: string; ssl?: { in_use: boolean; version?: string | null; cipher?: string | null } | null; sslMode?: string | null; dsn: string; psql: string };
/* the server never sends the password; strip a user:password@ anyway */
const noPassword = (s: string) => String(s || "").replace(/\/\/([^:@/\s]+):[^@\s]*@/g, "//$1@").replace(/PGPASSWORD=\S+\s*/g, "");

function ConnectionTab() {
  const { data: d, error, load } = useLoad<ConnInfo>("conninfo");
  if (!d) return error ? <LoadError error={error} retry={load} /> : <Loading label="Loading connection details" />;
  const ssl = d.ssl?.in_use ? ["on", d.ssl.version, d.ssl.cipher].filter(Boolean).join(", ") : "off";
  return (
    <section className="dbc-sec-conn">
      <h3>Connection</h3>
      <V.KeyValueList
        items={[
          { label: "Host", value: d.host, mono: true },
          { label: "Port", value: String(d.port), mono: true },
          { label: "Database", value: d.database, mono: true },
          { label: "User", value: d.user, mono: true },
          { label: "Server version", value: d.serverVersion },
          { label: "SSL", value: ssl },
          { label: "SSL mode", value: d.sslMode || "not set" },
        ]}
      />
      {d.ssl && !d.ssl.in_use ? <p className="dbc-sec-note">The console’s connection isn’t encrypted. That’s fine on a private Docker network; anywhere else, use sslmode=require or stronger.</p> : null}
      <h3>Connection string</h3>
      <div className="dbc-sec-copy">
        <pre className="dbc-pre">{noPassword(d.dsn)}</pre>
        <V.CopyButton text={noPassword(d.dsn)} label="Copy connection string" />
      </div>
      <h3>psql</h3>
      <div className="dbc-sec-copy">
        <pre className="dbc-pre">{noPassword(d.psql)}</pre>
        <V.CopyButton text={noPassword(d.psql)} label="Copy psql command" />
      </div>
      <p className="dbc-faint">No password is shown: psql asks for it (or reads ~/.pgpass / PGPASSWORD).</p>
      <h3>Where to connect from</h3>
      <ul className="dbc-sec-hints">
        <li>Inside Docker Compose: other containers reach Postgres at the host above (the <code>postgres</code> service name).</li>
        <li>From your machine: Postgres isn’t published by default. Use <code>docker compose exec postgres psql -U {d.user} {d.database}</code>, or publish the port on 127.0.0.1 only and use <code>127.0.0.1</code> as host.</li>
      </ul>
    </section>
  );
}

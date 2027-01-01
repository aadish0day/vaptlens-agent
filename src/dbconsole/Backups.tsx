/* Database → Backups: download with options, scheduled backups kept on the server, restore, branches, and
   point-in-time recovery status. */
import React, { useCallback, useEffect, useState } from "react";
import * as V from "@/ui";
import { browserSave } from "@/app/lib/save";
import { api, cancelled, fmtN } from "./api";
import { Field } from "./Schema";
import type { Ctx } from "./Studio";

type BackupFile = { name: string; bytes: number; at: string };
type Backups = { configured: boolean; dir: string; hours: number; keep: number; running: boolean; files: BackupFile[] };
type Branches = { main: string; current: string; branches: { name: string; bytes: string; note: string }[] };
type Wal = {
  settings: Record<string, string>;
  archiver: { archived_count: string; last_archived_wal: string | null; last_archived_time: string | null; failed_count: string; last_failed_time: string | null } | null;
  current: { lsn: string; file: string } | null;
  slots: { slot_name: string; slot_type: string; active: boolean }[];
  verdict: "off" | "on" | "failing";
};

const size = (b: number | string) => {
  let n = Number(b);
  for (const u of ["B", "kB", "MB", "GB"]) {
    if (n < 1024 || u === "GB") return (u === "B" ? n : n.toFixed(n < 10 ? 1 : 0)) + " " + u;
    n /= 1024;
  }
  return "";
};
/* restored_20261217_1404: local date and time, so two restores on one day don't collide */
const restoredName = () => {
  const d = new Date(), z = (n: number) => String(n).padStart(2, "0");
  return `restored_${d.getFullYear()}${z(d.getMonth() + 1)}${z(d.getDate())}_${z(d.getHours())}${z(d.getMinutes())}`;
};
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "never");
const HOURS = [
  { value: "0", label: "Off" },
  { value: "1", label: "Every hour" },
  { value: "6", label: "Every 6 hours" },
  { value: "12", label: "Every 12 hours" },
  { value: "24", label: "Daily" },
  { value: "168", label: "Weekly" },
];

/* GET a dump and hand it to the browser as a file. ponytail: the whole dump is held in memory; a streamed download
   (a plain link) would need the session cookie on a GET without the JSON helpers, which is fine, but loses errors */
export async function downloadDump(ctx: Ctx, url: string) {
  const res = await fetch(url);
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || "Backup failed (" + res.status + ")");
  const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") || "")?.[1] || "backup.sql";
  browserSave(ctx, name, await res.blob());
}

export function BackupsView(props: { ctx: Ctx }) {
  const { ctx } = props;
  const admin = ctx.session.user.role === "admin" && !ctx.session.envReadOnly;
  const [tick, setTick] = useState(0); // a restore into a new database adds a branch
  const restored = () => setTick((t) => t + 1);
  return (
    <div className="dbc-settings">
      {ctx.session.user.role === "admin" ? <Download ctx={ctx} /> : null /* dumps hold password hashes: admins only */}
      <Scheduled ctx={ctx} admin={admin} onRestored={restored} />
      {admin ? <Restore ctx={ctx} onRestored={restored} /> : null}
      <BranchList key={tick} ctx={ctx} admin={admin} />
      <Pitr />
    </div>
  );
}

function Download(props: { ctx: Ctx }) {
  const { ctx } = props;
  const [format, setFormat] = useState("plain");
  const [scope, setScope] = useState("all");
  const [clean, setClean] = useState(false);
  const [inserts, setInserts] = useState(false);
  const [tables, setTables] = useState("");
  const [busy, setBusy] = useState(false);
  const qs = new URLSearchParams({ format, scope, ...(clean ? { clean: "1" } : {}), ...(inserts && format === "plain" ? { inserts: "1" } : {}), ...(tables.trim() ? { tables: tables.replace(/\s+/g, "") } : {}) });
  return (
    <section className="dbc-set">
      <h3>Download a backup</h3>
      <p className="dbc-muted">
        A pg_dump of <b>{ctx.session.database.db}</b>. Plain SQL opens in any editor and restores with <code>psql</code>; custom format is compressed and restores with <code>pg_restore</code> (or below).
      </p>
      <div className="dbc-optgrid">
        <Field label="Format" id="dbc-bk-format">
          <V.Select ariaLabel="Format" options={[{ value: "plain", label: "Plain SQL (.sql)" }, { value: "custom", label: "Custom, compressed (.dump)" }]} value={format} onChange={setFormat} />
        </Field>
        <Field label="Contents" id="dbc-bk-scope">
          <V.Select ariaLabel="Contents" options={[{ value: "all", label: "Structure and data" }, { value: "schema", label: "Structure only" }, { value: "data", label: "Data only" }]} value={scope} onChange={setScope} />
        </Field>
        <Field label="Tables" id="dbc-bk-tables" hint="empty = all; schema.name, comma-separated">
          <V.Input icon={false} id="dbc-bk-tables" className="dbc-mono" placeholder="public.vl_scans, public.vl_tickets" value={tables} onChange={(e) => setTables(e.target.value)} />
        </Field>
      </div>
      <div className="dbc-row">
        <V.Checkbox label="Drop objects before recreating them (for restoring over a database)" checked={clean && scope !== "data"} disabled={scope === "data"} onChange={setClean} />
      </div>
      <div className="dbc-row">
        <V.Checkbox label="Data as INSERT statements instead of COPY (slower; loads into other databases)" checked={inserts && format === "plain"} disabled={format !== "plain"} onChange={setInserts} />
      </div>
      <V.Button
        icon="download"
        loading={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await downloadDump(ctx, "/api/backup?" + qs.toString());
          } catch (e: any) {
            ctx.toast({ title: "Backup failed", message: e.message, tone: "danger" });
          }
          setBusy(false);
        }}
      >
        Download
      </V.Button>
    </section>
  );
}

function Scheduled(props: { ctx: Ctx; admin: boolean; onRestored: () => void }) {
  const { ctx, admin } = props;
  const [d, setD] = useState<Backups | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");
  const [hours, setHours] = useState("0");
  const [keep, setKeep] = useState(7);
  const [restoring, setRestoring] = useState<string | null>(null);
  const load = useCallback(() => api<Backups>("backups").then((r) => { setD(r); setHours(String(r.hours)); setKeep(r.keep); }, (e) => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);
  async function act(body: any, done: string) {
    setBusy(body.action + (body.name || ""));
    try {
      const r = await api<Backups>("backups", body);
      setD(r);
      ctx.toast({ title: done });
    } catch (e: any) {
      if (!cancelled(e)) ctx.toast({ title: "Couldn’t do that", message: e.message, tone: "danger" });
    }
    setBusy("");
  }
  return (
    <section className="dbc-set">
      <h3>
        Scheduled backups
        {admin && d?.configured ? <V.Button size="sm" icon="play" loading={busy === "run"} onClick={() => act({ action: "run" }, "Backup made")}>Back up now</V.Button> : null}
      </h3>
      {err ? <V.Alert tone="error">{err}</V.Alert> : !d ? (
        <V.Spinner size={16} label="Loading backups" />
      ) : !d.configured ? (
        <p className="dbc-muted">Not set up: set <code>DBCONSOLE_BACKUP_DIR</code> to a folder DB Studio can write to. The Docker setup keeps them in the <code>dbconsole-backups</code> volume.</p>
      ) : (
        <>
          <p className="dbc-muted">Compressed dumps of <b>{ctx.session.mainDb}</b> kept in <code>{d.dir}</code> on the server. The oldest are removed once there are more than the number to keep.</p>
          {admin ? (
            <form className="dbc-row" onSubmit={(e) => { e.preventDefault(); act({ action: "schedule", hours: Number(hours), keep }, Number(hours) ? "Schedule saved" : "Scheduled backups off"); }}>
              <V.Select className="dbc-w-sm" ariaLabel="How often" options={HOURS} value={hours} onChange={setHours} />
              <label className="dbc-inline">
                keep
                <V.Input icon={false} type="number" min={1} max={365} className="dbc-num-sm" aria-label="Backups to keep" value={keep} onChange={(e) => setKeep(Number(e.target.value))} />
              </label>
              <V.Button type="submit" size="sm" loading={busy === "schedule"} disabled={String(d.hours) === hours && d.keep === keep}>Save</V.Button>
            </form>
          ) : (
            <p className="dbc-faint">{d.hours ? `${HOURS.find((h) => h.value === String(d.hours))?.label}, keeping ${d.keep}.` : "No schedule."}</p>
          )}
          {d.files.length ? (
            <div className="dbc-gridwrap is-boxed">
              <table className="dbc-grid dbc-users">
                <thead><tr><th>File</th><th>Made</th><th>Size</th><th><span className="vl-sr">Actions</span></th></tr></thead>
                <tbody>
                  {d.files.map((f) => (
                    <tr key={f.name}>
                      <td>{f.name}</td>
                      <td className="dbc-faint">{when(f.at)}</td>
                      <td className="dbc-faint">{size(f.bytes)}</td>
                      <td className="dbc-actions">
                        {ctx.session.user.role === "admin" ? <V.IconButton icon="download" size="sm" label={"Download " + f.name} onClick={() => downloadDump(ctx, "/api/backups/file?name=" + encodeURIComponent(f.name)).catch((e) => ctx.toast({ title: "Download failed", message: e.message, tone: "danger" }))} /> : null}
                        {admin ? <V.Button size="sm" variant="ghost" onClick={() => setRestoring(f.name)}>Restore…</V.Button> : null}
                        {admin ? <V.IconButton icon="trash" size="sm" label={"Delete " + f.name} onClick={async () => (await ctx.confirm("Delete this backup?", f.name + " is removed from the server.", "Delete")) && act({ action: "delete", name: f.name }, "Backup deleted")} /> : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="dbc-faint">No backups yet.</p>
          )}
        </>
      )}
      <RestoreDialog ctx={ctx} file={restoring} onClose={() => setRestoring(null)} onRestored={props.onRestored} />
    </section>
  );
}

/* the password always goes with a restore, whatever safe mode says */
async function sendRestore(params: Record<string, string>, password: string, body?: File) {
  const res = await fetch("/api/restore?" + new URLSearchParams(params).toString(), {
    method: "POST",
    headers: { "content-type": "application/octet-stream", "x-dbc-password": encodeURIComponent(password) },
    body: body || "",
  });
  const data = await res.json().catch(() => ({ error: "Restore failed (" + res.status + ")" }));
  if (!res.ok) throw new Error(data.error);
  return data as { target: string; warnings: string[] };
}

function RestoreTarget(props: { target: string; setTarget: (v: string) => void; name: string; setName: (v: string) => void; clean: boolean; setClean: (v: boolean) => void; custom: boolean; current: string }) {
  return (
    <>
      <V.RadioGroup
        name="dbc-rs-target"
        label="Restore into"
        value={props.target}
        onChange={props.setTarget}
        options={[
          { value: "new", label: "A new database", description: "Safest: nothing existing changes. It appears under Branches, where you can open it or drop it." },
          { value: "current", label: `This database (${props.current})`, description: "Runs the file against the open database in one transaction: if anything fails, nothing changes." },
        ]}
      />
      {props.target === "new" ? (
        <Field label="New database name" id="dbc-rs-name" hint="lower-case letters, digits, _">
          <V.Input icon={false} id="dbc-rs-name" className="dbc-mono" value={props.name} onChange={(e) => props.setName(e.target.value.toLowerCase())} required pattern="[a-z][a-z0-9_]{0,40}" />
        </Field>
      ) : props.custom ? (
        <V.Checkbox label="Drop existing objects first (replaces tables that are in the file)" checked={props.clean} onChange={props.setClean} />
      ) : (
        <p className="dbc-faint">A plain file only replaces existing tables if it was made with “Drop objects before recreating them”. Otherwise it fails on the first table that exists, and nothing changes.</p>
      )}
    </>
  );
}

function RestoreDialog(props: { ctx: Ctx; file: string | null; onClose: () => void; onRestored: () => void }) {
  const { ctx } = props;
  const [target, setTarget] = useState("new");
  const [name, setName] = useState("");
  const [clean, setClean] = useState(false);
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (props.file) { setTarget("new"); setName(restoredName()); setClean(false); setPw(""); setErr(""); }
  }, [props.file]);
  return (
    <V.Modal
      open={!!props.file}
      title="Restore a backup"
      subtitle={props.file || ""}
      onClose={props.onClose}
      width="var(--modal-width-md)"
      footer={
        <>
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant={target === "current" ? "danger" : "primary"} type="submit" form="dbc-rs" loading={busy} disabled={!pw}>Restore</V.Button>
        </>
      }
    >
      <form
        id="dbc-rs"
        className="dbc-setform dbc-setform-wide"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setErr("");
          try {
            const r = await sendRestore({ file: props.file!, target, ...(target === "new" ? { name } : {}), ...(clean ? { clean: "1" } : {}) }, pw);
            ctx.toast({ title: "Restored into " + r.target });
            props.onClose();
            props.onRestored();
            if (target === "current") ctx.refreshTables();
          } catch (x: any) {
            setErr(x.message);
          }
          setBusy(false);
        }}
      >
        <RestoreTarget target={target} setTarget={setTarget} name={name} setName={setName} clean={clean} setClean={setClean} custom current={ctx.session.database.db} />
        {err ? <V.Alert tone="error">{err}</V.Alert> : null}
        <V.PasswordInput label="Your password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
      </form>
    </V.Modal>
  );
}

function Restore(props: { ctx: Ctx; onRestored: () => void }) {
  const { ctx } = props;
  const [file, setFile] = useState<File | null>(null);
  const [target, setTarget] = useState("new");
  const [name, setName] = useState(restoredName());
  const [clean, setClean] = useState(false);
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const custom = !!file && !/\.sql$/i.test(file.name);
  return (
    <section className="dbc-set">
      <h3>Restore from a file</h3>
      <form
        className="dbc-setform dbc-setform-wide"
        onSubmit={async (e) => {
          e.preventDefault();
          if (!file) return;
          if (target === "current" && !(await ctx.confirm(`Restore into ${ctx.session.database.db}?`, "The file runs against the database you have open. Download a backup first if you might need what is there now.", "Restore"))) return;
          setBusy(true);
          setErr("");
          try {
            const r = await sendRestore({ format: custom ? "custom" : "plain", target, ...(target === "new" ? { name } : {}), ...(clean ? { clean: "1" } : {}) }, pw, file);
            ctx.toast({ title: "Restored into " + r.target, message: r.warnings.length ? r.warnings.length + " notice(s) from psql" : undefined });
            setFile(null);
            setPw("");
            props.onRestored();
            if (target === "current") ctx.refreshTables();
          } catch (x: any) {
            setErr(x.message);
          }
          setBusy(false);
        }}
      >
        <label className="dbc-drop">
          <V.Icon name="upload" size={20} />
          <b>{file ? file.name : "Choose a .sql or .dump file"}</b>
          <span className="dbc-faint">{file ? size(file.size) + (custom ? " · custom format" : " · plain SQL") : "Made by pg_dump, here or elsewhere."}</span>
          <input type="file" accept=".sql,.dump,.backup,application/sql" onChange={(e) => setFile(e.target.files?.[0] || null)} />
        </label>
        {file ? (
          <>
            <RestoreTarget target={target} setTarget={setTarget} name={name} setName={setName} clean={clean} setClean={setClean} custom={custom} current={ctx.session.database.db} />
            {err ? <V.Alert tone="error" title="Nothing was restored">{err}</V.Alert> : null}
            <V.PasswordInput label="Your password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
            <div><V.Button type="submit" variant={target === "current" ? "danger" : "primary"} icon="upload" loading={busy} disabled={!pw}>Restore</V.Button></div>
          </>
        ) : null}
      </form>
    </section>
  );
}

function BranchList(props: { ctx: Ctx; admin: boolean }) {
  const { ctx, admin } = props;
  const [d, setD] = useState<Branches | null>(null);
  const [err, setErr] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState("");
  const load = useCallback(() => api<Branches>("branches").then(setD, (e) => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);
  async function act(body: any, done?: string) {
    setBusy(body.action + (body.name || ""));
    try {
      setD(await api<Branches>("branches", body));
      if (done) ctx.toast({ title: done });
      if (body.action !== "create") {
        await ctx.refreshSession();
        ctx.refreshTables();
      }
      if (body.action === "create") setName("");
    } catch (e: any) {
      if (!cancelled(e)) ctx.toast({ title: "Couldn’t do that", message: e.message, tone: "danger" });
    }
    setBusy("");
  }
  return (
    <section className="dbc-set">
      <h3>Branches</h3>
      <p className="dbc-muted">A branch is a full copy of the database to try a migration or a risky change on. Open it, work as usual, then drop it. The original never changes.</p>
      {admin ? (
        <form className="dbc-row" onSubmit={(e) => { e.preventDefault(); act({ action: "create", name }, "Branch " + name + " made"); }}>
          <V.Input icon={false} className="dbc-mono dbc-w-sm" aria-label="Branch name" placeholder="try_migration" value={name} onChange={(e) => setName(e.target.value.toLowerCase())} pattern="[a-z][a-z0-9_]{0,40}" required />
          <V.Button type="submit" icon="git-branch" loading={busy === "create" + name}>Branch {d?.current || ""}</V.Button>
        </form>
      ) : null}
      {err ? <V.Alert tone="error">{err}</V.Alert> : !d ? <V.Spinner size={16} label="Loading branches" /> : (
        <div className="dbc-gridwrap is-boxed">
          <table className="dbc-grid dbc-users">
            <thead><tr><th>Database</th><th>Size</th><th>Made</th><th><span className="vl-sr">Actions</span></th></tr></thead>
            <tbody>
              {[{ name: d.main, bytes: "", note: "main" }, ...d.branches].map((b) => {
                const open = d.current === b.name;
                return (
                  <tr key={b.name}>
                    <td>
                      <b>{b.name}</b>
                      {b.name === d.main ? <span className="dbc-faint"> · main</span> : null}
                      {open ? <span className="dbc-badge is-signal dbc-ml">open</span> : null}
                    </td>
                    <td className="dbc-faint">{b.bytes ? size(b.bytes) : ""}</td>
                    <td className="dbc-faint dbc-note">{b.name === d.main ? "" : b.note.replace(/^DB Studio branch /, "").replace(/ at (\S+)$/, (_, t) => " · " + when(t))}</td>
                    <td className="dbc-actions">
                      {!open ? <V.Button size="sm" variant="ghost" loading={busy === "use" + b.name} onClick={() => act({ action: "use", name: b.name }, "Opened " + b.name)}>Open</V.Button> : null}
                      {admin && b.name !== d.main ? (
                        <V.IconButton icon="trash" size="sm" label={"Drop " + b.name} onClick={async () => (await ctx.confirm(`Drop ${b.name}?`, `The database ${b.name} and everything in it is deleted. ${d.main} is not affected.`, "Drop branch")) && act({ action: "drop", name: b.name }, "Dropped " + b.name)} />
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {!d?.branches.length && d ? <p className="dbc-faint">No branches. Restoring into a new database also makes one.</p> : null}
    </section>
  );
}

function Pitr() {
  const [w, setW] = useState<Wal | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { api<Wal>("wal").then(setW, (e) => setErr(e.message)); }, []);
  const a = w?.archiver;
  return (
    <section className="dbc-set">
      <h3>Point-in-time recovery</h3>
      {err ? <V.Alert tone="error">{err}</V.Alert> : !w ? <V.Spinner size={16} label="Loading WAL status" /> : (
        <>
          {w.verdict === "off" ? (
            <V.Alert tone="info" title="WAL archiving is off">
              The backups above restore the database as it was when each was made. To recover to any moment in between, Postgres must archive its write-ahead log: set <code>archive_mode = on</code> and an <code>archive_command</code> (or a tool such as pgBackRest or WAL-G) in postgresql.conf, then take a base backup with <code>pg_basebackup</code>. That is server setup, outside DB Studio.
            </V.Alert>
          ) : w.verdict === "failing" ? (
            <V.Alert tone="error" title="WAL archiving is failing">The last attempt to archive a WAL file failed ({when(a?.last_failed_time || null)}). Until it works, the server keeps WAL files and point-in-time recovery has a gap. Check the server log.</V.Alert>
          ) : (
            <V.Alert tone="success" title="WAL archiving is on">Last file archived {when(a?.last_archived_time || null)}. Recover to a moment with your archive tool and a base backup.</V.Alert>
          )}
          <V.KeyValueList
            columns={2}
            items={[
              { label: "wal_level", value: w.settings.wal_level || "—" },
              { label: "archive_mode", value: w.settings.archive_mode || "—" },
              { label: "archive_command", value: w.settings.archive_command || w.settings.archive_library || "—" },
              { label: "archive_timeout", value: w.settings.archive_timeout || "—" },
              { label: "WAL files archived", value: a ? fmtN(a.archived_count) + (Number(a.failed_count) ? ` · ${fmtN(a.failed_count)} failed` : "") : "—" },
              { label: "Current WAL", value: w.current ? `${w.current.lsn} (${w.current.file})` : "—" },
              { label: "Replication slots", value: w.slots.length ? w.slots.map((s) => `${s.slot_name} (${s.slot_type}${s.active ? ", active" : ""})`).join(", ") : "none" },
            ]}
          />
        </>
      )}
    </section>
  );
}

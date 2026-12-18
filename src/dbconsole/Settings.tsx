/* DB Studio settings: own account (password, two-factor), and for admins the console accounts and safe mode.
   Also the write-confirmation dialog the server asks for (HTTP 428). */
import React, { useEffect, useState } from "react";
import * as V from "@/ui";
import { api, cancelled, type Confirm, type Role } from "./api";
import { Field } from "./Schema";
import type { Ctx } from "./Studio";

type User = { username: string; role: Role; totp: boolean; builtin: boolean; created_at: string; last_login: string | null };
const ROLE_OPTS = [
  { value: "viewer", label: "Viewer · reads only" },
  { value: "editor", label: "Editor · data and schema" },
  { value: "admin", label: "Admin · also accounts and settings" },
];
const SAFE_OPTS = [
  { value: "off", label: "Off" },
  { value: "warn", label: "Confirm" },
  { value: "password", label: "Password" },
];
const SAFE_HELP: Record<string, string> = {
  off: "Writes run straight away. Destructive statements (DROP, TRUNCATE, DELETE or UPDATE without WHERE) still ask first.",
  warn: "Every change asks for confirmation first: grid edits, imports, structure changes and any SQL that writes.",
  password: "Every change asks for the person’s own password first. Use on production databases.",
};
const when = (s: string | null) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "never");

export function SettingsView(props: { ctx: Ctx; onSession: () => void }) {
  const { ctx } = props;
  const me = ctx.session.user;
  const admin = me.role === "admin";
  return (
    <>
      <div className="dbc-ph"><h2>Settings</h2></div>
      <div className="dbc-settings">
        <p className="dbc-muted">
          Signed in as <b>{me.name}</b> ({me.role}). Sessions end after {ctx.session.idleMinutes} minutes without activity.
        </p>
        {admin ? <SafeMode ctx={ctx} onSaved={props.onSession} /> : null}
        <MyAccount ctx={ctx} onSaved={props.onSession} />
        {admin ? <Users ctx={ctx} /> : null}
        <section className="dbc-set">
          <h3>Protected tables</h3>
          <p className="dbc-muted">DB Studio refuses to drop, truncate, rename or empty these, from the SQL editor and the structure editor. Set with DBCONSOLE_PROTECTED.</p>
          <ul className="dbc-chips">
            {ctx.session.protected.map((t) => <li key={t} className="dbc-badge">{t}</li>)}
          </ul>
          <p className="dbc-faint">The check reads statement text: dynamic SQL inside a function or DO block isn’t seen. Database grants are the hard limit.</p>
        </section>
      </div>
    </>
  );
}

function SafeMode(props: { ctx: Ctx; onSaved: () => void }) {
  const [mode, setMode] = useState(props.ctx.session.safeMode);
  const [busy, setBusy] = useState(false);
  return (
    <section className="dbc-set">
      <h3>Safe mode</h3>
      <V.SegmentedControl
        options={SAFE_OPTS.map((o) => o.label)}
        value={SAFE_OPTS.find((o) => o.value === mode)!.label}
        label="Safe mode"
        onChange={async (label: string) => {
          const v = SAFE_OPTS.find((o) => o.label === label)!.value;
          if (busy || v === mode) return;
          setBusy(true);
          try {
            await api("settings", { safeMode: v });
            setMode(v as any);
            props.onSaved();
            props.ctx.toast({ title: "Safe mode: " + SAFE_OPTS.find((o) => o.value === v)!.label });
          } catch (e: any) {
            props.ctx.toast({ title: "Couldn’t save", message: e.message, tone: "danger" });
          }
          setBusy(false);
        }}
      />
      <p className="dbc-muted">{SAFE_HELP[mode]}</p>
    </section>
  );
}

function MyAccount(props: { ctx: Ctx; onSaved: () => void }) {
  const { ctx } = props;
  const me = ctx.session.user;
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [codeErr, setCodeErr] = useState("");
  const [disabling, setDisabling] = useState(false);

  async function totp(action: string) {
    setCodeErr("");
    setBusy(true);
    try {
      const r = await api("me/totp", { action, code });
      if (action === "setup") setSetup(r);
      else {
        setSetup(null);
        setDisabling(false);
        setCode("");
        props.onSaved();
        ctx.toast({ title: r.totp ? "Two-factor sign-in is on" : "Two-factor sign-in is off" });
      }
    } catch (e: any) {
      setCodeErr(e.message);
    }
    setBusy(false);
  }
  const codeInput = (
    <V.Input icon={false} id="dbc-code" className="dbc-mono dbc-code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="123456" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
  );

  return (
    <section className="dbc-set">
      <h3>Your account</h3>
      {me.builtin ? (
        <p className="dbc-muted">This is the built-in admin. Its password is DBCONSOLE_PASSWORD: change it in .env and restart DB Studio.</p>
      ) : (
        <form
          className="dbc-setform"
          onSubmit={async (e) => {
            e.preventDefault();
            setErr("");
            setBusy(true);
            try {
              await api("me/password", { current: cur, next });
              setCur("");
              setNext("");
              ctx.toast({ title: "Password changed", message: "Other devices signed in as you have been signed out." });
            } catch (x: any) {
              setErr(x.message);
            }
            setBusy(false);
          }}
        >
          <V.PasswordInput label="Current password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} required />
          <V.PasswordInput label="New password" autoComplete="new-password" showStrength value={next} onChange={(e) => setNext(e.target.value)} error={err || undefined} required minLength={10} />
          <div><V.Button type="submit" loading={busy}>Change password</V.Button></div>
        </form>
      )}

      <h4>Two-factor sign-in</h4>
      {me.totp ? (
        disabling ? (
          <form className="dbc-setform" onSubmit={(e) => { e.preventDefault(); totp("disable"); }}>
            <Field label="Code from your authenticator app" id="dbc-code">{codeInput}</Field>
            {codeErr ? <p className="dbc-err" role="alert">{codeErr}</p> : null}
            <div className="dbc-row">
              <V.Button type="submit" variant="danger" loading={busy} disabled={code.length !== 6}>Turn off</V.Button>
              <V.Button variant="ghost" onClick={() => { setDisabling(false); setCode(""); setCodeErr(""); }}>Keep it on</V.Button>
            </div>
          </form>
        ) : (
          <div className="dbc-row">
            <span className="dbc-badge is-ok"><V.Icon name="shield-check" size={14} /> On</span>
            <V.Button variant="ghost" onClick={() => setDisabling(true)}>Turn off…</V.Button>
          </div>
        )
      ) : setup ? (
        <form className="dbc-setform" onSubmit={(e) => { e.preventDefault(); totp("enable"); }}>
          <ol className="dbc-steps">
            <li>
              In your authenticator app (1Password, Google Authenticator, Aegis…) add an account by key, and paste this key:
              <span className="dbc-secret">
                <code>{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
                <V.CopyButton text={setup.secret} iconOnly label="Copy key" />
              </span>
              <span className="dbc-faint">Or use the setup link <V.CopyButton text={setup.uri} label="Copy otpauth link" /></span>
            </li>
            <li>
              <Field label="Enter the 6-digit code it shows" id="dbc-code">{codeInput}</Field>
            </li>
          </ol>
          {codeErr ? <p className="dbc-err" role="alert">{codeErr}</p> : null}
          <div className="dbc-row">
            <V.Button type="submit" variant="primary" loading={busy} disabled={code.length !== 6}>Turn on</V.Button>
            <V.Button variant="ghost" onClick={() => { setSetup(null); setCode(""); setCodeErr(""); }}>Cancel</V.Button>
          </div>
        </form>
      ) : (
        <div className="dbc-row">
          <span className="dbc-muted">Off. Signing in asks only for the password.</span>
          <V.Button icon="shield" loading={busy} onClick={() => totp("setup")}>Set up</V.Button>
        </div>
      )}
    </section>
  );
}

function Users(props: { ctx: Ctx }) {
  const { ctx } = props;
  const [users, setUsers] = useState<User[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [resetting, setResetting] = useState<string | null>(null);
  const run = async (body: any, done: string) => {
    try {
      setUsers((await api("users", body)).users);
      ctx.toast({ title: done });
      return true;
    } catch (e: any) {
      if (!cancelled(e)) ctx.toast({ title: "Couldn’t save", message: e.message, tone: "danger" });
      return false;
    }
  };
  useEffect(() => {
    api("users").then((r) => setUsers(r.users), (e) => ctx.toast({ title: "Couldn’t load accounts", message: e.message, tone: "danger" }));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <section className="dbc-set">
      <h3>
        Accounts
        <V.Button size="sm" icon="user-plus" onClick={() => setAdding(true)}>Add account</V.Button>
      </h3>
      {!users ? (
        <V.Spinner size={16} label="Loading accounts" />
      ) : (
        <div className="dbc-gridwrap is-boxed">
          <table className="dbc-grid dbc-users">
            <thead>
              <tr><th>Account</th><th>Role</th><th>2FA</th><th>Last sign-in</th><th><span className="vl-sr">Actions</span></th></tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.username}>
                  <td>
                    <b>{u.username}</b>
                    {u.username === ctx.session.user.name ? <span className="dbc-faint"> · you</span> : null}
                    {u.builtin ? <span className="dbc-faint"> · built-in</span> : null}
                  </td>
                  <td>
                    {u.builtin ? (
                      "admin"
                    ) : (
                      <V.Select ariaLabel={"Role of " + u.username} options={ROLE_OPTS} value={u.role} onChange={(v: string) => v !== u.role && run({ action: "role", username: u.username, role: v }, `${u.username} is now ${v}`)} />
                    )}
                  </td>
                  <td>{u.totp ? <span className="dbc-badge is-ok">on</span> : <span className="dbc-faint">off</span>}</td>
                  <td className="dbc-faint">{when(u.last_login)}</td>
                  <td className="dbc-actions">
                    {u.totp ? (
                      <V.Button size="sm" variant="ghost" onClick={async () => (await ctx.confirm(`Reset 2FA for ${u.username}?`, "They sign in with the password alone until they set it up again. Use this when they lost their authenticator.", "Reset 2FA")) && run({ action: "reset2fa", username: u.username }, "2FA reset")}>Reset 2FA</V.Button>
                    ) : null}
                    {!u.builtin ? (
                      <>
                        <V.Button size="sm" variant="ghost" onClick={() => setResetting(u.username)}>Set password</V.Button>
                        {u.username !== ctx.session.user.name ? (
                          <V.IconButton icon="trash" size="sm" label={"Delete " + u.username} onClick={async () => (await ctx.confirm(`Delete ${u.username}?`, "The account is removed and its open sessions end. Activity it logged stays.", "Delete account")) && run({ action: "delete", username: u.username }, "Account deleted")} />
                        ) : null}
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <AccountDialog
        open={adding || !!resetting}
        username={resetting}
        onClose={() => { setAdding(false); setResetting(null); }}
        onSave={async (b) => {
          const ok = await run(resetting ? { action: "password", username: resetting, password: b.password } : { action: "create", ...b }, resetting ? "Password set; their sessions ended" : `Added ${b.username}`);
          if (ok) { setAdding(false); setResetting(null); }
        }}
      />
    </section>
  );
}

function AccountDialog(props: { open: boolean; username: string | null; onClose: () => void; onSave: (b: { username: string; role: Role; password: string }) => Promise<void> }) {
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<Role>("editor");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (props.open) { setUsername(""); setRole("editor"); setPassword(""); }
  }, [props.open]);
  const reset = !!props.username;
  return (
    <V.Modal
      open={props.open}
      title={reset ? "Set password for " + props.username : "Add account"}
      onClose={props.onClose}
      width="var(--modal-width-sm)"
      footer={
        <>
          <V.Button onClick={props.onClose}>Cancel</V.Button>
          <V.Button variant="primary" type="submit" form="dbc-acct" loading={busy}>{reset ? "Set password" : "Add account"}</V.Button>
        </>
      }
    >
      <form
        id="dbc-acct"
        className="dbc-setform"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          await props.onSave({ username: username.trim().toLowerCase(), role, password });
          setBusy(false);
        }}
      >
        {!reset ? (
          <>
            <Field label="Username" id="dbc-acct-u" hint="lower-case letters, digits, . _ -">
              <V.Input icon={false} id="dbc-acct-u" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} required pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{1,31}" autoFocus />
            </Field>
            <Field label="Role" id="dbc-acct-r">
              <V.Select ariaLabel="Role" options={ROLE_OPTS} value={role} onChange={setRole} />
            </Field>
          </>
        ) : null}
        <V.PasswordInput label={reset ? "New password" : "Password"} autoComplete="new-password" showStrength value={password} onChange={(e) => setPassword(e.target.value)} required minLength={10} autoFocus={reset} />
        <p className="dbc-faint">At least 10 characters. Share it with them privately; they can change it under Settings.</p>
      </form>
    </V.Modal>
  );
}

/* The server answered 428: show what would happen and ask. Password mode asks for the person's own password. */
export function ConfirmWrite(props: { ask: Confirm | null; onAnswer: (v: { confirmed: true; reauth?: string } | null) => void }) {
  const c = props.ask;
  const [pw, setPw] = useState("");
  const [shown, setShown] = useState<Confirm | null>(c);
  useEffect(() => {
    if (c) { setShown(c); setPw(""); }
  }, [c]);
  const s = c || shown;
  const danger = !!s?.destructive.length;
  const total = s?.affected ? s.affected.reduce((n, a) => n + (a.rows || 0), 0) : null;
  const title = danger ? "Run a destructive statement?" : s?.password ? "Confirm with your password" : "Apply this change?";
  return (
    <V.Modal
      open={!!c}
      title={title}
      onClose={() => props.onAnswer(null)}
      width="var(--modal-width-md)"
      footer={
        <>
          <V.Button onClick={() => props.onAnswer(null)}>Cancel</V.Button>
          <V.Button variant={danger ? "danger" : "primary"} type="submit" form="dbc-confirm" disabled={!!s?.password && !pw}>
            {danger ? "Run it" : "Apply"}
          </V.Button>
        </>
      }
    >
      <form
        id="dbc-confirm"
        className="dbc-setform"
        onSubmit={(e) => {
          e.preventDefault();
          props.onAnswer(s?.password ? { confirmed: true, reauth: pw } : { confirmed: true });
        }}
      >
        {danger ? (
          <ul className="dbc-risk">
            {s!.destructive.map((d, i) => (
              <li key={i}>
                <b>This {d.why}.</b>
                <pre className="dbc-mono">{d.sql}</pre>
              </li>
            ))}
          </ul>
        ) : (
          <p className="dbc-muted">Safe mode is on, so changes to the database are confirmed first.</p>
        )}
        {total != null ? (
          <p className="dbc-affected">
            Would change <b>{total.toLocaleString()}</b> row{total === 1 ? "" : "s"}
            {s!.affected!.length > 1 ? ` across ${s!.affected!.length} statements` : ""}. Counted before running: nothing has changed yet.
          </p>
        ) : null}
        {danger ? <p className="dbc-faint">There’s no undo for SQL. Download a backup from Database → Overview first if you might need the data.</p> : null}
        {s?.password ? (
          <V.PasswordInput label="Your password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} error={s.wrongPassword ? "Wrong password" : undefined} autoFocus />
        ) : null}
      </form>
    </V.Modal>
  );
}

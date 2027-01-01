import { PageHead } from "@/app/components/PageHead";
import { ThemePicker } from "@/app/shell/ThemePicker";
import { ROLE_HELP } from "@/lib/auth";
import React from "react";
import * as V from "@/ui";

/* U08: your account on one page. The controls are the account menu's (same handlers from App): password, theme,
   sign out, users for administrators. Sessions on other devices need a server route that doesn't exist yet
   (logic-bugs.md), so that section explains instead of showing a button that can't work. */
export function Account(ctx) {
  var me = ctx.me,
    initials = (me.name || me.username)
      .split(/\s+/)
      .map(function (w) {
        return w[0];
      })
      .join("")
      .slice(0, 2)
      .toUpperCase();
  return (
    <div className="page account-page">
      <PageHead title="Account" sub="Your sign-in, your role, how the app looks for you, and signing out." />
      <section className="grid-2">
        <V.WidgetCard title="You" draggable={false}>
          <div className="stack-tight">
            <div className="me-card">
              <span className="me-av" aria-hidden="true">
                {initials}
              </span>
              <div className="up-main">
                <span className="up-name">{me.name || me.username}</span>
                <span className="up-meta">{me.username + " · " + ctx.role}</span>
              </div>
            </div>
            <p className="up-help">{ROLE_HELP[ctx.role]}</p>
            <p className="up-help">An administrator changes names and roles on the Users panel.</p>
          </div>
        </V.WidgetCard>
        <V.WidgetCard title="Password and sign-in" draggable={false}>
          <div className="stack-tight">
            <span className="row-wrap">
              <V.Button size="sm" icon="key" onClick={ctx.openMyPassword}>
                Change password
              </V.Button>
              <V.Button size="sm" variant="ghost" icon="lock" onClick={ctx.signOutNow}>
                Sign out
              </V.Button>
            </span>
            <p className="up-help">
              {"You're signed out after " +
                ctx.idleMinutes +
                " minutes without activity. Signing out other devices isn't available yet: changing your password is the way to end every other session."}
            </p>
          </div>
        </V.WidgetCard>
      </section>
      <V.WidgetCard title="Appearance" draggable={false}>
        <ThemePicker value={ctx.theme} onChange={ctx.setTheme} />
      </V.WidgetCard>
      {ctx.isAdmin ? (
        <V.WidgetCard title="Administration" draggable={false}>
          <div className="row-wrap">
            <p className="up-help">Users, workspaces, backups, the audit log and policy are gathered on one page.</p>
            <V.Button size="sm" icon="settings" onClick={function () { ctx.goPage("admin"); }}>
              Open Administration
            </V.Button>
          </div>
        </V.WidgetCard>
      ) : null}
    </div>
  );
}

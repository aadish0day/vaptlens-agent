import { PageHead } from "@/app/components/PageHead";
import { ErrorPage } from "@/app/views/errors/ErrorPage";
import React from "react";
import * as V from "@/ui";

/* U08: every administrator tool in one place. Each card opens the panel that already does the job (Users dialog,
   Data drawer tabs, Policy on Risk & Compliance, the Audit log page): the page gathers, it doesn't copy. */
var CARDS = [
  { icon: "user", title: "Users", text: "Add people, set their role, reset a password, remove an account.", act: "Manage users", run: function (ctx) { ctx.openUsers(); } },
  { icon: "layers", title: "Workspaces", text: "Create, rename, switch, choose who can open each one, delete.", act: "Open workspaces", run: function (ctx) { ctx.openData("Workspaces"); } },
  { icon: "download", title: "Backup and restore", text: "Download a backup of this workspace or restore one.", act: "Open backup", run: function (ctx) { ctx.openData("Backup"); } },
  { icon: "shield-check", title: "Audit log", text: "Every decision and change, in a hash chain: search, verify, export.", act: "Open the audit log", run: function (ctx) { ctx.goPage("audit"); } },
  { icon: "briefcase", title: "Policy", text: "SLA windows, exception limits, separation of duties and the two-person rule.", act: "Open policy", run: function (ctx) { ctx.goPolicy(); } },
  { icon: "flame", title: "Threat intel", text: "CISA KEV, EPSS and Exploit-DB feeds: status and sync.", act: "Open threat intel", run: function (ctx) { ctx.openData("Threat intel"); } },
  { icon: "lock", title: "Security", text: "Sign-in and session settings for this server.", act: "Open security", run: function (ctx) { ctx.openData("Security"); } },
  { icon: "check", title: "Self-test", text: "Run the engine's checks in this browser.", act: "Run the self-test", run: function (ctx) { ctx.openData("Self-test"); } },
];

export function Admin(ctx) {
  if (!ctx.isAdmin) return <ErrorPage kind="forbidden" ctx={ctx} what="Administration" />;
  return (
    <div className="page admin-page">
      <PageHead title="Administration" sub="Users, workspaces, backups, the audit log, policy and server checks, gathered in one place." />
      <section className="admin-grid">
        {CARDS.map(function (c) {
          return (
            <V.WidgetCard key={c.title} title={c.title} draggable={false}>
              <div className="admin-card">
                <V.Icon name={c.icon} size={20} />
                <p>{c.text}</p>
                <V.Button
                  size="sm"
                  onClick={function () {
                    c.run(ctx);
                  }}
                >
                  {c.act}
                </V.Button>
              </div>
            </V.WidgetCard>
          );
        })}
      </section>
    </div>
  );
}

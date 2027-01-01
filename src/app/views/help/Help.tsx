import { PageHead } from "@/app/components/PageHead";
import { ShortcutsTable } from "@/app/components/ShortcutsHelp";
import { SSVC_HELP } from "@/lib/engine";
import { ROLE_HELP } from "@/lib/auth";
import React from "react";
import * as V from "@/ui";

/* U08: what the numbers on every screen mean, where the data lives, who can do what, and the keys */
export function Help(ctx) {
  return (
    <div className="page help-page">
      <PageHead
        title="Help"
        sub="What each score means, where your data is kept, what each role can do, and the keyboard shortcuts."
      />
      <section className="grid-2">
        <V.WidgetCard title="Risk score · 0 to 100" draggable={false}>
          <div className="stack-tight">
            <p>One number per finding, used to sort every list. It grows with how bad the flaw is, how likely it is to be used, and how much the host matters.</p>
            <p className="help-formula">risk = 100 × S × (0.35 + 0.65 L) × (0.55 + 0.45 A) + modifiers, capped at 100</p>
            <dl className="kv">
              <dt>S · severity</dt>
              <dd>From the CVSS score (or the scanner's rating when there is no vector).</dd>
              <dt>L · likelihood</dt>
              <dd>CISA KEV listing, EPSS, Exploit-DB exploits, other public exploit signals, end-of-life software.</dd>
              <dt>A · asset</dt>
              <dd>The host's business tier and exposure, set on Asset Inventory.</dd>
              <dt>Modifiers</dt>
              <dd>Ransomware use, end-of-life, SLA breached, older than 180 days.</dd>
            </dl>
            <p className="up-help">A fixed finding scores 0. Open any finding: its "Why risk" box shows these parts for that finding.</p>
          </div>
        </V.WidgetCard>
        <V.WidgetCard title="Threat index · top bar" draggable={false}>
          <div className="stack-tight">
            <p>How exposed the workspace is right now, from its 10 riskiest open findings:</p>
            <p className="help-formula">threat index = 100 × (1 − Π (1 − 0.35 × risk ÷ 100))</p>
            <p className="up-help">One very risky finding already moves it a lot; ten of them push it toward 100. Fixing or accepting the top findings is what brings it down.</p>
          </div>
        </V.WidgetCard>
        <V.WidgetCard title="SSVC decision" draggable={false}>
          <div className="stack-tight">
            <p>CISA's decision tree: exploitation, whether an attack can be automated, technical impact, and mission and well-being impact give one of four answers.</p>
            <dl className="kv">
              {["Act", "Attend", "Track*", "Track"].map(function (k) {
                return (
                  <React.Fragment key={k}>
                    <dt>{k}</dt>
                    <dd>{SSVC_HELP[k]}</dd>
                  </React.Fragment>
                );
              })}
            </dl>
          </div>
        </V.WidgetCard>
        <V.WidgetCard title="Asset risk · 0 to 1000 · SLA" draggable={false}>
          <div className="stack-tight">
            <p>Asset Inventory rolls each host's open findings into one score: Severe 850 and up, High 700 and up, Medium 500 and up.</p>
            <p>Each severity has a fix window (SLA) in the workspace policy. "SLA left" counts the days to it; a finding past it is "SLA breached". A pause on a finding stops its clock.</p>
          </div>
        </V.WidgetCard>
        <V.WidgetCard title="Where your data is kept" draggable={false}>
          <div className="stack-tight">
            <p>Scan files are read in your browser. Findings, decisions, evidence, accounts and the audit log are stored on this VAPTLens server, and every request is checked against your role there.</p>
            <p className="up-help">The page talks only to this server: no analytics, no outside fonts or scripts.</p>
          </div>
        </V.WidgetCard>
        <V.WidgetCard title="Roles" draggable={false}>
          <dl className="kv">
            {Object.keys(ROLE_HELP).map(function (r) {
              return (
                <React.Fragment key={r}>
                  <dt>{r}</dt>
                  <dd>{ROLE_HELP[r]}</dd>
                </React.Fragment>
              );
            })}
          </dl>
        </V.WidgetCard>
      </section>
      <V.WidgetCard title="Keyboard shortcuts" draggable={false}>
        <ShortcutsTable />
      </V.WidgetCard>
    </div>
  );
}

import { nOf } from "@/app/lib/common";
import {
  dupCampaignToast,
  openRemTab,
  sameCampaign,
} from "@/app/lib/campaigns";
import { RO_REASON, nowIso } from "@/app/lib/common";
import { EMPTY_FILTERS } from "@/app/lib/filters";
import { activeCampaignFor, sortedFixFindings } from "@/app/views/attack/utils";
import { addDays } from "@/app/views/findings/utils";
import { SLA_DAYS } from "@/lib/data";
import { localDay, topFixes } from "@/lib/engine";
import React, { useState } from "react";
import * as V from "@/ui";

/* ---------- Remediation: Top fixes, Campaigns, Rules ---------- */
export function TopFixes(p) {
  var ctx = p.ctx,
    showAll = useState(false),
    allFixes = topFixes(ctx.active),
    fx = showAll[0] ? allFixes : allFixes.slice(0, 25);

  function campaign(x, sorted) {
    var keys = sorted.map(function (f) {
      return f.key;
    });
    var dup = sameCampaign(ctx, keys);
    if (dup) return dupCampaignToast(ctx, dup);
    var lead = sorted[0];
    var id = "c-" + Date.now().toString(36);
    ctx.setCampaigns(
      ctx.campaigns.concat([
        {
          id: id,
          name:
            x.sample.slice(0, 50) +
            (sorted.length > 1 ? " (" + sorted.length + ")" : ""),
          owner: ctx.g(lead).team,
          due: addDays(
            localDay(),
            (ctx.sla && ctx.sla[lead.sev]) || SLA_DAYS[lead.sev] || 30,
          ),
          keys: keys,
          createdAt: nowIso(),
          createdBy: ctx.me.username,
          source: "top fix",
        },
      ]),
    );
    ctx.log("CAMPAIGN", "Created from fix: " + x.sample);
    ctx.toast({
      title: "Campaign created",
      message: nOf(sorted.length, "finding"),
      action: {
        label: "Open campaigns",
        onClick: function () {
          openRemTab(ctx, "Campaigns");
        },
      },
    });
  }

  function filterFix(x, lead) {
    var hosts = Object.keys(x.hosts || {});
    var sameName = (x.findings || []).every(function (f) {
      return f.name === lead.name;
    });
    ctx.setFilters(
      Object.assign({}, EMPTY_FILTERS, {
        hosts: hosts,
        q: sameName ? lead.name : "",
      }),
    );
    ctx.showFindings();
  }

  if (!allFixes.length) {
    return (
      <V.EmptyState
        title="No active fixes needed"
        hint="There are no active findings requiring remediation."
      />
    );
  }

  var cum = 0;
  return (
    <div className="stack">
      <p className="up-help">
        {"Findings grouped by the fix that closes them. Doing the top 5 removes " +
          allFixes.slice(0, 5).reduce(function (t, x) {
            return t + x.share;
          }, 0) +
          "% of current risk." +
          (allFixes.length > 25
            ? showAll[0]
              ? " Showing all " + allFixes.length + " fixes."
              : " Showing top 25 of " + allFixes.length + " fixes."
            : "")}
      </p>
      <div className="scroll-x">
        <table className="ledger fixes">
          <thead>
            <tr>
              {[
                "#",
                "Fix",
                "Findings",
                "Hosts",
                "KEV",
                "Effort",
                "Risk removed",
                "Cumulative",
                "",
              ].map(function (c, i) {
                return <th key={i}>{c}</th>;
              })}
            </tr>
          </thead>
          <tbody>
            {fx.map(function (x, i) {
              cum += x.share;
              var sorted = sortedFixFindings(x.findings),
                lead = sorted[0],
                keys = sorted.map(function (f) {
                  return f.key;
                }),
                inCamp = activeCampaignFor(ctx, keys),
                dl =
                  lead.daysLeft != null
                    ? lead.daysLeft
                    : (ctx.sla && ctx.sla[lead.sev]) || SLA_DAYS[lead.sev] || 30,
                slaTxt =
                  dl < 0
                    ? "SLA breached " + Math.abs(dl) + "d ago"
                    : "SLA " + dl + "d left";
              return (
                <tr key={x.key}>
                  <td className="vl-mono">{i + 1}</td>
                  <td>
                    <div className="up-main">
                      <span className="fix-sol">{x.sol}</span>
                      <span className="up-meta">
                        {x.sample +
                          " · " +
                          slaTxt +
                          " · " +
                          ctx.g(lead).team}
                      </span>
                      {inCamp ? (
                        <span title={"Covered by campaign: " + inCamp.name}>
                          <V.StatusIndicator status="info">
                            In campaign
                          </V.StatusIndicator>
                        </span>
                      ) : null}
                    </div>
                  </td>
                  <td className="vl-mono">{x.findings.length}</td>
                  <td className="vl-mono">{x.hostN}</td>
                  <td className="vl-mono">{x.kev || "—"}</td>
                  <td>
                    <V.EffortMeter value={x.effort} />
                  </td>
                  <td>
                    <span className="fix-bar">
                      <span
                        style={{
                          width: Math.min(100, x.share * 3) + "%",
                        }}
                      />
                      <b>{x.share + "%"}</b>
                    </span>
                  </td>
                  <td className="vl-mono">{Math.min(100, cum) + "%"}</td>
                  <td>
                    <div className="row-wrap">
                      <V.Button
                        size="sm"
                        variant="ghost"
                        aria-label={"Inspect top finding for " + x.sample}
                        onClick={function () {
                          ctx.openFinding(lead.key);
                        }}
                      >
                        Inspect
                      </V.Button>
                      <V.Button
                        size="sm"
                        variant="ghost"
                        aria-label={"Findings for " + x.sample}
                        onClick={function () {
                          filterFix(x, lead);
                        }}
                      >
                        Findings
                      </V.Button>
                      <V.Button
                        size="sm"
                        variant="secondary"
                        restricted={ctx.readOnly}
                        restrictedReason={RO_REASON}
                        onClick={function () {
                          campaign(x, sorted);
                        }}
                      >
                        Campaign
                      </V.Button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {allFixes.length > 25 ? (
        <div className="row-wrap">
          <V.Button
            size="sm"
            variant="secondary"
            onClick={function () {
              showAll[1](!showAll[0]);
            }}
          >
            {showAll[0]
              ? "Show top 25"
              : "Show all " + allFixes.length + " fixes"}
          </V.Button>
        </div>
      ) : null}
    </div>
  );
}

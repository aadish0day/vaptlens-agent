import { nOf } from "@/app/lib/common";
import { PageHead } from "@/app/components/PageHead";
import { openRow } from "@/app/components/utils";
import { RO_REASON, SEV_LABEL, count, hostLabel } from "@/app/lib/common";
import { EMPTY_FILTERS, batchLabelMap } from "@/app/lib/filters";
import { SlaMatrix } from "@/app/views/metrics/SlaMatrix";
import { SlaCalendar } from "@/app/views/sla/SlaCalendar";
import { slaNumbers, slaNumbersBig } from "@/app/views/sla/utils";
import { BigWait, useBigScreen, useBigList } from "@/app/views/big/Big";
import { SEV, SLA_DAYS, days } from "@/lib/data";
import { AS_OF, SLA_DEFAULTS } from "@/lib/engine";
import { FINDINGS } from "@/lib/store";
import React, { useState } from "react";
import * as V from "@/ui";

export function Sla(ctx) {
  var a = ctx.active,
    se = useState(null);
  /* server mode: the same numbers from the server (FINDINGS.screen("sla")) and the short lists a page at a time */
  var bigSla = useBigScreen(ctx, "sla");
  var bigBreached = useBigList(ctx, ctx.big ? { breached: 1, sort: "sla", limit: 50 } : null);
  var N = ctx.big ? slaNumbersBig(ctx, bigSla.data, bigBreached) : slaNumbers(ctx);
  var bd = N.bd,
    proj = N.proj,
    months = N.months,
    raci = N.raci,
    breachedList = N.breachedList,
    breachedN = N.breachedN,
    unassignedCrit = N.unassignedCrit,
    unassignedN = N.unassignedN,
    aging = N.aging,
    traj = N.traj;
  var batchLabels = batchLabelMap(ctx.batches);
  function dispatch() {
    if (!ctx.big) return dispatchRows(unassignedCrit);
    FINDINGS.list({ sev: "critical", unassigned: 1, light: 1 }).then(
      function (r) {
        dispatchRows(r.rows || []);
      },
      function (er) {
        ctx.toast({ title: "Couldn't load the unassigned criticals", message: er.message, tone: "danger" });
      },
    );
  }
  function dispatchRows(unassignedCrit) {
    var asg = {},
      teams = {},
      uniqTeams = [];
    unassignedCrit.forEach(function (x) {
      var gg = ctx.g(x),
        tm = gg.team || "Server Team";
      asg[x.key] = ctx.nextTicket();
      teams[x.key] = tm;
      if (uniqTeams.indexOf(tm) < 0) uniqTeams.push(tm);
    });
    var MAX_DETAIL = 3500;
    var parts = unassignedCrit.map(function (x) {
      return asg[x.key] + " " + x.name;
    });
    var detail = "";
    for (var i = 0; i < parts.length; i++) {
      var next = (detail ? detail + "; " : "") + parts[i];
      var rem = parts.length - i - 1;
      var suffix = rem > 0 ? "… (+" + rem + " more)" : "";
      if (next.length + suffix.length > MAX_DETAIL) {
        if (!detail) {
          var truncSuffix = rem > 0 ? "… (+" + rem + " more)" : "…";
          detail =
            parts[i].slice(0, Math.max(0, MAX_DETAIL - truncSuffix.length)) +
            truncSuffix;
        } else {
          detail += "… (+" + (parts.length - i) + " more)";
        }
        break;
      }
      detail = next;
    }
    ctx.govUndoable(
      Object.keys(asg),
      function (k) {
        return {
          team: teams[k],
          assigned: true,
          ticket: asg[k],
          status: "To Do",
        };
      },
      {
        title: nOf(unassignedCrit.length, "ticket") + " dispatched",
        message:
          "Unassigned Critical findings → " +
          (uniqTeams.length === 1 ? uniqTeams[0] : "owner teams"),
      },
      "TICKET",
      detail,
    );
  }
  if (ctx.big && !bigSla.data && !bigSla.error) return <BigWait title="SLA & RACI" />;
  return (
    <div className="page">
      <PageHead
        title={"SLA & RACI"}
        sub={
          "SLA windows: " +
          SEV.filter(function (s) {
            return s !== "info";
          })
            .map(function (s) {
              return SEV_LABEL[s] + " " + ctx.sla[s] + "d";
            })
            .join(" · ") +
          (Object.keys(ctx.slaTier || {}).some(function (t) {
            return Object.keys(ctx.slaTier[t] || {}).length;
          })
            ? " (stricter for some tiers)"
            : "") +
          ". The clock starts at first detection (or at reopening) and is measured to " +
          AS_OF +
          ". Info findings, accepted risks and false positives have no SLA."
        }
        actions={[
          <V.Button
            key="e"
            icon="clock"
            restricted={!ctx.isAdmin}
            restrictedReason="SLA windows are workspace policy: only an administrator can change them."
            onClick={function () {
              se[1]({
                base: Object.assign({}, ctx.sla),
                tier: JSON.parse(JSON.stringify(ctx.slaTier || {})),
              });
            }}
          >
            Edit SLA windows
          </V.Button>,
          <V.Button
            key="d"
            variant="primary"
            icon="ticket"
            restricted={ctx.readOnly}
            restrictedReason={RO_REASON}
            disabled={!ctx.readOnly && !unassignedN}
            onClick={dispatch}
          >
            {unassignedN
              ? "Raise tickets for " +
                unassignedN +
                (unassignedN === 1 ? " unassigned critical" : " unassigned criticals")
              : "Every critical has an owner"}
          </V.Button>,
        ]}
      />
      {se[0] ? (
        <V.Modal
          title="SLA windows"
          subtitle="Days to remediate by severity, optionally stricter for crown jewels. Changing them recalculates every breach, the trend and the report."
          width="760px"
          onClose={function () {
            se[1](null);
          }}
          footer={[
            <V.Button
              key="r"
              variant="ghost"
              onClick={function () {
                se[1]({
                  base: Object.assign({}, SLA_DEFAULTS),
                  tier: {
                    1: {
                      critical: 7,
                      high: 15,
                    },
                  },
                });
              }}
            >
              Defaults
            </V.Button>,
            <V.Button
              key="c"
              onClick={function () {
                se[1](null);
              }}
            >
              Cancel
            </V.Button>,
            <V.Button
              key="s"
              variant="primary"
              onClick={function () {
                ctx.setSla(se[0].base);
                ctx.setSlaTier(se[0].tier);
                ctx.log(
                  "SLA",
                  "Windows set to " +
                    SEV.map(function (s2) {
                      return s2 + " " + se[0].base[s2] + "d";
                    }).join(", ") +
                    "; tier overrides " +
                    JSON.stringify(se[0].tier),
                );
                se[1](null);
              }}
            >
              Save
            </V.Button>,
          ]}
        >
          <SlaMatrix
            base={se[0].base}
            tier={se[0].tier}
            onBase={function (b2) {
              se[1](
                Object.assign({}, se[0], {
                  base: b2,
                }),
              );
            }}
            onTier={function (t2) {
              se[1](
                Object.assign({}, se[0], {
                  tier: t2,
                }),
              );
            }}
          />
        </V.Modal>
      ) : null}
      <section className="grid-sla">
        <V.SlaBreachCard
          breakdown={bd}
          sla={ctx.sla}
          slaTier={ctx.slaTier}
          onSelect={function (s) {
            ctx.setFilters(
              Object.assign({}, EMPTY_FILTERS, {
                cross: {
                  severity: SEV_LABEL[s],
                  slaStatus: "Breached",
                },
              }),
            );
            ctx.showFindings();
          }}
        />
        <V.WidgetCard
          title="Open findings within SLA · by scan"
          draggable={false}
        >
          {months.length ? (
            /* W3: not the Metrics "SLA compliance" (fixes on time + open breaches); this is open findings still in time */
            <V.SlaTrend months={months} label="Latest scan" />
          ) : (
            <V.EmptyState
              title="No scans yet."
              hint="Import a scan to see how many open findings are within SLA per scan."
            />
          )}
        </V.WidgetCard>
        <V.WidgetCard
          title="Breached findings"
          draggable={false}
          actions={
            breachedN > 50 ? (
              <V.Button
                size="sm"
                variant="ghost"
                onClick={function () {
                  ctx.setFilters(
                    Object.assign({}, EMPTY_FILTERS, {
                      cross: {
                        slaStatus: "Breached",
                      },
                    }),
                  );
                  ctx.showFindings();
                }}
              >
                {"View all " + breachedN + " in Findings"}
              </V.Button>
            ) : null
          }
        >
          {breachedN ? (
            <>
              <div
                className="stack"
                style={{ maxHeight: 320, overflowY: "auto" }}
              >
                {breachedList.slice(0, 50).map(function (x) {
                  return (
                    <div
                      {...Object.assign(
                        {
                          key: x.id,
                        },
                        openRow(ctx, x.key, "breach-item"),
                      )}
                    >
                      <V.SeverityBadge severity={x.sev} />
                      {/* H2 + H7: host:port tells look-alike rows apart; full text on hover */}
                      <span className="breach-name" title={x.name + " · " + hostLabel(x)}>
                        <span className="breach-t">{x.name}</span>
                        <span className="breach-host">{hostLabel(x)}</span>
                      </span>
                      <V.SlaPill status="breached" days={-x.daysLeft} />
                    </div>
                  );
                })}
              </div>
              {breachedN > 50 ? (
                <p className="up-help">
                  {"Showing top 50 of " +
                    breachedN +
                    " overdue findings."}
                </p>
              ) : null}
            </>
          ) : (
            <V.EmptyState
              title="No findings are past their SLA."
              hint="Breached findings appear here, soonest overdue first."
            />
          )}
        </V.WidgetCard>
      </section>
      <V.WidgetCard title="C.H.I. SLA projection" draggable={false}>
        <div className="table-bleed">
          <V.SlaProjectionTable rows={proj} />
        </div>
      </V.WidgetCard>
      <section className="grid-2">
        <V.WidgetCard title="RACI matrix · active findings" draggable={false}>
          <div className="scroll-x">
            <V.RaciMatrix
              data={raci}
              onSelect={function (team) {
                ctx.setFilters(
                  Object.assign({}, EMPTY_FILTERS, {
                    cross: {
                      team: team,
                    },
                  }),
                );
                ctx.showFindings();
              }}
            />
          </div>
        </V.WidgetCard>
        {/* U08: the audit log has its own page (Audit log, from the account menu, the palette and Administration) */}
        <V.WidgetCard title="Governance audit trail" draggable={false}>
          <div className="stack-tight">
            <p className="up-help">
              {ctx.audit.length
                ? nOf(ctx.audit.length, "entry", "entries") + " loaded. Search, filter, verify the chain and export on the Audit log page."
                : "Assignments, tickets and status changes are logged; read them on the Audit log page."}
            </p>
            <span>
              <V.Button size="sm" icon="shield-check" onClick={function () { ctx.goPage("audit"); }}>
                Open the audit log
              </V.Button>
            </span>
          </div>
        </V.WidgetCard>
      </section>
      <SlaCalendar ctx={ctx} big={bigSla.data} />
      <section className="grid-2">
        <V.WidgetCard title="Vulnerability aging by scan" draggable={false}>
          <div className="vl-static">
            <V.StackedBarChart
              static={true}
              labels={ctx.batches.map(function (b) {
                return batchLabels[b.id] || b.label;
              })}
              series={aging}
              height={200}
            />
          </div>
        </V.WidgetCard>
        <V.WidgetCard title="Threat trajectories" draggable={false}>
          <V.LineChart
            static={true}
            labels={ctx.batches.map(function (b) {
              return batchLabels[b.id] || b.label;
            })}
            series={traj}
            height={200}
          />
        </V.WidgetCard>
      </section>
    </div>
  );
}

/* ================= Metrics & KPIs ================= */

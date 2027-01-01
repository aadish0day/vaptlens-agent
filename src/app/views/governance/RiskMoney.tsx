import { nOf } from "@/app/lib/common";
import { openRow } from "@/app/components/utils";
import { SEV_LABEL, hostLabel } from "@/app/lib/common";
import { saveFile, toCsv } from "@/app/lib/export";
import { money, riskMoneyOf } from "@/app/views/governance/utils";
import { localDay } from "@/lib/engine";
import React, { useMemo, useState } from "react";
import * as V from "@/ui";

var SCENARIOS = ["Top 10", "Top 25", "All KEV", "All Critical"];
var DEFAULT_AV = { 1: 5000000, 2: 1000000, 3: 150000 };

export function RiskMoney(p) {
  var ctx = p.ctx,
    pol = ctx.policy || {},
    cur = pol.currency || "USD",
    av = pol.assetValue || DEFAULT_AV,
    scen = useState("Top 10");
  var R = useMemo(
    function () {
      return riskMoneyOf(ctx);
    },
    [ctx.active, ctx.policy],
  );
  var skipInfo = useMemo(
    function () {
      var skip = {},
        n = 0;
      if (scen[0] === "Top 10") {
        R.items.slice(0, 10).forEach(function (x) {
          skip[x.f.key] = 1;
          n++;
        });
      } else if (scen[0] === "Top 25") {
        R.items.slice(0, 25).forEach(function (x) {
          skip[x.f.key] = 1;
          n++;
        });
      } else if (scen[0] === "All KEV") {
        R.items.forEach(function (x) {
          if (x.f.kev) {
            skip[x.f.key] = 1;
            n++;
          }
        });
      } else if (scen[0] === "All Critical") {
        R.items.forEach(function (x) {
          if (x.f.sev === "critical") {
            skip[x.f.key] = 1;
            n++;
          }
        });
      }
      return { skip: skip, count: n };
    },
    [R, scen[0]],
  );
  var after = useMemo(
    function () {
      return riskMoneyOf(ctx, skipInfo.skip);
    },
    [ctx.active, ctx.policy, skipInfo.skip],
  );
  function exportCsv() {
    saveFile(
      ctx,
      "vaptlens-risk-exposure-" + localDay() + ".csv",
      toCsv(
        [
          [
            "rank",
            "finding",
            "host",
            "tier",
            "exposure",
            "business_unit",
            "severity",
            "cvss",
            "epss",
            "kev",
            "currency",
            "expected_annual_loss",
          ],
        ].concat(
          R.items.map(function (x, i) {
            return [
              i + 1,
              x.f.name,
              hostLabel(x.f),
              "Tier " + (x.f.tier || 2),
              x.f.exposure || "internal",
              x.f.bu || "Unassigned",
              SEV_LABEL[x.f.sev] || x.f.sev,
              x.f.cvss != null ? x.f.cvss : "",
              x.f.epss != null ? (x.f.epss * 100).toFixed(1) + "%" : "",
              x.f.kev ? "yes" : "no",
              cur,
              Math.round(x.ale),
            ];
          }),
        ),
      ),
    );
  }
  var maxBu = Math.max(1, R.bu.length ? R.bu[0].ale : 1);
  var kpiLabel =
    scen[0] === "Top 10"
      ? "If the top 10 are fixed"
      : scen[0] === "Top 25"
        ? "If the top 25 are fixed"
        : scen[0] === "All KEV"
          ? "If all KEV (" + skipInfo.count + ") are fixed"
          : "If all Critical (" + skipInfo.count + ") are fixed";
  return (
    <div className="stack">
      <div className="row-wrap">
        <V.SegmentedControl
          label="What-if remediation"
          options={SCENARIOS}
          value={scen[0]}
          onChange={scen[1]}
        />
        <V.Button
          size="sm"
          variant="ghost"
          icon="download"
          onClick={exportCsv}
        >
          CSV
        </V.Button>
      </div>
      <section className="kpis">
        <V.KpiCard
          label="Annualised loss exposure"
          value={money(R.total, cur)}
          sub={"estimate across " + nOf(R.hosts.length, "asset")}
          icon="gauge"
          tone="critical"
        />
        <V.KpiCard
          label={kpiLabel}
          value={money(after.total, cur)}
          sub={
            "−" +
            money(R.total - after.total, cur) +
            " (" +
            (R.total
              ? Math.round((100 * (R.total - after.total)) / R.total)
              : 0) +
            "%)"
          }
          icon="trend-down"
          tone="ok"
        />
        <V.KpiCard
          label="Biggest business unit"
          value={R.bu.length ? R.bu[0].bu : "—"}
          sub={R.bu.length ? money(R.bu[0].ale, cur) : ""}
          icon="briefcase"
        />
      </section>
      <section className="grid-2">
        <V.WidgetCard title="Exposure by business unit" draggable={false}>
          <div className="stack-tight">
            {R.bu.map(function (b) {
              return (
                <div key={b.bu} className="money-row">
                  <span className="money-l">{b.bu}</span>
                  <span className="money-bar">
                    <i
                      style={{
                        width:
                          Math.max(2, Math.round((100 * b.ale) / maxBu)) + "%",
                      }}
                    />
                  </span>
                  <span className="vl-mono money-v">{money(b.ale, cur)}</span>
                </div>
              );
            })}
          </div>
        </V.WidgetCard>
        <V.WidgetCard
          title="Top 10 findings by expected loss"
          draggable={false}
        >
          <div className="stack-tight">
            {R.items.slice(0, 10).map(function (x) {
              return (
                <div
                  {...Object.assign(
                    {
                      key: x.f.id,
                    },
                    openRow(ctx, x.f.key, "breach-item"),
                  )}
                >
                  <V.SeverityBadge severity={x.f.sev} />
                  <span className="breach-name" title={x.f.name + " · " + hostLabel(x.f)}>
                    {x.f.name + " · " + hostLabel(x.f)}
                  </span>
                  <span className="vl-mono diff-host">{money(x.ale, cur)}</span>
                </div>
              );
            })}
          </div>
        </V.WidgetCard>
      </section>
      <p className="up-help">
        {"Method (FAIR-lite): per finding, annual likelihood = the highest of EPSS, CISA KEV (0.9), Zero-day (0.6), exploit indicators (0.3), a pentest confirmation (0.7) and a severity floor; impact = asset value × severity factor (critical 60%, high 35%, medium 15%, low 5%) × exposure (internet 100%, internal 60%, isolated 30%). Findings on one asset combine as 1 − Π(1 − p·impact), so an asset never loses more than its value. Asset values per tier: " +
          [1, 2, 3]
            .map(function (t) {
              return (
                "Tier " + t + " " + money(av[t] != null ? av[t] : av[2] || 0, cur)
              );
            })
            .join(", ") +
          " (set them under Policies). Use it to compare and prioritise, not as an insurance figure."}
      </p>
    </div>
  );
}

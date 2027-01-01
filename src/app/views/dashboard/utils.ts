import { SEV_LABEL, count, cvssTxt } from "@/app/lib/common";
import { toCsv } from "@/app/lib/save";
import { addDays } from "@/app/views/findings/utils";
import { DIM_LABEL, MEASURE_LABEL } from "@/lib/dash";
import { AS_OF, assetRisk } from "@/lib/engine";
import { Responsive, WidthProvider } from "react-grid-layout";

export var _grid = null;

export function GRID() {
  if (!_grid) _grid = WidthProvider(Responsive);
  return _grid;
}

export function autoTitle(c) {
  if (!c) return "Widget";
  if (c.chart === "slabreach") return "SLA compliance";
  if (c.chart === "hostrisk") return "Host risk";
  if (c.chart === "exposure") return "Threat exposure";
  if (c.chart === "heatmap") return "Severity heatmap";
  if (c.chart === "radar" && c.group === "posture") return "Risk posture radar";
  if (c.chart === "kpi") return MEASURE_LABEL[c.measure || "count"];
  return (
    (MEASURE_LABEL[c.measure || "count"] || "Count") +
    " by " +
    (DIM_LABEL[c.group] || c.group || "all").toLowerCase() +
    (c.colorBy ? " · " + (DIM_LABEL[c.colorBy] || "").toLowerCase() : "")
  );
}

export function exposureItems(a) {
  return [
    {
      kind: "kev",
      value: count(a, function (x) {
        return x.kev;
      }),
    },
    {
      kind: "zeroday",
      value: count(a, function (x) {
        return x.zeroday;
      }),
    },
    {
      kind: "ransomware",
      value: count(a, function (x) {
        return x.ransomware;
      }),
    },
    {
      kind: "exploitable",
      value: count(a, function (x) {
        return x.exploitable;
      }),
    },
    {
      kind: "breached",
      value: count(a, function (x) {
        return x.breached;
      }),
    },
    {
      kind: "eol",
      value: count(a, function (x) {
        return x.eol;
      }),
    },
  ];
}

/* the rows history charts count per scan ("Trend over time", "Findings per scan batch", any scan-batch or month
   widget): open, and open by today's decisions: no false positive or accepted risk, and not marked remediated by hand
   on the latest scan. The rule activeOf applies to the latest scan, the SLA trend and the report's trends apply to
   every scan: a suppressed High was 33 on the trend's last point and 32 everywhere else */
export function historyRows(ctx) {
  return ctx.data.filter(function (x) {
    if (x.lifecycle === "Fixed") return false;
    var s2 = ctx.stateOf(x.key);
    return s2 !== "fp" && s2 !== "accepted" && !ctx.isManFixed(x);
  });
}

/* Top hosts by risk (D5): each host's asset score over the rows shown (0–1000, worst finding leads, the engine's
   assetRisk), the way Asset Inventory ranks hosts; ties by name */
export function topHosts(rows, n) {
  var hm = {};
  rows.forEach(function (x) {
    var o = hm[x.host] || (hm[x.host] = { host: x.host, rows: [], crit: 0 });
    o.rows.push(x);
    if (x.sev === "critical") o.crit++;
  });
  return Object.keys(hm)
    .map(function (k) {
      return { host: k, score: assetRisk(hm[k].rows), crit: hm[k].crit };
    })
    .sort(function (a, b) {
      return b.score - a.score || (a.host < b.host ? -1 : 1);
    })
    .slice(0, n);
}

/* Dashboard → Export → Filtered findings. ISO dates (BUG-P10-02): the same in every time zone and locale. The last five
   columns (owner team, business unit, SSVC decision, KEV, solution) were added after (run-4 audit gap), at the end so
   the earlier columns keep their places */
export function filteredCsv(rows, ctx) {
  return toCsv(
    [["severity", "finding", "host", "port", "cvss", "risk", "lifecycle", "tool", "cves", "first_seen", "sla_due", "sla_state", "fixed_at", "owner", "business_unit", "ssvc", "kev", "solution"]].concat(
      rows.map(function (x) {
        var open = x.lifecycle !== "Fixed",
          g = (ctx.g && ctx.g(x)) || {};
        return [
          SEV_LABEL[x.sev],
          x.name,
          x.host,
          x.port,
          cvssTxt(x),
          x.risk,
          x.lifecycle,
          x.tool,
          (x.cves || []).join(" "),
          String(x.firstSeen || "").slice(0, 10),
          open && x.firstSeen ? addDays(AS_OF, x.daysLeft || 0) : "",
          !open ? "closed" : x.breached ? "breached" : x.atRisk ? "due soon" : "on track",
          String(x.fixedAt || "").slice(0, 10),
          g.team || x.team || "",
          x.bu || "",
          (x.ssvc && x.ssvc.decision) || "",
          x.kev ? "yes" : "no",
          x.sol || "",
        ];
      }),
    ),
  );
}

import { nOf } from "@/app/lib/common";

/* stages of the fix pipeline, counted over every unique finding key. D7: triaged, ticketed and claimed are what people
   did; a finding a re-scan no longer found with nobody acting on it is found, not triaged. Verified = claimed and
   confirmed by a re-scan, so each stage is inside the one before */
export function funnelOf(ctx) {
  var keys = Object.keys(ctx.eng.findings || {}),
    g = ctx.gov || {};
  function n(fn) {
    return keys.filter(function (k) {
      return fn(g[k] || {}, ctx.eng.findings[k] || {});
    }).length;
  }
  var parked = function (g0) {
    return g0.state === "fp" || g0.state === "accepted";
  };
  return [
    { label: "Found", value: keys.length, color: "var(--chart-1)" },
    {
      label: "Triaged",
      value: n(function (g0, f) {
        return (
          parked(g0) ||
          !!g0.ticket ||
          (g0.status && g0.status !== "To Do") ||
          !!g0.fixed
        );
      }),
      color: "var(--chart-2)",
    },
    {
      label: "Ticketed",
      value: n(function (g0, f) {
        return (
          !!g0.ticket ||
          !!g0.fixed ||
          g0.status === "Remediated"
        );
      }),
      color: "var(--chart-3)",
    },
    {
      label: "Remediated (claimed)",
      value: n(function (g0, f) {
        return !!g0.fixed || g0.status === "Remediated";
      }),
      color: "var(--chart-4)",
    },
    {
      label: "Verified by re-scan",
      value: n(function (g0, f) {
        return (!!g0.fixed || g0.status === "Remediated") && f.state === "fixed";
      }),
      color: "var(--status-ok)",
    },
  ];
}

/* the forecast's last sentence. D8: a backlog that would take more than a year at this rate isn't clearing (it said
   "cleared in about 135 scans (~15,660 days)") */
export var CLEAR_HORIZON_DAYS = 365;
export function clearLine(fc) {
  if (fc.clearIn === 0) return "Backlog is already clear (0 open findings).";
  if (fc.clearIn != null && fc.clearIn * fc.gapDays <= CLEAR_HORIZON_DAYS)
    return "At this rate the backlog is cleared in about " + nOf(fc.clearIn, "scan") + " (~" + nOf(fc.clearIn * fc.gapDays, "day") + ").";
  if (fc.clearIn != null) return "At this rate it won't clear within a year; add capacity or cut inflow.";
  return "At this rate it won't clear; add capacity or cut inflow.";
}

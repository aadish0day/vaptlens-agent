import { uniq, count } from "@/app/lib/common";
import { batchLabelMap } from "@/app/lib/filters";
import { SEV, SLA_DAYS, days } from "@/lib/data";

export function decisionTxt(x, ctx) {
  var g0 = ctx.gov[x.key] || {},
    st = ctx.stateOf(x.key);
  return g0.state === "requested"
    ? "Pending approval (" +
        (g0.requestedState === "fp" ? "false positive" : "exception") +
        ")"
    : st === "fp"
      ? "False positive"
      : st === "expired"
        ? "Expired " + (g0.until || "")
        : "Accepted";
}
/* pause the SLA clock while waiting on a vendor or a change window; every pause has a reason and shows in the timeline */

/* ================= 3. SLA & RACI ================= */
/* SLA label for a severity: the base window, or a range when tier overrides apply to some findings */
export function slaRange(r, s, ctx) {
  var v = uniq(
    r
      .map(function (x) {
        return x.slaDays;
      })
      .filter(function (x) {
        return x != null;
      }),
  ).sort(function (a, b) {
    return a - b;
  });
  if (!v.length) return ((ctx.sla && ctx.sla[s]) || SLA_DAYS[s]) + "d";
  return v.length === 1 ? v[0] + "d" : v[0] + "–" + v[v.length - 1] + "d";
}

var SEVS = ["critical", "high", "medium", "low", "info"];
var AGING = [
  ["0–30 days", 0, 30, "var(--heat-2)"],
  ["31–90 days", 31, 90, "var(--heat-3)"],
  ["91–180 days", 91, 180, "var(--heat-4)"],
  ["180+ days", 181, 99999, "var(--heat-5)"],
];
var TRAJ = [
  ["CISA KEV", "kev", "var(--threat-kev)"],
  ["Zero-day", "zeroday", "var(--threat-zeroday)"],
  ["Ransomware", "ransomware", "var(--threat-ransomware)"],
  ["Exploitable", "exploitable", "var(--chart-2)"],
];
/* what SLA & RACI shows, from the open list and each scan's rows (normal mode) */
export function slaNumbers(ctx) {
  var a = ctx.active;
  var bd = {};
  ["critical", "high", "medium", "low", "info"].forEach(function (s) {
    bd[s] = count(a, function (x) {
      return x.sev === s && x.breached;
    });
  });
  var proj = ["critical", "high", "medium", "low", "info"]
    .map(function (s) {
      var r = a.filter(function (x) {
        return x.sev === s;
      });
      return {
        severity: s,
        sla: slaRange(r, s, ctx),
        active: r.length,
        breached: count(r, function (x) {
          return x.breached;
        }),
        atRisk: count(r, function (x) {
          return x.atRisk;
        }),
        avgDays: r.length
          ? Math.round(
              r.reduce(function (t, x) {
                return t + x.daysLeft;
              }, 0) / r.length,
            )
          : 0,
      };
    })
    .filter(function (x) {
      return x.active;
    })
    .map(noSlaInfo);
  var batchLabels = batchLabelMap(ctx.batches);
  /* the trend uses the same rules as today's number: exempt findings excluded, tier SLA, KEV due dates */
  var months = ctx.batches.map(function (b) {
    var r = (ctx.eng.rowsByBatch[b.id] || []).filter(function (x) {
      var s2 = ctx.stateOf(x.key);
      return (
        x.lifecycle !== "Fixed" &&
        s2 !== "fp" &&
        s2 !== "accepted" &&
        !ctx.isManFixed(x)
      );
    });
    var br = count(r, function (x) {
      var start0 = x.slaStart || x.firstSeen;
      var lim = x.slaDays != null ? x.slaDays : SLA_DAYS[x.sev];
      return (
        days(start0, b.date) > lim ||
        (x.kevDue && (!start0 || start0 <= x.kevDue) && x.kevDue < b.date)
      );
    });
    var lbl = (batchLabels[b.id] || b.label || "").replace(" 20", " ’");
    return {
      id: b.id,
      label: lbl,
      pct: r.length ? Math.round((100 * (r.length - br)) / r.length) : 100,
    };
  });
  var cur = a.length
    ? Math.round(
        (100 *
          (a.length -
            count(a, function (x) {
              return x.breached;
            }))) /
          a.length,
      )
    : 100;
  if (months.length) months[months.length - 1].pct = cur;
  var raci = {};
  a.forEach(function (x) {
    var gg = ctx.g(x);
    raci[gg.team] = raci[gg.team] || {};
    raci[gg.team][gg.raci] = (raci[gg.team][gg.raci] || 0) + 1;
    if (gg.team !== "SecOps") {
      raci["SecOps"] = raci["SecOps"] || {};
      if (x.sev === "critical") raci["SecOps"].A = (raci["SecOps"].A || 0) + 1;
      else raci["SecOps"].I = (raci["SecOps"].I || 0) + 1;
    }
  });
  var breachedList = a
    .filter(function (x) {
      return x.breached;
    })
    /* H2: severity first, then most days late (was days late only: High filled the top over breached Criticals) */
    .sort(function (p, q) {
      return SEV.indexOf(p.sev) - SEV.indexOf(q.sev) || p.daysLeft - q.daysLeft;
    });
  var unassignedCrit = a.filter(function (x) {
    return x.sev === "critical" && !ctx.g(x).assigned;
  });
  var aging = AGING.map(function (bk) {
    return {
      label: bk[0],
      color: bk[3],
      values: ctx.batches.map(function (b) {
        return count(ctx.eng.rowsByBatch[b.id] || [], function (x) {
          var age = days(x.slaStart || x.firstSeen, b.date),
            s2 = ctx.stateOf(x.key);
          return (
            x.lifecycle !== "Fixed" &&
            s2 !== "fp" &&
            s2 !== "accepted" &&
            !ctx.isManFixed(x) &&
            age >= (bk[1] as number) &&
            age <= (bk[2] as number)
          );
        });
      }),
    };
  });
  var traj = TRAJ.map(function (t) {
    return {
      label: t[0],
      color: t[2],
      dashed: t[1] === "ransomware",
      values: ctx.batches.map(function (b) {
        return count(ctx.eng.rowsByBatch[b.id] || [], function (x) {
          var s2 = ctx.stateOf(x.key);
          return (
            x.lifecycle !== "Fixed" &&
            s2 !== "fp" &&
            s2 !== "accepted" &&
            !ctx.isManFixed(x) &&
            x[t[1]]
          );
        });
      }),
    };
  });
  return {
    bd: bd,
    proj: proj,
    months: months,
    raci: raci,
    breachedList: breachedList,
    breachedN: breachedList.length,
    unassignedCrit: unassignedCrit,
    unassignedN: unassignedCrit.length,
    aging: aging,
    traj: traj,
  };
}

/* D9: Info results are inventory with no SLA (engine: never breached or at risk), so their projection row says so
   instead of a window and days left ("360d", "239 days left") */
export function noSlaInfo(x) {
  return x.severity === "info" ? Object.assign({}, x, { sla: "No SLA", breached: 0, atRisk: 0, avgDays: "—" }) : x;
}
/* the same from the server's numbers (server mode: server/screens.mjs slaData); the breached list is its first page */
export function slaNumbersBig(ctx, d, list) {
  d = d || { sev: {}, raci: {}, perScan: {} };
  var sv = function (s) {
    return d.sev[s] || {};
  };
  var bd = {};
  SEVS.forEach(function (s) {
    bd[s] = sv(s).breached || 0;
  });
  var proj = SEVS.map(function (s) {
    var x = sv(s);
    var sla =
      x.slaMin == null
        ? ((ctx.sla && ctx.sla[s]) || SLA_DAYS[s]) + "d"
        : x.slaMin === x.slaMax
          ? x.slaMin + "d"
          : x.slaMin + "–" + x.slaMax + "d";
    return { severity: s, sla: sla, active: x.active || 0, breached: x.breached || 0, atRisk: x.atRisk || 0, avgDays: x.avgDays || 0 };
  })
    .filter(function (x) {
      return x.active;
    })
    .map(noSlaInfo);
  var batchLabels = batchLabelMap(ctx.batches);
  var per = function (b) {
    return d.perScan[b.id] || { open: 0, breached: 0, aging: [0, 0, 0, 0] };
  };
  var months = ctx.batches.map(function (b) {
    var p = per(b);
    return {
      id: b.id,
      label: (batchLabels[b.id] || b.label || "").replace(" 20", " ’"),
      pct: p.open ? Math.round((100 * (p.open - p.breached)) / p.open) : 100,
    };
  });
  var act = 0,
    brN = 0;
  SEVS.forEach(function (s) {
    act += sv(s).active || 0;
    brN += sv(s).breached || 0;
  });
  if (months.length) months[months.length - 1].pct = act ? Math.round((100 * (act - brN)) / act) : 100;
  return {
    bd: bd,
    proj: proj,
    months: months,
    raci: d.raci || {},
    breachedList: (list && list.rows) || [],
    breachedN: brN,
    unassignedCrit: [],
    unassignedN: sv("critical").unassigned || 0,
    aging: AGING.map(function (bk, j) {
      return {
        label: bk[0],
        color: bk[3],
        values: ctx.batches.map(function (b) {
          return per(b).aging[j];
        }),
      };
    }),
    traj: TRAJ.map(function (t) {
      return {
        label: t[0],
        color: t[2],
        dashed: t[1] === "ransomware",
        values: ctx.batches.map(function (b) {
          return per(b)[t[1]] || 0;
        }),
      };
    }),
  };
}

/* what the .ics export left out (run-4 gap: it dropped findings due more than 90 days ahead without saying so) */
export function icsLeftOut(later, cut) {
  var t = [];
  if (later) t.push(later + (later === 1 ? " finding due" : " findings due") + " more than 90 days ahead " + (later === 1 ? "is" : "are") + " left out (the file holds overdue findings and the next 90 days)");
  if (cut) t.push("only the first 50,000 findings due in the next 90 days are in the file");
  return t.length ? t.join("; ") + "." : "";
}

import { SLA_DAYS } from "@/lib/data";

export var TACTIC_ORDER = [
  "Reconnaissance",
  "Initial Access",
  "Credential Access",
  "Privilege Escalation",
  "Lateral Movement",
];

/* Return the first active campaign that covers at least one non-closed key in `keys`. */
export function activeCampaignFor(ctx, keys) {
  var keySet = {};
  (keys || []).forEach(function (k) {
    keySet[k] = 1;
  });
  return (ctx.campaigns || []).find(function (cmp) {
    return (cmp.keys || []).some(function (k) {
      if (!keySet[k]) return false;
      var g0 = (ctx.gov && ctx.gov[k]) || {};
      return !g0.fixed && g0.state !== "fp" && g0.state !== "accepted";
    });
  });
}

/* Sort a fix group's findings deterministically by worst SLA (daysLeft asc), then highest risk, then key. */
export function sortedFixFindings(findings) {
  return (findings || []).slice().sort(function (a, b) {
    var da = a.daysLeft != null ? a.daysLeft : SLA_DAYS[a.sev] || 30;
    var db = b.daysLeft != null ? b.daysLeft : SLA_DAYS[b.sev] || 30;
    if (da !== db) return da - db;
    if ((b.risk || 0) !== (a.risk || 0)) return (b.risk || 0) - (a.risk || 0);
    return String(a.key || "").localeCompare(String(b.key || ""));
  });
}

/* ---------- Attack Paths view ---------- */

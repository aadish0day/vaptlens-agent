export var SEV_LABEL = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export var VIEWS = [
  ["dashboard", "Dashboard"],
  ["assets", "Asset Inventory"],
  ["sla", "SLA & RACI"],
  ["metrics", "Metrics & KPIs"],
  ["attack", "Attack Paths"],
  ["priority", "Prioritization Matrix"],
  ["remediation", "Remediation Board"],
  ["network", "Network Map"],
  ["retest", "Re-Test Verification"],
  ["report", "Executive Report"],
  ["governance", "Risk & Compliance"],
];

/* U08: pages outside the rail (no number key, no rail item): reached from the account menu, the palette and links */
export var PAGES = [
  ["account", "Account"],
  ["admin", "Administration"],
  ["audit", "Audit log"],
  ["help", "Help"],
];
export function isRoute(id) {
  return VIEWS.concat(PAGES).some(function (v) {
    return v[0] === id;
  });
}

export var COLS = ["To Do", "In Progress", "In Review", "Remediated"];
/* BRD1 (owner, 31 Dec): the Board column of an OPEN card. A card saved as Remediated that a later scan found again is
   back in To Do (marked reopened); its saved status stays as it is until someone moves or edits the card. The
   Remediated column is only for cards waiting for a re-scan (not open). Same rule on the server (screens.mjs) */
export { shownStatus } from "../../../server/csv.mjs";
export function boardCol(status) {
  var s = status || "To Do";
  return s === "Remediated" ? "To Do" : s;
}

export var RO_REASON = "Security Auditors have read-only access.";

export function store(k, v?) {
  try {
    if (v === undefined) {
      var x = localStorage.getItem(k);
      return x ? JSON.parse(x) : null;
    }
    localStorage.setItem(k, JSON.stringify(v));
  } catch (e) {
    return null;
  }
}

export function nowIso() {
  return new Date().toISOString();
}

/* times are the browser's local time: say which zone, so two people comparing notes aren't hours apart (N-28) */
function zoneLabel(d) {
  try {
    var z = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" })
      .formatToParts(d)
      .find(function (x) {
        return x.type === "timeZoneName";
      });
    return z ? " " + z.value : "";
  } catch (e) {
    return "";
  }
}
export function fmtTime(iso) {
  var d = new Date(iso);
  /* no time (a note kept from before notes were checked): nothing, not NaN-NaN-NaN */
  if (isNaN(d.getTime())) return "";
  function p(n) {
    return String(n).padStart(2, "0");
  }
  return (
    d.getFullYear() +
    "-" +
    p(d.getMonth() + 1) +
    "-" +
    p(d.getDate()) +
    " " +
    p(d.getHours()) +
    ":" +
    p(d.getMinutes()) +
    zoneLabel(d)
  );
}

export function tagsOf(f) {
  var t = [];
  if (f.kev) t.push("kev");
  if (f.zeroday) t.push("zeroday");
  if (f.ransomware) t.push("ransomware");
  if (f.exploitable && !f.kev && !f.zeroday) t.push("exploitable");
  if (f.eol) t.push("eol");
  if (f.breached) t.push("breached");
  return t;
}

export function cvssTxt(f) {
  return f && f.cvss > 0 ? f.cvss.toFixed(1) : "—";
}

export function hostLabel(f) {
  return f.host + (f.port ? ":" + f.port : "");
}

export function count(arr, fn) {
  return arr.reduce(function (a, x) {
    return a + (fn(x) ? 1 : 0);
  }, 0);
}

export function uniq(a) {
  var seen = new Set(),
    o = [];
  for (var i = 0; i < a.length; i++) {
    if (!seen.has(a[i])) {
      seen.add(a[i]);
      o.push(a[i]);
    }
  }
  return o;
}

/* ================= Root: sign in → boot ================= */

/* Does this decision (accept risk / false positive / renewal) have to go through a request that someone else
   approves? Mirrors checkRemediation in server/server.mjs, which enforces it: non-admins always request;
   with separation of duties on (the default) everyone does; otherwise critical and KEV findings need a second person. */
export function mustRequest(ctx, f) {
  var pol = ctx.policy || {};
  if (!ctx.isAdmin) return true;
  if (pol.sod !== false) return true;
  return !!(pol.twoPerson && (!f || f.sev === "critical" || f.kev));
}

/* "1 finding", "2 findings" (LB12): n and the word in the right number; many defaults to one + "s" */
export function nOf(n, one, many?) {
  return n + " " + (n === 1 ? one : many || one + "s");
}
/* P5a: one display name per scanner where files name the same tool differently (data keeps the raw name) */
export function toolName(t) { return /^semgrep\b/i.test(t || "") ? "Semgrep" : t; }

/* a value outside React state, for overlays App opens: setting it re-renders only the host that reads it
   (useSyncExternalStore(store.sub, store.get)), not App and every view (SA10, U06) */
export function makeStore(v0) {
  var now = v0,
    subs = [];
  return {
    get: function () {
      return now;
    },
    set: function (v) {
      now = typeof v === "function" ? v(now) : v;
      subs.forEach(function (f) {
        f();
      });
    },
    sub: function (f) {
      subs.push(f);
      return function () {
        subs = subs.filter(function (x) {
          return x !== f;
        });
      };
    },
  };
}

/* which model really wrote or checked a step (server/agents: _engine): a local template or a same-model check is said
   as such, never shown as AI or as a cross-model check */
export function engineNote(e) {
  if (!e) return "";
  if (e.template) return "local template, not AI" + (e.why && e.why.length ? " (" + String(e.why[0]).slice(0, 160) + ")" : "");
  if (e.crossModel !== undefined)
    return (e.answered ? "checked by " + e.answered + " · " : "") + (e.note || (e.crossModel ? "cross-model" : "not cross-model")) + (e.generator ? " · written by " + e.generator : "");
  return (e.answered ? "written by " + e.answered : "") + (e.asked && e.answered && e.asked !== e.answered ? " (asked " + e.asked + ", it didn't answer)" : "");
}

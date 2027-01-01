import { days } from "@/lib/data";
import { AS_OF, localDay, uniqA } from "@/lib/engine";

/* days the SLA clock was paused within the current open cycle (closed pauses + an open one up to today) */
export function pausedDaysOf(g0, cycleStart) {
  if (!g0 || !g0.pauses || !g0.pauses.length) return 0;
  var intervals = [];
  for (var i = 0; i < g0.pauses.length; i++) {
    var p0 = g0.pauses[i];
    if (!p0 || !p0.from) continue;
    var a = p0.from < cycleStart ? cycleStart : p0.from;
    var b = p0.to && p0.to < AS_OF ? p0.to : AS_OF;
    if (b >= a) intervals.push({ from: a, to: b });
  }
  if (!intervals.length) return 0;
  intervals.sort(function (x, y) {
    return x.from < y.from ? -1 : x.from > y.from ? 1 : 0;
  });
  var merged = [intervals[0]];
  for (var j = 1; j < intervals.length; j++) {
    var cur = intervals[j];
    var prev = merged[merged.length - 1];
    if (cur.from <= prev.to) {
      if (cur.to > prev.to) prev.to = cur.to;
    } else {
      merged.push(cur);
    }
  }
  return merged.reduce(function (t, inv) {
    return t + Math.max(0, days(inv.from, inv.to));
  }, 0);
}

export function myPrefsSeen(boot, me) {
  var x = (boot.prefs || {})[me.username];
  return (x && x.inboxSeenAt) || {};
}

/* move governance (status, owner, notes, approvals…) from old finding keys to new ones (map: old → new).
   The target key's own decisions win; the old key's fill gaps; notes are kept from both; old keys are remembered
   (oldKeys) so ticket labels, audit history and links still find the finding. */
function listOf(v) {
  return Array.isArray(v) ? v : v == null ? [] : [v];
}
export function mergeGovKeys(o, map) {
  var g2 = {};
  Object.keys(o).forEach(function (k) {
    if (!map[k]) g2[k] = o[k];
  });
  Object.keys(o).forEach(function (k) {
    var t = map[k];
    if (!t) return;
    var from = o[k],
      cur = g2[t] || {};
    var m2 = Object.assign({}, from, cur);
    /* the canonical host's own decision is authoritative: when it has a state, none of the
     alias's workflow fields fill gaps next to it (no half-copied approvals or requests) */
    if (cur.state != null)
      [
        "requestedState",
        "requestedBy",
        "pendingRenewal",
        "requestedRenewal",
        "requestedUntil",
        "approvedBy",
        "approvedAt",
        "rejectedBy",
        "rejectedAt",
        "rejectReason",
        "until",
        "reason",
        "by",
        "vexId",
        "vexOverride",
      ].forEach(function (fld) {
        if (cur[fld] === undefined) delete m2[fld];
      });
    /* a non-list stored before the server checked shapes is kept as one entry, never spread into characters */
    m2.notes = listOf(cur.notes).concat(listOf(from.notes));
    m2.oldKeys = uniqA(listOf(cur.oldKeys).concat(listOf(from.oldKeys), [k]));
    if (!m2.notes.length) delete m2.notes;
    g2[t] = m2;
  });
  return g2;
}

/* the server takes one saved document of up to 64 MB (MAX_BYTES in server/server.mjs, client_max_body_size in
   nginx): keep in step. All findings are one document, so an import that would pass it is refused up front (N9) */
export var MAX_SAVE_BYTES = 64 * 1024 * 1024;
/* the fields of a finding that are saved */
export function slimRows(rows) {
  return rows.map(function (f) {
    return {
      id: f.id,
      key: f.key,
      batch: f.batch,
      name: f.name,
      host: f.host,
      port: f.port,
      sev: f.sev,
      cvss: f.cvss,
      vector: f.vector,
      cves: f.cves,
      cwe: f.cwe,
      pluginId: f.pluginId,
      tool: f.tool,
      /* the scanner marked it false positive: the server accepts a statement for this finding alone only then */
      scanFp: f.scanFp || undefined,
      owasp: f.owasp,
      url: f.url,
      desc: f.desc,
      sol: f.sol,
      eol: f.eol,
      zeroday: f.zeroday,
      lib: f.lib,
      evidence: f.evidence,
      refs: f.refs,
      scanKev: f.scanKev,
      scanKevDue: f.scanKevDue,
      scanExploit: f.scanExploit,
      vector4: f.vector4,
      cvss4: f.cvss4,
      seenSince: f.seenSince,
    };
  });
}
/* 0 when obj fits in one save (with room for the request around it), else its size in bytes */
export function overSaveLimit(obj, limit?) {
  var n = new TextEncoder().encode(JSON.stringify(obj)).length;
  return n > (limit || MAX_SAVE_BYTES) - 65536 ? n : 0;
}
/* the server takes an audit entry with up to 50 finding keys and 4000 characters of detail: a bigger bulk entry is
   sent as parts ("part 2 of 3"), so every finding gets it on its Activity and no detail is cut (N14) */
export function auditParts(detail, ref) {
  var D = detail == null ? "" : String(detail),
    ds = [],
    rs = [];
  for (var i = 0; i < D.length; i += 3900) ds.push(D.slice(i, i + 3900));
  if (Array.isArray(ref) && ref.length > 50) for (var j = 0; j < ref.length; j += 50) rs.push(ref.slice(j, j + 50));
  else rs.push(ref);
  var n = Math.max(ds.length, rs.length);
  if (n < 2) return [{ detail: detail, ref: ref }];
  var out = [];
  for (var k = 0; k < n; k++)
    out.push({
      /* parts past the end of a long detail repeat its start, so each part says what it was */
      detail: (k < ds.length ? ds[k] : ds[0] || "") + " (part " + (k + 1) + " of " + n + ")",
      ref: k < rs.length ? rs[k] : null,
    });
  return out;
}

/* ===== governance reads shared by App and the import fold (PERF1) ===== */
/* accepted risk expires; an acceptance without an end date counts as expired; a pending request is no state yet */
export function govState(gov, key) {
  var x = (gov && gov[key]) || {};
  if (x.state === "fp") return "fp";
  if (x.state === "requested") return null;
  if (x.state === "accepted") return !x.until || x.until < AS_OF ? "expired" : "accepted";
  return null;
}
/* a finding marked remediated regresses when a scan imported AFTER the mark (or dated after it) still finds it */
export function isRegressionOf(g0, fi, batches) {
  if (!g0 || !g0.fixedAt || !fi) return false;
  var d = localDay(g0.fixedAt);
  if (fi.lastSeen > d) return true;
  if (fi.lastSeen === d) {
    var bb = (batches || []).find(function (x) {
      return x.id === fi.lastBatch;
    });
    return !!(bb && bb.importedAt && bb.importedAt > g0.fixedAt);
  }
  return false;
}
/* the open list: latest-scan rows not fixed, not dismissed or accepted, not marked remediated (unless it came back) */
export function activeOf(data, latest, gov, findings, batches) {
  return data.filter(function (f) {
    if (f.batch !== latest) return false;
    var g0 = gov[f.key];
    f.regressed = !!(g0 && g0.fixed && isRegressionOf(g0, findings[f.key], batches));
    if (f.lifecycle === "Fixed") return false;
    var s2 = govState(gov, f.key);
    if (s2 === "fp" || s2 === "accepted") return false;
    if (g0 && g0.fixed && !f.regressed) return false;
    return true;
  });
}
/* what runEngine needs to know from governance */
/* only the governance fields that change scoring re-run the engine (notes, tags and owners don't) */
export function govSigOf(gov) {
  return Object.keys(gov)
    .map(function (k) {
      var x = gov[k];
      return x.state || x.validation || x.cvssVector || x.pauses
        ? k +
            ":" +
            (x.state || "") +
            ":" +
            (x.until || "") +
            ":" +
            (x.validation || "") +
            ":" +
            (x.cvssVector || "") +
            ":" +
            JSON.stringify(x.pauses || "")
        : "";
    })
    .filter(Boolean)
    .sort()
    .join("|");
}
export function engineEnvOf(gov, base) {
  return Object.assign({}, base, {
    /* k holds something the target t doesn't (evidence: base.evKeys, or any saved field with another value): folding
       it into t would hide that, so it stays its own finding (crossSourceAliases, JOIN1) */
    ownRecord: function (k, t) {
      if (base && base.evKeys && base.evKeys[k]) return true;
      var g = gov[k] || {},
        h = gov[t] || {};
      return Object.keys(g).some(function (f) {
        return JSON.stringify(g[f]) !== JSON.stringify(h[f]);
      });
    },
    exempt: function (f) {
      var s2 = govState(gov, f.key);
      return s2 === "fp" || s2 === "accepted";
    },
    validation: function (f) {
      return (gov[f.key] || {}).validation || null;
    },
    vectorOf: function (f) {
      return (gov[f.key] || {}).cvssVector || null;
    },
    pausedDays: function (f) {
      return pausedDaysOf(gov[f.key], f.slaStart || f.firstSeen);
    },
  });
}

/* VEX patches onto governance: an administrator's decision directly, anyone else's as a request for approval */
export function vexPatchGov(o, patch, isAdmin, username, at) {
  var n = Object.assign({}, o);
  Object.keys(patch).forEach(function (k) {
    if (patch[k] === null) {
      var c = Object.assign({}, o[k]);
      delete c.state;
      delete c.reason;
      delete c.by;
      delete c.vexId;
      delete c.requestedState;
      delete c.requestedBy;
      c.vexLiftedAt = at;
      n[k] = c;
    } else if (!isAdmin && o[k] && o[k].state === "fp" && o[k].approvedBy) {
      return;
    } else
      n[k] = Object.assign(
        {},
        o[k] || {},
        isAdmin ? patch[k] : Object.assign({}, patch[k], { state: "requested", requestedState: "fp", requestedBy: username }),
        { at: at },
      );
  });
  return n;
}
export function vexCounts(patch) {
  var set = 0,
    lifted = 0;
  Object.keys(patch).forEach(function (k) {
    if (patch[k] === null) lifted++;
    else set++;
  });
  return { set: set, lifted: lifted };
}

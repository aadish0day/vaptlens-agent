import { count, uniq } from "@/app/lib/common";
import { assetOf, assetRisk } from "@/lib/engine";

/* ================= 2. Assets ================= */
/* host profiles are reused until the active findings or asset profiles change (20k-row workspaces open drawers instantly) */
export function hostProfiles(ctx) {
  var c = (hostProfiles as any)._c;
  if (
    c &&
    c.a === ctx.active &&
    c.s === ctx.assets &&
    c.d === ctx.data &&
    c.e === ctx.eng &&
    c.b === ctx.batches
  )
    return c.v;
  var v = hostProfilesRaw(ctx);
  (hostProfiles as any)._c = {
    a: ctx.active,
    s: ctx.assets,
    d: ctx.data,
    e: ctx.eng,
    b: ctx.batches,
    v: v,
  };
  return v;
}

export function hostProfilesRaw(ctx) {
  var byHost = {};
  (ctx.active || []).forEach(function (x) {
    if (!x || !x.host) return;
    (byHost[x.host] = byHost[x.host] || []).push(x);
  });
  Object.keys(ctx.assets || {}).forEach(function (hh) {
    if (hh && !byHost[hh]) byHost[hh] = [];
  });
  Object.keys((ctx.eng && ctx.eng.hosts) || {}).forEach(function (hh) {
    if (hh && !byHost[hh]) byHost[hh] = [];
  });
  if (ctx.eng && ctx.eng.scope) {
    (ctx.batches || []).forEach(function (b) {
      var sc = b && ctx.eng.scope[b.id];
      if (sc) {
        Object.keys(sc).forEach(function (hh) {
          if (hh && !byHost[hh]) byHost[hh] = [];
        });
      }
    });
    Object.keys(ctx.eng.scope).forEach(function (bid) {
      var sc = ctx.eng.scope[bid];
      if (sc) {
        Object.keys(sc).forEach(function (hh) {
          if (hh && !byHost[hh]) byHost[hh] = [];
        });
      }
    });
  }
  return Object.keys(byHost)
    .map(function (hh) {
      var r = byHost[hh],
        p = assetOf(hh, ctx.assets);
      var crit = count(r, function (x) {
          return x.sev === "critical";
        }),
        high = count(r, function (x) {
          return x.sev === "high";
        });
      return {
        host: hh,
        device: p.device,
        os: p.os,
        owner: p.owner,
        tier: p.tier,
        exposure: p.exposure,
        eol: r.some(function (x) {
          return x.eol;
        }),
        counts: {
          critical: crit,
          high: high,
          medium: count(r, function (x) {
            return x.sev === "medium";
          }),
          /* SA16: the row shows these as one "+N Low/Info" count */
          low: count(r, function (x) {
            return x.sev === "low";
          }),
          info: count(r, function (x) {
            return x.sev === "info";
          }),
        },
        score: assetRisk(r),
        bu: p.bu,
        tags: p.tags,
        retired: p.retired,
        onPath: r.some(function (x) {
          return x.onPath;
        }),
        rows: r,
      };
    })
    .sort(function (a, b) {
      return b.score - a.score || a.host.localeCompare(b.host);
    });
}

/* asset risk from the server's per-host sum ls = Σ ln(1 − 0.9·riskᵢ/100·0.5^(i−1)) over its worst open findings
   (server/screens.mjs): the same number assetRisk gives from the rows */
export function lsRisk(ls) {
  return Math.round(1000 * (1 - Math.exp(ls || 0)));
}

/* hostProfilesRaw from the server's per-host counts (server mode): no rows, the counts, ls and asset risk instead */
export function hostProfilesBig(ctx, d) {
  if (!d) return [];
  var byHost = {};
  d.hosts.forEach(function (h) {
    byHost[h.host] = h;
  });
  Object.keys(ctx.assets || {})
    .concat(d.idle || [])
    .forEach(function (hh) {
      if (hh && !byHost[hh]) byHost[hh] = { host: hh, n: 0, ls: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, eol: false, zeroday: false };
    });
  return Object.keys(byHost)
    .map(function (hh) {
      var h = byHost[hh],
        p = assetOf(hh, ctx.assets);
      return {
        host: hh,
        device: p.device,
        os: p.os,
        owner: p.owner,
        tier: p.tier,
        exposure: p.exposure,
        eol: !!h.eol,
        zeroday: !!h.zeroday,
        counts: { critical: h.critical, high: h.high, medium: h.medium, low: h.low, info: h.info },
        score: lsRisk(h.ls),
        ls: h.ls || 0,
        n: h.n,
        bu: p.bu,
        tags: p.tags,
        retired: p.retired,
        onPath: false,
        rows: [],
      };
    })
    .sort(function (a, b) {
      return b.score - a.score || a.host.localeCompare(b.host);
    });
}

/* the zero-day and end-of-life registers: open findings grouped by name, with how many hosts and criticals */
export function registersOf(active) {
  var reg = [];
  var zdBy = {};
  active
    .filter(function (x) {
      return x.zeroday;
    })
    .forEach(function (x) {
      var disp = String(x.name || "")
        .replace(/\s+/g, " ")
        .trim();
      var k = disp.toLowerCase();
      if (!zdBy[k]) {
        zdBy[k] = {
          name: disp,
          hosts: [],
          cves: [],
          crit: 0,
        };
      }
      zdBy[k].hosts.push(x.host);
      (x.cves || []).forEach(function (c) {
        if (c) zdBy[k].cves.push(c);
      });
      if (x.sev === "critical") zdBy[k].crit++;
    });
  Object.keys(zdBy)
    .map(function (k) {
      var z = zdBy[k],
        cves = uniq(z.cves);
      return {
        kind: "zeroday",
        name: z.name,
        detail: cves.join(", ") || "No CVE yet",
        hosts: uniq(z.hosts).length,
        criticals: z.crit,
      };
    })
    .sort(function (a, b) {
      return (
        b.hosts - a.hosts ||
        b.criticals - a.criticals ||
        a.name.localeCompare(b.name)
      );
    })
    .forEach(function (item) {
      reg.push(item);
    });
  var eolBy = {};
  active
    .filter(function (x) {
      return x.eol;
    })
    .forEach(function (x) {
      var raw = String(x.name || "").trim();
      var n =
        raw.replace(/ \(EOL\)| End-of-Life|Outdated /gi, "").trim() || raw;
      var k = n.toLowerCase();
      if (!eolBy[k]) {
        eolBy[k] = {
          name: n,
          hosts: [],
          crit: 0,
        };
      }
      eolBy[k].hosts.push(x.host);
      if (x.sev === "critical") eolBy[k].crit++;
    });
  Object.keys(eolBy)
    .map(function (k) {
      return {
        kind: "eol",
        name: eolBy[k].name,
        detail: "End of life",
        hosts: uniq(eolBy[k].hosts).length,
        criticals: eolBy[k].crit,
      };
    })
    .sort(function (a, b) {
      return (
        b.hosts - a.hosts ||
        b.criticals - a.criticals ||
        a.name.localeCompare(b.name)
      );
    })
    .forEach(function (item) {
      reg.push(item);
    });
  return reg;
}

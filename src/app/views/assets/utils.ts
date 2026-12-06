import { count } from "@/app/lib/common";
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

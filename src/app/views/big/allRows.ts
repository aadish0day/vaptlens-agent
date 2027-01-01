/* A large workspace (server mode) holds no findings in the page. Screens that work on every finding load the server's
   worked-out rows once and read them as the engine result they expect, so nothing is recomputed in the browser. */
import { coversOf } from "@/lib/engine";

/* pages of GET /screen/rows ({ latest, order, scope, fscope, items: [[row, meta, fix]] }) and the app's scan list → the
   fields of runEngine's result the screens read.
   ponytail: an earlier scan's row carries the finding's latest values (severity, CVSS, tools); the server keeps one row
   per finding. Keep a row per scan on the server if a screen must show what an old scan said. */
export function engineFromRows(pages, batches) {
  var head = pages[0],
    order = head.order,
    pos: any = {},
    data: any[] = [],
    findings: any = {},
    rowsByBatch: any = {},
    scope: any = {},
    fscope: any = {};
  order.forEach(function (b, i) {
    pos[b] = i;
  });
  [
    [head.scope, scope],
    [head.fscope, fscope],
  ].forEach(function (m) {
    Object.keys(m[0] || {}).forEach(function (b) {
      var s = (m[1][b] = {});
      m[0][b].forEach(function (h) {
        s[h] = 1;
      });
    });
  });
  function add(r) {
    data.push(r);
    (rowsByBatch[r.batch] = rowsByBatch[r.batch] || []).push(r);
  }
  pages.forEach(function (p) {
    p.items.forEach(function (it) {
      var f = it[0],
        meta = it[1],
        history: any[] = [],
        rc = 0,
        last = "";
      if (it[2] != null) f.sol = it[2];
      (meta.runs || []).forEach(function (run) {
        for (var j = 0; j < run[2] && pos[run[0]] + j < order.length; j++) history.push([order[pos[run[0]] + j], run[1]]);
      });
      delete meta.runs;
      meta.history = history;
      findings[f.key] = meta;
      history.forEach(function (h) {
        var b = h[0],
          lc = h[1];
        if (lc !== "Not re-scanned") {
          if (last === "Fixed" && lc !== "Fixed") rc++;
          last = lc;
        }
        if (String(b) === String(f.batch)) return add(f);
        if (lc === "Not re-scanned") {
          /* there can be many of these (every later scan that didn't look): they inherit the row, not copy it */
          var c = Object.create(f);
          c.batch = b;
          c.id = f.key + "@carry" + b;
          c.lifecycle = last === "Reopened" ? "Reopened" : "Open";
          c.unverified = true;
          c.reopenCount = rc;
          return add(c);
        }
        add(
          Object.assign({}, f, {
            batch: b,
            id: f.key + (lc === "Fixed" ? "@fixed" : "@") + b,
            lifecycle: lc,
            unverified: false,
            reopenCount: rc,
          }),
        );
      });
    });
  });
  return {
    data: data,
    rowsByBatch: rowsByBatch,
    /* in the engine's order (by date, then import), not the order the scans were uploaded in */
    order: order.map(function (id) {
      return (
        batches.find(function (b) {
          return String(b.id) === String(id);
        }) || { id: id }
      );
    }),
    latest: +head.latest || 0,
    scope: scope,
    fscope: fscope,
    covers: coversOf(fscope),
    findings: findings,
  };
}

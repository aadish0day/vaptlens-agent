import { MONTHS } from "@/lib/dash";

export var EMPTY_FILTERS = {
  q: "",
  sev: [],
  tools: [],
  hosts: [],
  ports: [],
  bus: [],
  since: "All",
  kev: false,
  kevOverdue: false,
  path: false,
  ransom: false,
  zeroday: false,
  eol: false,
  old: false,
  host: null,
  cross: {},
};

export var SINCE_DAYS = {
  "7 days": 7,
  "15 days": 15,
  "30 days": 30,
  "6 months": 183,
};

export function batchLabelMap(batches) {
  var list = Array.isArray(batches) ? batches : [],
    counts = {},
    out = {},
    used = {};
  list.forEach(function (b) {
    if (!b) return;
    var base =
      b.label != null && b.label !== "" ? String(b.label) : "Batch " + b.id;
    counts[base] = (counts[base] || 0) + 1;
  });
  list.forEach(function (b) {
    if (!b) return;
    var base =
      b.label != null && b.label !== "" ? String(b.label) : "Batch " + b.id;
    var label = base;
    if (counts[base] > 1) {
      var extra = [];
      if (b.date && base.indexOf(String(b.date)) < 0)
        extra.push(String(b.date));
      if (b.tools && base.indexOf(String(b.tools)) < 0)
        extra.push(String(b.tools));
      label =
        base +
        " #" +
        b.id +
        (extra.length ? " (" + extra.join(" · ") + ")" : "");
    }
    if (used[label]) {
      var n = 2;
      while (used[label + " (" + n + ")"]) n++;
      label = label + " (" + n + ")";
    }
    used[label] = 1;
    out[b.id] = label;
  });
  return out;
}

export function biCtx(ctx) {
  var batches = (ctx && ctx.batches) || [],
    batchLabel = batchLabelMap(batches),
    batchDate = {};
  batches.forEach(function (b) {
    if (!b) return;
    batchDate[b.id] = b.date;
  });
  return {
    batchLabel: batchLabel,
    batchDate: batchDate,
    teamOf: function (f) {
      return ctx.g(f).team;
    },
    tagsOf: function (f) {
      return ctx.g(f).tags;
    },
    batchOrder: function (key) {
      var seen = {},
        out = [];
      batches.forEach(function (b) {
        if (!b) return;
        var lbl;
        if (key === "scanMonth") {
          if (!b.date) lbl = "n/a";
          else {
            var p = String(b.date).split("-");
            lbl = (MONTHS[+p[1] - 1] || "") + " " + p[0];
          }
        } else {
          lbl = batchLabel[b.id];
        }
        if (lbl && !seen[lbl]) {
          seen[lbl] = 1;
          out.push(lbl);
        }
      });
      return out;
    },
  };
}

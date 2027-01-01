import { digestMd, digestMdBig } from "@/app/automation/utils";
import { nowIso, uniq } from "@/app/lib/common";
import { slug, toCsv } from "@/app/lib/export";
import { lifeLabel } from "@/app/views/findings/utils";
import {
  AS_OF,
  assetOf,
  assetRisk,
  canonHost,
  complianceOf,
  threatIndex,
} from "@/lib/engine";
import { AUDIT, FINDINGS, P, WS } from "@/lib/store";
import Papa from "papaparse";

/* CMDB / asset inventory CSV: host, owner, business unit, tier, exposure, well-being, tags, device, os, retired.
   D3: a tier, exposure or well-being it can't read is left out (the stored value stays) and listed in skipped
   ({ host, field, value }), never turned into another value (tier 9 was 3, tier 0 a crown jewel, "maybe" internal) */
export function parseAssetCsv(text, ctx, skipped?: { host: string; field: string; value: string }[]) {
  ctx = ctx || {};
  skipped = skipped || [];
  var r = Papa.parse(text.replace(/^﻿/, ""), {
    header: true,
    skipEmptyLines: true,
    transformHeader: function (x) {
      return String(x).trim().toLowerCase();
    },
  });
  var H = r.meta.fields || [];
  function col(names) {
    return H.find(function (hh) {
      return names.indexOf(hh) >= 0;
    });
  }
  var cHost = col([
    "host",
    "hostname",
    "ip",
    "ip address",
    "asset",
    "fqdn",
    "name",
    "ci",
    "cmdb_ci",
  ]);
  if (!cHost) throw new Error("no host / IP / hostname column found");
  var C = {
    owner: col([
      "owner",
      "team",
      "owner team",
      "assignment_group",
      "support group",
    ]),
    bu: col([
      "business unit",
      "bu",
      "department",
      "business_unit",
      "application",
    ]),
    tier: col([
      "tier",
      "criticality",
      "business criticality",
      "asset criticality",
      "acs",
    ]),
    exposure: col(["exposure", "internet facing", "zone", "network zone"]),
    wellbeing: col([
      "wellbeing",
      "well-being",
      "safety impact",
      "public impact",
    ]),
    tags: col(["tags", "labels"]),
    device: col(["device", "type", "class", "sys_class_name"]),
    os: col(["os", "operating system"]),
    retired: col(["retired", "decommissioned", "status"]),
  };
  var out = {};
  r.data.forEach(function (row0) {
    var hh = String(row0[cHost] || "")
      .trim()
      .toLowerCase();
    if (!hh) return;
    hh = canonHost(hh, ctx.aliases || {});
    var a: any = {};
    if (C.owner && row0[C.owner]) a.owner = String(row0[C.owner]).trim();
    if (C.bu && row0[C.bu]) a.bu = String(row0[C.bu]).trim();
    if (C.tier && row0[C.tier]) {
      /* ServiceNow busines_criticality is "1 - most critical" … "4 - not critical": the leading number wins, 1 = most critical */
      var tv = String(row0[C.tier]).toLowerCase().trim(),
        lead = /^\s*(\d)/.exec(tv),
        n = lead ? +lead[1] : parseInt(tv.replace(/\D/g, ""), 10);
      /* 1–3, or ServiceNow's 1–4 (4 - not critical = 3); any other number isn't a tier */
      if (lead || (!isNaN(n) && /^\d+$/.test(tv))) {
        if (n >= 1 && n <= 4) a.tier = n === 1 ? 1 : n === 2 ? 2 : 3;
      } else if (/not|less|low|minimal|bronze|tier ?3\b/.test(tv)) a.tier = 3;
      else if (/somewhat|medium|moderate|support|silver|tier ?2\b/.test(tv))
        a.tier = 2;
      else if (/crown|most|critical|high|essential|gold|tier ?1\b/.test(tv))
        a.tier = 1;
      if (!a.tier) skipped.push({ host: hh, field: "tier", value: String(row0[C.tier]).trim() });
    }
    if (C.exposure && row0[C.exposure]) {
      var ev = String(row0[C.exposure]).toLowerCase().trim();
      var ex = /isol|segment|air/.test(ev)
        ? "isolated"
        : /yes|true|internet|external|public|dmz/.test(ev)
          ? "internet"
          : /^(no|false|n)$|internal|private|intranet|\blan\b|corporate|inside/.test(ev)
            ? "internal"
            : null;
      if (ex) a.exposure = ex;
      else skipped.push({ host: hh, field: "exposure", value: String(row0[C.exposure]).trim() });
    }
    if (C.wellbeing && row0[C.wellbeing]) {
      var wv = String(row0[C.wellbeing]).toLowerCase().trim();
      var wb = /irrevers|catastroph|life|safety/.test(wv)
        ? "irreversible"
        : /material|significant|high/.test(wv)
          ? "material"
          : /minimal|low|none|negligible|limited|^(no|n|false)$/.test(wv)
            ? "minimal"
            : null;
      if (wb) a.wellbeing = wb;
      else skipped.push({ host: hh, field: "well-being", value: String(row0[C.wellbeing]).trim() });
    }
    if (C.tags && row0[C.tags])
      a.tags = String(row0[C.tags])
        .split(/[;,|]/)
        .map(function (x) {
          return x.trim().toLowerCase();
        })
        .filter(Boolean);
    if (C.device && row0[C.device]) a.device = String(row0[C.device]).trim();
    if (C.os && row0[C.os]) a.os = String(row0[C.os]).trim();
    if (C.retired && row0[C.retired])
      a.retired = /yes|true|retired|decom|disposed/i.test(
        String(row0[C.retired]),
      );
    out[hh] = a;
  });
  return out;
}

/* big: the server's per-host counts in server mode (server/screens.mjs assetsData), no rows in the page */
export function assetsCsv(ctx, big?) {
  var byHost = {};
  if (big)
    big.hosts.forEach(function (h) {
      byHost[h.host] = h;
    });
  var hosts = uniq(
    (big
      ? big.allHosts
      : ctx.data.map(function (x) {
          return x.host;
        })
    ).concat(Object.keys(ctx.assets)),
  ).sort();
  return toCsv(
    [
      [
        "host",
        "owner",
        "business unit",
        "tier",
        "exposure",
        "wellbeing",
        "tags",
        "device",
        "os",
        "retired",
        "asset risk",
        "open findings",
      ],
    ].concat(
      hosts.map(function (hh) {
        var a = assetOf(hh, ctx.assets),
          bh = byHost[hh],
          r = big
            ? []
            : ctx.active.filter(function (x) {
                return x.host === hh;
              });
        return [
          hh,
          a.owner,
          a.bu,
          a.tier,
          a.exposure,
          a.wellbeing,
          (a.tags || []).join(";"),
          a.device,
          a.os,
          a.retired ? "yes" : "",
          big ? (bh ? Math.round(1000 * (1 - Math.exp(bh.ls || 0))) : 0) : assetRisk(r),
          big ? (bh ? bh.n : 0) : r.length,
        ];
      }),
    ),
  );
}

/* Jira round-trip: exports carry a vl: label; importing a Jira CSV export syncs ticket keys and statuses */
/* stable 64-bit label per finding (djb2 + FNV-1a): Jira label, evidence file name and deep-link token */

/* Jira round-trip: exports carry a vl: label; importing a Jira CSV export syncs ticket keys and statuses */
/* stable 64-bit label per finding (djb2 + FNV-1a): Jira label, evidence file name and deep-link token */
export { vlLabel } from "../../../server/csv.mjs";
import { vlLabel } from "../../../server/csv.mjs";

export function vlLabel32(k) {
  var h0 = 5381;
  for (var i = 0; i < k.length; i++)
    h0 = ((h0 << 5) + h0 + k.charCodeAt(i)) >>> 0;
  return "vl-" + h0.toString(36);
}

export function syncJiraCsv(text, ctx) {
  var r = Papa.parse(text.replace(/^﻿/, ""), {
      header: false,
      skipEmptyLines: true,
    }),
    rows = r.data;
  if (rows.length < 2) throw new Error("the CSV is empty");
  var H = (rows[0] as any).map(function (x) {
    return String(x).trim().toLowerCase();
  });
  var iKey = H.indexOf("issue key"),
    iStatus = H.indexOf("status"),
    iCat = H.indexOf("status category"),
    iLabels = [],
    iSum = H.indexOf("summary");
  H.forEach(function (x, i) {
    if (x === "labels" || /^labels/.test(x) || /vaptlens key/.test(x))
      iLabels.push(i);
  });
  if (iKey < 0 || iStatus < 0)
    throw new Error(
      "expected Issue key and Status columns (export from Jira as CSV, all fields)",
    );
  var byLabel = Object.create(null);
  Object.keys(ctx.eng.findings).forEach(function (k) {
    [k].concat((ctx.gov[k] || {}).oldKeys || []).forEach(function (k2) {
      byLabel[vlLabel(k2)] = k;
      if (!byLabel[vlLabel32(k2)]) byLabel[vlLabel32(k2)] = k;
    });
  });
  var patches = Object.create(null),
    matched = 0,
    done = 0,
    unmatched = 0;
  rows.slice(1).forEach(function (row0) {
    var labs = iLabels
        .map(function (i) {
          return String(row0[i] || "");
        })
        .join(" ")
        .split(/[\s,]+/),
      k = null;
    labs.forEach(function (l) {
      if (byLabel[l]) k = byLabel[l];
    });
    if (!k) {
      unmatched++;
      return;
    }
    matched++;
    var st = String(row0[iStatus] || "")
        .trim()
        .toLowerCase(),
      cat =
        iCat >= 0
          ? String(row0[iCat] || "")
              .trim()
              .toLowerCase()
          : "",
      g0 = ctx.gov[k] || {},
      p: any = {
        ticket: String(row0[iKey]).trim(),
        assigned: true,
      };
    /* Jira's Status Category is authoritative when exported; otherwise the status must BE a done word
       ("Unresolved", "Not Done", "Incomplete", "Won't Fix" are not fixes) */
    var isDone = cat
      ? cat === "done" && !/won'?t|not|declin|duplicate|cancel/.test(st)
      : /^(done|closed|resolved|fixed|complete|completed|remediated)$/.test(st);
    if (isDone) {
      p.status = "Remediated";
      p.fixed = true;
      /* keep the original fix date: re-syncing must not move it (regressions are measured from it) */
      p.fixedAt = g0.fixed && g0.fixedAt ? g0.fixedAt : nowIso();
      done++;
    } else if (/review|\bqa\b|verif|testing/.test(st)) p.status = "In Review";
    else if (/\bin (progress|development)\b|doing|\bwip\b/.test(st))
      p.status = "In Progress";
    else p.status = "To Do";
    /* reopened in Jira: back into the active queue */
    if (p.status !== "Remediated") {
      p.fixed = false;
      p.fixedAt = null;
    }
    patches[k] = p;
  });
  return {
    patches: patches,
    matched: matched,
    done: done,
    unmatched: unmatched,
  };
}

/* Evidence pack: one ZIP an auditor can keep */

/* Evidence pack: one ZIP an auditor can keep */
export var JSZipLib;

import { PACK_FILES, PACK_ACTIVE_HEAD, packActiveRow, PACK_HISTORY_HEAD, packHistoryRow, PACK_EXC_HEAD, packExcRow, isException, PACK_SCANS_HEAD, packScanRow, PACK_AUDIT_HEAD, packAuditRow, packKpis, packEvidenceName } from "../../../server/csv.mjs";
/* server mode: the server writes the pack (GET /api/ws/:ws/export/evidence/:id) as it sends it, straight to a file; the
   page sends only the digest it writes from the server's numbers */
export function evidencePackBig(ctx) {
  return FINDINGS.screen("report")
    .then(function (rd) {
      return FINDINGS.evidencePack(digestMdBig(ctx, rd));
    })
    .then(function (r) {
      var aEl = document.createElement("a");
      aEl.href = "/api/ws/" + encodeURIComponent(WS.current()) + "/export/evidence/" + encodeURIComponent(r.id);
      aEl.download = "";
      document.body.appendChild(aEl);
      aEl.click();
      aEl.remove();
    });
}
export function buildEvidencePack(ctx) {
  return import("jszip")
    .then(function (m) {
      JSZipLib = m.default;
      return AUDIT.verify();
    })
    .then(function (chain) {
      var Z = new JSZipLib(),
        a = ctx.active,
        top = a.slice().sort(function (x, y) {
          return y.risk - x.risk;
        });
      Z.file(
        "README.txt",
        [
          "VAPTLens evidence pack",
          "Generated " +
            nowIso() +
            " by " +
            ctx.me.username +
            " (" +
            ctx.role +
            ")",
          "Workspace: " + WS.current(),
          "As of: " + AS_OF,
          "Scans: " +
            ctx.batches
              .map(function (b) {
                return b.label + " (" + b.date + ", " + b.tools + ")";
              })
              .join("; "),
          "Audit chain: " +
            (chain.ok
              ? "intact (" + chain.n + " entries)"
              : "BROKEN at entry " + chain.at + " — " + chain.reason),
          "",
          "Files:",
        ]
          .concat(PACK_FILES)
          .join("\r\n"),
      );
      Z.file(
        "findings-active.csv",
        toCsv(
          [PACK_ACTIVE_HEAD].concat(
            top.map(function (x) {
              return packActiveRow(x, ctx.g(x), x.compliance || complianceOf(x), lifeLabel(x, ctx));
            }),
          ),
        ),
      );
      Z.file(
        "findings-history.csv",
        toCsv(
          [PACK_HISTORY_HEAD].concat(
            Object.keys(ctx.eng.findings).map(function (k) {
              return packHistoryRow(k, ctx.eng.findings[k]);
            }),
          ),
        ),
      );
      Z.file(
        "exceptions.csv",
        toCsv(
          [PACK_EXC_HEAD].concat(
            Object.keys(ctx.gov)
              .filter(function (k) {
                return isException(ctx.gov[k]);
              })
              .map(function (k) {
                var f = ctx.eng.findings[k] || {};
                return packExcRow(k, ctx.gov[k], f, ctx.stateOf(k), f.lastBatch === ctx.latest);
              }),
          ),
        ),
      );
      Z.file(
        "scans.csv",
        toCsv(
          [PACK_SCANS_HEAD].concat(
            ctx.batches.map(function (b) {
              return packScanRow(b, Object.keys(ctx.eng.scope[b.id] || {}).length);
            }),
          ),
        ),
      );
      Z.file(
        "audit-log.csv",
        toCsv([PACK_AUDIT_HEAD].concat(ctx.audit.slice().reverse().map(packAuditRow))),
      );
      var m = ctx.metrics;
      Z.file(
        "kpis.csv",
        toCsv(packKpis(m, threatIndex(a))),
      );
      Z.file("digest.md", digestMd(ctx));
      /* every evidence set in the workspace, read from the server (not only the ones opened this session) */
      return P.evidenceKeys()
        .then(function (keys) {
          var jobs = keys
            .map(function (ek) {
              return "ev:" + ek;
            })
            .map(function (k) {
              return P.evidence(k.slice(3)).then(function (list) {
                (list || []).forEach(function (e, i) {
                  var b64s = String(e.url).split(",")[1];
                  if (b64s)
                    Z.file(
                      packEvidenceName(k.slice(3), i),
                      b64s,
                      {
                        base64: true,
                      },
                    );
                });
              });
            });
          return Promise.all(jobs);
        })
        .then(function () {
          return Z.generateAsync({
            type: "blob",
            compression: "DEFLATE",
          });
        });
    });
}

import { PageHead } from "@/app/components/PageHead";
import {
  SEV_LABEL,
  count,
  cvssTxt,
  hostLabel,
  tagsOf,
  uniq,
  nOf,
  toolName,
} from "@/app/lib/common";
import {
  pagedPdfBlob,
  isLongForPdf,
  saveFile,
  slug,
  toCsv,
} from "@/app/lib/export";
import { buildEvidencePack, evidencePackBig } from "@/app/lib/integrations";
import { biCtx } from "@/app/lib/filters";
import { applyFilters } from "@/app/views/findings/utils";
import { hostProfiles, hostProfilesBig } from "@/app/views/assets/utils";
import { LEDGER_HEAD, ledgerRow } from "../../../../server/csv.mjs";
import { APPROVALS, WS } from "@/lib/store";
import { BigWait, useBigScreen } from "@/app/views/big/Big";
import { EngagementModal } from "@/app/views/report/EngagementModal";
import { ENG_DEFAULT, GLOSSARY, approvalHistoryRows, buildDocx, remediationPlanRows, reportNumbers, reportNumbersBig } from "@/app/views/report/utils";
import { decisionTxt, slaRange } from "@/app/views/sla/utils";
import { SEV } from "@/lib/data";
import { AS_OF, COMPLIANCE, complianceOf, threatIndex } from "@/lib/engine";
import React, { useEffect, useState } from "react";
import { flushSync } from "react-dom";
import * as V from "@/ui";

function readSheetRules(sheet: CSSStyleSheet | null | undefined): string {
  if (!sheet || sheet.disabled) return "";
  try {
    var rules = sheet.cssRules;
    if (!rules || !rules.length) return "";
    return Array.prototype.map
      .call(rules, function (r: CSSRule) {
        return r.cssText;
      })
      .join("\n");
  } catch (_e) {
    return "";
  }
}

/**
 * Collect CSS from both inline <style> elements (Vite dev) and external
 * <link rel="stylesheet"> / document.styleSheets (Vite production builds),
 * falling back to same-origin fetch when cssRules cannot be read directly.
 */
async function collectDocumentCss(): Promise<string> {
  var chunks: string[] = [];
  var seen = new Set<CSSStyleSheet>();
  var nodes = Array.prototype.slice.call(
    document.querySelectorAll('style, link[rel~="stylesheet"]'),
  );

  for (var i = 0; i < nodes.length; i++) {
    var node: any = nodes[i];
    if (node.disabled) continue;

    if (node.tagName === "STYLE") {
      if (node.sheet) seen.add(node.sheet);
      var inlineText = (node.textContent || "").trim();
      var fromRules = inlineText ? "" : readSheetRules(node.sheet);
      if (inlineText) chunks.push(inlineText);
      else if (fromRules) chunks.push(fromRules);
      continue;
    }

    var sheet: CSSStyleSheet | null = node.sheet || null;
    if (sheet) seen.add(sheet);
    var extracted = readSheetRules(sheet);

    if (!extracted && node.href) {
      try {
        var resolved = new URL(node.href, window.location.href);
        if (resolved.origin === window.location.origin) {
          var res = await fetch(resolved.href);
          if (res.ok) extracted = await res.text();
        }
      } catch (_e) {}
    }

    if (extracted) chunks.push(extracted);
  }

  if (document.styleSheets) {
    for (var j = 0; j < document.styleSheets.length; j++) {
      var st = document.styleSheets[j];
      if (seen.has(st)) continue;
      seen.add(st);
      var extra = readSheetRules(st);
      if (extra) chunks.push(extra);
    }
  }

  return chunks.join("\n").replace(/<\/style/gi, "<\\/style");
}

function afterRender(fn: () => void) {
  if (
    typeof requestAnimationFrame === "function" &&
    document.visibilityState !== "hidden"
  ) {
    requestAnimationFrame(function () {
      setTimeout(fn, 60);
    });
  } else {
    setTimeout(fn, 80);
  }
}

/* U06: the appendices are one block per finding (509 with the sample data, ~6,500 nodes); built at once they were
   a ~1 s task at 4x CPU when the report opened. Stepped renders the first `first` items with the page, then `step`
   more each frame, in its own state so a step doesn't re-render the report. full (set by the exports that read the
   page) and printing render the rest at once. children(n) renders the first n items. */
/* appendix findings above a section get their real height only as the scroll passes them (content-visibility), so
   a smooth jump can stop short or long: when it ends, align the section again without animation, twice (the
   findings that come into view after the first correction are drawn a frame later) */
/* ledger cells wrap at spaces only; a long token (path, URL, package id: 24+ characters) also gets break
   points after / . : _ - , ? & = @ so the table fits the page without breaking every word anywhere */
function soft(s, min?) {
  s = String(s == null ? "" : s);
  min = min || 24; /* host cells pass 12: a host:port is one token */
  if (!new RegExp("\\S{" + min + ",}").test(s)) return s;
  var out = [],
    k = 0;
  s.split(/(\s+)/).forEach(function (w) {
    if (w.length < min) return out.push(w);
    w.split(/(?<=[\/.:_\-,?&=@])/).forEach(function (seg, i, a) {
      out.push(seg);
      if (i < a.length - 1) out.push(<wbr key={k++} />);
    });
  });
  return out;
}
function jumpTo(el) {
  var done = false;
  function fix() {
    if (done) return;
    done = true;
    removeEventListener("scrollend", fix);
    el.scrollIntoView({ block: "start" });
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        el.scrollIntoView({ block: "start" });
      });
    });
  }
  el.scrollIntoView({ behavior: "smooth", block: "start" });
  addEventListener("scrollend", fix);
  setTimeout(fix, 1500);
}
function Stepped(p) {
  var lim = useState(p.first);
  var n = p.full ? Infinity : lim[0];
  useEffect(
    function () {
      if (n >= p.total) return;
      var id = requestAnimationFrame(function () {
        lim[1](function (x) {
          return x + p.step;
        });
      });
      return function () {
        cancelAnimationFrame(id);
      };
    },
    [n, p.total],
  );
  useEffect(function () {
    function all() {
      flushSync(function () {
        lim[1](Infinity);
      });
    }
    addEventListener("beforeprint", all);
    return function () {
      removeEventListener("beforeprint", all);
    };
  }, []);
  return p.children(n);
}
var APPENDIX_TOP = 500;
function TechAppendix(p) {
  var total = p.byFinding
    ? p.groups.length
    : p.groups.reduce(function (n, g) {
        return n + g.items.length;
      }, 0);
  return (
    <Stepped first={8} step={60} total={total} full={p.full}>
      {function (n) {
        var left = n;
        return p.groups.map(function (g) {
          if (left <= 0) return null;
          var items = p.byFinding ? g.items : g.items.slice(0, left);
          left -= p.byFinding ? 1 : items.length;
          return (
            <div key={g.k} className="tech-grp">
              <h3>
                {p.byFinding
                  ? g.items[0].name + " · " + g.items.length + (g.items.length === 1 ? " host" : " hosts")
                  : g.k + " · " + g.items.length + (g.items.length === 1 ? " finding" : " findings")}
              </h3>
              {p.byFinding ? (
                <React.Fragment>
                  <p className="tech-meta vl-mono">
                    {"Affected: " +
                      g.items
                        .map(function (x) {
                          return hostLabel(x);
                        })
                        .join(", ")}
                  </p>
                  {p.item(g.items[0], g.items[0].name)}
                </React.Fragment>
              ) : (
                items.map(function (x) {
                  return p.item(x, x.name);
                })
              )}
            </div>
          );
        });
      }}
    </Stepped>
  );
}

export function Report(ctx) {
  /* server mode: the counts, the 500 riskiest open findings, fixes, compliance, exceptions and metrics from the server
     (FINDINGS.screen("report")), hosts and per-scan trends from the Assets and SLA numbers */
  var big = !!ctx.big;
  var bigRep = useBigScreen(ctx, "report"),
    bigA = useBigScreen(ctx, "assets"),
    bigSla = useBigScreen(ctx, "sla");
  var rd = bigRep.data;
  /* the report can follow the Findings filter (E7); by default it covers every active finding */
  var t0 = useState((ctx.report && ctx.report.theme) || "Slate"),
    a = big
      ? (rd && rd.top) || []
      : ctx.report && ctx.report.filtered && ctx.filters
        ? applyFilters(ctx.active, ctx.filters, biCtx(ctx))
        : ctx.active,
    eo = useState(false);
  var RN: any = big ? reportNumbersBig(ctx, rd, bigSla.data) : reportNumbers(ctx, a);
  var sumOf = function (f) {
    return SEV.reduce(function (t, s) {
      return t + RN.sev[s][f];
    }, 0);
  };
  /* how many open findings the report covers (in server mode a holds only the riskiest of them) */
  var aN = sumOf("n");
  var t = [
    t0[0],
    function (v) {
      t0[1](v);
      if (!ctx.readOnly)
        ctx.setReport(
          Object.assign({}, ctx.report || {}, {
            theme: v,
          }),
          true,
        );
    },
  ];
  var theme = t[0].toLowerCase(),
    eng = Object.assign({}, ENG_DEFAULT, ctx.engagement || {});
  var crit = RN.sev.critical.n,
    br = sumOf("breached");
  var threat = threatIndex(a);
  var top = a.slice().sort(function (x, y) {
    return y.risk - x.risk;
  });
  var hp = big ? hostProfilesBig(ctx, bigA.data) : hostProfiles(ctx);
  var tools = uniq(
    (big ? (rd && rd.tools) || [] : ctx.data).map(function (x) {
      return toolName(big ? x : x.tool);
    }),
  );
  var scopeN = big ? (rd ? rd.scopeLatest : 0) : Object.keys(ctx.eng.scope[ctx.latest] || {}).length;
  var toolsTxt =
    tools.length > 1
      ? tools.slice(0, -1).join(", ") + " and " + tools[tools.length - 1]
      : tools[0] || "the uploaded tools";
  var kevN = sumOf("kev"),
    zdN = sumOf("zeroday"),
    actN = sumOf("act");
  var defSummary =
    "The latest assessment found " +
    aN +
    " active findings across " +
    nOf(hp.length, "host") + ", " +
    crit +
    " of them Critical. " +
    nOf(br, "finding") + " are past their remediation SLA" +
    (top[0] ? ", led by " + top[0].name + " on " + hostLabel(top[0]) : "") +
    ".\n\n" +
    nOf(kevN, "finding") + " match the CISA Known Exploited Vulnerabilities list and " +
    actN +
    ' reach the SSVC "Act" decision' +
    (zdN
      ? "; " +
        zdN +
        (zdN === 1 ? " has" : " have") +
        " no vendor patch yet and need compensating controls now."
      : ".");
  var rep = ctx.report || {};
  function setRep(n) {
    if (ctx.readOnly) return;
    ctx.setReport(Object.assign({}, rep, n));
  }
  var hidden = rep.hidden || {},
    summary = rep.summary != null ? rep.summary : defSummary,
    ed = useState(false),
    /* U06: Appendix A renders in steps; exports that read the page set this first so the whole report is there */
    fullTech = useState(false);
  function whenFull(fn) {
    fullTech[1](true);
    afterRender(fn);
  }
  function show(i) {
    return !hidden[i];
  }
  var sections = [
    "Cover Page & Active Threat Index",
    "Executive Summary",
    "Scope & Methodology",
    "Vulnerability Distribution",
    "SLA Compliance & C.H.I. Projection",
    "Most Vulnerable Hosts",
    "Threat-Intel & Exploitability Trends",
    "RACI Responsibility Matrix",
    "Top 20 Unpatched Risks",
    "Detailed Findings Ledger",
    "Program Metrics",
    "Compliance Mapping",
    "Risk Acceptances & Exceptions",
    "Sign-off",
    "Glossary of Terms",
    "Appendix A: Technical Details",
    "Appendix B: Remediations",
    /* added 31 Dec: new sections go at the end of this list (hidden sections are saved by number); ORDER places them */
    "Approval History",
    "Remediation Plan",
  ];
  var ORDER = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 17, 18, 13, 14, 15, 16];
  /* Appendix A (E1, E3, E4, E6): every finding with its description, fix, CVEs, rule ID, proof and links, grouped
     by host or by finding. Appendix B (E5): one row per fix with what it closes */
  var byFinding = rep.techBy === "finding";
  /* thousands of full entries made the page slow to open and the PDF hundreds of pages: the riskiest APPENDIX_TOP
     unless "All findings" is chosen (server mode holds only that many; the ledger CSV always has every one) */
  var techTop = rep.techAll ? top : top.slice(0, APPENDIX_TOP);
  var techGroups = (function () {
    var g = {},
      order = [];
    techTop.forEach(function (x) {
      var k = byFinding ? x.pluginId || x.name : hostLabel(x);
      if (!g[k]) {
        g[k] = [];
        order.push(k);
      }
      g[k].push(x);
    });
    return order.map(function (k) {
      return { k: k, items: g[k] };
    });
  })();
  var fixes = big
    ? ((rd && rd.fixes) || []).map(function (f) {
        /* the hosts a fix closes: the first 50 by name, then how many more */
        var h = {};
        f.labels.forEach(function (l) {
          h[l] = 1;
        });
        if (f.hostsN > f.labels.length) h["… +" + (f.hostsN - f.labels.length) + " more"] = 1;
        return { sol: f.sol, n: f.n, hosts: h, risk: f.risk, sev: f.sev };
      })
    : (function () {
    var g = {};
    a.forEach(function (x) {
      var k = String(x.sol || "").trim() || "No fix in the scan";
      var e = (g[k] = g[k] || { sol: k, n: 0, hosts: {}, risk: 0, sev: "info" });
      e.n++;
      e.hosts[hostLabel(x)] = 1;
      e.risk += x.risk || 0;
      if (SEV.indexOf(x.sev) < SEV.indexOf(e.sev)) e.sev = x.sev;
    });
    return Object.keys(g)
      .map(function (k) {
        return g[k];
      })
      .sort(function (p, q) {
        return q.risk - p.risk;
      });
  })();
  function techItem(x, head) {
    var ev = String(x.evidence || "");
    return (
      <div key={x.id} className="tech-item">
        <h4>
          <V.SeverityBadge severity={x.sev} /> {head}
        </h4>
        <p className="tech-meta vl-mono">
          {[
            x.cves.concat(x.cwe || []).join(" "),
            x.pluginId ? "Rule " + x.pluginId : "",
            "CVSS " + cvssTxt(x),
            x.tool,
          ]
            .filter(Boolean)
            .join(" · ")}
        </p>
        {/* one ZAP finding carried 2.3 MB of "other info": 700 pages of it */}
        <p>
          {String(x.desc || "").length > 4000
            ? x.desc.slice(0, 4000) + "\n… (" + (x.desc.length - 4000) + " more characters on the finding page)"
            : x.desc}
        </p>
        <p>
          <strong>Fix:</strong> {x.sol}
        </p>
        {ev ? (
          <pre className="detail-evidence">
            {ev.length > 1500 ? ev.slice(0, 1500) + "\n… (" + (ev.length - 1500) + " more characters on the finding page)" : ev}
          </pre>
        ) : null}
        {x.refs && x.refs.length ? (
          /* some findings list sixty links: most of a long report was URLs. The ledger CSV has them all */
          <p className="tech-meta vl-mono">
            {x.refs.slice(0, 5).join("  ") + (x.refs.length > 5 ? "  … (" + (x.refs.length - 5) + " more links on the finding page)" : "")}
          </p>
        ) : null}
      </div>
    );
  }
  var scopeDefault =
    "Scans from " +
    toolsTxt +
    " covering " +
    (function (n) {
      return n + (n === 1 ? " host" : " hosts");
    })(scopeN) +
    " in the latest batch (" +
    ctx.batches.length +
    " batches in total" +
    (ctx.batches.length
      ? ", " +
        ctx.batches[0].date +
        " to " +
        ctx.batches[ctx.batches.length - 1].date
      : "") +
    ").";
  var methodDefault =
    "Findings were parsed, de-duplicated and scored in the analyst's browser and are stored on the organisation's own VAPTLens server. Risk combines CVSS severity, exploit likelihood (CISA KEV, FIRST EPSS, exploit signals) and asset criticality; priority follows the CISA SSVC decision tree.";
  var comp = big
    ? ((rd && rd.comp) || []).map(function (c) {
        return { cat: c.cat, n: c.n, m: COMPLIANCE[c.cat] || { pci: ["11.3.1"], iso: ["A.8.8"], nist: ["RA-5"] } };
      })
    : uniq(
    a.map(function (x) {
      return x.owasp || "Unmapped";
    }),
  )
    .map(function (c) {
      return {
        cat: c,
        n: count(a, function (x) {
          return (x.owasp || "Unmapped") === c;
        }),
        m: COMPLIANCE[c] || {
          pci: ["11.3.1"],
          iso: ["A.8.8"],
          nist: ["RA-5"],
        },
      };
    })
    .sort(function (x, y) {
      return y.n - x.n;
    });
  /* exceptions register for the report: current, pending and expired decisions on findings in the latest scan */
  var exc = big ? (rd && rd.exc) || [] : ctx.data.filter(function (x) {
    if (x.batch !== ctx.latest || x.lifecycle === "Fixed") return false;
    var g0 = ctx.gov[x.key] || {};
    return (
      g0.state === "fp" || g0.state === "accepted" || g0.state === "requested"
    );
  });
  /* approval history and the plan's retests: email approvals and retests live on the server (vl_approvals, vl_retests) */
  var apList = useState(null);
  useEffect(function () {
    var live = true;
    APPROVALS.list().then(
      function (r) {
        if (live) apList[1](r || {});
      },
      function () {
        if (live) apList[1]({ approvals: [], retests: [], failed: true });
      },
    );
    return function () {
      live = false;
    };
  }, []);
  var nameByKey = {};
  (big ? top : ctx.data).forEach(function (x) {
    if (x && x.key && !nameByKey[x.key]) nameByKey[x.key] = x.name + " · " + hostLabel(x);
  });
  var history = approvalHistoryRows(ctx.gov, (apList[0] && apList[0].approvals) || [], function (k) {
    return nameByKey[k];
  });
  var plan = remediationPlanRows(top, ctx.gov, (apList[0] && apList[0].retests) || []);
  /* how many could be in the plan (open, not informational): the note says so when the plan shows fewer */
  var planOf = big ? Math.max(0, aN - RN.sev.info.n) : top.filter(function (x) {
    return x.lifecycle !== "Fixed" && x.sev !== "info";
  }).length;
  var latestLabel = ctx.batches.length
    ? ctx.batches[ctx.batches.length - 1].label
    : "Latest scan";
  var title = "Vulnerability Assessment · " + (eng.client || latestLabel);
  var R = {
    eng: eng,
    title: title,
    threat: threat,
    show: show,
    summary: summary,
    a: a,
    hp: hp,
    top: top,
    fixes: fixes,
    comp: comp,
    exc: exc,
    history: history,
    plan: plan,
    planOf: planOf,
    scopeDefault: scopeDefault,
    methodDefault: methodDefault,
    /* per-severity numbers, RACI, per-scan threat counts, how many open findings, metrics: both modes (reportNumbers) */
    N: RN,
    topN: aN,
    m: big ? (rd ? rd.metrics : {}) : ctx.metrics,
  };
  var base = "vaptlens-report-" + slug(eng.client || latestLabel);
  var m = R.m;
  if (big && !(bigRep.data && bigA.data && bigSla.data) && !(bigRep.error || bigA.error || bigSla.error))
    return <BigWait title="Executive Report" />;
  return (
    <div className="page">
      <PageHead
        title="Executive Report"
        sub="Prints on white in the light palette whatever the app theme. Fill in the engagement details, untick sections you don't need, then download as Word, PDF or HTML."
        actions={[
          <V.Button
            key="e"
            icon="briefcase"
            onClick={function () {
              eo[1](true);
            }}
          >
            Engagement
          </V.Button>,
          <V.SegmentedControl
            key="t"
            label="Report theme"
            options={["Slate", "Navy", "Crimson"]}
            value={t[0]}
            onChange={t[1]}
          />,
          <V.DropdownMenu
            key="d"
            label="Download"
            variant="primary"
            icon="download"
            align="right"
            items={[
              {
                label: "Report as Word",
                icon: "file",
                hint: ".docx",
                onSelect: function () {
                  ctx.toast({
                    title: "Building Word document…",
                    tone: "info",
                  });
                  buildDocx(ctx, R)
                    .then(function (b) {
                      return saveFile(ctx, base + ".docx", b);
                    })
                    .catch(function (e) {
                      ctx.toast({
                        title: "Couldn't build the Word file",
                        message: e.message,
                        tone: "danger",
                      });
                    });
                },
              },
              {
                label: "Report as PDF",
                icon: "file",
                hint: ".pdf",
                onSelect: function () {
                  if (ed[0]) ed[1](false);
                  ctx.toast({
                    title: "Building PDF…",
                    message: isLongForPdf(document.querySelector(".paper"))
                      ? "A long report takes a minute or two. You can keep working; the file downloads when it's ready."
                      : undefined,
                    tone: "info",
                  });
                  whenFull(function () {
                    var paperEl = document.querySelector(".paper");
                    pagedPdfBlob(paperEl, "#ffffff")
                      .then(function (blob) {
                        return saveFile(ctx, base + ".pdf", blob);
                      })
                      .catch(function (e) {
                        ctx.toast({
                          title: "Couldn't build the PDF",
                          message: e.message,
                          tone: "danger",
                        });
                      });
                  });
                },
              },
              {
                label: "Report as HTML",
                icon: "file",
                hint: ".html",
                onSelect: async function () {
                  try {
                    if (ed[0]) ed[1](false);
                    await new Promise(function (res) {
                      whenFull(res);
                    });
                    var css = await collectDocumentCss();
                    var doc =
                      '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' +
                      title.replace(/</g, "&lt;") +
                      "</title><style>" +
                      css +
                      " body{background:#e9ebee;padding:32px 16px;margin:0} .paper{margin:0 auto}</style></head><body>" +
                      (function () {
                        var c: any = document
                          .querySelector(".paper")
                          .cloneNode(true);
                        Array.prototype.forEach.call(
                          c.querySelectorAll("[data-html2canvas-ignore]"),
                          function (n) {
                            n.remove();
                          },
                        );
                        var ta = c.querySelector(".sum-edit");
                        if (ta && ta.parentNode) {
                          var frag = document.createDocumentFragment();
                          summary.split(/\n\s*\n/).forEach(function (para) {
                            var pEl = document.createElement("p");
                            pEl.textContent = para;
                            frag.appendChild(pEl);
                          });
                          ta.parentNode.replaceChild(frag, ta);
                        }
                        return c.outerHTML;
                      })() +
                      "</body></html>";
                    await saveFile(ctx, base + ".html", doc);
                  } catch (e: any) {
                    ctx.toast({
                      title: "Couldn't save HTML report",
                      message: e && e.message ? e.message : String(e),
                      tone: "danger",
                    });
                  }
                },
              },
              {
                label: "Evidence pack for auditors",
                icon: "file",
                hint: ".zip",
                onSelect: function () {
                  ctx.toast({
                    title: "Building evidence pack…",
                    tone: "info",
                  });
                  /* server mode: the server writes the pack straight to a file */
                  if (ctx.big) {
                    evidencePackBig(ctx).catch(function (e) {
                      ctx.toast({ title: "Couldn't build the evidence pack", message: e.message, tone: "danger" });
                    });
                    return;
                  }
                  buildEvidencePack(ctx)
                    .then(
                      function (b) {
                        return saveFile(ctx, base + "-evidence-pack.zip", b);
                      },
                      function (e) {
                        ctx.toast({
                          title: "Couldn't build the evidence pack",
                          message: e.message,
                          tone: "danger",
                        });
                      },
                    )
                    .catch(function (e) {
                      ctx.toast({
                        title: "Couldn't save the evidence pack",
                        message: e.message,
                        tone: "danger",
                      });
                    });
                },
              },
              "-",
              {
                label: "Findings ledger",
                icon: "download",
                hint: ".csv",
                onSelect: function () {
                  /* server mode: every open finding, streamed by the server straight to a file (no rows in the page) */
                  if (big) {
                    var aEl = document.createElement("a");
                    aEl.href = "/api/ws/" + encodeURIComponent(WS.current()) + "/export/ledger";
                    aEl.download = base + "-findings.csv";
                    document.body.appendChild(aEl);
                    aEl.click();
                    aEl.remove();
                    return;
                  }
                  saveFile(
                    ctx,
                    base + "-findings.csv",
                    toCsv(
                      [LEDGER_HEAD].concat(
                        top.map(function (x, i) {
                          return ledgerRow(x, i, ctx.g(x).team, x.compliance || complianceOf(x));
                        }),
                      ),
                    ),
                  );
                },
              },
            ]}
          />,
        ]}
      />
      {eo[0] ? (
        <EngagementModal
          ctx={ctx}
          onClose={function () {
            eo[1](false);
          }}
        />
      ) : null}
      {!ctx.engagement ? (
        <V.Banner
          tone="info"
          title="Add the engagement details"
          action={
            <V.Button
              size="sm"
              onClick={function () {
                eo[1](true);
              }}
            >
              {/* C12 (design pass): names the step, so it doesn't read as a second "Engagement" button */}
              Add details
            </V.Button>
          }
        >
          Client, testing window, scope, methodology and reviewer go on the
          cover and into the Word export.
        </V.Banner>
      ) : null}
      <section className="report-wrap">
        <nav className="report-toc" aria-label="Report sections">
          <span className="vl-label">Sections</span>
          <ol>
            {ORDER.map(function (i) {
              var s = sections[i];
              return (
                <li key={s} className={show(i) ? "" : "is-off"}>
                  {i ? (
                    <input
                      type="checkbox"
                      className="toc-chk"
                      disabled={ctx.readOnly}
                      checked={show(i)}
                      aria-label={"Include " + s}
                      onChange={function () {
                        var hd = Object.assign({}, hidden);
                        if (hd[i]) delete hd[i];
                        else hd[i] = true;
                        setRep({
                          hidden: hd,
                        });
                      }}
                    />
                  ) : (
                    /* SA14: the cover can't be left out; show a locked tick that says so */
                    <input
                      type="checkbox"
                      className="toc-chk"
                      checked
                      disabled
                      aria-label={s + ": always included"}
                      title="The cover is always included"
                    />
                  )}
                  <a
                    href="#report"
                    onClick={function (e) {
                      e.preventDefault();
                      var el = document.getElementById("rs-" + i);
                      if (el) jumpTo(el);
                    }}
                  >
                    {s}
                  </a>
                </li>
              );
            })}
          </ol>
          <p className="toc-help">
            Unticked sections are left out of the Word, PDF and HTML.
          </p>
          <label className="toc-help">
            <input
              type="checkbox"
              className="toc-chk"
              disabled={ctx.readOnly || big}
              checked={!!rep.filtered && !big}
              onChange={function (e) {
                setRep({ filtered: e.target.checked });
              }}
            />{" "}
            {big
              ? "Only findings that match the Findings filter (not for a workspace shown from the server)"
              : "Only findings that match the Findings filter (" + a.length + " of " + ctx.active.length + ")"}
          </label>
        </nav>
        <article
          className={"paper" + (eng.status !== "Approved" ? " is-draft" : "") + (fullTech[0] ? " is-full" : "")}
          data-vt-paper="1"
          data-watermark={eng.status === "In review" ? "IN REVIEW" : "DRAFT"}
        >
          <div id="rs-0">
            <V.ReportHeader
              theme={theme}
              title={title}
              meta={[
                eng.project,
                eng.start && eng.end ? eng.start + " → " + eng.end : null,
                /* W4: say what the host count counts */
                nOf(hp.length, "host") +
                  " ever scanned (" +
                  scopeN +
                  " in the latest scan)",
                "Generated " + AS_OF,
                eng.classification || "Confidential",
                eng.status +
                  (eng.status === "Approved" && (eng.approvedBy || eng.reviewer)
                    ? " by " + (eng.approvedBy || eng.reviewer)
                    : ""),
              ]
                .filter(Boolean)
                .join(" · ")}
            />
          </div>
          <div className="paper-body">
            {eng.logo && /^data:image\//i.test(eng.logo) ? (
              <div className="rep-brand">
                <img src={eng.logo} alt={(eng.client || "Client") + " logo"} />
                <span>{eng.client}</span>
              </div>
            ) : null}
            <div className="threat-index">
              <span className="vl-label">Active Threat Index</span>
              <span className="ti-v">{threat}</span>
              <span className="ti-of">/ 100</span>
            </div>
            {show(1) ? (
              <section id="rs-1" className="psec">
                <div className="psec-h">
                  <h2>Executive summary</h2>
                  {ctx.readOnly ? null : (
                    <span className="psec-tools" data-html2canvas-ignore="true">
                      {ed[0] ? (
                        <button
                          type="button"
                          className="up-edit"
                          onClick={function () {
                            ed[1](false);
                          }}
                        >
                          Done
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="up-edit"
                          onClick={function () {
                            ed[1](true);
                          }}
                        >
                          Edit
                        </button>
                      )}
                      {rep.summary != null ? (
                        <button
                          type="button"
                          className="up-edit"
                          onClick={function () {
                            var v = Object.assign({}, rep);
                            delete v.summary;
                            ctx.setReport(v);
                          }}
                        >
                          Reset
                        </button>
                      ) : null}
                    </span>
                  )}
                </div>
                {ed[0] ? (
                  <textarea
                    className="sum-edit"
                    aria-label="Executive summary"
                    value={summary}
                    rows={8}
                    onChange={function (e) {
                      setRep({
                        summary: e.target.value,
                      });
                    }}
                  />
                ) : (
                  summary.split(/\n\s*\n/).map(function (para, i) {
                    return <p key={i}>{para}</p>;
                  })
                )}
              </section>
            ) : null}
            {show(2) && (
              <section id="rs-2" className="psec">
                <h2>{"Scope & methodology"}</h2>
                <p>{eng.scopeText || scopeDefault}</p>
                <p>{eng.methodology || methodDefault}</p>
                {eng.testers ? <p>{"Testers: " + eng.testers}</p> : null}
              </section>
            )}
            {show(3) && (
              <section id="rs-3" className="psec">
                <h2>Vulnerability distribution</h2>
                <V.DonutChart
                  static={true}
                  data={SEV.map(function (s) {
                    return {
                      label: SEV_LABEL[s],
                      severity: s,
                      value: RN.sev[s].n,
                    };
                  }).filter(function (x) {
                    return x.value;
                  })}
                  totalLabel="active"
                />
              </section>
            )}
            {show(4) && (
              <section id="rs-4" className="psec">
                <h2>{"SLA compliance & C.H.I. projection"}</h2>
                <V.SlaProjectionTable
                  rows={["critical", "high", "medium", "low"]
                    .map(function (s) {
                      var r = RN.sev[s];
                      return {
                        severity: s,
                        sla: r.sla,
                        active: r.n,
                        breached: r.breached,
                        atRisk: r.atRisk,
                        avgDays: r.avgDays,
                      };
                    })
                    .filter(function (x) {
                      return x.active;
                    })}
                />
              </section>
            )}
            {show(5) && (
              <section id="rs-5" className="psec">
                <h2>Most vulnerable hosts</h2>
                <div className="stack">
                  {hp.slice(0, 5).map(function (x) {
                    return (
                      <V.RiskMeter
                        key={x.host}
                        host={x.host}
                        score={x.score}
                        max={hp[0].score}
                        criticals={x.counts.critical}
                      />
                    );
                  })}
                </div>
              </section>
            )}
            {show(6) && (
              <section id="rs-6" className="psec">
                <h2>{"Threat-intel & exploitability trends"}</h2>
                <V.LineChart
                  id="rep"
                  labels={ctx.batches.map(function (b) {
                    return b.label;
                  })}
                  series={[
                    ["CISA KEV", "kev", "var(--threat-kev)"],
                    ["Zero-day", "zeroday", "var(--threat-zeroday)"],
                    ["Ransomware", "ransomware", "var(--threat-ransomware)"],
                    ["Exploitable", "exploitable", "var(--chart-2)"],
                  ].map(function (t2) {
                    return {
                      label: t2[0],
                      color: t2[2],
                      values: ctx.batches.map(function (b) {
                        return RN.trajOf(b, t2[1]);
                      }),
                    };
                  })}
                  height={180}
                />
              </section>
            )}
            {show(7) && (
              <section id="rs-7" className="psec">
                <h2>RACI responsibility matrix</h2>
                <div className="scroll-x">
                  <V.RaciMatrix
                    data={RN.raci}
                  />
                </div>
              </section>
            )}
            {show(8) && (
              <section id="rs-8" className="psec">
                <h2>Top unpatched risks</h2>
                <V.BreachList
                  items={top.slice(0, 20).map(function (x) {
                    return {
                      title: x.name,
                      host: hostLabel(x) + " · SSVC " + x.ssvc.decision,
                      risk: x.risk,
                      tags: tagsOf(x).slice(0, 2),
                    };
                  })}
                />
              </section>
            )}
            {show(9) && (
              <section id="rs-9" className="psec">
                <h2>Detailed findings ledger</h2>
                {aN > 50 ? (
                  <p className="toc-help">
                    {"Showing top 50 of " +
                      nOf(aN, "finding") + " — download Findings ledger (.csv) for the full list."}
                  </p>
                ) : null}
                <div className="scroll-x">
                  <table className="ledger">
                    <thead>
                      <tr>
                        {[
                          "#",
                          "Severity",
                          "Finding",
                          "Host",
                          "CVE",
                          "CVSS",
                          "EPSS",
                          "Risk",
                          "SSVC",
                          "SLA",
                        ].map(function (c) {
                          return (
                            <th key={c} scope="col">
                              {c}
                            </th>
                          );
                        })}
                      </tr>
                    </thead>
                    <tbody>
                      <Stepped first={10} step={40} total={Math.min(50, top.length)} full={fullTech[0]}>
                        {function (n) {
                          return top.slice(0, Math.min(50, n)).map(function (x, i) {
                        return (
                          <tr key={x.id}>
                            <td>{i + 1}</td>
                            <td>
                              <V.SeverityBadge severity={x.sev} />
                            </td>
                            <td className="ledger-name">{soft(x.name)}</td>
                            <td className="vl-mono">{soft(hostLabel(x), 12)}</td>
                            <td className="vl-mono">
                              <span className="ledger-cves">
                                {x.cves.length
                                  ? x.cves.map(function (c, i) {
                                      return (
                                        <React.Fragment key={c}>
                                          {i ? " " : null}
                                          <span>{c}</span>
                                        </React.Fragment>
                                      );
                                    })
                                  : "—"}
                              </span>
                            </td>
                            <td className="vl-mono">{cvssTxt(x)}</td>
                            <td className="vl-mono">
                              {x.epss != null
                                ? (x.epss * 100).toFixed(0) + "%"
                                : "—"}
                            </td>
                            <td className="vl-mono">{x.risk}</td>
                            <td>{x.ssvc.decision}</td>
                            <td>
                              {x.sev === "info" ? "No SLA" : x.breached ? "Breached" : x.daysLeft + "d left"}
                            </td>
                          </tr>
                        );
                          });
                        }}
                      </Stepped>
                    </tbody>
                  </table>
                </div>
              </section>
            )}
            {show(10) && (
              <section id="rs-10" className="psec">
                <h2>Program metrics</h2>
                <table className="ledger">
                  <tbody>
                    {[
                      [
                        "Mean time to remediate",
                        m.mttrAll == null ? "—" : nOf(m.mttrAll, "day"),
                      ],
                      [
                        "SLA compliance (incl. open breaches)",
                        m.slaCompliance == null ? "—" : m.slaCompliance + "%",
                      ],
                      ["Recurrence rate", m.recurrence + "%"],
                      ["Scan coverage (latest)", m.coverage + "%"],
                      ["Risk acceptance rate", m.acceptanceRate + "%"],
                      [
                        "Open · verified closed · pending verification",
                        m.open + " · " + m.closed + " · " + m.manualPending,
                      ],
                    ].map(function (r2) {
                      return (
                        <tr key={r2[0]}>
                          <td>{r2[0]}</td>
                          <td className="vl-mono">{r2[1]}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </section>
            )}
            {show(11) && (
              <section id="rs-11" className="psec">
                <h2>Compliance mapping</h2>
                <div className="scroll-x">
                  <table className="ledger">
                    <thead>
                      <tr>
                        {[
                          "OWASP category",
                          "Findings",
                          "PCI DSS 4.0",
                          "ISO 27001:2022",
                          "NIST 800-53",
                        ].map(function (c) {
                          return (
                            <th key={c} scope="col">
                              {c}
                            </th>
                          );
                        })}
                      </tr>
                    </thead>
                    <tbody>
                      {comp.map(function (c) {
                        return (
                          <tr key={c.cat}>
                            <td>{c.cat}</td>
                            <td className="vl-mono">{c.n}</td>
                            <td className="vl-mono">{c.m.pci.join(", ")}</td>
                            <td className="vl-mono">{c.m.iso.join(", ")}</td>
                            <td className="vl-mono">{c.m.nist.join(", ")}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
            {show(12) && (
              <section id="rs-12" className="psec">
                <h2>{"Risk acceptances & exceptions"}</h2>
                {exc.length ? (
                  <table className="ledger">
                    <thead>
                      <tr>
                        {["Finding", "Host", "Decision", "Until", "Reason"].map(
                          function (c) {
                            return <th key={c}>{c}</th>;
                          },
                        )}
                      </tr>
                    </thead>
                    <tbody>
                      {exc.map(function (x) {
                        var gg = ctx.g(x);
                        return (
                          <tr key={x.id}>
                            <td className="ledger-name">{soft(x.name)}</td>
                            <td className="vl-mono">{soft(hostLabel(x), 12)}</td>
                            <td>{decisionTxt(x, ctx)}</td>
                            <td className="vl-mono">{gg.until || "—"}</td>
                            <td>{gg.reason || ""}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                ) : (
                  <p>No exceptions, false positives or pending requests.</p>
                )}
              </section>
            )}
            {show(17) && (
              <section id="rs-17" className="psec">
                <h2>Approval history</h2>
                {apList[0] && apList[0].failed ? (
                  <p className="toc-help">{"Email approvals couldn't be loaded; only decisions on findings are listed."}</p>
                ) : null}
                {history.length ? (
                  <div className="scroll-x">
                    <table className="ledger">
                      <thead>
                        <tr>
                          {["When", "Finding", "Request", "Asked by", "Decision", "Decided by", "Note"].map(function (c) {
                            return (
                              <th key={c} scope="col">
                                {c}
                              </th>
                            );
                          })}
                        </tr>
                      </thead>
                      <tbody>
                        {history.map(function (h, i) {
                          return (
                            <tr key={i}>
                              <td className="vl-mono">{String(h.at || "").slice(0, 16).replace("T", " ") || "—"}</td>
                              <td className="ledger-name">{soft(h.finding)}</td>
                              <td>{h.kind}</td>
                              <td>{h.requestedBy || "—"}</td>
                              <td>{h.decision}</td>
                              <td>{h.decidedBy || "—"}</td>
                              <td>{h.note}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p>No approval requests or decisions.</p>
                )}
              </section>
            )}
            {show(18) && (
              <section id="rs-18" className="psec">
                <h2>Remediation plan</h2>
                <p className="toc-help">
                  {(planOf > plan.length
                    ? "The " + plan.length + " riskiest of " + nOf(planOf, "open finding") + " to fix, in order. Download the Findings ledger (.csv) for every finding. "
                    : "Open findings in the order to fix them, riskiest first. ") +
                    (RN.sev.info.n ? "Informational findings (" + RN.sev.info.n + ") need no fix and are left out." : "")}
                </p>
                {plan.length ? (
                  <div className="scroll-x">
                    <table className="ledger">
                      <thead>
                        <tr>
                          {["#", "Finding", "Host", "Severity", "Fix", "Owner", "Due", "Ticket", "Retest"].map(function (c) {
                            return (
                              <th key={c} scope="col">
                                {c}
                              </th>
                            );
                          })}
                        </tr>
                      </thead>
                      <tbody>
                        {plan.map(function (p) {
                          return (
                            <tr key={p.n}>
                              <td className="vl-mono">{p.n}</td>
                              <td className="ledger-name">{soft(p.finding)}</td>
                              <td className="vl-mono">{soft(p.host, 12)}</td>
                              <td>
                                <V.SeverityBadge severity={p.sev} />
                              </td>
                              <td>{soft(p.fix || "—")}</td>
                              <td>{p.owner || "—"}</td>
                              <td className="vl-mono">{p.due || "—"}</td>
                              <td className="vl-mono">{p.ticket || "—"}</td>
                              <td>{p.retest || "—"}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p>No open findings to plan.</p>
                )}
              </section>
            )}
            {show(13) && (
              <section id="rs-13" className="psec signoff">
                <h2>Sign-off</h2>
                <dl className="kv">
                  <dt>Prepared by</dt>
                  <dd>{eng.testers || "—"}</dd>
                  <dt>Reviewed by</dt>
                  <dd>{eng.reviewer || "—"}</dd>
                  <dt>Status</dt>
                  <dd>
                    {eng.status +
                      (eng.status === "Approved" &&
                      (eng.approvedBy || eng.reviewer)
                        ? " by " + (eng.approvedBy || eng.reviewer)
                        : "") +
                      (eng.approvedAt
                        ? " · " + String(eng.approvedAt).slice(0, 10)
                        : "")}
                  </dd>
                </dl>
              </section>
            )}
            {show(14) && (
              <section id="rs-14" className="psec">
                <h2>Glossary of terms</h2>
                <dl className="kv">
                  {GLOSSARY.map(function (g) {
                    return (
                      <React.Fragment key={g[0]}>
                        <dt>{g[0]}</dt>
                        <dd>{g[1]}</dd>
                      </React.Fragment>
                    );
                  })}
                </dl>
              </section>
            )}
            {show(15) && (
              <section id="rs-15" className="psec">
                <div className="psec-h">
                  <h2>Appendix A: technical details</h2>
                  {ctx.readOnly ? null : (
                    <span className="psec-tools" data-html2canvas-ignore="true">
                      {!big && top.length > APPENDIX_TOP ? (
                        <button
                          type="button"
                          className="up-edit"
                          aria-pressed={!!rep.techAll}
                          onClick={function () {
                            setRep({ techAll: !rep.techAll });
                          }}
                        >
                          {"All " + top.length.toLocaleString() + " findings"}
                        </button>
                      ) : null}
                      {[["host", "By host"], ["finding", "By finding"]].map(function (o) {
                        return (
                          <button
                            key={o[0]}
                            type="button"
                            className="up-edit"
                            aria-pressed={(rep.techBy || "host") === o[0]}
                            onClick={function () {
                              setRep({ techBy: o[0] });
                            }}
                          >
                            {o[1]}
                          </button>
                        );
                      })}
                    </span>
                  )}
                </div>
                {aN > techTop.length ? (
                  <p className="toc-help">
                    {"The " + techTop.length + " riskiest of " + nOf(aN, "open finding") + ". Download the Findings ledger (.csv) for every finding."}
                  </p>
                ) : null}
                <TechAppendix groups={techGroups} byFinding={byFinding} item={techItem} full={fullTech[0]} />
              </section>
            )}
            {show(16) && (
              <section id="rs-16" className="psec">
                <h2>Appendix B: remediations</h2>
                <div className="scroll-x">
                  <table className="ledger">
                    <thead>
                      <tr>
                        {["Fix", "Worst", "Findings", "Hosts"].map(function (c) {
                          return (
                            <th key={c} scope="col">
                              {c}
                            </th>
                          );
                        })}
                      </tr>
                    </thead>
                    <tbody>
                      <Stepped first={10} step={120} total={fixes.length} full={fullTech[0]}>
                        {function (n) {
                          return fixes.slice(0, n).map(function (f) {
                        return (
                          <tr key={f.sol}>
                            <td>{soft(f.sol)}</td>
                            <td>
                              <V.SeverityBadge severity={f.sev} />
                            </td>
                            <td className="vl-mono">{f.n}</td>
                            <td className="vl-mono">{soft(Object.keys(f.hosts).join(", "))}</td>
                          </tr>
                        );
                          });
                        }}
                      </Stepped>
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        </article>
      </section>
    </div>
  );
}

/* ================= Upload (multi-file, multi-format) ================= */
/* scanner presets drift between versions: keep the preset's columns that exist, fill the rest by name */

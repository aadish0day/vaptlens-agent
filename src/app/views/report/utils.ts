import { SEV_LABEL, count, cvssTxt, hostLabel } from "@/app/lib/common";
import { decisionTxt, slaRange } from "@/app/views/sla/utils";
import { SLA_DAYS } from "@/lib/data";
import { SEV } from "@/lib/data";
import { AS_OF, complianceOf } from "@/lib/engine";

/* ================= 8. Report ================= */
export var ENG_DEFAULT = {
  client: "",
  project: "",
  testers: "",
  start: "",
  end: "",
  scopeText: "",
  methodology: "",
  classification: "Confidential",
  reviewer: "",
  status: "Draft",
  approvedAt: "",
  approvedBy: "",
  editedBy: "",
  logo: "",
};

export function dataUrlBytes(u) {
  if (!u || typeof u !== "string" || !u.includes(",")) return new Uint8Array(0);
  try {
    var b = atob(u.split(",")[1]),
      a = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i);
    return a;
  } catch (e) {
    return new Uint8Array(0);
  }
}

export function buildDocx(ctx, R) {
  return import("docx").then(function (D) {
    function cleanXml(text) {
      return String(text == null ? "" : text).replace(
        /[\x00-\x08\x0B\x0C\x0E-\x1F]/g,
        "",
      );
    }
    var e = R.eng,
      P2 = D.Paragraph,
      T = D.TextRun,
      HL = D.HeadingLevel;
    function para(text, o?) {
      return new P2(
        Object.assign(
          {
            children: [new T(cleanXml(text))],
            spacing: {
              after: 120,
            },
          },
          o || {},
        ),
      );
    }
    function head(text, lvl?) {
      return new P2({
        text: cleanXml(text),
        heading: lvl || HL.HEADING_1,
        spacing: {
          before: 240,
          after: 120,
        },
      });
    }
    function cell(text, bold?, shade?) {
      return new D.TableCell({
        children: [
          new P2({
            children: [
              new T({
                text: cleanXml(text),
                bold: !!bold,
                size: 18,
              }),
            ],
          }),
        ],
        shading: shade
          ? {
              fill: shade,
            }
          : undefined,
        margins: {
          top: 60,
          bottom: 60,
          left: 80,
          right: 80,
        },
      });
    }
    function table(hdr, rows) {
      return new D.Table({
        width: {
          size: 100,
          type: D.WidthType.PERCENTAGE,
        },
        rows: [
          new D.TableRow({
            tableHeader: true,
            children: hdr.map(function (x) {
              return cell(x, true, "E6E8EC");
            }),
          }),
        ].concat(
          rows.map(function (r) {
            return new D.TableRow({
              children: r.map(function (x) {
                return cell(x);
              }),
            });
          }),
        ),
      });
    }
    var kids = [];
    if (R.show(0)) {
      if (e.logo && /^data:image\/(jpeg|png|webp);base64,/i.test(e.logo)) {
        try {
          var logoBytes = dataUrlBytes(e.logo);
          if (logoBytes && logoBytes.length) {
            kids.push(
              new P2({
                children: [
                  new D.ImageRun({
                    data: logoBytes,
                    transformation: {
                      width: 140,
                      height: 56,
                    },
                  }),
                ],
              }),
            );
          }
        } catch (x) {}
      }
      kids.push(
        new P2({
          text: cleanXml(R.title),
          heading: HL.TITLE,
        }),
      );
      kids.push(
        para(
          [e.client, e.project].filter(Boolean).join(" · ") ||
            "Vulnerability assessment",
        ),
      );
      kids.push(
        para(
          "Testing window: " +
            (e.start || "—") +
            " to " +
            (e.end || "—") +
            " · Testers: " +
            (e.testers || "—"),
        ),
      );
      kids.push(
        para(
          "Classification: " +
            (e.classification || "Confidential") +
            " · Status: " +
            (e.status || "Draft") +
            (e.status === "Approved" && (e.approvedBy || e.reviewer)
              ? " by " +
                (e.approvedBy || e.reviewer) +
                (e.approvedAt ? " on " + String(e.approvedAt).slice(0, 10) : "")
              : "") +
            " · Generated " +
            AS_OF,
        ),
      );
      kids.push(
        para("Active Threat Index: " + R.threat + " / 100", {
          children: [
            new T({
              text: "Active Threat Index: " + R.threat + " / 100",
              bold: true,
              size: 28,
            }),
          ],
        }),
      );
    } else
      kids.push(
        new P2({
          text: R.title,
          heading: HL.TITLE,
        }),
      );
    if (R.show(1)) {
      kids.push(head("Executive summary"));
      R.summary.split(/\n\s*\n/).forEach(function (x) {
        kids.push(para(x));
      });
    }
    if (R.show(2)) {
      kids.push(head("Scope & methodology"));
      kids.push(para(e.scopeText || R.scopeDefault));
      kids.push(para(e.methodology || R.methodDefault));
    }
    if (R.show(3)) {
      kids.push(head("Vulnerability distribution"));
      kids.push(
        table(
          ["Severity", "Active", "SLA breached", "CISA KEV", "SSVC Act"],
          SEV.map(function (s) {
            var r = R.N.sev[s];
            return [SEV_LABEL[s], r.n, r.breached, r.kev, r.act];
          }),
        ),
      );
    }
    if (R.show(4)) {
      kids.push(head("SLA compliance"));
      kids.push(
        table(
          ["Severity", "SLA (days)", "Active", "Breached", "At risk ≤ 7d"],
          SEV.map(function (s) {
            var r = R.N.sev[s];
            return [SEV_LABEL[s], ctx.sla[s], r.n, r.breached, r.atRisk];
          }),
        ),
      );
    }
    if (R.show(5)) {
      kids.push(head("Most vulnerable hosts"));
      kids.push(
        table(
          [
            "Host",
            "Tier",
            "Exposure",
            "Open",
            "Critical",
            "Asset risk (0–1000)",
          ],
          R.hp.slice(0, 10).map(function (x) {
            return [
              x.host,
              "Tier " + x.tier,
              x.exposure,
              x.n != null ? x.n : x.rows.length,
              x.counts.critical,
              x.score,
            ];
          }),
        ),
      );
    }
    if (R.show(6)) {
      kids.push(head("Threat-intel & exploitability trends"));
      kids.push(
        table(
          ["Scan", "Date", "CISA KEV", "Ransomware", "Zero-day", "Exploitable"],
          ctx.batches.map(function (b) {
            return [b.label, b.date, R.N.trajOf(b, "kev"), R.N.trajOf(b, "ransomware"), R.N.trajOf(b, "zeroday"), R.N.trajOf(b, "exploitable")];
          }),
        ),
      );
    }
    if (R.show(7)) {
      kids.push(head("RACI responsibility matrix"));
      var rc = R.N.rc;
      kids.push(
        table(
          [
            "Team",
            "Responsible",
            "Accountable",
            "Consulted",
            "Informed",
            "Critical",
            "SLA breached",
          ],
          Object.keys(rc)
            .sort()
            .map(function (t) {
              var o = rc[t];
              return [t, o.R, o.A, o.C, o.I, o.crit, o.br];
            }),
        ),
      );
    }
    if (R.show(8)) {
      kids.push(head("Top unpatched risks"));
      kids.push(
        table(
          ["#", "Finding", "Host", "Sev", "Risk", "SSVC", "EPSS"],
          R.top.slice(0, 20).map(function (x, i) {
            return [
              i + 1,
              x.name,
              hostLabel(x),
              SEV_LABEL[x.sev],
              x.risk,
              x.ssvc.decision,
              x.epss != null ? (x.epss * 100).toFixed(1) + "%" : "—",
            ];
          }),
        ),
      );
    }
    if (R.show(9)) {
      kids.push(head("Detailed findings"));
      if (R.topN > 50)
        kids.push(
          para(
            "Top 50 of " +
              R.topN +
              " by risk; the full list is in the findings CSV.",
          ),
        );
      R.top.slice(0, 50).forEach(function (x, i) {
        var cm = x.compliance || complianceOf(x);
        kids.push(head(i + 1 + ". " + x.name, HL.HEADING_2));
        kids.push(
          para(
            SEV_LABEL[x.sev] +
              " · CVSS " +
              cvssTxt(x) +
              (x.vector ? " (" + x.vector + ")" : "") +
              " · Risk " +
              x.risk +
              " · SSVC " +
              x.ssvc.decision +
              " · " +
              hostLabel(x),
          ),
        );
        kids.push(para("Description: " + x.desc));
        kids.push(para("Remediation: " + x.sol));
        kids.push(
          para(
            "References: " +
              (x.cves.concat(x.cwe || []).join(", ") || "—") +
              " · OWASP " +
              (x.owasp || "—") +
              " · PCI DSS " +
              cm.pci.join(", ") +
              " · ISO 27001 " +
              cm.iso.join(", ") +
              " · NIST " +
              cm.nist.join(", "),
          ),
        );
        /* analyst notes are internal triage: like the on-screen and HTML report, the client document leaves them out */
      });
    }
    if (R.show(10)) {
      var m = R.m || ctx.metrics;
      kids.push(head("Program metrics"));
      kids.push(
        table(
          ["Metric", "Value"],
          [
            ["MTTR (all, days)", m.mttrAll == null ? "—" : m.mttrAll],
            [
              "SLA compliance (incl. open breaches)",
              m.slaCompliance == null ? "—" : m.slaCompliance + "%",
            ],
            ["Recurrence rate", m.recurrence + "%"],
            ["Scan coverage", m.coverage + "%"],
            ["Risk acceptance rate", m.acceptanceRate + "%"],
            ["Open / verified closed", m.open + " / " + m.closed],
          ],
        ),
      );
    }
    if (R.show(11)) {
      kids.push(head("Compliance mapping"));
      kids.push(
        table(
          [
            "OWASP category",
            "Findings",
            "PCI DSS 4.0",
            "ISO 27001:2022",
            "NIST 800-53",
          ],
          R.comp.map(function (c) {
            return [
              c.cat,
              c.n,
              c.m.pci.join(", "),
              c.m.iso.join(", "),
              c.m.nist.join(", "),
            ];
          }),
        ),
      );
    }
    if (R.show(12)) {
      kids.push(head("Risk acceptances & exceptions"));
      kids.push(
        R.exc.length
          ? table(
              ["Finding", "Host", "Decision", "Until", "Reason"],
              R.exc.map(function (x) {
                var gg = ctx.g(x);
                return [
                  x.name,
                  hostLabel(x),
                  decisionTxt(x, ctx),
                  gg.until || "—",
                  gg.reason || "",
                ];
              }),
            )
          : para("None."),
      );
    }
    if (R.show(17)) {
      kids.push(head("Approval history"));
      kids.push(
        R.history && R.history.length
          ? table(
              ["When", "Finding", "Request", "Asked by", "Decision", "Decided by", "Note"],
              R.history.map(function (h) {
                return [String(h.at || "").slice(0, 16).replace("T", " "), h.finding, h.kind, h.requestedBy, h.decision, h.decidedBy, h.note];
              }),
            )
          : para("No approval requests or decisions."),
      );
    }
    if (R.show(18)) {
      kids.push(head("Remediation plan"));
      if (R.planOf > (R.plan || []).length)
        kids.push(para("The " + R.plan.length + " riskiest of " + R.planOf + " open findings to fix, in order; the findings CSV has every one."));
      if (R.N && R.N.sev && R.N.sev.info && R.N.sev.info.n)
        kids.push(para("Informational findings (" + R.N.sev.info.n + ") need no fix and are left out."));
      kids.push(
        R.plan && R.plan.length
          ? table(
              ["#", "Finding", "Host", "Severity", "Fix", "Owner", "Due", "Ticket", "Retest"],
              R.plan.map(function (p) {
                return [String(p.n), p.finding, p.host, SEV_LABEL[p.sev] || p.sev, p.fix, p.owner || "—", p.due || "—", p.ticket || "—", p.retest || "—"];
              }),
            )
          : para("No open findings to plan."),
      );
    }
    if (R.show(13)) {
      kids.push(head("Sign-off"));
      kids.push(
        para(
          "Reviewer: " +
            (e.reviewer || "—") +
            " · Status: " +
            (e.status || "Draft") +
            (e.status === "Approved" && (e.approvedBy || e.reviewer)
              ? " by " + (e.approvedBy || e.reviewer)
              : "") +
            (e.approvedAt
              ? " · Approved " + String(e.approvedAt).slice(0, 10)
              : ""),
        ),
      );
    }
    if (R.show(14)) {
      kids.push(head("Glossary of terms"));
      GLOSSARY.forEach(function (g) {
        kids.push(para(g[0] + ": " + g[1]));
      });
    }
    /* the appendices: every finding in full, and one row per fix (E1, E3, E5) */
    if (R.show(15)) {
      kids.push(head("Appendix A: technical details"));
      /* server mode: the riskiest findings the server sent; say so, never cut the list silently */
      if (R.topN > R.top.length)
        kids.push(para("The " + R.top.length + " riskiest of " + R.topN + " open findings; the findings CSV has every one."));
      R.top.forEach(function (x) {
        kids.push(head(SEV_LABEL[x.sev] + " · " + x.name + " · " + hostLabel(x), HL.HEADING_3));
        kids.push(
          para(
            [x.cves.concat(x.cwe || []).join(" "), x.pluginId ? "Rule " + x.pluginId : "", "CVSS " + cvssTxt(x), x.tool]
              .filter(Boolean)
              .join(" · "),
          ),
        );
        kids.push(para("Description: " + x.desc));
        kids.push(para("Fix: " + x.sol));
        if (x.evidence) {
          var ev = String(x.evidence);
          kids.push(para("Evidence: " + (ev.length > 3000 ? ev.slice(0, 3000) + " … (" + (ev.length - 3000) + " more characters in VAPTLens)" : ev)));
        }
        if (x.refs && x.refs.length) kids.push(para("Links: " + x.refs.join(" ")));
      });
    }
    if (R.show(16) && R.fixes) {
      kids.push(head("Appendix B: remediations"));
      kids.push(
        table(
          ["Fix", "Worst", "Findings", "Hosts"],
          R.fixes.map(function (f) {
            return [f.sol, SEV_LABEL[f.sev], String(f.n), Object.keys(f.hosts).join(", ")];
          }),
        ),
      );
    }
    var doc = new D.Document({
      creator: "VAPTLens",
      title: R.title,
      styles: {
        default: {
          document: {
            run: {
              font: "Calibri",
              size: 21,
            },
          },
        },
      },
      sections: [
        {
          properties: {},
          headers: {
            default: new D.Header({
              children: [
                para(
                  (e.classification || "Confidential") +
                    (e.status !== "Approved" ? " · DRAFT" : ""),
                  {
                    alignment: D.AlignmentType.RIGHT,
                  },
                ),
              ],
            }),
          },
          children: kids,
        },
      ],
    });
    return D.Packer.toBlob(doc);
  });
}

/* plain-language meanings of the report's terms, for readers outside security (BUG-P09-11) */
export var GLOSSARY = [
  ["CVSS", "Common Vulnerability Scoring System: a 0–10 rating of how severe a weakness is on its own."],
  ["EPSS", "Exploit Prediction Scoring System: the chance (0–100%) that a weakness is exploited in the next 30 days."],
  ["CISA KEV", "the US agency CISA's list of weaknesses known to be exploited by attackers right now."],
  ["SSVC", "Stakeholder-Specific Vulnerability Categorization: a decision (Act, Attend, Track*, Track) on how urgently to respond."],
  ["SLA", "the agreed number of days to fix a finding of each severity."],
  ["RACI", "who is Responsible, Accountable, Consulted and Informed for fixing each kind of finding."],
  ["VEX", "Vulnerability Exploitability eXchange: a vendor's statement that a product is or isn't affected by a weakness."],
  ["CMDB", "configuration management database: the inventory of the organisation's systems and their owners."],
  ["Crown Jewel", "a Tier 1 system whose compromise would hurt the business most."],
  ["Choke point", "one finding that many attack paths pass through, so fixing it blocks all of them."],
  ["Exception / accepted risk", "a finding the organisation has decided, with approval, not to fix until a set date."],
];

/* the numbers the report's sections print, one shape for both modes: per severity (active, breached, KEV, SSVC Act,
   at risk, zero-day, average days left, SLA label), the RACI counts per team, and a scan's open findings with a threat
   flag (trajOf). Normal mode: from the open list a and each scan's rows */
/* Approval history (report section 17): every decision on a finding's exception or false-positive request (governance:
   the latest approval or rejection kept per finding, and requests still waiting) and every email approval (n8n,
   vl_approvals), newest first. nameOf(key) gives the finding's name when the page has it */
export function approvalHistoryRows(gov, approvals, nameOf?) {
  var rows = [];
  Object.keys(gov || {}).forEach(function (k) {
    var g = gov[k] || {};
    var name = (nameOf && nameOf(k)) || k;
    var what = function (st) {
      return st === "fp" ? "False positive" : "Risk acceptance" + (g.until ? " until " + g.until : "");
    };
    if (g.approvedAt)
      rows.push({ at: g.approvedAt, finding: name, kind: (g.renewals ? "Renewal: " : "") + what(g.state), requestedBy: g.requestedBy || g.by || "", decision: "Approved", decidedBy: g.approvedBy || "", note: g.reason || "" });
    if (g.rejectedAt)
      rows.push({ at: g.rejectedAt, finding: name, kind: what(g.requestedState || g.state), requestedBy: g.requestedBy || g.by || "", decision: "Rejected", decidedBy: g.rejectedBy || "", note: g.rejectReason || "" });
    if (g.state === "requested" || g.pendingRenewal || g.requestedRenewal)
      rows.push({ at: g.requestedAt || g.at || "", finding: name, kind: (g.pendingRenewal || g.requestedRenewal ? "Renewal: " : "") + what(g.requestedState), requestedBy: g.requestedBy || g.by || "", decision: "Waiting", decidedBy: "", note: g.reason || "" });
  });
  (approvals || []).forEach(function (a) {
    var st = String(a.status || "");
    rows.push({
      at: a.decided_at || a.escalated_at || a.created_at || "",
      finding: a.title || a.finding_id || "",
      kind: "Email approval" + (a.severity ? " (" + String(a.severity).toLowerCase() + ")" : ""),
      requestedBy: a.requested_by || "",
      decision:
        st === "rejected"
          ? "Rejected" + (a.rejection_disposition === "false_positive" ? " (false positive)" : a.rejection_disposition === "accepted_risk" ? " (risk accepted)" : "")
          : st === "escalated" || st === "pending"
            ? "Waiting" + (st === "escalated" ? " (escalated to " + (a.secondary_approver_email || a.approver_email) + ")" : " (" + a.approver_email + ")")
            : st.charAt(0).toUpperCase() + st.slice(1),
      decidedBy: a.decided_by || "",
      note: a.decision_reason || "",
    });
  });
  return rows.sort(function (x, y) {
    return x.at < y.at ? 1 : x.at > y.at ? -1 : 0;
  });
}

/* Remediation plan (report section 18): the open findings in the order to fix them (riskiest first), each with who owns
   it, when it is due (the SLA, from today), its ticket and its retest. retests: vl_retests rows (matched by title) */
export function remediationPlanRows(findings, gov, retests, asOf?, limit?) {
  var day0 = asOf || AS_OF;
  var rt = {};
  (retests || []).forEach(function (r) {
    if (r && r.title && !rt[r.title]) rt[r.title] = r;
  });
  return (findings || [])
    .filter(function (x) {
      return x.lifecycle !== "Fixed" && x.sev !== "info";
    })
    .slice()
    .sort(function (x, y) {
      return (y.risk || 0) - (x.risk || 0);
    })
    .slice(0, limit || 100)
    .map(function (x, i) {
      var g = (gov || {})[x.key] || {};
      var due = "";
      if (typeof x.daysLeft === "number" && isFinite(x.daysLeft)) {
        var d = new Date(day0 + "T00:00:00Z");
        d.setUTCDate(d.getUTCDate() + Math.round(x.daysLeft));
        due = d.toISOString().slice(0, 10) + (x.daysLeft < 0 ? " (overdue)" : "");
      }
      var r = rt[x.name];
      return {
        n: i + 1,
        finding: x.name,
        host: hostLabel(x),
        sev: x.sev,
        risk: x.risk,
        fix: String(x.sol || "").trim(),
        owner: g.team || x.team || "",
        due: due,
        ticket: g.ticket && g.ticket !== "__new__" ? g.ticket : "",
        retest: r ? r.status.replace("_", " ") + " · " + String(r.due_at || "").slice(0, 10) : "",
      };
    });
}

export function reportNumbers(ctx, a) {
  var sev = {};
  SEV.forEach(function (s) {
    var r = a.filter(function (x) {
      return x.sev === s;
    });
    sev[s] = {
      n: r.length,
      breached: count(r, function (x) {
        return x.breached;
      }),
      kev: count(r, function (x) {
        return x.kev;
      }),
      act: count(r, function (x) {
        return x.ssvc && x.ssvc.decision === "Act";
      }),
      atRisk: count(r, function (x) {
        return x.atRisk;
      }),
      zeroday: count(r, function (x) {
        return x.zeroday;
      }),
      avgDays: r.length
        ? Math.round(
            r.reduce(function (t2, x) {
              return t2 + x.daysLeft;
            }, 0) / r.length,
          )
        : 0,
      sla: slaRange(r, s, ctx),
    };
  });
  var raci = {},
    rc = {};
  a.forEach(function (x) {
    var gg = ctx.g(x);
    raci[gg.team] = raci[gg.team] || {};
    raci[gg.team][gg.raci] = (raci[gg.team][gg.raci] || 0) + 1;
    var t = gg.team || "Unassigned";
    rc[t] = rc[t] || { R: 0, A: 0, C: 0, I: 0, crit: 0, br: 0 };
    rc[t][gg.raci || "R"]++;
    if (x.sev === "critical") rc[t].crit++;
    if (x.breached) rc[t].br++;
  });
  return {
    sev: sev,
    raci: raci,
    rc: rc,
    trajOf: function (b, kind) {
      return count(ctx.eng.rowsByBatch[b.id] || [], function (x) {
        var s2 = ctx.stateOf(x.key);
        return x.lifecycle !== "Fixed" && s2 !== "fp" && s2 !== "accepted" && !ctx.isManFixed(x) && x[kind];
      });
    },
  };
}
/* server mode: the same from the server (server/screens.mjs reportData; slaData's per-scan counts for trajOf) */
export function reportNumbersBig(ctx, rd, sla) {
  var sev = {};
  SEV.forEach(function (s) {
    var x = (rd && rd.bySev[s]) || {};
    sev[s] = {
      n: x.n || 0,
      breached: x.breached || 0,
      kev: x.kev || 0,
      act: x.act || 0,
      atRisk: x.atRisk || 0,
      zeroday: x.zeroday || 0,
      avgDays: x.avgDays || 0,
      sla:
        x.slaMin == null
          ? ((ctx.sla && ctx.sla[s]) || SLA_DAYS[s]) + "d"
          : x.slaMin === x.slaMax
            ? x.slaMin + "d"
            : x.slaMin + "–" + x.slaMax + "d",
    };
  });
  return {
    sev: sev,
    raci: (rd && rd.raci) || {},
    rc: (rd && rd.rc) || {},
    trajOf: function (b, kind) {
      var p = sla && sla.perScan && sla.perScan[b.id];
      return (p && p[kind]) || 0;
    },
  };
}

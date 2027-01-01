import { PageHead } from "@/app/components/PageHead";
import { openRow } from "@/app/components/utils";
import { RO_REASON, engineNote, hostLabel } from "@/app/lib/common";
import { biCtx } from "@/app/lib/filters";
import { SSVC_TONE, applyFilters } from "@/app/views/findings/utils";
import { createRedactor, redactFindings } from "@/lib/redaction";
import { APPROVALS, ApprovalStateResponse, TRIAGE, TriageRunResponse, FINDINGS } from "@/lib/store";
import React, { useDeferredValue, useEffect, useMemo, useState } from "react";
import * as V from "@/ui";
import { approverWhy } from "@/lib/auth";


var QUEUE_CAP = 100;

/* ================= 4. Prioritization ================= */
/* why an approval email didn't go out, in words an operator can act on */
function mailWhy(status) {
  return status === "dry_run"
    ? "Email is off on this server (offline mode, or N8N_WEBHOOK_URL isn't set)."
    : "n8n didn't take it (" + status + "): check that n8n is running.";
}

/* What the approval mail and page show: the risk engine's reason, then the agent's fix summary with who wrote it */
export function approvalReasoning(r) {
  var m = r.remediation || {},
    e = m._engine;
  if (!m.summary) return r.justification;
  var who = !e ? "Suggested fix" : e.template ? "Suggested fix (local template, not AI)" : "AI summary of the suggested fix" + (e.answered ? " (" + e.answered + ")" : "");
  return r.justification + "\n\n" + who + (m.status && m.status !== "ok" ? " [needs review]" : "") + ": " + m.summary;
}

export function Priority(ctx) {
  var RT = 40,
    ET = 6;
  function quad(x) {
    var hi = x.risk >= RT,
      he = x.effort >= ET;
    return hi
      ? he
        ? "strategic"
        : "quickwins"
      : he
        ? "deferrable"
        : "mundane";
  }
  var useDashFilters = useState(true);
  var activeAll = ctx.active || [];
  var a = useMemo(
    function () {
      var rows =
        useDashFilters[0] && ctx.filters
          ? applyFilters(activeAll, ctx.filters, biCtx(ctx))
          : activeAll.slice();
      return rows.slice().sort(function (x, y) {
        return y.risk - x.risk;
      });
    },
    [activeAll, ctx.filters, ctx.batches, ctx.aliases, ctx.gov, useDashFilters[0]],
  );
  var q = useState("quickwins");
  var queueQ = useState("");
  var deferredQueueQ = useDeferredValue(queueQ[0]);
  var qLim = useState(QUEUE_CAP);
  var exposure = useState("internal");
  var sensitivity = useState("medium");
  var aiBusy = useState(false);
  var aiErr = useState("");
  var aiRun = useState<TriageRunResponse | null>(null);
  var evalBusy = useState(false);
  var evalReport = useState<any[] | null>(null);
  var openTraceId = useState<string | null>(null);
  var apBusy = useState<Record<string, boolean>>({});
  var escBusy = useState(false);
  var approverEmail = useState("manager@example.com");
  var secondaryEmail = useState("sec-lead@example.com");
  var wfState = useState<ApprovalStateResponse>({
    approvals: [],
    tickets: [],
    retests: [],
    executions: [],
  });
  var wfMsg = useState("");

  var findingById = useMemo(
    function () {
      var map: Record<string, any> = {};
      var addRows = function (rows: any[]) {
        for (var i = 0; i < rows.length; i++) {
          var x = rows[i];
          if (!x) continue;
          if (x.key && !map[x.key]) map[x.key] = x;
          if (x.id && !map[x.id]) map[x.id] = x;
        }
      };
      addRows(ctx.active || []);
      addRows(ctx.data || []);
      /* triage ids are redacted keys (deterministic pseudonyms): index the rows a run can contain */
      var top = a.slice(0, 25);
      var red = redactFindings(top, { aliases: ctx.aliases || {} }).findings;
      for (var j = 0; j < red.length; j++) {
        if (red[j].key && !map[red[j].key]) map[red[j].key] = top[j];
      }
      /* triage, approvals and tickets made before a finding was re-keyed (host alias, project named on import) */
      var olds = [];
      top.forEach(function (x) {
        (((ctx.gov || {})[x.key] || {}).oldKeys || []).forEach(function (k2) {
          olds.push([x, Object.assign({}, x, { key: k2, host: String(k2).split("|")[0] })]);
        });
      });
      if (olds.length) {
        var redOld = redactFindings(
          olds.map(function (o) {
            return o[1];
          }),
          { aliases: ctx.aliases || {} },
        ).findings;
        redOld.forEach(function (r, i) {
          if (r.key && !map[r.key]) map[r.key] = olds[i][0];
        });
      }
      return map;
    },
    [ctx.active, ctx.data, a, ctx.aliases, ctx.gov],
  );

  var tracesByFinding = useMemo(
    function () {
      var map: Record<string, any[]> = {};
      var traces = (aiRun[0] && aiRun[0].traces) || [];
      for (var i = 0; i < traces.length; i++) {
        var t = traces[i];
        var id = t.findingId || t.finding_id || "";
        if (!id) continue;
        if (!map[id]) map[id] = [];
        map[id].push(t);
      }
      return map;
    },
    [aiRun[0]],
  );

  var quadCounts = useMemo(
    function () {
      var c: Record<string, number> = {
        quickwins: 0,
        strategic: 0,
        mundane: 0,
        deferrable: 0,
      };
      for (var i = 0; i < a.length; i++) {
        c[quad(a[i])]++;
      }
      return c;
    },
    [a],
  );

  var list = useMemo(
    function () {
      var qNorm = deferredQueueQ.trim().toLowerCase();
      return a.filter(function (x) {
        if (quad(x) !== q[0]) return false;
        if (!qNorm) return true;
        var hay = (
          (x.name || "") +
          " " +
          hostLabel(x) +
          " " +
          (x.cves || []).join(" ") +
          " " +
          (x.ssvc ? x.ssvc.decision : "")
        ).toLowerCase();
        return hay.indexOf(qNorm) >= 0;
      });
    },
    [a, q[0], deferredQueueQ],
  );
  var shownList = list.slice(0, qLim[0]);

  function refreshApprovals() {
    APPROVALS.list()
      .then(function (data) {
        wfState[1](data);
      })
      .catch(function () {});
  }

  useEffect(function () {
    TRIAGE.list()
      .then(function (runs) {
        if (Array.isArray(runs) && runs.length && runs[0].id) {
          return TRIAGE.get(runs[0].id).then(function (detail) {
            aiRun[1](detail);
          });
        }
      })
      .catch(function () {});
    refreshApprovals();
  }, []);

  /* server mode: the rows come without description and proof, so the few that go to the AI are read in full */
  function withText(list) {
    if (!ctx.big) return Promise.resolve(list);
    return Promise.all(
      list.map(function (f) {
        return FINDINGS.one(f.key).then(function (r) {
          return Object.assign({}, f, r.row);
        });
      }),
    );
  }

  function runMultiAgentTriage() {
    if (ctx.readOnly || aiBusy[0]) return;
    var top = a.slice(0, 25);
    if (!top.length) return;
    aiBusy[1](true);
    aiErr[1]("");
    withText(top)
      .then(function (top) {
        /* the proof goes to the agents (D7), its first 2,000 characters: a whole Burp response would make the request too big */
        var redacted = redactFindings(
          top.map(function (f: any) {
            return f.evidence ? Object.assign({}, f, { evidence: String(f.evidence).slice(0, 2000) }) : f;
          }),
          { aliases: ctx.aliases || {} },
        );
        return TRIAGE.run({
          findings: redacted.findings,
          assetContext: { exposure: exposure[0], sensitivity: sensitivity[0] },
          threshold: 40,
          maxRetries: 2,
        });
      })
      .then(function (res) {
        aiRun[1](res);
        aiBusy[1](false);
      })
      .catch(function (e) {
        aiErr[1]((e && e.message) || "Multi-agent triage failed.");
        aiBusy[1](false);
      });
  }

  function runPromptEval() {
    if (ctx.readOnly || evalBusy[0]) return;
    evalBusy[1](true);
    aiErr[1]("");
    withText(a.slice(0, 5))
      .then(function (five) {
        var dataset = five.length
          ? redactFindings(five, { aliases: ctx.aliases || {} }).findings.map(
              function (f) {
                return { finding: f, expectedCves: f.cves || [] };
              },
            )
          : [
              {
                finding: {
                  id: "eval-synth-1",
                  title: "Apache Log4j2 Remote Code Execution",
                  severity: "critical",
                  cvss: 10.0,
                  cves: ["CVE-2021-44228"],
                  asset_ref: "HOST-EVAL-1",
                  description: "Log4j2 JNDI lookup allows arbitrary code execution.",
                  solution: "Upgrade Apache Log4j2 to 2.17.1 or later.",
                },
                expectedCves: ["CVE-2021-44228"],
              },
              {
                finding: {
                  id: "eval-synth-2",
                  title: "OpenSSH Prefix Truncation (Terrapin)",
                  severity: "medium",
                  cvss: 5.9,
                  cves: ["CVE-2023-48795"],
                  asset_ref: "HOST-EVAL-2",
                  description: "OpenSSH handshake prefix truncation vulnerability.",
                  solution: "Upgrade OpenSSH to 9.6p1 or disable affected ciphers.",
                },
                expectedCves: ["CVE-2023-48795"],
              },
            ];
        return TRIAGE.evaluatePrompts({ dataset: dataset });
      })
      .then(function (res) {
        evalReport[1](res && Array.isArray(res.report) ? res.report : []);
        evalBusy[1](false);
      })
      .catch(function (e) {
        aiErr[1]((e && e.message) || "Prompt strategy evaluation failed.");
        evalBusy[1](false);
      });
  }
  /* run-4 gap (C-PPRI-08): the server refuses these too; here the fields say so and nothing is sent */
  var emailWhy = approverWhy(approverEmail[0], secondaryEmail[0]);
  function requestApproval(r: any, fid: string, finding: any) {
    if (ctx.readOnly || apBusy[0][fid]) return;
    if (emailWhy.msg) {
      if (ctx.toast) ctx.toast({ title: "Approval not requested", message: emailWhy.msg, tone: "danger" });
      return;
    }
    apBusy[1](function (prev) {
      return Object.assign({}, prev, { [fid]: true });
    });
    var redactor = createRedactor({ aliases: ctx.aliases || {} });
    var rawHost =
      (r.asset_ref && r.asset_ref !== "HOST-?" ? r.asset_ref : "") ||
      r.host ||
      (finding && finding.host) ||
      "";
    var assetRef = rawHost ? redactor.registerHost(rawHost) || "HOST-?" : "HOST-?";
    var rawTitle =
      (finding && finding.name) ||
      (r.remediation && r.remediation.summary) ||
      "Finding " + fid;
    var title = redactor.redactText(String(rawTitle)) || "Finding " + fid;
    var severity =
      r.severity ||
      (finding && finding.sev) ||
      (r.risk_score >= 85
        ? "critical"
        : r.risk_score >= 60
          ? "high"
          : r.risk_score >= 30
            ? "medium"
            : "low");
    APPROVALS.request({
      findingId: fid,
      triageRunId: aiRun[0]?.runId || aiRun[0]?.run?.id,
      title: title,
      severity: severity,
      riskScore: r.risk_score,
      ssvcDecision: r.ssvc_decision,
      assetRef: assetRef,
      aiReasoning: approvalReasoning(r),
      approverEmail: approverEmail[0],
      secondaryApproverEmail: secondaryEmail[0],
    })
      .then(function (res) {
        var msg =
          "Approval requested (" +
          res.approvalId.slice(0, 8) +
          " · " +
          res.dispatchStatus +
          ").";
        wfMsg[1](msg);
        /* the request exists, but the approver got nothing: say so and point at Resend (BUG-P07-06) */
        var sent = res.dispatchStatus === "dispatched";
        if (ctx.toast)
          ctx.toast(
            sent
              ? { title: "Approval requested", message: msg }
              : {
                  title: "Approval requested, but the email wasn't sent",
                  message: mailWhy(res.dispatchStatus) + " Then use Resend on the request below.",
                  tone: "danger",
                },
          );
        refreshApprovals();
      })
      .catch(function (e) {
        var msg = (e && e.message) || "Failed to request approval.";
        wfMsg[1](msg);
        if (ctx.toast)
          ctx.toast({ title: "Approval request failed", message: msg, tone: "danger" });
      })
      .finally(function () {
        apBusy[1](function (prev) {
          var next = Object.assign({}, prev);
          delete next[fid];
          return next;
        });
      });
  }

  var names = {
    quickwins: "Quick Wins",
    strategic: "Strategic",
    mundane: "Mundane Fixes",
    deferrable: "Deferrable",
  };
  return (
    <div className="page">
      <PageHead
        title="Prioritization Matrix"
        sub={
          "Risk score (0–100, ≥ " +
          RT +
          " is high) against remediation effort (1–10, ≥ " +
          ET +
          " is high). SSVC decision shown on each row."
        }
      />
      <section className="grid-prio">
        <div className="matrix">
          <span className="axis-y">Risk ↑</span>
          <div className="matrix-grid">
            {["quickwins", "strategic", "mundane", "deferrable"].map(
              function (k) {
                return (
                  <V.QuadrantTile
                    key={k}
                    kind={k}
                    count={quadCounts[k] || 0}
                    selected={q[0] === k}
                    onClick={function () {
                      q[1](k);
                      qLim[1](QUEUE_CAP);
                    }}
                  />
                );
              },
            )}
          </div>
          <span className="axis-x">Effort →</span>
        </div>
        <V.WidgetCard
          title={
            "Triage queue · " +
            names[q[0]] +
            " · " +
            list.length +
            (useDashFilters[0] && a.length !== activeAll.length
              ? " (filtered from " + activeAll.length + ")"
              : "")
          }
          draggable={false}
          actions={
            <div className="prio-actions">
              <input
                type="search"
                className="wb-select prio-q"
                aria-label="Filter triage queue"
                placeholder="Filter queue (name, host, CVE)…"
                value={queueQ[0]}
                onChange={function (e) {
                  queueQ[1](e.target.value);
                  qLim[1](QUEUE_CAP);
                }}
              />
              {ctx.filters ? (
                <label className="prio-dash">
                  <input
                    type="checkbox"
                    checked={useDashFilters[0]}
                    onChange={function (e) {
                      useDashFilters[1](e.target.checked);
                    }}
                  />
                  Apply dashboard filters
                </label>
              ) : null}
            </div>
          }
        >
          {shownList.length ? (
            <>
              <div className="triage">
                {shownList.map(function (x) {
                  return (
                    <div
                      {...Object.assign(
                        {
                          key: x.id,
                        },
                        openRow(ctx, x.key, "triage-row"),
                      )}
                    >
                      <V.SeverityBadge severity={x.sev} />
                      <div className="triage-main">
                        <span className="triage-t">{x.name}</span>
                        <span className="triage-m">
                          {hostLabel(x) +
                            " · risk " +
                            x.risk +
                            (x.epss != null
                              ? " · EPSS " + (x.epss * 100).toFixed(0) + "%"
                              : "")}
                        </span>
                      </div>
                      <div className="triage-aside">
                        <span className={"ssvc ssvc-" + SSVC_TONE[x.ssvc.decision]}>
                          {x.ssvc.decision}
                        </span>
                        <V.EffortMeter value={x.effort} />
                      </div>
                    </div>
                  );
                })}
              </div>
              {list.length > shownList.length || qLim[0] > QUEUE_CAP ? (
                <div className="row-wrap" style={{ marginTop: 10 }}>
                  <span className="up-help">
                    {"Showing " + shownList.length + " of " + list.length + " by risk."}
                  </span>
                  {list.length > shownList.length ? (
                    <button
                      type="button"
                      className="up-edit"
                      onClick={function () {
                        qLim[1](function (cur) {
                          return cur + 200;
                        });
                      }}
                    >
                      {"Show " + Math.min(200, list.length - shownList.length) + " more"}
                    </button>
                  ) : null}
                  {list.length - shownList.length > 200 ? (
                    <button
                      type="button"
                      className="up-edit"
                      onClick={function () {
                        qLim[1](list.length);
                      }}
                    >
                      {"Show all (" + list.length + ")"}
                    </button>
                  ) : null}
                  {qLim[0] > QUEUE_CAP ? (
                    <button
                      type="button"
                      className="up-edit"
                      onClick={function () {
                        qLim[1](QUEUE_CAP);
                      }}
                    >
                      {"Show top " + QUEUE_CAP}
                    </button>
                  ) : null}
                </div>
              ) : null}
            </>
          ) : (
            <V.EmptyState title="Nothing in this quadrant." />
          )}
        </V.WidgetCard>
      </section>
      <V.WidgetCard
        title="Multi-Agent AI Triage & Reasoning Trace"
        draggable={false}
      >
        <div
          style={{
            display: "flex",
            gap: 10,
            flexWrap: "wrap",
            alignItems: "center",
            marginBottom: 12,
          }}
        >
          <label className="wb-field" style={{ minWidth: 140 }}>
            <span className="vl-label">Exposure</span>
            <select
              className="wb-select"
              value={exposure[0]}
              onChange={function (e) {
                exposure[1](e.target.value);
              }}
            >
              <option value="internet">Internet-facing</option>
              <option value="dmz">DMZ</option>
              <option value="internal">Internal</option>
              <option value="isolated">Isolated</option>
            </select>
          </label>
          <label className="wb-field" style={{ minWidth: 140 }}>
            <span className="vl-label">Sensitivity</span>
            <select
              className="wb-select"
              value={sensitivity[0]}
              onChange={function (e) {
                sensitivity[1](e.target.value);
              }}
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>
          <V.Button
            size="sm"
            variant="primary"
            restricted={ctx.readOnly}
            restrictedReason={RO_REASON}
            disabled={aiBusy[0] || !a.length}
            onClick={runMultiAgentTriage}
          >
            {aiBusy[0]
              ? "Running 4-Agent Pipeline…"
              : "Run multi-agent triage (top " + Math.min(25, a.length) + " redacted)"}
          </V.Button>
          <V.Button
            size="sm"
            restricted={ctx.readOnly}
            restrictedReason={RO_REASON}
            disabled={evalBusy[0]}
            onClick={runPromptEval}
          >
            {evalBusy[0] ? "Evaluating prompts…" : "Evaluate prompt strategies"}
          </V.Button>
          {aiErr[0] ? <span className="up-err">{aiErr[0]}</span> : null}
        </div>
        {wfMsg[0] ? (
          <div className="up-help" role="status" style={{ marginBottom: 10 }}>
            {wfMsg[0]}
          </div>
        ) : null}
        {evalReport[0] && evalReport[0].length ? (
          <div className="scroll-x" style={{ marginBottom: 12 }}>
            <table className="ledger" style={{ fontSize: 12 }}>
              <thead>
                <tr>
                  <th>Strategy</th>
                  <th>Total</th>
                  <th>Hallucinated CVE Rate</th>
                  <th>Incorrect Fix Rate</th>
                  <th>Abstention Rate</th>
                  <th>Written by</th>
                  <th>Cross-model checks</th>
                </tr>
              </thead>
              <tbody>
                {evalReport[0].map(function (row, idx) {
                  return (
                    <tr key={row.strategy || idx}>
                      <td className="vl-mono">{row.strategy}</td>
                      <td className="vl-mono">{row.total}</td>
                      <td className="vl-mono">
                        {((Number(row.hallucinatedCveRate) || 0) * 100).toFixed(1) + "%"}
                      </td>
                      <td className="vl-mono">
                        {((Number(row.incorrectFixRate) || 0) * 100).toFixed(1) + "%"}
                      </td>
                      <td className="vl-mono">
                        {((Number(row.abstentionRate) || 0) * 100).toFixed(1) + "%"}
                      </td>
                      <td className="vl-mono">
                        {Object.keys(row.answeredBy || {})
                          .map(function (k) {
                            return (k.indexOf("local/") === 0 || k.indexOf("cost-gate/") === 0 ? "local template" : k) + " × " + row.answeredBy[k];
                          })
                          .join(", ") || "—"}
                      </td>
                      <td className="vl-mono">{(row.crossModelCount || 0) + " of " + row.total}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}
        {aiRun[0] && aiRun[0].results && aiRun[0].results.length ? (
          <div className="triage">
            {aiRun[0].results.map(function (r) {
              var fid = r.findingId || r.finding_id || "";
              var finding = findingById[fid];
              var traces = tracesByFinding[fid] || [];
              var expanded = openTraceId[0] === fid;
              var rowTitle =
                (finding && finding.name) ||
                (r as any).title ||
                (r.remediation && r.remediation.title) ||
                "";
              return (
                <div
                  key={fid}
                  style={{
                    borderBottom: "1px solid var(--border)",
                    padding: "8px 0",
                  }}
                >
                  <div className="triage-row">
                    <span className={"ssvc ssvc-" + (SSVC_TONE[r.ssvc_decision] || "track")}>
                      {r.priority_tier + " · " + r.ssvc_decision}
                    </span>
                    <div className="triage-main">
                      <span className="triage-t">
                        {finding && finding.key && ctx.openFinding ? (
                          <button
                            type="button"
                            className="inline-link"
                            style={{ textAlign: "left", fontWeight: 600, marginRight: 6 }}
                            onClick={function () {
                              ctx.openFinding(finding.key);
                            }}
                          >
                            {rowTitle || fid}
                          </button>
                        ) : rowTitle ? (
                          <span style={{ fontWeight: 600, marginRight: 6 }}>{rowTitle}</span>
                        ) : null}
                        {(finding ? hostLabel(finding) + " · " : "") +
                          "Risk " +
                          r.risk_score +
                          "/100 · " +
                          (r.verified
                            ? "Verified"
                            : r.needs_review
                              ? "Needs Human Review"
                              : "Pending") +
                          (r.retries ? " · " + r.retries + " retry" : "")}
                      </span>
                      <span className="triage-m">{r.justification}</span>
                    </div>
                    <div className="triage-aside" style={{ gap: 6, flexWrap: "wrap" }}>
                      <V.Button
                        size="sm"
                        onClick={function () {
                          openTraceId[1](function (cur) {
                            return cur === fid ? null : fid;
                          });
                        }}
                      >
                        {expanded
                          ? "Hide trace"
                          : "Reasoning trace (" + traces.length + ")"}
                      </V.Button>
                      <V.Button
                        size="sm"
                        restricted={ctx.readOnly}
                        restrictedReason={RO_REASON}
                        disabled={!!apBusy[0][fid]}
                        onClick={function () {
                          requestApproval(r, fid, finding);
                        }}
                      >
                        {apBusy[0][fid] ? "Requesting…" : "Request approval (n8n)"}
                      </V.Button>
                    </div>
                  </div>
                  {expanded ? (
                    <div className="ti-trace">
                      {r.remediation && r.remediation.summary ? (
                        <div style={{ marginBottom: 8 }}>
                          <strong>Remediation ({r.remediation.status || "ok"}): </strong>
                          {r.remediation.summary}
                          {r.remediation._engine ? <span className="up-help">{" · " + engineNote(r.remediation._engine)}</span> : null}
                        </div>
                      ) : null}
                      {traces.map(function (t, ti) {
                        return (
                          <div key={ti} className="vl-mono ti-trace-row">
                            {"[" +
                              String(t.agent || "").toUpperCase() +
                              /* enrichment and prioritizer run once: no attempt number (BUG-P06-13) */
                              (t.attempt != null ? " · attempt " + t.attempt : "") +
                              "] " +
                              t.provider +
                              "/" +
                              t.model +
                              " → " +
                              (t.passed ? "PASS" : "FAIL") +
                              " (" +
                              (t.latencyMs ?? t.latency_ms ?? 0) +
                              " ms)" +
                              (t.output && t.output._engine ? " · " + engineNote(t.output._engine) : "")}
                          </div>
                        );
                      })}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        ) : (
          <V.EmptyState title="No AI triage run yet. Click 'Run multi-agent triage' to enrich, prioritize, draft fixes, and cross-verify." />
        )}
      </V.WidgetCard>
      <V.WidgetCard
        title="n8n Approval, Ticketing & Workflow Execution Trail"
        draggable={false}
      >
        <div
          style={{
            display: "flex",
            gap: 10,
            flexWrap: "wrap",
            alignItems: "center",
            marginBottom: 12,
          }}
        >
          <label className="wb-field" style={{ minWidth: 200 }}>
            <span className="vl-label">Manager Email</span>
            <input
              className="wb-select"
              disabled={ctx.readOnly}
              type="email"
              aria-invalid={emailWhy.manager || undefined}
              title={emailWhy.manager ? emailWhy.msg : undefined}
              value={approverEmail[0]}
              onChange={function (e) {
                approverEmail[1](e.target.value);
              }}
            />
          </label>
          <label className="wb-field" style={{ minWidth: 200 }}>
            <span className="vl-label">Secondary Approver</span>
            <input
              className="wb-select"
              disabled={ctx.readOnly}
              type="email"
              aria-invalid={emailWhy.second || undefined}
              title={emailWhy.second ? emailWhy.msg : undefined}
              value={secondaryEmail[0]}
              onChange={function (e) {
                secondaryEmail[1](e.target.value);
              }}
            />
          </label>
          <V.Button
            size="sm"
            restricted={ctx.readOnly}
            restrictedReason={RO_REASON}
            disabled={escBusy[0]}
            onClick={function () {
              if (ctx.readOnly || escBusy[0]) return;
              escBusy[1](true);
              APPROVALS.escalate()
                .then(function (r) {
                  /* the server only previews a signed-in check: n8n's hourly run is what sends the emails */
                  var msg =
                    "Escalation check: " +
                    r.remindedCount +
                    " reminder(s) and " +
                    r.escalatedCount +
                    " escalation(s) due. n8n emails them on its hourly run.";
                  wfMsg[1](msg);
                  if (ctx.toast) ctx.toast({ title: "Escalation check complete", message: msg });
                  refreshApprovals();
                })
                .catch(function (e) {
                  var msg = (e && e.message) || "Escalation check failed.";
                  wfMsg[1](msg);
                  if (ctx.toast)
                    ctx.toast({ title: "Escalation check failed", message: msg, tone: "danger" });
                })
                .finally(function () {
                  escBusy[1](false);
                });
            }}
          >
            {escBusy[0] ? "Checking escalations…" : "Check SLA escalations"}
          </V.Button>
          {wfMsg[0] ? (
            <span className="up-help" role="status">
              {wfMsg[0]}
            </span>
          ) : null}
        </div>
        {wfState[0].approvals.length ? (
          <div className="triage">
            {wfState[0].approvals.map(function (ap) {
              var tkt = wfState[0].tickets.find(function (t) {
                return t.approval_id === ap.id;
              });
              /* newest critical_approval attempt for this request (executions are newest first) */
              var mail = wfState[0].executions.find(function (x) {
                return x.approval_id === ap.id && x.workflow_name === "critical_approval";
              });
              var mailFailed =
                mail && mail.status !== "dispatched" && mail.status !== "completed";
              var open = ap.status === "pending" || ap.status === "escalated";
              return (
                <div key={ap.id} className="triage-row">
                  <span className="ssvc ssvc-track">{ap.status.toUpperCase()}</span>
                  <div className="triage-main">
                    <span className="triage-t">
                      {ap.title +
                        (tkt ? " · Ticket " + tkt.external_ref : "") +
                        (ap.rejection_disposition
                          ? " · " + ap.rejection_disposition
                          : "")}
                    </span>
                    <span className="triage-m">
                      {"Approver: " +
                        ap.approver_email +
                        " · Risk " +
                        ap.risk_score +
                        (ap.decision_reason ? " · Reason: " + ap.decision_reason : "") +
                        (mail ? " · Email: " + (mailFailed ? "not sent (" + mail.status + ")" : "sent") : "")}
                    </span>
                  </div>
                  {open && mailFailed && !ctx.readOnly ? (
                    <V.Button
                      size="sm"
                      variant="secondary"
                      onClick={function () {
                        APPROVALS.resend(ap.id).then(
                          function (r) {
                            var ok = r.dispatchStatus === "dispatched";
                            if (ctx.toast)
                              ctx.toast({
                                title: ok ? "Approval email sent again" : "Still not sent",
                                message: ok
                                  ? "New links went to " + ap.approver_email + "; the old ones no longer work."
                                  : mailWhy(r.dispatchStatus),
                                tone: ok ? "ok" : "danger",
                              });
                            refreshApprovals();
                          },
                          function (e) {
                            if (ctx.toast)
                              ctx.toast({
                                title: "Resend failed",
                                message: (e && e.message) || "Try again.",
                                tone: "danger",
                              });
                          },
                        );
                      }}
                    >
                      Resend
                    </V.Button>
                  ) : null}
                </div>
              );
            })}
            {wfState[0].executions.length ? (
              <div
                style={{
                  marginTop: 8,
                  fontSize: 11,
                  fontFamily: "var(--font-mono, monospace)",
                }}
              >
                {"Workflow Executions Recorded: " + wfState[0].executions.length}
              </div>
            ) : null}
          </div>
        ) : (
          <V.EmptyState title="No n8n approval workflows triggered yet." />
        )}
      </V.WidgetCard>
    </div>
  );
}

/* ================= 5. Remediation ================= */

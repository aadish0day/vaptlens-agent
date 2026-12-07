import { RejectButton } from "@/app/components/RejectButton";
import { Timeline } from "@/app/components/Timeline";
import {
  COLS,
  RO_REASON,
  SEV_LABEL,
  fmtTime,
  nowIso,
  uniq,
  mustRequest,
} from "@/app/lib/common";
import { EMPTY_FILTERS } from "@/app/lib/filters";
import { Sel } from "@/app/views/dashboard/Sel";
import { CvssCalc } from "@/app/views/findings/CvssCalc";
import { Evidence } from "@/app/views/findings/Evidence";
import { SSVC_TONE, addDays } from "@/app/views/findings/utils";
import { SlaPause } from "@/app/views/sla/SlaPause";
import { AUTH } from "@/lib/auth";
import { snippetFor } from "@/lib/data";
import {
  AS_OF,
  DEFAULT_CVSS,
  SSVC_HELP,
  complianceOf,
  localDay,
  parseVector,
} from "@/lib/engine";
import { redactFindings } from "@/lib/redaction";
import { INTEL, CveIntel, CveExploit, TRIAGE, TriageRunResponse } from "@/lib/store";
import React, { useEffect, useState } from "react";
import * as V from "@/ui";

export function Detail(p) {
  function flog(a, d) {
    p.ctx.log(a, d, p.row._f.key);
  }
  var f = p.row._f,
    ctx = p.ctx,
    gg = ctx.g(f),
    fi = ctx.eng.findings[f.key] || {
      history: [],
    };
  var md = useState(null),
    mode = md[0],
    setMode = md[1];
  var maxDays0 = ((ctx.policy || {}).maxDays || {})[f.sev] || 365;
  var rs = useState(""),
    until = useState(addDays(localDay(), Math.min(90, maxDays0))),
    note = useState(""),
    tg = useState(""),
    tr = useState("accept");
  var pv = parseVector(f.vector),
    rp = f.riskParts,
    cm = f.compliance || complianceOf(f),
    cc = useState(false);

  var intelSt = useState<Record<string, CveIntel>>({}),
    intelMap = intelSt[0],
    setIntelMap = intelSt[1];
  var intelLoadSt = useState(false),
    intelLoading = intelLoadSt[0],
    setIntelLoading = intelLoadSt[1];

  var activeCveSt = useState<string>(""),
    selectedCve = activeCveSt[0],
    setSelectedCve = activeCveSt[1];

  var triageSt = useState<{
    busy: boolean;
    data: TriageRunResponse | null;
    err: string;
  }>({ busy: false, data: null, err: "" });
  var triageReqRef = React.useRef(0);

  useEffect(
    function () {
      triageReqRef.current += 1;
      triageSt[1]({ busy: false, data: null, err: "" });
      setMode(null);
      rs[1]("");
      until[1](addDays(localDay(), Math.min(90, maxDays0)));
      note[1]("");
      tg[1]("");
      tr[1]("accept");
      cc[1](false);
      setSelectedCve("");
    },
    [f.key],
  );

  var cveList: string[] = (f.cves || []).filter(Boolean);
  var cveKey = cveList.slice().sort().join(",");
  var curCve = (selectedCve && cveList.includes(selectedCve)) ? selectedCve : (cveList[0] || "");
  var activeIntel = intelMap[curCve];

  useEffect(
    function () {
      if (!cveList.length) {
        setIntelMap({});
        return;
      }
      var cancelled = false;
      setIntelMap({});
      setIntelLoading(true);
      INTEL.lookup(cveList)
        .then(function (res) {
          if (!cancelled && res) {
            setIntelMap(res);
          }
        })
        .catch(function (e) {
          console.warn("Could not load CVE intelligence:", e);
        })
        .finally(function () {
          if (!cancelled) setIntelLoading(false);
        });
      return function () {
        cancelled = true;
      };
    },
    [f.key, cveKey],
  );

  var allExploits: CveExploit[] = [];
  var seenEdbIds: Record<string, boolean> = {};
  cveList.forEach(function (c) {
    var cIntel = intelMap[c];
    if (cIntel && Array.isArray(cIntel.exploits)) {
      cIntel.exploits.forEach(function (exp) {
        var eid = String(exp.id || "");
        if (eid && !seenEdbIds[eid]) {
          seenEdbIds[eid] = true;
          allExploits.push(
            Object.assign({}, exp, {
              cve: exp.cve || c,
            }),
          );
        }
      });
    }
  });

  var curExploits: CveExploit[] =
    activeIntel && Array.isArray(activeIntel.exploits)
      ? activeIntel.exploits
      : allExploits.filter(function (e) {
          return e.cve === curCve;
        });

  var kevInfo = (function (): {
    listed: boolean;
    due?: string;
    added?: string;
    ransom?: boolean;
  } | null {
    var answered = 0;
    for (var i = 0; i < cveList.length; i++) {
      var cIntel = intelMap[cveList[i]];
      if (cIntel && cIntel.kev && typeof cIntel.kev.listed === "boolean") {
        answered++;
        if (cIntel.kev.listed) return cIntel.kev;
      }
    }
    /* if the server answered for every CVE, a negative is authoritative */
    if (cveList.length && answered === cveList.length) return null;
    /* otherwise fall back to the bundled KEV heuristic */
    if (f.kev) {
      return {
        listed: true,
        due: f.kevDue || undefined,
        added: undefined,
        ransom: Boolean(f.ransomware),
      };
    }
    return null;
  })();

  var epssInfo = (function () {
    var bestScore: number | null = null;
    var bestPct: number | null = null;
    var bestCve: string | null = null;
    cveList.forEach(function (c) {
      var cIntel = intelMap[c];
      if (cIntel && cIntel.epss && typeof cIntel.epss.score === "number") {
        if (bestScore === null || cIntel.epss.score > bestScore) {
          bestScore = cIntel.epss.score;
          bestPct =
            typeof cIntel.epss.percentile === "number"
              ? cIntel.epss.percentile
              : null;
          bestCve = c;
        }
      }
    });
    if (bestScore !== null) {
      return { score: bestScore, percentile: bestPct, cve: bestCve };
    }
    if (f.epss != null) {
      return {
        score: f.epss,
        percentile: f.epssPct != null ? f.epssPct : null,
        cve: cveList[0] || null,
      };
    }
    return null;
  })();

  var nvdIntel = (function () {
    if (activeIntel && typeof activeIntel.cvss === "number") {
      return { intel: activeIntel, cve: curCve };
    }
    for (var i = 0; i < cveList.length; i++) {
      var cIntel = intelMap[cveList[i]];
      if (cIntel && typeof cIntel.cvss === "number") {
        return { intel: cIntel, cve: cveList[i] };
      }
    }
    return null;
  })();
  function setState(stt) {
    var DEC = [
        "state",
        "requestedState",
        "requestedBy",
        "until",
        "reason",
        "by",
        "approvedBy",
        "approvedAt",
        "at",
        "treatment",
        "fixed",
        "vexId",
        "vexOverride",
        "rejectedBy",
        "rejectedAt",
        "rejectReason",
      ],
      b0 = ctx.gov[f.key] || {},
      before = {};
    DEC.forEach(function (k) {
      before[k] = b0[k];
    });
    var t0u = nowIso(),
      undoAct = {
        label: "Undo",
        onClick: function () {
          var c0 = ctx.gov[f.key] || {};
          if (
            (c0.approvedAt &&
              c0.approvedAt > t0u &&
              c0.approvedBy !== ctx.me.username) ||
            (c0.rejectedAt && c0.rejectedAt > t0u)
          ) {
            ctx.toast({
              title: "Not undone",
              message: "Someone decided on this request after your change.",
              tone: "info",
            });
            return;
          }
          ctx.setGov(function (o) {
            var n = Object.assign({}, o),
              cur = Object.assign({}, o[f.key] || {});
            DEC.forEach(function (k) {
              if (before[k] === undefined) delete cur[k];
              else cur[k] = before[k];
            });
            n[f.key] = cur;
            return n;
          });
          flog("UNDO", f.name + " decision reverted");
        },
      };
    /* governance policy: maximum exception length by severity; Critical/KEV acceptances may need a second administrator */
    var pol = ctx.policy || {},
      maxD = (pol.maxDays || {})[f.sev] || 365,
      needSecond = ctx.isAdmin && mustRequest(ctx, f);
    if (stt === "accepted" && until[0] > addDays(localDay(), maxD)) {
      ctx.toast({
        title: "That exception is too long",
        message:
          SEV_LABEL[f.sev] +
          " exceptions can last at most " +
          maxD +
          " days under your policy (until " +
          addDays(localDay(), maxD) +
          ").",
        tone: "danger",
      });
      return;
    }
    if (stt === "accepted" && (!ctx.isAdmin || needSecond)) {
      ctx.patchGov(f.key, {
        state: "requested",
        requestedState: "accepted",
        requestedBy: ctx.me.username,
        rejectReason: null,
        rejectedBy: null,
        rejectedAt: null,
        treatment: tr[0],
        until: until[0],
        reason: rs[0],
        by: ctx.me.username,
        at: nowIso(),
      });
      flog(
        "ACCEPT-REQUEST",
        f.name + " — exception requested until " + until[0] + ": " + rs[0],
      );
      ctx.toast({
        action: undoAct,
        title: "Exception requested",
        message:
          "An administrator must approve it. The finding stays active until then.",
      });
      setMode(null);
      rs[1]("");
      return;
    }
    if (stt === "accepted") {
      ctx.patchGov(f.key, {
        state: "accepted",
        treatment: tr[0],
        until: until[0],
        reason: rs[0],
        by: ctx.me.username,
        approvedBy: ctx.me.username,
        at: nowIso(),
      });
      flog(
        "ACCEPT",
        f.name + " risk accepted until " + until[0] + " — " + rs[0],
      );
      ctx.toast({
        action: undoAct,
        title: "Risk accepted until " + until[0],
        message: f.name,
      });
    } else if (stt === "fp" && mustRequest(ctx, f)) {
      ctx.patchGov(f.key, {
        state: "requested",
        requestedState: "fp",
        requestedBy: ctx.me.username,
        rejectReason: null,
        rejectedBy: null,
        rejectedAt: null,
        until: null,
        reason: rs[0],
        by: ctx.me.username,
        at: nowIso(),
      });
      flog("FP-REQUEST", f.name + " — " + rs[0]);
      ctx.toast({
        action: undoAct,
        title: "False positive sent for approval",
        message: "It stays active until an administrator approves.",
      });
      setMode(null);
      rs[1]("");
      return;
    } else if (stt === "fp") {
      ctx.patchGov(f.key, {
        state: "fp",
        reason: rs[0],
        by: ctx.me.username,
        approvedBy: ctx.me.username,
        at: nowIso(),
      });
      flog("FALSE-POSITIVE", f.name + " — " + rs[0]);
      ctx.toast({
        action: undoAct,
        title: "Marked false positive",
        message: f.name,
      });
    } else {
      var g1 = ctx.gov[f.key] || {};
      ctx.patchGov(
        f.key,
        Object.assign(
          {
            state: null,
            requestedState: null,
            until: null,
            reason: null,
            fixed: false,
          },
          g1.by === "VEX"
            ? {
                by: ctx.me.username,
                vexOverride: g1.vexId || "any",
                vexId: null,
              }
            : {},
        ),
      );
      flog("REOPEN", f.name + " returned to the active queue");
      ctx.toast({
        action: undoAct,
        title: "Back in the active queue",
        message: f.name,
      });
    }
    setMode(null);
    rs[1]("");
  }
  /* notes record who wrote them; @username mentions land in that person's inbox */
  function addNote() {
    var t = note[0].trim();
    if (!t) return;
    var users = AUTH.directory.map(function (u) {
      return u.username;
    });
    var men = uniq(
      (t.match(/@([a-z0-9._-]{3,32})/gi) || [])
        .map(function (m) {
          return m
            .slice(1)
            .toLowerCase()
            .replace(/[._-]+$/, "");
        })
        .filter(function (u) {
          return users.indexOf(u) >= 0 && u !== ctx.me.username;
        }),
    );
    ctx.patchGov(f.key, {
      notes: gg.notes.concat([
        {
          text: t,
          role: ctx.role,
          user: ctx.me.username,
          at: nowIso(),
          mentions: men,
        },
      ]),
    });
    flog(
      "NOTE",
      f.name +
        ": " +
        t.slice(0, 80) +
        (men.length ? " (mentions " + men.join(", ") + ")" : ""),
    );
    note[1]("");
    if (men.length)
      ctx.toast({
        title: "Note added",
        message:
          "Mentioned " +
          men
            .map(function (u) {
              return "@" + u;
            })
            .join(", ") +
          " — it shows in their inbox.",
      });
  }
  function addTag(t) {
    t = t
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9:_-]+/g, "-");
    if (!t || gg.tags.indexOf(t) >= 0) return;
    ctx.patchGov(f.key, {
      tags: gg.tags.concat([t]),
    });
    flog("TAG", f.name + " +#" + t);
    tg[1]("");
  }
  function toLibrary() {
    var match = f.name.replace(/\s+on\s+\S+$/i, "").slice(0, 80);
    ctx.setLibrary(
      ctx.library
        .filter(function (e) {
          return e.match.toLowerCase() !== match.toLowerCase();
        })
        .concat([
          {
            id: "lib-" + Date.now().toString(36),
            match: match,
            title: f.name,
            desc: f.desc,
            sol: f.sol,
            sev: null,
            at: nowIso(),
          },
        ]),
    );
    flog("LIBRARY", 'Write-up saved for "' + match + '"');
    ctx.toast({
      title: "Saved to the finding library",
      message:
        'Future imports whose title contains "' +
        match +
        '" get this write-up.',
    });
  }
  var ro = ctx.readOnly;
  return (
    <div className="vl-detail dt">
      {cc[0] ? (
        <CvssCalc
          key={f.key}
          f={f}
          ctx={ctx}
          onClose={function () {
            cc[1](false);
          }}
        />
      ) : null}
      <div className="vl-detail-main">
        {f.regressed ? (
          <V.Banner tone="danger" title="Regression">
            {"This was marked remediated on " +
              (ctx.gov[f.key].fixedAt || "").slice(0, 10) +
              " but the scan on " +
              fi.lastSeen +
              " still found it."}
          </V.Banner>
        ) : null}
        {(function () {
          var gRaw = ctx.gov[f.key] || {};
          var isRenewal = !!gRaw.pendingRenewal;
          if (!gg.requested && !isRenewal) return null;
          var reqBy = gRaw.requestedBy || gg.by || "?";
          var reqUntil = gRaw.requestedUntil || gg.until || "—";
          return (
            <V.Banner
              tone="warn"
              title={
                (isRenewal
                  ? "Renewal requested by "
                  : gRaw.requestedState === "fp"
                    ? "False positive requested by "
                    : "Exception requested by ") +
                reqBy +
                (gRaw.requestedState === "fp" && !isRenewal
                  ? ""
                  : " · until " + reqUntil)
              }
            >
              {(isRenewal && gg.until
                ? "Current exception runs until " + gg.until + ". "
                : "") +
                (gg.reason || "") +
                (!ro && ctx.isAdmin ? " " : " Waiting for an administrator.")}
              {!ro && ctx.isAdmin ? (
                <span className="row-wrap">
                  <button
                    type="button"
                    className="up-edit"
                    onClick={function () {
                      ctx.decideRequest([f.key], true);
                    }}
                  >
                    Approve
                  </button>
                  <RejectButton
                    onReject={function (why) {
                      ctx.decideRequest([f.key], false, why);
                    }}
                  />
                </span>
              ) : null}
            </V.Banner>
          );
        })()}
        {!gg.requested && (ctx.gov[f.key] || {}).rejectedBy && !gg.state ? (
          <V.Banner
            tone="info"
            title={
              "Request rejected by " +
              (ctx.gov[f.key] || {}).rejectedBy +
              " · " +
              fmtTime((ctx.gov[f.key] || {}).rejectedAt)
            }
          >
            {(ctx.gov[f.key] || {}).rejectReason || "No reason given."}
          </V.Banner>
        ) : null}
        {f.onPath ? (
          <V.Banner tone="danger" title="On an attack path to a crown jewel">
            {
              "Fixing this breaks at least one route from the internet to a Tier 1 asset. "
            }
            <button
              type="button"
              className="inline-link"
              onClick={function () {
                ctx.go("attack");
              }}
            >
              See Attack Paths
            </button>
          </V.Banner>
        ) : null}
        {f.unverified ? (
          <V.Banner tone="warn" title="Not re-scanned">
            {"The latest scan didn't cover " +
              f.host +
              ", so this stays open until a scan that includes the host no longer finds it. Last seen " +
              fi.lastSeen +
              "."}
          </V.Banner>
        ) : null}
        {gg.state === "accepted" ||
        gg.state === "fp" ||
        gg.state === "expired" ? (
          <V.Banner
            tone={gg.state === "expired" ? "danger" : "info"}
            title={
              gg.state === "fp"
                ? "False positive"
                : gg.state === "expired"
                  ? "Risk acceptance expired " + gg.until
                  : "Risk accepted until " + gg.until
            }
          >
            {(gg.reason || "No reason recorded.") + (ro ? "" : " ")}
            {ro ? null : (
              <button
                type="button"
                className="up-edit"
                onClick={function () {
                  setState(null);
                }}
              >
                Return to queue
              </button>
            )}
          </V.Banner>
        ) : null}
        <p className="vl-detail-desc">{f.desc}</p>
        <p className="detail-sol">
          <span className="vl-label">Solution</span> {f.sol}
        </p>
        {f.url ? (
          <p className="detail-sol">
            <span className="vl-label">Endpoint</span>{" "}
            <span className="vl-mono">{f.host + f.url}</span>
          </p>
        ) : null}
        {f.cves.length || (f.cwe && f.cwe.length) ? (
          <div className="vl-detail-cves">
            {f.cves.map(function (c) {
              return (
                <a
                  key={c}
                  className="vl-cve"
                  href={"https://nvd.nist.gov/vuln/detail/" + c}
                  target="_blank"
                  rel="noreferrer"
                >
                  {c}
                </a>
              );
            })}
            {(f.cwe || []).map(function (c) {
              return (
                <a
                  key={c}
                  className="vl-cve"
                  href={
                    "https://cwe.mitre.org/data/definitions/" +
                    c.replace("CWE-", "") +
                    ".html"
                  }
                  target="_blank"
                  rel="noreferrer"
                >
                  {c}
                </a>
              );
            })}
            {kevInfo ? (
              <V.ThreatTag
                kind="kev"
                label={
                  "CISA KEV" +
                  (kevInfo.due ? " · due " + kevInfo.due : "") +
                  (kevInfo.ransom ? " (Ransomware)" : "")
                }
              />
            ) : null}
            {allExploits.length ? (
              <V.ThreatTag
                kind="exploitable"
                label={
                  allExploits.length +
                  " Exploit-DB " +
                  (allExploits.length === 1 ? "exploit" : "exploits")
                }
              />
            ) : null}
          </div>
        ) : null}
        {snippetFor(f.name) ? (
          <V.CodeSnippet title="Remediation" tabs={snippetFor(f.name)} />
        ) : null}
        <div className="dt-grid">
          <section className="dt-box">
            <span className="vl-label">{"Why risk " + f.risk}</span>
            {rp ? (
              <dl className="kv">
                <dt>Severity</dt>
                <dd>
                  {(f.cvss || DEFAULT_CVSS[f.sev]).toFixed(1) +
                    " / 10" +
                    (pv ? "" : " (no vector)")}
                </dd>
                <dt>Likelihood</dt>
                <dd>
                  {rp.likelihood.toFixed(2) +
                    " · " +
                    (f.kev
                      ? "CISA KEV"
                      : f.epss != null
                        ? "EPSS " + (f.epss * 100).toFixed(1) + "%"
                        : f.exploitable
                          ? "public exploit signals"
                          : "no exploit signal")}
                </dd>
                <dt>Asset</dt>
                <dd>{"Tier " + f.tier + " · " + f.exposure}</dd>
                <dt>Modifiers</dt>
                <dd>
                  {rp.bonus
                    ? "+" +
                      rp.bonus +
                      " (" +
                      [
                        f.ransomware && "ransomware",
                        f.eol && "EOL",
                        f.breached && "SLA breach",
                        f.ageDays > 180 && "age",
                      ]
                        .filter(Boolean)
                        .join(", ") +
                      ")"
                    : "none"}
                </dd>
              </dl>
            ) : (
              <span className="up-help">Fixed findings score 0.</span>
            )}
            <p className="up-help">
              risk = 100 × S × (0.35 + 0.65 L) × (0.55 + 0.45 A) + modifiers,
              capped at 100.
            </p>
          </section>
          <section className="dt-box">
            <span className="vl-label">SSVC decision</span>
            <span className={"ssvc ssvc-" + SSVC_TONE[f.ssvc.decision]}>
              {f.ssvc.decision}
            </span>
            <p className="up-help">{SSVC_HELP[f.ssvc.decision]}</p>
            <dl className="kv">
              <dt>Exploitation</dt>
              <dd>{f.ssvc.exploitation}</dd>
              <dt>Automatable</dt>
              <dd>{f.ssvc.automatable}</dd>
              <dt>Technical impact</dt>
              <dd>{f.ssvc.impact}</dd>
              <dt>{"Mission & well-being"}</dt>
              <dd>{f.ssvc.mission}</dd>
            </dl>
          </section>
          <section className="dt-box">
            <span className="vl-label">Classification</span>
            <dl className="kv">
              <dt>{"Scanner CVSS" + (f.cvssVer ? " " + f.cvssVer : "")}</dt>
              <dd className="vl-mono">
                {((f.scannerCvss != null ? f.scannerCvss : f.cvss) ||
                  DEFAULT_CVSS[f.sev]).toFixed(1) + " / 10"}
                {f.vector ? " (" + f.vector + ")" : ""}
                {f.cvssSrc === "analyst" ? (
                  <span className="cv-src">{" · analyst"}</span>
                ) : null}{" "}
                {ctx.readOnly ? null : (
                  <button
                    type="button"
                    className="up-edit"
                    onClick={function () {
                      cc[1](true);
                    }}
                  >
                    {f.cvssSrc === "analyst" ? "Edit score" : "Re-score…"}
                  </button>
                )}
              </dd>
              {nvdIntel && typeof nvdIntel.intel.cvss === "number" ? (
                <>
                  <dt>
                    {"NVD CVSS" +
                      (nvdIntel.intel.version ? " v" + nvdIntel.intel.version : "") +
                      (cveList.length > 1 && nvdIntel.cve ? " (" + nvdIntel.cve + ")" : "")}
                  </dt>
                  <dd className="vl-mono">
                    <span style={{ fontWeight: 600 }}>
                      {nvdIntel.intel.cvss.toFixed(1) + " / 10"}
                    </span>
                    {nvdIntel.intel.severity ? " · " + nvdIntel.intel.severity : ""}
                    {(() => {
                      var sc = f.scannerCvss != null ? f.scannerCvss : f.cvss;
                      if (sc != null && sc !== nvdIntel.intel.cvss) {
                        var diff = nvdIntel.intel.cvss - sc;
                        return (
                          <span
                            style={{
                              marginLeft: 6,
                              fontSize: 11,
                              color:
                                diff > 0
                                  ? "var(--sev-critical)"
                                  : "var(--ink-muted)",
                            }}
                          >
                            {"(" +
                              (diff > 0
                                ? "+" + diff.toFixed(1)
                                : diff.toFixed(1)) +
                              " vs scanner)"}
                          </span>
                        );
                      }
                      return null;
                    })()}
                    {nvdIntel.intel.vector ? (
                      <span
                        className="up-help"
                        style={{ display: "block", marginTop: 2 }}
                      >
                        {nvdIntel.intel.vector}
                      </span>
                    ) : null}
                  </dd>
                </>
              ) : null}
              <dt>EPSS</dt>
              <dd>
                {epssInfo ? (
                  <div>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "baseline",
                        gap: 6,
                      }}
                    >
                      <span style={{ fontWeight: 600 }}>
                        {(epssInfo.score * 100).toFixed(2) + "%"}
                      </span>
                      {epssInfo.percentile != null ? (
                        <span
                          style={{ fontSize: 12, color: "var(--ink-muted)" }}
                        >
                          {" · " +
                            Math.round(
                              epssInfo.percentile <= 1
                                ? epssInfo.percentile * 100
                                : epssInfo.percentile,
                            ) +
                            "th percentile"}
                        </span>
                      ) : null}
                    </div>
                    <div
                      className="vl-risk-track"
                      role="meter"
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={Math.round(epssInfo.score * 100)}
                      aria-label="EPSS exploitation probability"
                      style={{ marginTop: 4, maxWidth: 200 }}
                    >
                      <div
                        className={
                          "vl-risk-fill " +
                          (epssInfo.score >= 0.5
                            ? "vl-bg-critical"
                            : epssInfo.score >= 0.2
                              ? "vl-bg-high"
                              : epssInfo.score >= 0.05
                                ? "vl-bg-medium"
                                : "vl-bg-low")
                        }
                        style={{
                          width:
                            Math.max(2, Math.min(100, epssInfo.score * 100)) +
                            "%",
                        }}
                      />
                    </div>
                  </div>
                ) : f.cves.length ? (
                  <button
                    type="button"
                    className="inline-link"
                    onClick={function () {
                      ctx.openData("Threat intel");
                    }}
                  >
                    Load the EPSS feed
                  </button>
                ) : (
                  "n/a (no CVE)"
                )}
              </dd>
              <dt>OWASP</dt>
              <dd>{f.owasp || "—"}</dd>
              <dt>{"ATT&CK"}</dt>
              <dd>
                {f.attack ? (
                  <a
                    href={
                      "https://attack.mitre.org/techniques/" + f.attack.id + "/"
                    }
                    target="_blank"
                    rel="noreferrer"
                  >
                    {f.attack.id + " " + f.attack.name}
                  </a>
                ) : (
                  "—"
                )}
                {f.attack ? " · " + f.attack.tactic : ""}
              </dd>
              <dt>PCI DSS 4.0</dt>
              <dd>{cm.pci.join(", ")}</dd>
              <dt>ISO 27001:2022</dt>
              <dd>{cm.iso.join(", ")}</dd>
              <dt>NIST 800-53</dt>
              <dd>{cm.nist.join(", ")}</dd>
              {kevInfo ? (
                <>
                  <dt>CISA KEV</dt>
                  <dd>
                    <span
                      style={{
                        fontWeight: 600,
                        color: "var(--sev-critical)",
                      }}
                    >
                      Listed in CISA KEV catalog
                    </span>
                    {kevInfo.due ? <span> · Due {kevInfo.due}</span> : null}
                    {kevInfo.ransom ? (
                      <span
                        style={{
                          display: "block",
                          color: "var(--sev-critical)",
                          fontWeight: 600,
                        }}
                      >
                        ⚡ Known Ransomware Campaign Use
                      </span>
                    ) : null}
                  </dd>
                </>
              ) : f.kevDue ? (
                <>
                  <dt>KEV due date</dt>
                  <dd>{f.kevDue}</dd>
                </>
              ) : null}
            </dl>
          </section>
          {cveList.length ? (
            <section
              className="dt-box dt-exploitdb"
              style={{ gridColumn: "1 / -1" }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 8,
                  marginBottom: 12,
                }}
              >
                <div>
                  <span className="vl-label" style={{ fontSize: 13, fontWeight: 700 }}>
                    {"Threat Intelligence Hub (" + cveList.join(", ") + ")"}
                  </span>
                  <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 2 }}>
                    6 Integrated Threat Feeds: NVD · MITRE CVE · Exploit-DB · CISA KEV · FIRST EPSS · OSV.dev
                  </div>
                </div>
                {intelLoading ? (
                  <span style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                    Refreshing threat intelligence…
                  </span>
                ) : null}
              </div>

              {/* Multi-CVE Selector when multiple CVEs exist */}
              {cveList.length > 1 ? (
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 6,
                    marginBottom: 12,
                    flexWrap: "wrap",
                    padding: "6px 10px",
                    background: "var(--surface-100)",
                    borderRadius: "var(--radius-sm)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <span style={{ fontSize: 11, fontWeight: 700, color: "var(--ink-muted)", textTransform: "uppercase" }}>
                    Select CVE:
                  </span>
                  {cveList.map(function (c) {
                    var isSel = c === curCve;
                    return (
                      <button
                        key={c}
                        type="button"
                        className={"vl-btn vl-btn-sm " + (isSel ? "vl-btn-primary" : "vl-btn-secondary")}
                        style={{
                          fontSize: 11,
                          padding: "2px 8px",
                          fontWeight: isSel ? 700 : 500,
                          borderRadius: "var(--radius-sm)",
                          cursor: "pointer",
                        }}
                        onClick={function () {
                          setSelectedCve(c);
                        }}
                      >
                        {c}
                      </button>
                    );
                  })}
                </div>
              ) : null}

              {/* 7 Sources Grid */}
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
                  gap: 10,
                  marginBottom: 16,
                }}
              >
                {/* 1. NVD */}
                <div
                  style={{
                    padding: "10px 12px",
                    background: "var(--surface-200)",
                    borderRadius: "var(--radius-md)",
                    border: "1px solid var(--border)",
                    display: "flex",
                    flexDirection: "column",
                    justifyContent: "space-between",
                  }}
                >
                  <div>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                      <strong style={{ fontSize: 12, color: "var(--ink)" }}>1. NIST NVD</strong>
                      <span className="vl-badge" style={{ fontSize: 10, padding: "1px 6px" }}>Vulnerability DB</span>
                    </div>
                    <div style={{ fontSize: 12, color: "var(--ink)", marginBottom: 4 }}>
                      {activeIntel && typeof activeIntel.cvss === "number" ? (
                        <span>
                          CVSS <strong>{activeIntel.cvss.toFixed(1)}</strong> / 10
                          {activeIntel.severity ? " · " + activeIntel.severity : ""}
                          {activeIntel.version ? " (v" + activeIntel.version + ")" : ""}
                        </span>
                      ) : intelLoading ? (
                        <span>Loading NVD data…</span>
                      ) : cveList.length === 1 && f.cvss ? (
                        <span>{"CVSS " + f.cvss.toFixed(1) + " (scanner baseline)"}</span>
                      ) : (
                        <span>No data</span>
                      )}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                      {(activeIntel && activeIntel.vector) || "Structured CWE weakness and product impact"}
                    </div>
                  </div>
                  <div style={{ marginTop: 8 }}>
                    <a
                      href={"https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(curCve)}
                      target="_blank"
                      rel="noreferrer"
                      style={{ fontSize: 11, color: "var(--chart-1)", textDecoration: "underline" }}
                    >
                      Open NVD ↗
                    </a>
                  </div>
                </div>

                {/* 2. MITRE CVE */}
                <div
                  style={{
                    padding: "10px 12px",
                    background: "var(--surface-200)",
                    borderRadius: "var(--radius-md)",
                    border: "1px solid var(--border)",
                    display: "flex",
                    flexDirection: "column",
                    justifyContent: "space-between",
                  }}
                >
                  <div>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                      <strong style={{ fontSize: 12, color: "var(--ink)" }}>2. MITRE CVE</strong>
                      <span className="vl-badge" style={{ fontSize: 10, padding: "1px 6px" }}>Canonical ID</span>
                    </div>
                    <div className="vl-mono" style={{ fontSize: 12, fontWeight: 600, color: "var(--ink)", marginBottom: 4 }}>
                      {curCve}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                      Official CNA registry & canonical record
                    </div>
                  </div>
                  <div style={{ marginTop: 8 }}>
                    <a
                      href={"https://cve.mitre.org/cgi-bin/cvename.cgi?name=" + encodeURIComponent(curCve)}
                      target="_blank"
                      rel="noreferrer"
                      style={{ fontSize: 11, color: "var(--chart-1)", textDecoration: "underline" }}
                    >
                      Open CVE.org ↗
                    </a>
                  </div>
                </div>

                {/* 3. Exploit-DB */}
                {(() => {
                  var expList = curExploits;
                  return (
                    <div
                      style={{
                        padding: "10px 12px",
                        background: "var(--surface-200)",
                        borderRadius: "var(--radius-md)",
                        border: "1px solid var(--border)",
                        display: "flex",
                        flexDirection: "column",
                        justifyContent: "space-between",
                      }}
                    >
                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                          <strong style={{ fontSize: 12, color: "var(--ink)" }}>3. Exploit-DB</strong>
                          <span
                            className="vl-badge"
                            style={{
                              fontSize: 10,
                              padding: "1px 6px",
                              background: expList.length ? "rgba(239, 68, 68, 0.15)" : undefined,
                              color: expList.length ? "var(--sev-critical)" : undefined,
                            }}
                          >
                            {expList.length + " Public " + (expList.length === 1 ? "Exploit" : "Exploits")}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--ink)", marginBottom: 4 }}>
                          {expList.length
                            ? expList.map((e) => "EDB-" + String(e.id).replace(/^edb-/i, "")).slice(0, 3).join(", ") + (expList.length > 3 ? "…" : "")
                            : intelLoading
                              ? "Loading exploits…"
                              : "No data"}
                        </div>
                        <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                          OffSec Exploit Archive & PoC research
                        </div>
                      </div>
                      <div style={{ marginTop: 8 }}>
                        <a
                          href={"https://www.exploit-db.com/search?cve=" + encodeURIComponent(curCve.replace(/^CVE-/i, ""))}
                          target="_blank"
                          rel="noreferrer"
                          style={{ fontSize: 11, color: "var(--chart-1)", textDecoration: "underline" }}
                        >
                          Search Exploit-DB ↗
                        </a>
                      </div>
                    </div>
                  );
                })()}

                {/* 4. CISA KEV */}
                {(() => {
                  var thisKev =
                    activeIntel &&
                    activeIntel.kev &&
                    typeof activeIntel.kev.listed === "boolean"
                      ? activeIntel.kev.listed
                        ? activeIntel.kev
                        : null
                      : cveList.length === 1
                        ? kevInfo
                        : null;
                  return (
                    <div
                      style={{
                        padding: "10px 12px",
                        background: thisKev ? "rgba(239, 68, 68, 0.08)" : "var(--surface-200)",
                        borderRadius: "var(--radius-md)",
                        border: thisKev ? "1px solid rgba(239, 68, 68, 0.3)" : "1px solid var(--border)",
                        display: "flex",
                        flexDirection: "column",
                        justifyContent: "space-between",
                      }}
                    >
                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                          <strong style={{ fontSize: 12, color: "var(--ink)" }}>4. CISA KEV</strong>
                          <span
                            className="vl-badge"
                            style={{
                              fontSize: 10,
                              padding: "1px 6px",
                              background: thisKev ? "var(--sev-critical)" : undefined,
                              color: thisKev ? "#fff" : undefined,
                            }}
                          >
                            {thisKev ? "Known Exploited" : "Clean"}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--ink)", marginBottom: 4 }}>
                          {thisKev ? (
                            <div>
                              <span style={{ fontWeight: 600, color: "var(--sev-critical)" }}>
                                Active exploitation in the wild
                              </span>
                              {thisKev.due ? <div style={{ fontSize: 11 }}>Due: {thisKev.due}</div> : null}
                              {thisKev.ransom ? <div style={{ fontSize: 11, color: "var(--sev-critical)" }}>⚡ Ransomware campaign use</div> : null}
                            </div>
                          ) : (
                            <span>Not listed in current CISA KEV catalog</span>
                          )}
                        </div>
                        <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                          Federal Known Exploited Vulnerabilities catalog
                        </div>
                      </div>
                      <div style={{ marginTop: 8 }}>
                        <a
                          href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                          target="_blank"
                          rel="noreferrer"
                          style={{ fontSize: 11, color: "var(--chart-1)", textDecoration: "underline" }}
                        >
                          Open KEV Catalog ↗
                        </a>
                      </div>
                    </div>
                  );
                })()}

                {/* 5. FIRST EPSS */}
                {(() => {
                  var thisEpss =
                    activeIntel && activeIntel.epss && typeof activeIntel.epss.score === "number"
                      ? activeIntel.epss
                      : cveList.length === 1
                        ? epssInfo
                        : null;
                  return (
                    <div
                      style={{
                        padding: "10px 12px",
                        background: "var(--surface-200)",
                        borderRadius: "var(--radius-md)",
                        border: "1px solid var(--border)",
                        display: "flex",
                        flexDirection: "column",
                        justifyContent: "space-between",
                      }}
                    >
                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                          <strong style={{ fontSize: 12, color: "var(--ink)" }}>5. FIRST EPSS</strong>
                          <span className="vl-badge" style={{ fontSize: 10, padding: "1px 6px" }}>Prediction</span>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--ink)", marginBottom: 4 }}>
                          {thisEpss ? (
                            <div>
                              <span>
                                <strong>{(thisEpss.score * 100).toFixed(1)}%</strong> probability
                                {thisEpss.percentile != null
                                  ? " (" +
                                    (thisEpss.percentile <= 1
                                      ? thisEpss.percentile * 100
                                      : thisEpss.percentile
                                    ).toFixed(0) +
                                    "th pct)"
                                  : ""}
                              </span>
                              <div
                                style={{
                                  width: "100%",
                                  height: 6,
                                  background: "var(--surface-300)",
                                  borderRadius: 3,
                                  overflow: "hidden",
                                  marginTop: 4,
                                }}
                              >
                                <div
                                  style={{
                                    width: Math.min(100, Math.max(4, thisEpss.score * 100)) + "%",
                                    height: "100%",
                                    background:
                                      thisEpss.score > 0.5
                                        ? "var(--sev-critical)"
                                        : thisEpss.score > 0.1
                                          ? "var(--sev-high)"
                                          : "var(--chart-1)",
                                  }}
                                />
                              </div>
                            </div>
                          ) : (
                            <span>{intelLoading ? "Loading EPSS data…" : "No data"}</span>
                          )}
                        </div>
                        <div style={{ fontSize: 11, color: "var(--ink-muted)", marginTop: 2 }}>
                          Predicted probability of exploitation in 30 days
                        </div>
                      </div>
                      <div style={{ marginTop: 8 }}>
                        <a
                          href="https://www.first.org/epss/"
                          target="_blank"
                          rel="noreferrer"
                          style={{ fontSize: 11, color: "var(--chart-1)", textDecoration: "underline" }}
                        >
                          Open EPSS ↗
                        </a>
                      </div>
                    </div>
                  );
                })()}

                {/* 6. Google OSV.dev */}
                {(() => {
                  var osvInfo = activeIntel && activeIntel.sources && activeIntel.sources.osv;
                  var isIndexed = !!(osvInfo && osvInfo.indexed);
                  return (
                    <div
                      style={{
                        padding: "10px 12px",
                        background: "var(--surface-200)",
                        borderRadius: "var(--radius-md)",
                        border: isIndexed ? "1px solid var(--border)" : "1px dashed var(--border)",
                        display: "flex",
                        flexDirection: "column",
                        justifyContent: "space-between",
                        opacity: isIndexed ? 1 : 0.9,
                      }}
                    >
                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                          <strong style={{ fontSize: 12, color: "var(--ink)" }}>6. Google OSV.dev</strong>
                          <span
                            className={"vl-badge " + (isIndexed ? "vl-badge-success" : "")}
                            style={{
                              fontSize: 10,
                              padding: "1px 6px",
                              background: isIndexed ? "rgba(16, 185, 129, 0.15)" : "var(--surface-300)",
                              color: isIndexed ? "var(--accent-green, #10b981)" : "var(--ink-muted)",
                            }}
                          >
                            {isIndexed ? "● In OSV Catalog" : "Not in OSV (Package DB)"}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--ink)", marginBottom: 4 }}>
                          {isIndexed ? "Open-source package advisory verified" : "Open-source package & library database"}
                        </div>
                        <div style={{ fontSize: 11, color: "var(--ink-muted)", lineHeight: "15px" }}>
                          {isIndexed
                            ? "Affected version range checks mapped (npm, PyPI, Go, Maven, Debian/Ubuntu)."
                            : "OSV only catalogs open-source packages. Standalone software & OS CVEs are tracked via NVD, MITRE & Exploit-DB."}
                        </div>
                      </div>
                      <div style={{ marginTop: 8 }}>
                        {isIndexed ? (
                          <a
                            href={"https://osv.dev/vulnerability/" + encodeURIComponent(curCve)}
                            target="_blank"
                            rel="noreferrer"
                            style={{ fontSize: 11, color: "var(--chart-1)", textDecoration: "underline", fontWeight: 600 }}
                          >
                            Open OSV Advisory ↗
                          </a>
                        ) : (
                          <a
                            href={"https://osv.dev/list?q=" + encodeURIComponent(curCve)}
                            target="_blank"
                            rel="noreferrer"
                            style={{ fontSize: 11, color: "var(--ink-muted)", textDecoration: "underline" }}
                            title="Search OSV.dev for any matching package aliases"
                          >
                            Search OSV Catalog ↗
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })()}
              </div>

              {/* Extended Research & Advisory Links */}
              <div
                style={{
                  marginTop: 6,
                  marginBottom: 12,
                  padding: "10px 14px",
                  background: "var(--surface-100)",
                  borderRadius: "var(--radius-md)",
                  border: "1px dashed var(--border)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  flexWrap: "wrap",
                  gap: 10,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 11, fontWeight: 600, color: "var(--ink-muted)", textTransform: "uppercase", letterSpacing: "0.5px" }}>
                    Extended Research ({curCve}):
                  </span>
                  <a
                    className="vl-cve"
                    href={"https://euvd.enisa.europa.eu/vulnerabilities?search=" + encodeURIComponent(curCve)}
                    target="_blank"
                    rel="noreferrer"
                    style={{ fontSize: 11, padding: "2px 8px" }}
                  >
                    🇪🇺 EUVD (ENISA) ↗
                  </a>
                  <a
                    className="vl-cve"
                    href={"https://vulnerability.circl.lu/vuln/" + encodeURIComponent(curCve)}
                    target="_blank"
                    rel="noreferrer"
                    style={{ fontSize: 11, padding: "2px 8px" }}
                  >
                    CIRCL Lookup ↗
                  </a>
                  <a
                    className="vl-cve"
                    href={"https://www.rapid7.com/db/search/?q=" + encodeURIComponent(curCve)}
                    target="_blank"
                    rel="noreferrer"
                    style={{ fontSize: 11, padding: "2px 8px" }}
                  >
                    Rapid7 / Metasploit ↗
                  </a>
                  <a
                    className="vl-cve"
                    href={"https://packetstormsecurity.com/search/?q=" + encodeURIComponent(curCve)}
                    target="_blank"
                    rel="noreferrer"
                    style={{ fontSize: 11, padding: "2px 8px" }}
                  >
                    Packet Storm ↗
                  </a>
                  <a
                    className="vl-cve"
                    href={"https://www.zerodayinitiative.com/advisories/search/?q=" + encodeURIComponent(curCve)}
                    target="_blank"
                    rel="noreferrer"
                    style={{ fontSize: 11, padding: "2px 8px" }}
                  >
                    ZDI Zero Day ↗
                  </a>
                </div>
                <span style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                  One-click live advisory research
                </span>
              </div>

              {/* Exploit-DB Exploit Details (Cards) */}
              {curExploits.length ? (
                <div style={{ marginTop: 12 }}>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      marginBottom: 8,
                    }}
                  >
                    <span
                      style={{
                        fontSize: 12,
                        fontWeight: 600,
                        color: "var(--ink)",
                      }}
                    >
                      {"Exploit-DB Public Exploits (" + curExploits.length + ")"}
                    </span>
                  </div>
                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 8,
                    }}
                  >
                    {curExploits.map(function (exp, idx) {
                      var edbIdNum = String(exp.id).replace(/^edb-/i, "");
                      var edbUrl =
                        exp.url ||
                        "https://www.exploit-db.com/exploits/" + edbIdNum;
                      return (
                        <div
                          key={exp.id + "-" + idx}
                          style={{
                            padding: "8px 10px",
                            background: "var(--surface-200)",
                            borderRadius: "var(--radius-md)",
                            border: "1px solid var(--border)",
                            fontSize: 13,
                          }}
                        >
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: 6,
                              flexWrap: "wrap",
                              marginBottom: 4,
                            }}
                          >
                            <span
                              className="vl-mono"
                              style={{
                                background: "var(--surface-300)",
                                padding: "2px 6px",
                                borderRadius: "var(--radius-sm)",
                                fontWeight: 600,
                                fontSize: 11,
                              }}
                            >
                              {"EDB-" + edbIdNum}
                            </span>
                            {exp.platform ? (
                              <span
                                style={{
                                  fontSize: 11,
                                  padding: "1px 5px",
                                  borderRadius: "var(--radius-sm)",
                                  background: "var(--surface-100)",
                                  border: "1px solid var(--border)",
                                }}
                              >
                                {exp.platform}
                              </span>
                            ) : null}
                            {exp.type ? (
                              <span
                                style={{
                                  fontSize: 11,
                                  padding: "1px 5px",
                                  borderRadius: "var(--radius-sm)",
                                  background: "var(--surface-100)",
                                  border: "1px solid var(--border)",
                                  color: "var(--ink-muted)",
                                }}
                              >
                                {exp.type}
                              </span>
                            ) : null}
                            {exp.date ? (
                              <span
                                style={{
                                  fontSize: 11,
                                  color: "var(--ink-muted)",
                                  marginLeft: "auto",
                                }}
                              >
                                {exp.date}
                              </span>
                            ) : null}
                          </div>
                          <div>
                            <a
                              href={edbUrl}
                              target="_blank"
                              rel="noreferrer"
                              style={{
                                fontWeight: 500,
                                color: "var(--chart-1)",
                                textDecoration: "underline",
                              }}
                            >
                              {exp.title || "Exploit #" + edbIdNum}
                            </a>
                          </div>
                          {exp.author ? (
                            <div
                              style={{
                                fontSize: 11,
                                color: "var(--ink-muted)",
                                marginTop: 2,
                              }}
                            >
                              Author: {exp.author}
                            </div>
                          ) : null}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : null}
            </section>
          ) : null}
          <section className="dt-box">
            <span className="vl-label">History</span>
            <ol className="hist">
              {fi.history.map(function (x, i) {
                var bb = ctx.batches.find(function (y) {
                  return y.id === x[0];
                });
                return (
                  <li
                    key={i}
                    className={
                      "hist-" + x[1].toLowerCase().replace(/[^a-z]+/g, "-")
                    }
                  >
                    <span className="vl-mono">{bb ? bb.date : ""}</span>{" "}
                    {bb ? bb.label : ""}
                    {" · "}
                    <b>{x[1]}</b>
                  </li>
                );
              })}
            </ol>
            <p className="up-help">
              {"First seen " +
                f.firstSeen +
                (fi.reopenCount ? " · reopened " + fi.reopenCount + "×" : "") +
                (f.tool.indexOf(" + ") > 0 ? " · found by " + f.tool : "")}
            </p>
          </section>
          <Timeline f={f} fi={fi} ctx={ctx} notes={gg.notes} />
        </div>
        <section className="dt-box">
          <span className="vl-label">{"Notes · " + gg.notes.length}</span>
          {gg.notes.length ? (
            <ul className="notes">
              {gg.notes.map(function (n, i) {
                return (
                  <li key={i}>
                    <p>{n.text}</p>
                    <span className="up-help">
                      {(n.user ? n.user + " (" + n.role + ")" : n.role) +
                        " · " +
                        fmtTime(n.at)}
                    </span>
                  </li>
                );
              })}
            </ul>
          ) : null}
          {ro ? null : (
            <div className="note-add">
              <textarea
                className="sum-edit"
                rows={2}
                placeholder="Add a triage note (reproduction steps, owner reply, compensating control…). Type @username to notify someone."
                aria-label="Triage note"
                value={note[0]}
                onChange={function (e) {
                  note[1](e.target.value);
                }}
              />
              <V.Button
                size="sm"
                icon="message"
                disabled={!note[0].trim()}
                onClick={addNote}
              >
                Add note
              </V.Button>
            </div>
          )}
        </section>
        <section className="dt-box">
          <span className="vl-label">Evidence</span>
          <Evidence key={f.key} fkey={f.key} name={f.name} ctx={ctx} readOnly={ro} />
        </section>
        <section className="dt-box">
          <span className="vl-label">AI Triage &amp; Agent Reasoning Trace</span>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", marginTop: 6 }}>
            <V.Button
              size="sm"
              variant="primary"
              restricted={ro}
              restrictedReason={RO_REASON}
              disabled={triageSt[0].busy}
              onClick={function () {
                if (ro || triageSt[0].busy) return;
                var reqId = ++triageReqRef.current;
                triageSt[1]({ busy: true, data: triageSt[0].data, err: "" });
                try {
                  var redacted = redactFindings([f], { aliases: ctx.aliases || {} });
                  TRIAGE.run({
                    findings: redacted.findings,
                    threshold: 40,
                    maxRetries: 2,
                  })
                    .then(function (res) {
                      if (triageReqRef.current !== reqId) return;
                      triageSt[1]({ busy: false, data: res, err: "" });
                    })
                    .catch(function (e) {
                      if (triageReqRef.current !== reqId) return;
                      triageSt[1]({
                        busy: false,
                        data: triageSt[0].data,
                        err: (e && e.message) || "Multi-agent triage failed.",
                      });
                    });
                } catch (e: any) {
                  if (triageReqRef.current !== reqId) return;
                  triageSt[1]({
                    busy: false,
                    data: triageSt[0].data,
                    err: (e && e.message) || "Failed to redact finding.",
                  });
                }
              }}
            >
              {triageSt[0].busy ? "Running 4-Agent Triage…" : "Run AI Triage"}
            </V.Button>
          </div>
          {triageSt[0].err ? (
            <div className="up-err" style={{ marginTop: 8 }}>
              {triageSt[0].err}
            </div>
          ) : null}
          {triageSt[0].data &&
          triageSt[0].data.results &&
          triageSt[0].data.results[0]
            ? (function () {
                var r = triageSt[0].data!.results[0];
                var traces = triageSt[0].data!.traces || [];
                var statusLabel = r.verified
                  ? "Verified"
                  : r.needs_review
                    ? "Needs Human Review"
                    : "Pending";
                var retryCount = typeof r.retries === "number" ? r.retries : 0;
                var rem = r.remediation || {};
                var steps: any[] = Array.isArray(rem.steps) ? rem.steps : [];
                return (
                  <div style={{ marginTop: 10 }}>
                    <dl className="kv">
                      <dt>Risk Score</dt>
                      <dd>{r.risk_score + " / 100"}</dd>
                      <dt>Priority Tier</dt>
                      <dd>{r.priority_tier}</dd>
                      <dt>SSVC Decision</dt>
                      <dd>
                        <span
                          className={
                            "ssvc ssvc-" + (SSVC_TONE[r.ssvc_decision] || "track")
                          }
                        >
                          {r.ssvc_decision}
                        </span>
                      </dd>
                      <dt>Verification</dt>
                      <dd>
                        {statusLabel +
                          " (" +
                          retryCount +
                          (retryCount === 1 ? " retry" : " retries") +
                          ")"}
                      </dd>
                    </dl>
                    {r.justification ? (
                      <div style={{ marginTop: 8 }}>
                        <span className="vl-label">Justification</span>
                        <p style={{ margin: "4px 0 0", fontSize: 13 }}>
                          {r.justification}
                        </p>
                      </div>
                    ) : null}
                    {rem.summary || steps.length ? (
                      <div style={{ marginTop: 8 }}>
                        <span className="vl-label">
                          {"Remediation" + (rem.status ? " (" + rem.status + ")" : "")}
                        </span>
                        {rem.summary ? (
                          <p style={{ margin: "4px 0 0", fontSize: 13 }}>
                            {rem.summary}
                          </p>
                        ) : null}
                        {steps.length ? (
                          <ol style={{ margin: "6px 0 0", paddingLeft: 18, fontSize: 13 }}>
                            {steps.map(function (st, si) {
                              return (
                                <li key={si}>
                                  {typeof st === "string"
                                    ? st
                                    : st && (st.text || st.step || JSON.stringify(st))}
                                </li>
                              );
                            })}
                          </ol>
                        ) : null}
                      </div>
                    ) : null}
                    {traces.length ? (
                      <div style={{ marginTop: 10 }}>
                        <span className="vl-label">
                          {"Agent Reasoning Trace (" + traces.length + ")"}
                        </span>
                        <div
                          style={{
                            marginTop: 6,
                            padding: 8,
                            borderRadius: 6,
                            background: "var(--bg-subtle, rgba(0,0,0,0.04))",
                          }}
                        >
                          {traces.map(function (t, ti) {
                            return (
                              <div
                                key={ti}
                                className="vl-mono"
                                style={{ padding: "3px 0", fontSize: 11 }}
                              >
                                {"[" +
                                  String(t.agent || "").toUpperCase() +
                                  " · attempt " +
                                  (t.attempt ?? 1) +
                                  "] " +
                                  t.provider +
                                  "/" +
                                  t.model +
                                  " → " +
                                  (t.passed ? "PASS" : "FAIL") +
                                  " (" +
                                  (t.latencyMs ?? t.latency_ms ?? 0) +
                                  " ms)"}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    ) : null}
                  </div>
                );
              })()
            : null}
        </section>
      </div>
      <div className="vl-detail-side">
        <span className="vl-label">{"Owner & RACI"}</span>
        <V.TeamPicker
          key={f.key + gg.team + gg.raci}
          team={gg.team}
          role={gg.raci}
          readOnly={ro}
          onChange={function (team, raci) {
            ctx.patchGov(f.key, {
              team: team,
              raci: raci,
              assigned: true,
              manualTeam: true,
            });
            flog("ASSIGN", f.name + " → " + team + " (" + raci + ")");
          }}
        />
        <label className="wb-field">
          <span className="vl-label">Status</span>
          <select
            className="wb-select"
            disabled={ro}
            title={ro ? RO_REASON : null}
            value={gg.fixed ? "Remediated" : gg.status || "To Do"}
            onChange={function (e) {
              var to = e.target.value,
                from = gg.fixed ? "Remediated" : gg.status || "To Do";
              ctx.govUndoable(
                [f.key],
                function () {
                  return to === "Remediated"
                    ? {
                        status: to,
                        fixed: true,
                        fixedAt: nowIso(),
                        assigned: true,
                      }
                    : {
                        status: to,
                        fixed: false,
                        fixedAt: null,
                        assigned: true,
                      };
                },
                {
                  title: f.name + " → " + to,
                  message:
                    to === "Remediated"
                      ? "Out of the active queue until a re-scan verifies it."
                      : null,
                },
              );
              flog("PATCH", f.name + " " + from + " → " + to);
            }}
          >
            {COLS.map(function (c) {
              return (
                <option key={c} value={c}>
                  {c}
                </option>
              );
            })}
          </select>
        </label>
        <span className="vl-label">Ticket</span>
        {gg.ticket ? (
          <button
            type="button"
            className="vl-kcard-ticket inline-ticket"
            title="Open the Remediation board"
            onClick={function () {
              ctx.go("remediation");
            }}
          >
            <V.Icon name="ticket" size={12} />
            {gg.ticket}
          </button>
        ) : (
          <V.Button
            size="sm"
            icon="ticket"
            restricted={ro}
            restrictedReason={RO_REASON}
            onClick={function () {
              var t = ctx.nextTicket();
              ctx.patchGov(f.key, {
                ticket: t,
                assigned: true,
              });
              flog("TICKET", t + " raised for " + f.name);
              ctx.toast({
                title: t + " raised",
                message: f.name,
              });
            }}
          >
            Raise ticket
          </V.Button>
        )}
        <SlaPause key={f.key} f={f} ctx={ctx} ro={ro} />
        <span className="vl-label">
          {"SLA · " +
            f.slaDays +
            " days" +
            (f.tier === 1 && f.slaDays !== ctx.sla[f.sev] ? " (tier 1)" : "") +
            (f.slaSource ? " · " + f.slaSource : "")}
        </span>
        {f.lifecycle === "Fixed" ? (
          <V.DiffBadge kind="fixed" />
        ) : gg.state === "accepted" ? (
          <V.DiffBadge kind="accepted" />
        ) : (
          <V.SlaPill
            status={f.breached ? "breached" : f.atRisk ? "at-risk" : "met"}
            days={f.breached ? -f.daysLeft : f.atRisk ? f.daysLeft : undefined}
          />
        )}
        <span className="vl-label">Risk score</span>
        <span className="risk-num">{f.risk}</span>
        <label className="wb-field">
          <span className="vl-label">Validation</span>
          <select
            className="wb-select"
            disabled={ro}
            title={ro ? RO_REASON : null}
            value={gg.validation || ""}
            onChange={function (e) {
              var v = e.target.value || null;
              ctx.patchGov(f.key, {
                validation: v,
                validatedBy: ctx.me.username,
                validatedAt: nowIso(),
              });
              flog("VALIDATE", f.name + " → " + (v || "not validated"));
            }}
          >
            {[
              ["", "Not validated"],
              ["confirmed", "Exploit confirmed"],
              ["not_reproducible", "Not reproducible"],
            ].map(function (o) {
              return (
                <option key={o[0]} value={o[0]}>
                  {o[1]}
                </option>
              );
            })}
          </select>
          <span className="up-help">
            {gg.validation === "confirmed"
              ? "Treated as actively exploited here."
              : gg.validation === "not_reproducible"
                ? "Likelihood cut by 60%."
                : "Record a pentest or BAS result."}
          </span>
        </label>
        <V.Button
          size="sm"
          variant="ghost"
          icon="sparkles"
          onClick={function () {
            ctx.openAssistant({
              finding: f,
            });
          }}
        >
          Explain with AI
        </V.Button>
        <span className="vl-label">Tags</span>
        <div className="row-wrap">
          {gg.tags.map(function (t) {
            return (
              <span key={t} className="up-pill">
                <button
                  type="button"
                  title="Show every finding with this tag"
                  onClick={function () {
                    ctx.setFilters(
                      Object.assign({}, EMPTY_FILTERS, {
                        q: "#" + t,
                      }),
                    );
                    ctx.showFindings();
                  }}
                >
                  {"#" + t}
                </button>
                {ro ? null : (
                  <button
                    type="button"
                    className="up-pill-x"
                    aria-label={"Remove tag " + t}
                    onClick={function () {
                      ctx.patchGov(f.key, {
                        tags: gg.tags.filter(function (x) {
                          return x !== t;
                        }),
                      });
                      flog("TAG", f.name + " −#" + t);
                    }}
                  >
                    ×
                  </button>
                )}
              </span>
            );
          })}
          {ro ? null : (
            <input
              className="wb-select tag-in"
              placeholder="add tag ↵"
              value={tg[0]}
              onChange={function (e) {
                tg[1](e.target.value);
              }}
              onKeyDown={function (e) {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addTag(tg[0]);
                }
              }}
            />
          )}
        </div>
        {ro ? null : (
          <div className="dt-actions">
            {mode ? (
              <div className="stack-tight">
                <label className="wb-field">
                  <span className="vl-label">
                    {mode === "accepted"
                      ? "Why accept the risk?"
                      : "Why is this a false positive?"}
                  </span>
                  <textarea
                    className="sum-edit"
                    rows={3}
                    value={rs[0]}
                    onChange={function (e) {
                      rs[1](e.target.value);
                    }}
                    placeholder={
                      mode === "accepted"
                        ? "Compensating control, business owner, ticket…"
                        : "How you verified it isn't real"
                    }
                  />
                </label>
                {mode === "accepted" ? (
                  <Sel
                    label="Treatment"
                    value={tr[0]}
                    options={[
                      ["accept", "Accept — live with it"],
                      ["mitigate", "Mitigate — compensating control in place"],
                      [
                        "transfer",
                        "Transfer — vendor, insurer or third party owns it",
                      ],
                    ]}
                    onChange={tr[1]}
                  />
                ) : null}
                {mode === "accepted" ? (
                  <label className="wb-field">
                    <span className="vl-label">Review by (required)</span>
                    <input
                      className="wb-select"
                      type="date"
                      value={until[0]}
                      min={AS_OF}
                      max={addDays(localDay(), maxDays0)}
                      onChange={function (e) {
                        until[1](e.target.value);
                      }}
                    />
                    <span className="up-help">
                      {"Policy allows up to " +
                        maxDays0 +
                        " days for " +
                        SEV_LABEL[f.sev] +
                        " findings."}
                    </span>
                  </label>
                ) : null}
                <div className="row-wrap">
                  <V.Button
                    size="sm"
                    onClick={function () {
                      setMode(null);
                    }}
                  >
                    Cancel
                  </V.Button>
                  <V.Button
                    size="sm"
                    variant="primary"
                    disabled={
                      rs[0].trim().length < 5 ||
                      (mode === "accepted" && (!until[0] || until[0] < AS_OF))
                    }
                    onClick={function () {
                      setState(mode);
                    }}
                  >
                    {ctx.isAdmin
                      ? mode === "accepted"
                        ? "Accept risk"
                        : "Mark false positive"
                      : "Send for approval"}
                  </V.Button>
                </div>
              </div>
            ) : (
              <div className="stack-tight">
                {gg.state || gg.requested ? null : (
                  <V.Button
                    size="sm"
                    icon="shield"
                    onClick={function () {
                      setMode("accepted");
                    }}
                  >
                    {ctx.isAdmin ? "Accept risk…" : "Request exception…"}
                  </V.Button>
                )}
                {gg.state || gg.requested ? null : (
                  <V.Button
                    size="sm"
                    icon="ban"
                    onClick={function () {
                      setMode("fp");
                    }}
                  >
                    {ctx.isAdmin
                      ? "False positive…"
                      : "Request false positive…"}
                  </V.Button>
                )}
                <V.Button
                  size="sm"
                  variant="ghost"
                  icon="book"
                  onClick={toLibrary}
                >
                  Save write-up to library
                </V.Button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
/* yyyy-mm-dd + n days, calendar-safe in any time zone */

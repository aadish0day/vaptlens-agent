import { engineNote, nOf } from "@/app/lib/common";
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
  shownStatus,
} from "@/app/lib/common";
import { EMPTY_FILTERS } from "@/app/lib/filters";
import { Sel } from "@/app/views/dashboard/Sel";
import { CvssCalc } from "@/app/views/findings/CvssCalc";
import { Evidence } from "@/app/views/findings/Evidence";
import { LinkedRecords } from "@/app/views/findings/LinkedRecords";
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
import React, { useEffect, useRef, useState } from "react";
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
  /* U05: the accept / false-positive form replaces its own button; when it closes, however it closes, focus goes
     back to the first action button instead of falling to <body> (only if focus was lost, not taken elsewhere) */
  var actRef = useRef(null),
    hadMode = useRef(null);
  useEffect(
    function () {
      if (hadMode.current && !mode) {
        var ae = document.activeElement;
        if (!ae || ae === document.body) {
          var b = actRef.current && actRef.current.querySelector("button:not(:disabled)");
          if (b) b.focus();
        }
      }
      hadMode.current = mode;
    },
    [mode],
  );
  var cvAll = useState(false); /* H1: long CVE lists show the first 12 */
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
  var intelErrSt = useState(false),
    intelFailed = intelErrSt[0],
    setIntelFailed = intelErrSt[1];
  var intelRefSt = useState(false),
    intelRefreshing = intelRefSt[0],
    setIntelRefreshing = intelRefSt[1];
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
      /* show the scan-wide triage already saved for this finding; redacted the same way the upload was */
      var reqId = triageReqRef.current;
      try {
        var rf: any = redactFindings([f]).findings[0];
        if (rf && rf.name && rf.host)
          TRIAGE.forFinding({ title: rf.name, asset: rf.host, port: rf.port })
            .then(function (res) {
              if (triageReqRef.current !== reqId || !res || !res.results || !res.results.length) return;
              triageSt[1]({ busy: false, data: res, err: "" });
            })
            .catch(function () {});
      } catch (e) {}
    },
    [f.key],
  );

  var cveList: string[] = (f.cves || []).filter(Boolean);
  var cveKey = cveList.slice().sort().join(",");
  /* open on the CVE with something to show: one in KEV, else one with public exploits, not just the lowest number */
  var leadCve =
    cveList.find(function (c) {
      return !!(intelMap[c] && intelMap[c].kev && intelMap[c].kev.listed);
    }) ||
    cveList.find(function (c) {
      return !!(intelMap[c] && intelMap[c].exploits && intelMap[c].exploits.length);
    }) ||
    cveList[0] ||
    "";
  var curCve = selectedCve && cveList.includes(selectedCve) ? selectedCve : leadCve;
  var activeIntel = intelMap[curCve];

  useEffect(
    function () {
      if (!cveList.length) {
        setIntelMap({});
        return;
      }
      var cancelled = false;
      setIntelMap({});
      setIntelFailed(false);
      setIntelLoading(true);
      INTEL.lookup(cveList)
        .then(function (res) {
          if (!cancelled && res) {
            setIntelMap(res);
          }
        })
        .catch(function (e) {
          console.warn("Could not load CVE intelligence:", e);
          if (!cancelled) setIntelFailed(true);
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

  function refreshCurCve() {
    if (!curCve || intelRefreshing) return;
    setIntelRefreshing(true);
    setIntelFailed(false);
    INTEL.cve(curCve, true)
      .then(function (res) {
        setIntelMap(function (m) {
          var n = Object.assign({}, m);
          n[curCve] = res;
          return n;
        });
      })
      .catch(function () {
        setIntelFailed(true);
      })
      .finally(function () {
        setIntelRefreshing(false);
      });
  }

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
        cve: null,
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
          nOf(maxD, "day") + " under your policy (until " +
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
        {f.sevNote ? (
          <p className="detail-sol">
            <span className="vl-label">Severity</span> {f.sevNote + ". The SLA follows the vendor rating."}
          </p>
        ) : null}
        {f.altNames && f.altNames.length ? (
          <p className="detail-sol">
            <span className="vl-label">Also reported as</span> {f.altNames.join("; ")}
          </p>
        ) : null}
        {(function () {
          /* U4 (page audit): the labelled facts a scanner adds after the description (service, KEV date, exploit,
             CPE, dates…) as fields, not one paragraph behind "Show all" */
          var sp = splitFacts(f.desc);
          return (
            <>
              {sp.prose ? <LongText text={sp.prose} /> : null}
              {/* a field is a short fact; long text (a detection result, a request) reads as its own section */}
              {sp.facts
                .filter(function (x) {
                  return x.value.length > FACT_MAX;
                })
                .map(function (x) {
                  return (
                    <div key={x.key}>
                      <span className="vl-label">{x.label}</span>
                      <LongText text={x.value} />
                    </div>
                  );
                })}
              {sp.facts.some(function (x) {
                return x.value.length <= FACT_MAX;
              }) ? (
                <V.KeyValueList
                  className="detail-facts"
                  items={sp.facts.filter(function (x) {
                    return x.value.length <= FACT_MAX;
                  })}
                />
              ) : null}
            </>
          );
        })()}
        <p className="detail-sol">
          <span className="vl-label">Solution</span> {f.sol}
        </p>
        {f.url ? (
          <p className="detail-sol">
            <span className="vl-label">Endpoint</span>{" "}
            <span className="vl-mono">{/:\/\//.test(f.url) ? f.url : f.host + (/^[\/:?#]/.test(f.url) ? "" : "/") + f.url}</span>
          </p>
        ) : null}
        {f.pluginId ? (
          <p className="detail-sol">
            <span className="vl-label">Rule ID</span>{" "}
            {/* H1: Nmap rule IDs carry every CVE; two lines here, the full ID on hover (the CVEs are listed below) */}
            <span className="vl-mono detail-rule" title={f.pluginId}>
              {f.pluginId}
            </span>
          </p>
        ) : null}
        {f.refs && f.refs.length ? (
          <details className="detail-more" open>
            <summary className="vl-label">{"References (" + f.refs.length + ")"}</summary>
            <ul className="detail-refs">
              {f.refs.map(function (u) {
                return (
                  <li key={u}>
                    <a className="vl-mono" href={/^https?:\/\//i.test(u) ? u : undefined} target="_blank" rel="noreferrer">
                      {u}
                    </a>
                  </li>
                );
              })}
            </ul>
          </details>
        ) : null}
        {f.evidence ? (
          <details className="detail-more" open>
            <summary className="vl-label">Scanner evidence</summary>
            <pre className="detail-evidence">{f.evidence}</pre>
          </details>
        ) : null}
        {f.cves.length || (f.cwe && f.cwe.length) ? (
          <div className="vl-detail-cves">
            {(cvAll[0] ? f.cves : f.cves.slice(0, 12)).map(function (c) {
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
            {f.cves.length > 12 ? (
              <button
                type="button"
                className="up-edit"
                aria-expanded={cvAll[0]}
                onClick={function () {
                  cvAll[1](!cvAll[0]);
                }}
              >
                {cvAll[0] ? "Show fewer" : "+" + (f.cves.length - 12) + " more CVEs"}
              </button>
            ) : null}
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
                        : f.edbCount
                          ? f.edbCount + " Exploit-DB exploit" + (f.edbCount > 1 ? "s" : "")
                          : f.exploitable
                          ? "public exploit signals"
                          : f.eol
                            ? "end-of-life, no security fixes"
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
              <span className="up-help">
                {f.lifecycle === "Fixed" ? "Fixed findings score 0." : "Information results without a score are not rated."}
              </span>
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
                {/* the scanner's own score; "none given" rather than the severity default dressed up as one (BUG-P04-04) */}
                {(function () {
                  var analyst = f.cvssSrc === "analyst",
                    sc = analyst ? f.scannerCvss : f.cvss,
                    vec = analyst ? f.scannerVector : f.vector;
                  return (
                    (sc > 0 ? Number(sc).toFixed(1) + " / 10" : "none given") +
                    (vec
                      ? " (" + vec + (!analyst && f.vectorSrc === "NVD" ? " · vector from NVD" : "") + ")"
                      : "")
                  );
                })()}
                {f.cvssSrc === "analyst" ? (
                  <span className="cv-src">
                    {" · analyst " + Number(f.cvss).toFixed(1) + " (" + f.vector + ")"}
                  </span>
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
              {f.vector4 ? (
                <>
                  <dt>Scanner CVSS 4.0</dt>
                  <dd className="vl-mono">{(f.cvss4 > 0 ? Number(f.cvss4).toFixed(1) + " / 10 " : "") + "(" + f.vector4 + ")"}</dd>
                </>
              ) : null}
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
                      if (sc > 0 && sc !== nvdIntel.intel.cvss) {
                        var diff = nvdIntel.intel.cvss - sc;
                        return (
                          <span
                            style={{
                              marginLeft: 6,
                              fontSize: "var(--text-sm)",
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
              {/* the highest of the finding's CVEs: say which one, or it reads as the selected CVE's */}
              <dt>{"EPSS" + (cveList.length > 1 && epssInfo && epssInfo.cve ? " (highest: " + epssInfo.cve + ")" : "")}</dt>
              <dd>
                {epssInfo ? (
                  <div>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "baseline",
                        flexWrap: "wrap",
                        gap: 6,
                      }}
                    >
                      <span style={{ fontWeight: 600, whiteSpace: "nowrap" }}>
                        {(epssInfo.score * 100).toFixed(2) + "%"}
                      </span>
                      {epssInfo.percentile != null ? (
                        <span
                          style={{ fontSize: "var(--text-base)", color: "var(--ink-muted)" }}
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
              {!kevInfo && f.kevDue ? (
                <>
                  <dt>KEV due date</dt>
                  <dd>{f.kevDue}</dd>
                </>
              ) : null}
            </dl>
          </section>
          {cveList.length ? (
            <section className="dt-box dt-intel">
              <LinkedRecords
                cve={curCve}
                cves={cveList}
                onPick={setSelectedCve}
                intel={activeIntel}
                loading={intelLoading}
                failed={intelFailed}
                refreshing={intelRefreshing}
                readOnly={ro}
                scannerKev={!!(f.kev)}
                onRefresh={refreshCurCve}
              />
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
          <section className="dt-box">
            <span className="vl-label">Lifecycle</span>
            <V.ActivityTimeline label="Finding lifecycle" steps={lifecycleSteps(f, fi, gg, ctx)} />
            {(function () {
              var ap = approvalSteps(f, gg, ctx);
              return ap ? (
                <>
                  <span className="vl-label dt-steps-h">{ap.title}</span>
                  <V.ActivityTimeline label={ap.title} steps={ap.steps} />
                </>
              ) : null;
            })()}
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
          <span className="vl-label">AI triage &amp; agent reasoning trace</span>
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
              {triageSt[0].busy ? "Running 4-agent triage…" : "Run AI triage"}
            </V.Button>
          </div>
          {triageSt[0].busy ? <V.LoadingState className="detail-triage-wait" label="Four agents are triaging this finding" /> : null}
          {triageSt[0].err ? (
            <div className="up-err" role="alert" style={{ marginTop: 8 }}>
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
                    ? "Needs human review"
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
                        {rem._engine ? <span className="up-help">{" · " + engineNote(rem._engine)}</span> : null}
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
                          {"Agent reasoning trace (" + traces.length + ")"}
                        </span>
                        <div className="ti-trace">
                          {traces.map(function (t, ti) {
                            return (
                              <div
                                key={ti}
                                className="vl-mono ti-trace-row"
                              >
                                {"[" +
                                  String(t.agent || "").toUpperCase() +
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
          <span className="vl-label">Work status</span>
          <select
            className="wb-select"
            disabled={ro}
            title={ro ? RO_REASON : null}
            /* BRD1: an open finding saved as Remediated shows To Do, so choosing Remediated marks it fixed again */
            value={shownStatus(gg, f)}
            onChange={function (e) {
              var to = e.target.value,
                from = shownStatus(gg, f);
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
              /* SA11: say where the ticket lives and how it reaches a tracker */
              ctx.toast({
                title: t + " raised",
                message:
                  "Tracked on the Remediation board. To send it to Jira or ServiceNow, use Export & Tickets above the findings table.",
                action: {
                  label: "Open board",
                  onClick: function () {
                    ctx.go("remediation");
                  },
                },
              });
            }}
          >
            Raise ticket
          </V.Button>
        )}
        <SlaPause key={f.key} f={f} ctx={ctx} ro={ro} />
        <span className="vl-label">
          {"SLA · " +
            (f.sev === "info" ? "none for Info" : nOf(f.slaDays, "day")) +
            (f.tier === 1 && f.slaDays !== ctx.sla[f.sev] ? " (tier 1)" : "") +
            (f.slaSource ? " · " + f.slaSource : "")}
        </span>
        {f.lifecycle === "Fixed" ? (
          <V.DiffBadge kind="fixed" />
        ) : gg.state === "accepted" ? (
          <V.DiffBadge kind="accepted" />
        ) : (
          /* an open finding inside its SLA shows the days left, not "Met" (U1) */
          <V.SlaPill
            status={f.sev === "info" ? "none" : f.breached ? "breached" : f.atRisk ? "at-risk" : "met"}
            days={f.sev === "info" ? undefined : f.breached ? -f.daysLeft : f.daysLeft}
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
              aria-label="Add a tag, then press Enter"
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
          <div className="dt-actions" ref={actRef}>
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
                    autoFocus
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
                {/* U03b: say why the button waits (it stayed disabled with no reason given) */}
                {rs[0].trim().length < 5 ? (
                  <span className="up-help">
                    {rs[0].trim()
                      ? nOf(5 - rs[0].trim().length, "more character") + " needed"
                      : "Write at least 5 characters to continue."}
                  </span>
                ) : null}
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
                        nOf(maxDays0, "day") + " for " +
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
                    restricted={ro}
                    restrictedReason={RO_REASON}
                    disabled={
                      rs[0].trim().length < 5 ||
                      (mode === "accepted" && (!until[0] || until[0] < AS_OF))
                    }
                    onClick={function () {
                      setState(mode);
                    }}
                  >
                    {/* the label says what will happen: with separation of duties an admin's click is a request too (BUG-P05-10) */}
                    {!mustRequest(ctx, f)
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
                    restricted={ro}
                    restrictedReason={RO_REASON}
                    onClick={function () {
                      setMode("accepted");
                    }}
                  >
                    {!mustRequest(ctx, f) ? "Accept risk…" : "Request exception…"}
                  </V.Button>
                )}
                {gg.state || gg.requested ? null : (
                  <V.Button
                    size="sm"
                    icon="ban"
                    restricted={ro}
                    restrictedReason={RO_REASON}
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
                  restricted={ro}
                  restrictedReason={RO_REASON}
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

/* the run of "Label: value." facts at the end of a description (the parsers' labelled lines, which reach the page
   on one line or several), read from the end; prose before it stays prose. A label is short, starts with a letter
   and holds no sentence end ("CVSS v3.0 base score" is fine) and no URL. */
var FACT_MAX = 120;
/* the labels the parsers write (src/lib/parsers.ts). The fields start at the first of these: "Permalink:" or
   "Spidering limited to:" in a tool's own text is not one. A label met twice is a listing inside the text. */
var FACT_NAMES =
  /^(?:Affected|Attachment|Author|CISA known exploited|Confidence|CPE|Credentialed scan|Data source|Detection method|Detection result|Details|Ecosystem|EPSS|Evidence|Exploit available|Exploit maturity|Extracted|File|First found|Found in|Highest CVSS listed by vulners|Host OS|Host OS \(Nmap guess\)|Image|Impact|Info|Insight|Installed versions|IP address|Issue type|Licence|MAC address|Matched at|Metasploit module|Method|Name|Nikto test|No longer supported by the vendor|OSVDB|Other IDs|Other info|Other locations|Package|Parameter|Path|Plugin family|Proof|Published|References|Request|Response|Secret|Server banner|Service|Solution type|Source|SSL|Upgrade path|Used by malware|Vulnerable service|Vulnerable software|ZAP scan health|Vulnerable service|Fname|Plugin modification date|Plugin publication date|Plugin type|Risk factor|Script version|Agent|Asset inventory|Asset inventory category|Cpe|Thorough tests|Always run|Iava|Iavb|Iavt|Vuln publication date|Patch publication date|Os identification|Stig severity|Seol date|Cvss[0-9]? [a-z0-9 ]+|Vpr[A-Za-z0-9 ]*|Epss[A-Za-z0-9 ]*)$/;
var FACT_AT = /(^|\n|[.!?]\s+)([A-Za-z](?:[A-Za-z0-9 ()\/_-]|\.(?=\d)){0,48}): \S/g;
export function splitFacts(t) {
  t = String(t || "");
  /* imported with its lines kept: a field is one "Label: value" line, everything else is text as written */
  if (t.indexOf("\n") >= 0) {
    var text = [],
      lines = [];
    var all = t.split("\n"),
      seen = {};
    all.forEach(function (line) {
      var l = line.slice(0, line.indexOf(": "));
      seen[l] = (seen[l] || 0) + 1;
    });
    var nessus = false;
    all.forEach(function (line, i) {
      var m = /^([^:\n]{1,48}): (\S.*)$/.exec(line);
      /* Nessus writes every other field of the plugin, by its XML name ("Cea id"), after "Plugin family" */
      var more = nessus && m && /^[A-Z][A-Za-z0-9]*( [A-Za-z0-9]+)*$/.test(m[1]);
      if (m && m[1] === "Plugin family") nessus = true;
      else if (!m) nessus = false;
      /* Nessus may give one field twice (two IAVT numbers): both stay fields */
      if (m && (more || (seen[m[1]] === 1 && FACT_NAMES.test(m[1])))) lines.push({ key: i + m[1], label: m[1], value: m[2].indexOf(". ") < 0 ? m[2].replace(/\.$/, "") : m[2] });
      else text.push(line);
    });
    return { prose: text.join("\n").replace(/^#{2,4} +/gm, "").trim(), facts: lines };
  }
  var at = [],
    facts = [],
    end = t.length,
    m;
  FACT_AT.lastIndex = 0;
  while ((m = FACT_AT.exec(t))) {
    /* not a field name: "Please note the following :", the triage note "Re-rated in Nessus:" and other sentences;
       that text stays part of what it sits in */
    if (!/\s$|^Re-rated in Nessus$/.test(m[2]) && m[2].split(" ").length <= 6)
      at.push({ i: m.index + m[1].length, label: m[2] });
    FACT_AT.lastIndex = m.index + m[0].length - 1;
  }
  var times = {};
  at.forEach(function (a) {
    times[a.label] = (times[a.label] || 0) + 1;
  });
  at = at.filter(function (a) {
    return times[a.label] === 1;
  });
  var from = at.findIndex(function (a) {
    return FACT_NAMES.test(a.label);
  });
  /* a shouted word ("NOTE:", "ERROR:") is the tool's text, unless it is one of the app's ("CPE", "EPSS") */
  at = (from < 0 ? [] : at.slice(from)).filter(function (a) {
    return a.label !== a.label.toUpperCase() || FACT_NAMES.test(a.label);
  });
  for (var k = at.length - 1; k >= 0; k--) {
    var seg = t.slice(at[k].i, end).trim(),
      v = seg.slice(at[k].label.length + 2).trim();
    if (!v || /\/\//.test(at[k].label)) break;
    /* the parser ends a one-sentence value with "." so it reads as prose; a field doesn't need it */
    if (v.indexOf(". ") < 0) v = v.replace(/\.$/, "");
    facts.unshift({ key: k + at[k].label, label: at[k].label, value: v });
    end = at[k].i;
  }
  /* what Nessus's triage did to the result gets its own line above the description */
  var prose = t.slice(0, end).trim().replace(/^((?:Snoozed in Nessus[^.]*\.\s*)?Re-rated in Nessus: [^.]*\.)\s*/, "$1\n\n");
  return { prose: prose, facts: facts };
}

/* H1: scanner text (e.g. Nmap vulners output) can run 40+ lines; show six with "Show all", keep its line breaks */
function LongText(p) {
  var o = useState(false);
  var t = p.text || "";
  var long = t.length > 600 || t.split("\n").length > 8;
  return (
    <>
      <p className={"vl-detail-desc" + (long && !o[0] ? " is-clamped" : "")}>{t}</p>
      {long ? (
        <button
          type="button"
          className="up-edit"
          aria-expanded={o[0]}
          onClick={function () {
            o[1](!o[0]);
          }}
        >
          {o[0] ? "Show less" : "Show all"}
        </button>
      ) : null}
    </>
  );
}

/* ---------- step trackers (owner, 31 Dec): only dates and names already stored; a step without one shows none ---- */
function auditFor(f, ctx) {
  var keys = [f.key].concat((ctx.gov[f.key] || {}).oldKeys || []);
  return (ctx.audit || [])
    .filter(function (e) {
      return (
        e.ref &&
        (typeof e.ref === "string"
          ? keys.indexOf(e.ref) >= 0
          : e.ref.some(function (k) {
              return keys.indexOf(k) >= 0;
            }))
      );
    })
    .sort(function (a, b) {
      return a.at < b.at ? -1 : a.at > b.at ? 1 : 0;
    });
}
function batchOf(ctx, id) {
  return (
    (ctx.batches || []).find(function (b) {
      return b.id === id;
    }) || null
  );
}
export function lifecycleSteps(f, fi, gg, ctx) {
  var gRaw = ctx.gov[f.key] || {},
    st = shownStatus(gg, f),
    ev = auditFor(f, ctx),
    hist = (fi && fi.history) || [],
    first = hist.length ? batchOf(ctx, hist[0][0]) : null,
    fixedScan = null;
  hist.forEach(function (h) {
    if (h[1] === "Fixed") fixedScan = batchOf(ctx, h[0]);
  });
  var verified = f.lifecycle === "Fixed",
    remediated = verified || st === "Remediated" /* not gRaw.fixed: a re-opened finding keeps that flag */,
    working = remediated || st === "In Progress" || st === "In Review" || !!gRaw.ticket;
  var workEv = ev.find(function (e) {
      return e.action === "TICKET" || (e.action === "PATCH" && /→ (In Progress|In Review|Remediated)\s*$/.test(e.detail || ""));
    }),
    fixEv = ev.find(function (e) {
      return e.action === "PATCH" && /→ Remediated\s*$/.test(e.detail || "");
    });
  var steps = [
    { label: "First seen", done: true, at: f.firstSeen, who: first ? first.tools : "" },
    {
      label: gRaw.ticket ? "In progress · ticket " + gRaw.ticket : "In progress",
      done: working,
      at: workEv ? workEv.at : "",
      who: workEv ? workEv.user || workEv.role : "",
    },
    {
      label: "Remediated",
      done: remediated,
      at: gRaw.fixedAt || (fixEv ? fixEv.at : ""),
      who: fixEv ? fixEv.user || fixEv.role : "",
    },
    {
      label: "Verified by re-scan",
      done: verified,
      at: verified && fixedScan ? fixedScan.date : "",
      who: verified && fixedScan ? fixedScan.tools : "",
    },
  ];
  var cur = false;
  return steps.map(function (x) {
    var state = x.done ? "done" : cur ? "pending" : "current";
    if (!x.done) cur = true;
    return { label: x.label, state: state, at: x.done ? x.at : "", who: x.done ? x.who : "" };
  });
}
export function approvalSteps(f, gg, ctx) {
  var g = ctx.gov[f.key] || {};
  if (!g.requestedBy) return null;
  var fp = (g.requestedState || gg.state) === "fp",
    title = fp ? "False-positive approval" : "Exception approval",
    pending = !!gg.requested || !!g.pendingRenewal,
    two =
      !fp && (ctx.policy || {}).twoPerson && (f.sev === "critical" || f.kev),
    steps: any[] = [{ label: fp ? "False positive requested" : "Exception requested", state: "done", who: g.requestedBy, at: g.requestedAt || (g.by === g.requestedBy ? g.at : "") || "" }]; /* a request stamps by/at */
  if (pending)
    steps.push({ label: two ? "Approval by a second administrator" : "Approval by an administrator", state: "current" });
  else if (g.rejectedBy && (!g.approvedAt || (g.rejectedAt || "") > g.approvedAt))
    steps.push({ label: "Rejected", state: "stopped", who: g.rejectedBy, at: g.rejectedAt || "", note: g.rejectReason || "" });
  else if (g.approvedBy)
    steps.push({ label: two ? "Approved by a second administrator" : "Approved", state: "done", who: g.approvedBy, at: g.approvedAt || "" });
  else return null;
  return { title: title, steps: steps };
}


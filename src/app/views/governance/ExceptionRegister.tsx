import { nOf } from "@/app/lib/common";
import { RejectButton } from "@/app/components/RejectButton";
import {
  SEV_LABEL,
  count,
  hostLabel,
  mustRequest,
  nowIso,
} from "@/app/lib/common";
import { findingByKey, saveFile, toCsv } from "@/app/lib/export";
import { addDays } from "@/app/views/findings/utils";
import { SEV, days } from "@/lib/data";
import { AS_OF, localDay } from "@/lib/engine";
import React, { useRef, useState } from "react";
import * as V from "@/ui";

/* exception register: every decision with its policy status, renewals and approver chain */
export function ExceptionRegister(p) {
  var ctx = p.ctx,
    flt = useState("All"),
    sel = useState([]),
    why = useState(""),
    whyRef = useRef<HTMLInputElement | null>(null),
    pol = ctx.policy || {};
  var rows = Object.keys(ctx.gov)
    .map(function (k) {
      var g0 = ctx.gov[k] || {},
        f = findingByKey(ctx, k) || ctx.eng.findings[k];
      if (!f) return null;
      var st =
        g0.state === "requested"
          ? "Pending"
          : ctx.stateOf(k) === "expired"
            ? "Expired"
            : g0.state === "accepted"
              ? "Accepted"
              : g0.state === "fp"
                ? "False positive"
                : g0.rejectedBy
                  ? "Rejected"
                  : null;
      if (!st) return null;
      var left = g0.until ? days(AS_OF, g0.until) : null,
        max = (pol.maxDays || {})[f.sev] || 365,
        len = g0.until && g0.at ? days(localDay(g0.at), g0.until) : null;
      var renewalNote = g0.pendingRenewal
        ? "Renewal pending until " +
          (g0.requestedUntil || "—") +
          " · by " +
          (g0.requestedBy || g0.by || "?")
        : "";
      var baseIssue =
        st === "Accepted" && len != null && len > max
          ? "Longer than the " + max + "-day policy"
          : (st === "Accepted" || st === "False positive") &&
              (!g0.reason || !(g0.approvedBy || g0.by))
            ? "Missing reason or approver"
            : st === "Accepted" && left != null && left <= 14
              ? "Expires in " + nOf(left, "day")
              : st === "Expired"
                ? "Expired — back in the queue"
                : "";
      var issue = renewalNote
        ? baseIssue
          ? renewalNote + " · " + baseIssue
          : renewalNote
        : baseIssue;
      return {
        k: k,
        f: f,
        g: g0,
        st: st,
        left: left,
        issue: issue,
      };
    })
    .filter(Boolean)
    .sort(function (a, b) {
      return (
        (a.g.pendingRenewal ? 0 : 1) - (b.g.pendingRenewal ? 0 : 1) ||
        (a.issue ? 0 : 1) - (b.issue ? 0 : 1) ||
        (a.left == null ? 1e9 : a.left) - (b.left == null ? 1e9 : b.left)
      );
    });
  function matchFilter(r, name) {
    if (name === "All") return true;
    if (name === "Needs attention") return !!(r.issue || r.g.pendingRenewal);
    if (name === "Pending") return r.st === "Pending" || !!r.g.pendingRenewal;
    return r.st === name;
  }
  var list = rows.filter(function (r) {
    return matchFilter(r, flt[0]);
  });
  function isRenewable(r) {
    return (r.st === "Accepted" || r.st === "Expired") && !r.g.pendingRenewal;
  }
  var renewable = sel[0].filter(function (k) {
    var r = rows.find(function (x) {
      return x.k === k;
    });
    return r && isRenewable(r);
  });
  function renew(e) {
    e.preventDefault();
    if (ctx.readOnly || !why[0].trim() || !renewable.length) return;
    var reqN = 0,
      dirN = 0;
    renewable.forEach(function (k) {
      var f =
        (
          rows.find(function (x) {
            return x.k === k;
          }) || {}
        ).f || {};
      if (mustRequest(ctx, f)) reqN++;
      else dirN++;
    });
    var toastInfo =
      reqN && dirN
        ? {
            title:
              dirN +
              " renewed · " +
              reqN +
              " renewal request(s) submitted",
            message: "Requested renewals wait for another administrator.",
          }
        : reqN
          ? {
              title: reqN + " renewal request(s) submitted",
              message: "Waiting for another administrator to approve.",
            }
          : {
              title: dirN + " exception(s) renewed",
            };
    ctx.govUndoable(
      renewable,
      function (k, g0) {
        var f =
          (
            rows.find(function (x) {
              return x.k === k;
            }) || {}
          ).f || {};
        var d = Math.min(90, (pol.maxDays || {})[f.sev] || 90);
        if (mustRequest(ctx, f)) {
          var isCurrent =
            g0.state === "accepted" && g0.until && g0.until >= localDay();
          return {
            state: isCurrent ? "accepted" : "requested",
            pendingRenewal: isCurrent ? true : null,
            requestedRenewal: true,
            requestedState: "accepted",
            requestedBy: ctx.me.username,
            requestedUntil: addDays(localDay(), d),
            until: isCurrent ? g0.until : addDays(localDay(), d),
            at: nowIso(),
            by: ctx.me.username,
            renewals: g0.renewals || 0,
            reason:
              (g0.reason ? g0.reason + " · " : "") +
              "Renewal requested: " +
              why[0].trim(),
            approvedBy: isCurrent ? g0.approvedBy : null,
          };
        }
        return {
          state: "accepted",
          pendingRenewal: null,
          requestedRenewal: null,
          until: addDays(localDay(), d),
          at: nowIso(),
          renewals: (g0.renewals || 0) + 1,
          reason:
            (g0.reason ? g0.reason + " · " : "") + "Renewed: " + why[0].trim(),
          approvedBy: ctx.me.username,
        };
      },
      toastInfo,
      "ACCEPT-RENEW",
      why[0].trim(),
    );
    sel[1]([]);
    why[1]("");
  }
  function revoke(r) {
    if (!ctx.isAdmin || ctx.readOnly) return;
    ctx.govUndoable(
      [r.k],
      function () {
        return {
          state: null,
          requestedState: null,
          pendingRenewal: null,
          requestedRenewal: null,
          requestedUntil: null,
          until: null,
        };
      },
      {
        title: "Exception revoked",
        message: r.f.name,
      },
      "REVOKE",
      r.f.name,
    );
  }
  function startRequest(k) {
    sel[1](function (prev) {
      return prev.indexOf(k) >= 0 ? prev : prev.concat([k]);
    });
    setTimeout(function () {
      if (whyRef.current) whyRef.current.focus();
    }, 0);
  }
  function canApproveSelf(r) {
    if (r.g.requestedBy !== ctx.me.username) return false;
    var needs2 =
      pol.twoPerson &&
      (r.g.requestedState || "accepted") === "accepted" &&
      (r.f.sev === "critical" || r.f.kev);
    return pol.sod !== false || !!needs2;
  }
  function csv() {
    saveFile(
      ctx,
      "vaptlens-exception-register-" + localDay() + ".csv",
      toCsv(
        [
          [
            "finding",
            "host",
            "severity",
            "status",
            "pending_renewal",
            "reason",
            "requested_by",
            "approved_by",
            "decided_at",
            "until",
            "days_left",
            "renewals",
            "policy_issue",
          ],
        ].concat(
          list.map(function (r) {
            return [
              r.f.name,
              hostLabel(r.f),
              r.f.sev,
              r.st,
              r.g.pendingRenewal ? "yes" : "no",
              r.g.reason || r.g.rejectReason || "",
              r.g.requestedBy || r.g.by || "",
              r.g.approvedBy || r.g.rejectedBy || "",
              r.g.approvedAt || r.g.at || r.g.rejectedAt || "",
              r.g.until || "",
              r.left == null ? "" : r.left,
              r.g.renewals || 0,
              r.issue,
            ];
          }),
        ),
      ),
    );
  }
  var opts = [
    "All",
    "Needs attention",
    "Accepted",
    "False positive",
    "Pending",
    "Expired",
    "Rejected",
  ];
  return (
    <V.WidgetCard
      title={"Exception register · " + rows.length}
      draggable={false}
      actions={[
        <V.SegmentedControl
          key="f"
          label="Show"
          options={opts.map(function (o) {
            var n = count(rows, function (r) {
              return matchFilter(r, o);
            });
            return o + " · " + n;
          })}
          value={
            opts.indexOf(flt[0]) >= 0
              ? flt[0] +
                " · " +
                count(rows, function (r) {
                  return matchFilter(r, flt[0]);
                })
              : flt[0]
          }
          onChange={function (v) {
            flt[1](v.split(" · ")[0]);
          }}
        />,
        <V.Button
          key="x"
          size="sm"
          variant="ghost"
          icon="download"
          title={"Export " + list.length + " visible row(s)"}
          onClick={csv}
        >
          CSV
        </V.Button>,
      ]}
    >
      <p className="up-help">
        {"Policy: exceptions last at most " +
          SEV.map(function (s2) {
            return SEV_LABEL[s2] + " " + (pol.maxDays || {})[s2] + "d";
          }).join(" · ") +
          (pol.sod !== false ? " · requesters can't approve their own" : "") +
          (pol.twoPerson
            ? " · Critical/KEV acceptances need a second administrator"
            : "") +
          ". Change it under Policies."}
      </p>
      {!ctx.readOnly && renewable.length ? (
        <form className="sv-form bulk-form" onSubmit={renew}>
          <span className="up-count">{renewable.length + " selected"}</span>
          <input
            ref={whyRef}
            className="wb-select"
            value={why[0]}
            placeholder="Why renew? (required, goes in the audit log)"
            aria-label="Renewal reason"
            onChange={function (e) {
              why[1](e.target.value);
            }}
          />
          <V.Button
            size="sm"
            variant="primary"
            type="submit"
            disabled={!why[0].trim()}
          >
            {ctx.isAdmin ? "Renew up to policy limit" : "Request renewal"}
          </V.Button>
        </form>
      ) : null}
      {list.length ? (
        <div className="scroll-x">
          <table className="ledger exc-table">
            <thead>
              <tr>
                {[
                  !ctx.readOnly ? "" : null,
                  "Finding",
                  "Status",
                  "Until",
                  "Requested · approved",
                  "Reason",
                  "Policy",
                  !ctx.readOnly ? "Actions" : null,
                ]
                  .filter(function (x) {
                    return x !== null;
                  })
                  .map(function (c, i) {
                    return <th key={i}>{c}</th>;
                  })}
              </tr>
            </thead>
            <tbody>
              {list.slice(0, 300).map(function (r) {
                var canCheck = !ctx.readOnly && isRenewable(r);
                var on = canCheck && sel[0].indexOf(r.k) >= 0;
                var isPend = r.st === "Pending" || !!r.g.pendingRenewal;
                var ownReq = isPend && canApproveSelf(r);
                return (
                  <tr key={r.k} className={r.issue ? "has-issue" : ""}>
                    {!ctx.readOnly ? (
                      <td>
                        {canCheck ? (
                          <input
                            type="checkbox"
                            className="vl-rowcheck"
                            checked={on}
                            aria-label={"Select " + r.f.name}
                            onChange={function () {
                              sel[1](
                                on
                                  ? sel[0].filter(function (x) {
                                      return x !== r.k;
                                    })
                                  : sel[0].concat([r.k]),
                              );
                            }}
                          />
                        ) : null}
                      </td>
                    ) : null}
                    <td>
                      <button
                        type="button"
                        className="inline-link"
                        onClick={function () {
                          ctx.openFinding(r.k);
                        }}
                      >
                        {r.f.name}
                      </button>
                      <div className="up-meta">
                        {SEV_LABEL[r.f.sev] + " · " + hostLabel(r.f)}
                      </div>
                    </td>
                    <td>
                      {r.st +
                        (r.g.pendingRenewal ? " · renewal pending" : "") +
                        (r.g.renewals
                          ? " · renewed " + r.g.renewals + "×"
                          : "")}
                    </td>
                    <td className="vl-mono">
                      {r.g.until
                        ? r.g.until +
                          (r.left != null ? " (" + r.left + "d)" : "")
                        : "—"}
                    </td>
                    <td>
                      {(r.g.requestedBy || r.g.by || "—") +
                        " · " +
                        (r.g.approvedBy || r.g.rejectedBy || "—")}
                    </td>
                    <td>{r.g.reason || r.g.rejectReason || "—"}</td>
                    <td className={r.issue ? "is-issue" : ""}>
                      {r.issue || "OK"}
                    </td>
                    {!ctx.readOnly ? (
                      <td>
                        <div className="row-wrap">
                          {isPend && ctx.isAdmin ? (
                            <>
                              <V.Button
                                size="sm"
                                variant="primary"
                                disabled={ownReq}
                                title={
                                  ownReq
                                    ? "Requested by you — another administrator must approve"
                                    : undefined
                                }
                                onClick={function () {
                                  ctx.decideRequest([r.k], true);
                                }}
                              >
                                Approve
                              </V.Button>
                              <RejectButton
                                onReject={function (w) {
                                  ctx.decideRequest([r.k], false, w);
                                }}
                              />
                            </>
                          ) : null}
                          {(r.st === "Accepted" || r.st === "False positive") &&
                          ctx.isAdmin ? (
                            <V.Button
                              size="sm"
                              variant="ghost"
                              onClick={function () {
                                revoke(r);
                              }}
                            >
                              Revoke
                            </V.Button>
                          ) : null}
                          {(r.st === "Accepted" || r.st === "Expired") &&
                          !r.g.pendingRenewal &&
                          !ctx.isAdmin ? (
                            <V.Button
                              size="sm"
                              variant="ghost"
                              onClick={function () {
                                startRequest(r.k);
                              }}
                            >
                              Request
                            </V.Button>
                          ) : null}
                          {r.st === "Rejected" ? (
                            <V.Button
                              size="sm"
                              variant="ghost"
                              onClick={function () {
                                ctx.openFinding(r.k);
                              }}
                            >
                              Request
                            </V.Button>
                          ) : null}
                        </div>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <V.EmptyState
          title="No exceptions match."
          hint="Accept risk or mark a false positive from a finding's detail; it appears here with its approver and end date."
        />
      )}
    </V.WidgetCard>
  );
}
/* FAIR-lite: annualised loss exposure from asset value × likelihood × impact. An order-of-magnitude estimate. */

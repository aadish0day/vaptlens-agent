import { RejectButton } from "@/app/components/RejectButton";
import { inboxItems, openRow } from "@/app/components/utils";
import { fmtTime, hostLabel, makeStore } from "@/app/lib/common";
import React, { useEffect, useRef, useState, useSyncExternalStore } from "react";
import * as V from "@/ui";
import { APPROVALS } from "@/lib/store";

/* the email approvals as notifications (pending, escalated, decided in the last 30 days) and the retests they started
   (due, or due within 3 days, or still open after a re-scan). read = seen before the tab was last opened */
export function approvalNotices(r, seenAt, nowMs?) {
  var t = nowMs || Date.now(),
    out = [];
  var seen = String(seenAt || "");
  (r && r.approvals ? r.approvals : []).forEach(function (a) {
    var who = a.decided_by || a.approver_email || "";
    if (a.status === "pending" || a.status === "escalated")
      out.push({
        id: "ap:" + a.id + ":" + a.status,
        title: (a.status === "escalated" ? "Escalated, waiting: " : "Waiting for approval: ") + a.title,
        body:
          "asked by " + a.requested_by + " · " +
          (a.status === "escalated" && a.secondary_approver_email
            ? "escalated to " + a.secondary_approver_email + " (approver " + a.approver_email + ")"
            : "approver " + a.approver_email),
        at: a.escalated_at || a.created_at,
        tone: a.status === "escalated" ? "warning" : "info",
      });
    else if ((a.status === "approved" || a.status === "rejected") && a.decided_at && t - Date.parse(a.decided_at) < 30 * 86400000)
      out.push({
        id: "ap:" + a.id + ":" + a.status,
        title: (a.status === "approved" ? "Approved: " : "Rejected: ") + a.title,
        body:
          "by " + who +
          (a.status === "rejected" && a.rejection_disposition
            ? " · " + (a.rejection_disposition === "false_positive" ? "false positive" : "risk accepted")
            : "") +
          (a.decision_reason ? " · “" + String(a.decision_reason).slice(0, 120) + "”" : "") +
          " · asked by " + a.requested_by,
        at: a.decided_at,
        tone: a.status === "approved" ? "success" : "danger",
      });
  });
  (r && r.retests ? r.retests : []).forEach(function (x) {
    var dueMs = Date.parse(x.due_at);
    var soon = x.status === "scheduled" && dueMs - t < 3 * 86400000;
    if (x.status === "due" || x.status === "still_open" || soon)
      out.push({
        id: "rt:" + x.id + ":" + x.status,
        title: (x.status === "still_open" ? "Still open after re-scan: " : "Retest due: ") + x.title,
        body: (x.asset_ref ? x.asset_ref + " · " : "") + (x.status === "still_open" ? "checked " + fmtTime(x.checked_at) : "due " + fmtTime(x.due_at)),
        at: x.status === "still_open" ? x.checked_at || x.due_at : x.due_at,
        /* a retest not due yet is news from 3 days before, or its future date would keep it unread for ever */
        since: x.status === "scheduled" ? new Date(dueMs - 3 * 86400000).toISOString() : "",
        tone: x.status === "still_open" || dueMs < t ? "danger" : "warning",
      });
  });
  return out.map(function (n) {
    return Object.assign(n, { read: !!seen && String(n.since || n.at || "") <= seen });
  });
}

/* unread email-approval and retest notices, for the header badge. Read on load, on moving between screens and on coming
   back to the window; no timer, because a request on a timer would stop an idle session from ever expiring */
export function useUnreadNotices(ws, seenAt, view) {
  var n = useState(0),
    back = useState(0);
  useEffect(function () {
    function again() {
      back[1](Date.now());
    }
    window.addEventListener("focus", again);
    return function () {
      window.removeEventListener("focus", again);
    };
  }, []);
  useEffect(
    function () {
      var on = true;
      APPROVALS.list().then(
        function (r) {
          if (on)
            n[1](
              approvalNotices(r, seenAt).filter(function (x) {
                return !x.read;
              }).length,
            );
        },
        function () {},
      );
      return function () {
        on = false;
      };
    },
    [ws, seenAt, view, back[0]],
  );
  return n[0];
}

/* U06: open state lives here, not in App: opening re-rendered the whole app (a 200 ms task at 4x CPU) */
export var inboxStore = makeStore(false);
export function InboxHost(p) {
  var open = useSyncExternalStore(inboxStore.sub, inboxStore.get);
  return open ? (
    <Inbox
      {...p}
      onClose={function (viewed) {
        inboxStore.set(false);
        p.onClose(viewed);
      }}
    />
  ) : null;
}
export function Inbox(p) {
  var ctx = p.ctx,
    it = p.items || inboxItems(ctx);
  var tb = useState(function () {
    return ctx.isAdmin && it.approvals.length
      ? "Approvals"
      : it.mentions.some(function (x) {
            return x.isNew;
          })
        ? "Mentions"
        : it.mine.some(function (x) {
              return x.isNew;
            })
          ? "Mine"
          : p.unread
            ? "Notifications"
          : it.due.length
            ? "Overdue & due soon"
            : it.mentions.length
              ? "Mentions"
              : it.mine.length
                ? "Mine"
                : it.regressions.length
                  ? "Regressions"
                  : "Mine";
  });
  /* approvals sent by email through n8n (server-side, vl_approvals): open ones, with resend / cancel (BUG-P07-16) */
  var em = useState(null),
    emBusy = useState(null),
    notes = useState(null),
    readIds = useState({});
  function loadEmail() {
    APPROVALS.list().then(
      function (r) {
        notes[1](approvalNotices(r, (ctx.inboxSeen || {}).Notifications));
        em[1](
          (r.approvals || []).filter(function (a) {
            return a.status === "pending" || a.status === "escalated" || a.status === "expired";
          }),
        );
      },
      function () {
        em[1]([]);
        notes[1]([]);
      },
    );
  }
  useEffect(loadEmail, []);
  var noteItems = (notes[0] || []).map(function (n) {
    return readIds[0][n.id] ? Object.assign({}, n, { read: true }) : n;
  });
  function emailAct(a, what) {
    emBusy[1](a.id);
    (what === "cancel" ? APPROVALS.cancel(a.id) : APPROVALS.resend(a.id))
      .then(
        function () {
          ctx.toast({
            title: what === "cancel" ? "Request cancelled" : "Approval email sent again",
            message: a.title + " · " + a.approver_email,
            tone: "success",
          });
        },
        function (e) {
          ctx.toast({ title: "Couldn't " + what + " the request", message: e.message, tone: "danger" });
        },
      )
      .then(function () {
        emBusy[1](null);
        loadEmail();
      });
  }
  var viewed = useRef({});
  viewed.current[tb[0]] = 1;
  function row(f, extra, key?) {
    return (
      <div
        {...Object.assign(
          {
            key: key || f.key,
          },
          openRow(ctx, f.key, "inbox-row"),
        )}
      >
        <V.SeverityBadge severity={f.sev} />
        <div className="up-main">
          <span className="up-name">{f.name}</span>
          <span className="up-meta">
            {hostLabel(f) + (extra ? " · " + extra : "")}
          </span>
        </div>
      </div>
    );
  }
  var tabs = [
    {
      label: "Approvals",
      count: it.approvals.length,
    },
    {
      label: "Mentions",
      count: it.mentions.length,
    },
    {
      label: "Mine",
      count: it.mine.length,
    },
    {
      label: "Overdue & due soon",
      count: it.due.length,
    },
    {
      label: "Regressions",
      count: it.regressions.length,
    },
    {
      label: "Email approvals",
      count: (em[0] || []).length,
    },
    {
      label: "Notifications",
      count: noteItems.filter(function (n) {
        return !n.read;
      }).length,
    },
  ].filter(function (t) {
    return t.label !== "Approvals" || ctx.isAdmin;
  });
  /* U05: approving or rejecting removes the row with the focused button; focus moves to the next row's first button,
     or the selected tab when the list is empty, instead of falling to <body> */
  var stackRef = useRef(null);
  useEffect(function () {
    var ae = document.activeElement;
    if (stackRef.current && (!ae || ae === document.body)) {
      var nx = stackRef.current.querySelector(".inbox-req button:not(:disabled), [role=tab][aria-selected=true]");
      if (nx) nx.focus();
    }
  });
  /* the same rule decideRequest (App.tsx) applies, shown on the button: your own request, under separation of duties,
     or under the two-person rule for a Critical/KEV acceptance */
  function ownBlocked(f) {
    var g1 = ctx.gov[f.key] || {},
      pol = ctx.policy || {};
    if (g1.requestedBy !== ctx.me.username) return false;
    if (pol.sod !== false) return true;
    return !!(pol.twoPerson && (g1.requestedState || "accepted") === "accepted" && (f.sev === "critical" || f.kev));
  }
  var t = tb[0],
    body;
  if (t === "Approvals")
    body = it.approvals.length ? (
      <div className="stack-tight">
        {it.approvals.length > 1 ? (
          <V.Button
            size="sm"
            variant="primary"
            /* every request here is your own: nothing this button could approve (separation of duties) */
            restricted={it.approvals.every(function (f) {
              return ownBlocked(f);
            })}
            restrictedReason={
              (ctx.policy || {}).sod !== false
                ? "All of these are your own requests: another administrator approves them (separation of duties)."
                : "All of these are your own Critical or KEV acceptances: a second administrator approves them (two-person rule)."
            }
            onClick={function () {
              ctx.decideRequest(
                it.approvals.map(function (f) {
                  return f.key;
                }),
                true,
              );
            }}
          >
            {"Approve all " + it.approvals.length}
          </V.Button>
        ) : null}
        {it.approvals.map(function (f) {
          var g0 = ctx.gov[f.key] || {};
          return (
            <div key={f.key} className="inbox-req">
              {row(
                f,
                (g0.pendingRenewal || g0.requestedRenewal
                  ? "renewal requested until " +
                    (g0.requestedUntil || g0.until || "?") +
                    (g0.pendingRenewal && g0.until
                      ? " (current until " + g0.until + ")"
                      : "")
                  : g0.requestedState === "fp"
                    ? "false positive"
                    : "exception until " +
                      (g0.requestedUntil || g0.until || "?")) +
                  " · by " +
                  (g0.requestedBy || g0.by || "?") +
                  (g0.reason ? " · “" + g0.reason + "”" : ""),
              )}
              <span className="row-wrap">
                <V.Button
                  size="sm"
                  variant="primary"
                  /* U03b: your own request can't be approved by you (separation of duties): say so on the button
                     instead of refusing after the click (decideRequest still checks) */
                  restricted={ownBlocked(f)}
                  restrictedReason={
                    (ctx.policy || {}).sod !== false
                      ? "Your own request: another administrator approves it (separation of duties)."
                      : "Your own Critical or KEV acceptance: a second administrator approves it (two-person rule)."
                  }
                  onClick={function () {
                    ctx.decideRequest([f.key], true);
                  }}
                >
                  Approve
                </V.Button>
                <RejectButton
                  onReject={function (why) {
                    ctx.decideRequest([f.key], false, why);
                  }}
                />
              </span>
            </div>
          );
        })}
      </div>
    ) : (
      <V.EmptyState title="Nothing waiting for approval." />
    );
  else if (t === "Mentions")
    body = it.mentions.length ? (
      <div className="stack-tight">
        {it.mentions.map(function (m, i) {
          return row(
            m.f,
            (m.isNew ? "NEW · " : "") +
              (m.n.user || "?") +
              ": “" +
              m.n.text.slice(0, 120) +
              "” · " +
              fmtTime(m.n.at),
            m.key + i,
          );
        })}
      </div>
    ) : (
      <V.EmptyState
        title="No one has mentioned you."
        hint={"Type @" + ctx.me.username + " in a finding's notes to try it."}
      />
    );
  else if (t === "Mine")
    body = it.mine.length ? (
      <div className="stack-tight">
        {it.mine.map(function (m, i) {
          return row(
            m.f,
            (m.isNew ? "NEW · " : "") +
              (m.st === "pending"
                ? m.pendingRenewal
                  ? "renewal waiting for an administrator"
                  : "waiting for an administrator"
                : m.st === "rejected"
                  ? "rejected by " + m.by + (m.why ? ": “" + m.why + "”" : "")
                  : "approved by " + m.by),
            m.key + i,
          );
        })}
      </div>
    ) : (
      <V.EmptyState title="You have no open or recent requests." />
    );
  else if (t === "Overdue & due soon")
    body = it.due.length ? (
      <div className="stack-tight">
        {it.due.slice(0, 100).map(function (f) {
          return row(
            f,
            f.breached
              ? "overdue " +
                  -f.daysLeft +
                  " days" +
                  (f.slaSource ? " (" + f.slaSource + ")" : "")
              : f.daysLeft +
                  " days left" +
                  (f.slaSource ? " (" + f.slaSource + ")" : ""),
          );
        })}
      </div>
    ) : (
      <V.EmptyState title="Nothing overdue or due in the next 7 days." />
    );
  else if (t === "Email approvals")
    body = !em[0] ? (
      <V.Spinner label="Loading email approvals" />
    ) : em[0].length ? (
      <div className="stack-tight">
        {em[0].map(function (a) {
          var mine = ctx.isAdmin || (!ctx.readOnly && a.requested_by === ctx.me.username);
          return (
            <div key={a.id} className="inbox-req">
              <div className="inbox-row">
                <V.SeverityBadge severity={String(a.severity || "info").toLowerCase()} />
                <div className="up-main">
                  <span className="up-name">{a.title}</span>
                  <span className="up-meta">
                    {(a.status === "expired"
                      ? "links expired " + fmtTime(a.token_expires_at)
                      : (a.status === "escalated" ? "escalated · " : "") + "waiting for " + a.approver_email) +
                      " · asked by " +
                      a.requested_by +
                      " " +
                      fmtTime(a.created_at)}
                  </span>
                </div>
              </div>
              {mine ? (
                <span className="row-wrap">
                  <V.Button size="sm" disabled={emBusy[0] === a.id} onClick={function () { emailAct(a, "resend"); }}>
                    {a.status === "expired" ? "Send again" : "Resend"}
                  </V.Button>
                  <V.Button size="sm" variant="ghost" disabled={emBusy[0] === a.id} onClick={function () { emailAct(a, "cancel"); }}>
                    Cancel request
                  </V.Button>
                </span>
              ) : null}
            </div>
          );
        })}
      </div>
    ) : (
      <V.EmptyState title="No email approvals waiting." />
    );
  else if (t === "Notifications")
    body = !notes[0] ? (
      <V.Spinner label="Loading notifications" />
    ) : (
      <V.NotificationCenter
        items={noteItems}
        onRead={function (id) {
          var o = Object.assign({}, readIds[0]);
          o[id] = 1;
          readIds[1](o);
        }}
        onMarkAll={function () {
          var o = Object.assign({}, readIds[0]);
          noteItems.forEach(function (n) {
            o[n.id] = 1;
          });
          readIds[1](o);
        }}
      />
    );
  else
    body = it.regressions.length ? (
      <div className="stack-tight">
        {it.regressions.map(function (f) {
          return row(f, "marked remediated, then found again");
        })}
      </div>
    ) : (
      <V.EmptyState title="No regressions." />
    );
  return (
    <V.Drawer
      eyebrow={"Inbox · " + ctx.me.username}
      title="What needs you"
      onClose={function () {
        p.onClose(Object.keys(viewed.current));
      }}
    >
      <div className="stack inbox-drawer" ref={stackRef}>
        <V.Tabs tabs={tabs} value={t} onChange={tb[1]} />
        {body}
      </div>
    </V.Drawer>
  );
}
/* audit trail: search, filter by action or person, page through all 500 kept entries; rows about a finding open it */

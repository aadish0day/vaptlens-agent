import { nOf } from "@/app/lib/common";
import { openRow } from "@/app/components/utils";
import { SEV_LABEL, hostLabel, nowIso } from "@/app/lib/common";
import { saveFile } from "@/app/lib/export";
import { vlLabel } from "@/app/lib/integrations";
import { addDays } from "@/app/views/findings/utils";
import { icsLeftOut } from "@/app/views/sla/utils";
import { SLA_DAYS, days } from "@/lib/data";
import { AS_OF, localDay } from "@/lib/engine";
import { useBigList } from "@/app/views/big/Big";
import { FINDINGS } from "@/lib/store";
import React, { useState } from "react";
import * as V from "@/ui";

/* SLA calendar: what falls due each week for the next 8 weeks, with an .ics export for any calendar */
/* the severities with an SLA: Info has none (the engine never breaches it, D9) */
var SLA_SEVS = "critical,high,medium,low";
export function SlaCalendar(p) {
  var ctx = p.ctx,
    sel = useState(null);
  /* server mode: the week counts from the server (p.big: SLA & RACI's server numbers), the chosen week a page at a time */
  var bigWeek = useBigList(
    ctx,
    ctx.big && sel[0] != null
      ? sel[0] === "overdue"
        ? { dl_max: -0.5, sort: "due", limit: 50, sev: SLA_SEVS }
        : { dl_min: sel[0] * 7, dl_max: sel[0] * 7 + 6.999, sort: "due", limit: 50, sev: SLA_SEVS }
      : null,
  );
  function dueOf(x) {
    /* a server row's days left already hold the paused days and the KEV due date */
    if (ctx.big) return addDays(AS_OF, x.daysLeft || 0);
    var start0 = x.slaStart || x.firstSeen;
    var d = addDays(
      start0 || AS_OF,
      (x.slaDays != null ? x.slaDays : SLA_DAYS[x.sev] || 0) +
        (x.pausedDays || 0),
    );
    return x.kevDue && (!start0 || start0 <= x.kevDue) && x.kevDue < d
      ? x.kevDue
      : d;
  }
  var start = AS_OF,
    weeks = [],
    overdue = [];
  for (var w = 0; w < 8; w++)
    weeks.push({
      from: addDays(start, w * 7),
      to: addDays(start, w * 7 + 6),
      items: [],
    });
  (ctx.big ? [] : ctx.active).forEach(function (x) {
    if (x.sev === "info") return; /* Info has no SLA (D9): no due date, never overdue */
    var d = dueOf(x);
    if (d < start) {
      overdue.push(x);
      return;
    }
    var wi = Math.floor(days(start, d) / 7);
    if (wi < 8) weeks[wi].items.push(x);
  });
  var max = Math.max(
    1,
    overdue.length,
    Math.max.apply(
      null,
      weeks.map(function (w2) {
        return w2.items.length;
      }),
    ),
  );
  /* RFC 5545: escape text, fold at 75 octets, overdue items land on today marked OVERDUE */
  function icsText(t) {
    return String(t || "")
      .replace(/\\/g, "\\\\")
      .replace(/;/g, "\\;")
      .replace(/,/g, "\\,")
      .replace(/\r?\n|\r/g, "\\n");
  }
  function fold(line) {
    var out = [],
      cur = "",
      bytes = 0;
    Array.from(line).forEach(function (ch) {
      var b = new TextEncoder().encode(ch as string).length;
      if (bytes + b > (out.length ? 74 : 75)) {
        out.push(cur);
        cur = "";
        bytes = 0;
      }
      cur += ch;
      bytes += b;
    });
    out.push(cur);
    return out.join("\r\n ");
  }
  var bigCal = ctx.big && p.big ? p.big.calendar : null;
  var overdueN = bigCal ? bigCal.overdue : overdue.length;
  var weekN = function (i) {
    return bigCal ? bigCal.weeks[i] : weeks[i].items.length;
  };
  if (bigCal) max = Math.max(1, overdueN, Math.max.apply(null, bigCal.weeks));
  function ics() {
    if (ctx.big) {
      /* run-4 gap: the file covers overdue and the next 90 days; what falls due later is counted and named */
      Promise.all([FINDINGS.list({ dl_max: 90, sort: "due", light: 1, sev: SLA_SEVS }), FINDINGS.list({ dl_min: 90.001, limit: 1, sev: SLA_SEVS })]).then(
        function (rr) {
          icsOf(rr[0].rows || [], (rr[1] && rr[1].total) || 0, !!rr[0].more);
        },
        function (er) {
          ctx.toast({ title: "Couldn't load what falls due", message: er.message, tone: "danger" });
        },
      );
      return;
    }
    icsOf(ctx.active);
  }
  function icsOf(rows, laterN?, cut?) {
    var later = laterN || 0;
    var lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//VAPTLens//SLA//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
      ],
      stamp = nowIso()
        .replace(/[-:]/g, "")
        .replace(/\.\d+Z$/, "Z"),
      today = localDay();
    rows.forEach(function (x) {
      if (x.sev === "info") return;
      var d = dueOf(x),
        over = d < today;
      if (days(AS_OF, d) > 90) {
        later++;
        return;
      }
      var d2 = over ? today : d;
      var dd = d2.replace(/-/g, ""),
        nd = addDays(d2, 1).replace(/-/g, "");
      lines.push(
        "BEGIN:VEVENT",
        "UID:" + vlLabel(x.key) + "@vaptlens",
        "DTSTAMP:" + stamp,
        "DTSTART;VALUE=DATE:" + dd,
        "DTEND;VALUE=DATE:" + nd,
        "SUMMARY:" +
          icsText(
            (over ? "OVERDUE since " + d + ": " : "SLA due: ") +
              "[" +
              SEV_LABEL[x.sev] +
              "] " +
              x.name +
              " on " +
              hostLabel(x),
          ),
        "DESCRIPTION:" +
          icsText(
            "Risk " +
              x.risk +
              " · " +
              (x.slaSource || "SLA " + nOf(x.slaDays, "day")) +
              " · owner " +
              (ctx.g(x).team || "unassigned"),
          ),
        "END:VEVENT",
      );
    });
    lines.push("END:VCALENDAR");
    saveFile(
      ctx,
      "vaptlens-sla-due-" + localDay() + ".ics",
      lines.map(fold).join("\r\n") + "\r\n",
    );
    var left = icsLeftOut(later, cut);
    if (left) ctx.toast({ title: "Calendar saved", message: left, tone: "info" });
  }
  var list = ctx.big
    ? (bigWeek && bigWeek.rows) || []
    : sel[0] === "overdue"
      ? overdue
      : sel[0] != null
        ? weeks[sel[0]].items
        : [];
  var listN = ctx.big ? (bigWeek ? bigWeek.total : 0) : list.length;
  function bar(label, n, key, tone) {
    return (
      <button
        key={key}
        type="button"
        aria-label={
          n +
          " finding" +
          (n === 1 ? "" : "s") +
          (key === "overdue"
            ? " overdue"
            : " due " + weeks[key].from + " to " + weeks[key].to)
        }
        className={
          "cal-week" +
          (sel[0] === key ? " is-on" : "") +
          (tone ? " is-" + tone : "")
        }
        aria-pressed={sel[0] === key}
        disabled={!n && sel[0] !== key}
        onClick={function () {
          sel[1](sel[0] === key ? null : key);
        }}
      >
        <span className="cal-n vl-mono">{n}</span>
        <span
          className="cal-bar"
          style={{
            height: Math.max(4, Math.round((64 * n) / max)) + "px",
          }}
        />
        <span className="cal-l">{label}</span>
      </button>
    );
  }
  return (
    <V.WidgetCard
      title="SLA calendar · next 8 weeks"
      draggable={false}
      actions={
        <V.Button size="sm" variant="ghost" icon="download" onClick={ics}>
          Export .ics
        </V.Button>
      }
    >
      <div className="cal-weeks">
        {[bar("Overdue", overdueN, "overdue", "danger")].concat(
          weeks.map(function (w2, i) {
            return bar(
              w2.from.slice(5) + " → " + w2.to.slice(5),
              weekN(i),
              i,
              i === 0 ? "warn" : null,
            );
          }),
        )}
      </div>
      {sel[0] != null ? (
        list.length ? (
          <>
            <div className="stack-tight cal-list">
              {list
                .slice()
                .sort(function (a, b) {
                  return dueOf(a) < dueOf(b) ? -1 : 1;
                })
                .slice(0, 50)
                .map(function (x) {
                  return (
                    <div
                      {...Object.assign(
                        {
                          key: x.id,
                        },
                        openRow(ctx, x.key, "breach-item"),
                      )}
                    >
                      <V.SeverityBadge severity={x.sev} />
                      <span className="breach-name" title={x.name}>{x.name}</span>
                      <span className="vl-mono diff-host">{dueOf(x)}</span>
                    </div>
                  );
                })}
            </div>
            {listN > 50 ? (
              <p className="up-help">
                {"Showing first 50 of " +
                  nOf(listN, "finding") + " due in this window."}
              </p>
            ) : null}
          </>
        ) : (
          <p className="up-help">Nothing due then.</p>
        )
      ) : (
        <p className="up-help">
          Click a week to see what's due. Due = first seen (or reopened) + SLA
          days, or the CISA KEV due date when sooner.
        </p>
      )}
    </V.WidgetCard>
  );
}

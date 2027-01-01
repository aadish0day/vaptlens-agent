import React from "react";
import { cx } from "@/ui/core";
import { Avatar } from "@/ui/Avatar";
import { Icon } from "@/ui/Icon";

/* ---------- ActivityTimeline (who did what, when; grouped by day) ---------- */
/* items: [{ id, at (ISO), actor, text, tone? ("ok"|"warn"|"danger"|"info") , detail? }]
   steps mode (owner, 31 Dec: a step tracker, the 21st.dev idea): steps: [{ label, state: "done"|"current"|"pending"|
   "stopped", at?, who?, note? }] in the order given, one vertical line through them. Each state has its own icon and a
   visually hidden word, so colour is never the only signal; the current step is aria-current="step". A time shows
   only when the step has one stored; a pending step never gets one. */
var STEP_WORD = { done: "Done", current: "Current step", pending: "Not yet", stopped: "Stopped" };
function fmtAt(at) {
  var t = String(at || "");
  return t.length > 10 ? t.slice(0, 10) + " " + t.slice(11, 16) : t;
}
export function ActivityTimeline(props) {
  if (props.steps)
    return (
      <ol className={cx("vl-tsteps", props.className)} aria-label={props.label}>
        {props.steps.map(function (st, i) {
          var state = st.state || "pending";
          return (
            <li
              key={st.id || i}
              className={"vl-tstep is-" + state}
              aria-current={state === "current" ? "step" : undefined}
            >
              <span className="vl-tstep-mark" aria-hidden="true">
                {state === "done" ? (
                  <Icon name="check" size={12} strokeWidth={3} />
                ) : state === "stopped" ? (
                  <Icon name="x" size={12} strokeWidth={3} />
                ) : null}
              </span>
              <div className="vl-tstep-main">
                <span className="vl-tstep-label">
                  <span className="vl-sr">{STEP_WORD[state] + ": "}</span>
                  {st.label}
                </span>
                {st.who || (st.at && state !== "pending") || st.note ? (
                  <span className="vl-tstep-meta">
                    {st.who ? <span>{st.who}</span> : null}
                    {st.at && state !== "pending" ? <time dateTime={st.at}>{fmtAt(st.at)}</time> : null}
                    {st.note ? <span>{st.note}</span> : null}
                  </span>
                ) : null}
              </div>
            </li>
          );
        })}
      </ol>
    );
  var items = (props.items || []).slice().sort(function (a, b) {
    return a.at < b.at ? 1 : -1;
  });
  var groups = [];
  items.forEach(function (it) {
    var d = String(it.at).slice(0, 10),
      g = groups[groups.length - 1];
    if (!g || g.day !== d) groups.push((g = { day: d, items: [] }));
    g.items.push(it);
  });
  if (!items.length)
    return <p className="vl-tl-empty">{props.empty || "No activity yet."}</p>;
  return (
    <div className="vl-tl">
      {groups.map(function (g) {
        return (
          <section key={g.day} className="vl-tl-day">
            <h4 className="vl-tl-date">{g.day}</h4>
            <ol>
              {g.items.map(function (it, i) {
                return (
                  <li
                    key={it.id || i}
                    className={cx("vl-tl-item", it.tone && "is-" + it.tone)}
                  >
                    <span className="vl-tl-dot" aria-hidden="true" />
                    {it.actor ? <Avatar name={it.actor} size={22} /> : null}
                    <div className="vl-tl-main">
                      <div className="vl-tl-text">
                        {it.actor ? <b>{it.actor} </b> : null}
                        {it.text}
                      </div>
                      {it.detail ? (
                        <div className="vl-tl-detail">{it.detail}</div>
                      ) : null}
                    </div>
                    <time className="vl-tl-time" dateTime={it.at}>
                      {String(it.at).slice(11, 16)}
                    </time>
                  </li>
                );
              })}
            </ol>
          </section>
        );
      })}
    </div>
  );
}

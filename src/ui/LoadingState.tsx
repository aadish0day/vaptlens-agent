import React, { useEffect, useState } from "react";
import { cx } from "@/ui/core";

/* ---------- LoadingState: pixel-grid loader for slow work ----------
   A 3×3 grid with a "Drive" chevron wave (cell delay (col + |row − 1|) × --duration-pixel-step,
   one pulse --duration-pixel-cycle; the delays live in CSS), a plain label and the elapsed time.
   The label is the live region (role=status); the timer is not announced. Elapsed time is
   Date.now() − start, so it stays right when the tab is throttled. Reduced motion: the grid
   stands still at its dim state, the timer still runs.
   props: label (real words: "Reading file 3 of 12"), since? (ms epoch the work began; default mount),
          className? */
function fmtElapsed(ms) {
  var s = Math.max(0, ms) / 1000;
  if (s < 60) return s.toFixed(1) + "s";
  return Math.floor(s / 60) + "m " + (s % 60).toFixed(1) + "s";
}
export { fmtElapsed };

export function LoadingState(props) {
  var start = useState(function () {
      return props.since || Date.now();
    })[0],
    now = useState(Date.now());
  useEffect(function () {
    var t = setInterval(function () {
      now[1](Date.now());
    }, 100);
    return function () {
      clearInterval(t);
    };
  }, []);
  var cells = [];
  for (var i = 0; i < 9; i++)
    cells.push(<span key={i} className="vl-pixload-cell" />);
  return (
    <div className={cx("vl-pixload", props.className)}>
      <span className="vl-pixload-grid" aria-hidden="true">
        {cells}
      </span>
      <span className="vl-pixload-label" role="status">
        {props.label || "Working"}
      </span>
      <span className="vl-pixload-time" aria-hidden="true">
        {fmtElapsed(now[0] - (props.since || start))}
      </span>
    </div>
  );
}

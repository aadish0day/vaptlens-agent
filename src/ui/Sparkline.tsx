import React from "react";

/* ---------- Sparkline ---------- */
export function Sparkline(props) {
  var v = props.values || [];
  var W = props.width || 96,
    H = props.height || 24;
  /* L7: a loop, not Math.max.apply (200,000 points overflowed the call stack) */
  var mx = 1,
    mn = 0;
  for (var vi = 0; vi < v.length; vi++) {
    if (v[vi] > mx) mx = v[vi];
    if (v[vi] < mn) mn = v[vi];
  }
  var pts = v.map(function (y, i) {
    return [
      (i / Math.max(1, v.length - 1)) * (W - 4) + 2,
      H - 2 - ((y - mn) / Math.max(1, mx - mn)) * (H - 4),
    ];
  });
  var d = pts
    .map(function (p, i) {
      return (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1);
    })
    .join("");
  var last = pts[pts.length - 1];
  return (
    <svg
      className={"vl-spark vl-spark-" + (props.tone || "lens")}
      width={W}
      height={H}
      viewBox={"0 0 " + W + " " + H}
      role="img"
      aria-label={props.label || "Trend: " + v.join(", ")}
    >
      <path
        d={d}
        fill="none"
        strokeWidth={1.75}
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      {last ? <circle cx={last[0]} cy={last[1]} r={2.5} /> : null}
    </svg>
  );
}

/* ---------- SlaTrend ---------- */

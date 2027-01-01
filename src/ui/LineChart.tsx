import React, { useState } from "react";
import { ChartLegend } from "@/ui/ChartLegend";
import { chartFrame, kbd, seriesColor, useSel } from "@/ui/core";

const h = React.createElement;

/* ---------- LineChart (line + area) ---------- */
export function LineChart(props) {
  var labels = props.labels || [],
    series = props.series || [];
  var W = props.width || 480,
    H = props.height || 200,
    padL = 32,
    padB = 24,
    padT = 8;
  var mx = 1;
  series.forEach(function (s) {
    s.values.forEach(function (v) {
      if (v > mx) mx = v;
    });
  });
  /* top of the axis: 4 steps of 1, 2, 2.5 or 5 x 10^k (1305 -> 2000, not 1308 with steps of 327); at least 4 */
  var raw = mx / 4,
    mag = Math.pow(10, Math.floor(Math.log10(raw))),
    f = raw / mag;
  var nice = Math.max(4, (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * mag * 4);
  var hov = useState(null);
  var sel = useSel(props);
  var interactive = !props.static;
  var selIdx = sel[0] != null ? labels.indexOf(sel[0]) : -1;
  var step =
    labels.length > 1 ? (W - padL - 16) / (labels.length - 1) : W - padL - 16;
  /* ~6 viewBox units per character of the axis font, plus a gap */
  var longest = 0;
  labels.forEach(function (l) {
    longest = Math.max(longest, String(l).length);
  });
  var labelEvery = Math.max(1, Math.ceil((longest * 6 + 8) / Math.max(1, step)));
  function X(i) {
    return padL + 8 + (i * (W - padL - 16)) / Math.max(1, labels.length - 1);
  }
  function Y(v) {
    return padT + (H - padB - padT) * (1 - v / nice);
  }
  function path(vals) {
    // monotone-ish smoothing
    /* null / undefined values are gaps: the line breaks and resumes */
    return vals
      .map(function (v, i) {
        if (v == null) return "";
        var pv = i ? vals[i - 1] : null;
        if (pv == null) return "M" + X(i) + " " + Y(v);
        var x0 = X(i - 1),
          y0 = Y(pv),
          x1 = X(i),
          y1 = Y(v),
          cx = (x0 + x1) / 2;
        return "C" + cx + " " + y0 + " " + cx + " " + y1 + " " + x1 + " " + y1;
      })
      .join("");
  }
  return (
    <div className="vl-chart">
      <svg
        viewBox={"0 0 " + W + " " + H}
        width="100%"
        role="img"
        aria-label={props.label || "Line chart"}
        onMouseLeave={function () {
          hov[1](null);
        }}
      >
        <defs>
          {series.map(function (s, i) {
            return h(
              "linearGradient",
              {
                key: i,
                id: "vl-ag-" + i + (props.id || ""),
                x1: 0,
                y1: 0,
                x2: 0,
                y2: 1,
              },
              <stop
                offset="0%"
                stopColor={seriesColor(s, i)}
                stopOpacity={0.28}
              />,
              <stop
                offset="100%"
                stopColor={seriesColor(s, i)}
                stopOpacity={0}
              />,
            );
          })}
        </defs>
        {chartFrame(W, H, padL, padB, padT, nice, [0, 0.25, 0.5, 0.75, 1])}
        {labels.map(function (l, i) {
          var isSel = sel[0] === l,
            isDim = sel[0] != null && !isSel;
          /* every n-th label so they don't run into each other (34 scans drew 34 overlapping names); the last one and
             a selected one always show, and each point's tooltip still names it */
          if (!isSel && i !== labels.length - 1 && i % labelEvery) return null;
          if (!isSel && i !== labels.length - 1 && labels.length - 1 - i < labelEvery) return null;
          return (
            <text
              key={"x" + i}
              className="vl-axis"
              x={X(i)}
              y={H - 8}
              textAnchor={
                /* the end labels grow inwards so they aren't cut at the chart's edges */
                labels.length > 1 && i === 0 ? "start" : labels.length > 1 && i === labels.length - 1 ? "end" : "middle"
              }
              style={{
                fill: isSel ? "var(--chart-selected)" : undefined,
                fontWeight: isSel ? 700 : undefined,
                opacity: isDim ? "var(--opacity-dimmed)" : undefined,
              }}
            >
              {l}
            </text>
          );
        })}
        {selIdx >= 0 ? (
          <line
            x1={X(selIdx)}
            x2={X(selIdx)}
            y1={padT}
            y2={H - padB}
            stroke="var(--chart-selected)"
            strokeWidth={1.5}
            strokeDasharray="3 3"
          />
        ) : null}
        {hov[0] != null && hov[0] !== selIdx ? (
          <line
            className="vl-crosshair"
            x1={X(hov[0])}
            x2={X(hov[0])}
            y1={padT}
            y2={H - padB}
          />
        ) : null}
        {series.map(function (s, i) {
          var d = path(s.values);
          return (
            <g key={s.label}>
              {props.area ? (
                <path
                  d={
                    d +
                    "L" +
                    X(s.values.length - 1) +
                    " " +
                    (H - padB) +
                    "L" +
                    X(0) +
                    " " +
                    (H - padB) +
                    "Z"
                  }
                  fill={"url(#vl-ag-" + i + (props.id || "") + ")"}
                />
              ) : null}
              <path
                d={d}
                fill="none"
                stroke={seriesColor(s, i)}
                strokeWidth={2}
                strokeDasharray={s.dashed ? "5 4" : null}
              />
              {s.values.map(function (v, j) {
                if (v == null) return null;
                var isSelPt = sel[0] === labels[j],
                  isDimPt = sel[0] != null && !isSelPt;
                return (
                  <circle
                    key={j}
                    cx={X(j)}
                    cy={Y(v)}
                    r={isSelPt ? 5 : hov[0] === j ? 4.5 : 2.5}
                    fill={seriesColor(s, i)}
                    stroke={
                      isSelPt ? "var(--chart-selected)" : "var(--surface-100)"
                    }
                    strokeWidth={isSelPt ? 2.5 : 1.5}
                    style={
                      isDimPt ? { opacity: "var(--opacity-dimmed)" } : undefined
                    }
                  />
                );
              })}
            </g>
          );
        })}
        {labels.map(function (l, i) {
          var left = i === 0 ? padL : X(i) - step / 2,
            right = i === labels.length - 1 ? W : X(i) + step / 2,
            tip =
              l +
              ": " +
              series
                .map(function (s) {
                  return (
                    s.label + " " + (s.values[i] != null ? s.values[i] : "n/a")
                  );
                })
                .join(", ");
          return (
            <rect
              key={"hit" + i}
              x={left}
              y={padT}
              width={Math.max(1, right - left)}
              height={H - padT}
              fill="transparent"
              style={interactive ? { cursor: "pointer" } : undefined}
              role={interactive ? "button" : undefined}
              tabIndex={interactive ? 0 : undefined}
              aria-pressed={interactive ? sel[0] === l : undefined}
              aria-label={interactive ? tip : undefined}
              onMouseEnter={function () {
                hov[1](i);
              }}
              onFocus={
                interactive
                  ? function () {
                      hov[1](i);
                    }
                  : undefined
              }
              onBlur={
                interactive
                  ? function () {
                      hov[1](null);
                    }
                  : undefined
              }
              onClick={
                interactive
                  ? function () {
                      sel[1](l);
                    }
                  : undefined
              }
              onKeyDown={
                interactive
                  ? kbd(function () {
                      sel[1](l);
                    })
                  : undefined
              }
            >
              <title>{tip}</title>
            </rect>
          );
        })}
      </svg>
      <ChartLegend
        items={series.map(function (s, i) {
          return {
            label: s.label,
            severity: s.severity,
            color: s.severity ? null : seriesColor(s, i),
            value:
              hov[0] != null
                ? s.values[hov[0]]
                : s.values
                    .filter(function (v) {
                      return v != null;
                    })
                    .slice(-1)[0],
          };
        })}
      />
    </div>
  );
}

/* ---------- StackedBarChart ---------- */

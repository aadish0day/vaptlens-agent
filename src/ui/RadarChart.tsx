import React from "react";
import { ChartLegend } from "@/ui/ChartLegend";
import { kbd, seriesColor, useSel } from "@/ui/core";

/* ---------- RadarChart ---------- */
export function RadarChart(props) {
  var axes = props.axes || [],
    series = props.series || [];
  var C = 110,
    R = 80,
    n = axes.length || 1,
    max = props.max || 10;
  var sel = useSel(props),
    interactive = !props.static,
    isArr = Array.isArray(sel[0]),
    hasSel = isArr ? sel[0].length > 0 : sel[0] != null;
  function isSel(a) {
    return isArr ? sel[0].indexOf(a) >= 0 : sel[0] === a;
  }
  function pt(i, v) {
    var a = -Math.PI / 2 + (i * 2 * Math.PI) / n;
    return [
      C + ((R * v) / max) * Math.cos(a),
      C + ((R * v) / max) * Math.sin(a),
    ];
  }
  var rings = [0.25, 0.5, 0.75, 1];
  return (
    <div className="vl-chart vl-donut">
      <svg
        viewBox="-50 -6 320 232"
        width={320}
        height={232}
        role="img"
        aria-label={props.label || "Radar chart"}
      >
        {rings.map(function (r) {
          return (
            <polygon
              key={r}
              className="vl-radar-ring"
              points={axes
                .map(function (_, i) {
                  return pt(i, max * r).join(",");
                })
                .join(" ")}
            />
          );
        })}
        {axes.map(function (a, i) {
          var p = pt(i, max),
            active = isSel(a);
          return (
            <line
              key={"line-" + a}
              className="vl-grid"
              x1={C}
              y1={C}
              x2={p[0]}
              y2={p[1]}
              style={
                active
                  ? { stroke: "var(--chart-selected)", strokeWidth: 1.5 }
                  : undefined
              }
            />
          );
        })}
        {series.map(function (s, k) {
          var pts = s.values.map(function (v, i) {
            return pt(i, v);
          });
          return (
            <g key={s.label}>
              <polygon
                points={pts
                  .map(function (p) {
                    return p.join(",");
                  })
                  .join(" ")}
                fill={seriesColor(s, k)}
                fillOpacity={0.18}
                stroke={seriesColor(s, k)}
                strokeWidth={2}
                strokeDasharray={s.dashed ? "5 4" : null}
                style={{ pointerEvents: "none" }}
              />
              {pts.map(function (p, i) {
                var a = axes[i],
                  active = a != null && isSel(a),
                  dim = a != null && hasSel && !active;
                return (
                  <g
                    key={i}
                    style={
                      interactive
                        ? {
                            cursor: "pointer",
                            opacity: dim ? "var(--opacity-dimmed)" : undefined,
                          }
                        : dim
                          ? { opacity: "var(--opacity-dimmed)" }
                          : undefined
                    }
                    onClick={
                      interactive && a != null
                        ? function () {
                            sel[1](a);
                          }
                        : undefined
                    }
                  >
                    {interactive ? (
                      <circle cx={p[0]} cy={p[1]} r={9} fill="transparent" />
                    ) : null}
                    <circle
                      cx={p[0]}
                      cy={p[1]}
                      r={active ? 5 : 3}
                      fill={seriesColor(s, k)}
                      stroke={active ? "var(--chart-selected)" : undefined}
                      strokeWidth={active ? 2 : undefined}
                    />
                    {a != null ? (
                      <title>{a + " · " + s.label + ": " + s.values[i]}</title>
                    ) : null}
                  </g>
                );
              })}
            </g>
          );
        })}
        {axes.map(function (a, i) {
          var q = pt(i, max * 1.22),
            active = isSel(a),
            dim = hasSel && !active,
            tip =
              a +
              (series.length
                ? ": " +
                  series
                    .map(function (s) {
                      return (
                        s.label +
                        " " +
                        (s.values[i] != null ? s.values[i] : 0)
                      );
                    })
                    .join(", ")
                : "");
          return (
            <g
              key={"ax-" + a}
              role={interactive ? "button" : undefined}
              tabIndex={interactive ? 0 : undefined}
              aria-pressed={interactive ? active : undefined}
              aria-label={interactive ? tip : undefined}
              style={
                interactive
                  ? {
                      cursor: "pointer",
                      opacity: dim ? "var(--opacity-dimmed)" : undefined,
                    }
                  : dim
                    ? { opacity: "var(--opacity-dimmed)" }
                    : undefined
              }
              onClick={
                interactive
                  ? function () {
                      sel[1](a);
                    }
                  : undefined
              }
              onKeyDown={
                interactive
                  ? kbd(function () {
                      sel[1](a);
                    })
                  : undefined
              }
            >
              {interactive ? (
                <circle cx={q[0]} cy={q[1]} r={16} fill="transparent" />
              ) : null}
              <text
                className="vl-axis"
                x={q[0]}
                y={q[1] + 4}
                textAnchor={
                  Math.abs(q[0] - C) < 8 ? "middle" : q[0] > C ? "start" : "end"
                }
                style={
                  active
                    ? { fill: "var(--chart-selected)", fontWeight: 700 }
                    : undefined
                }
              >
                {a}
              </text>
              <title>{tip}</title>
            </g>
          );
        })}
      </svg>
      <ChartLegend
        items={series.map(function (s, k) {
          return {
            label: s.label,
            color: seriesColor(s, k),
          };
        })}
      />
    </div>
  );
}

/* ---------- Treemap (squarified, 1 level) ---------- */

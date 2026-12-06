import React from "react";
import { RACI, TEAMS, cx, kbd } from "@/ui/core";

/* ---------- RaciMatrix ---------- */
export function RaciMatrix(props) {
  var data = props.data || {};
  var onSelect = typeof props.onSelect === "function" ? props.onSelect : null;
  var custom = Object.keys(data)
    .filter(function (tm) {
      return tm && TEAMS.indexOf(tm) < 0;
    })
    .sort(function (a, b) {
      return a.localeCompare(b);
    });
  var teams = TEAMS.concat(custom);
  var max = 1;
  teams.forEach(function (tm) {
    RACI.forEach(function (x) {
      var v = (data[tm] || {})[x[0]] || 0;
      if (v > max) max = v;
    });
  });
  return (
    <table className="vl-raci">
      <thead>
        <tr>
          <th>Team</th>
          {RACI.map(function (x) {
            return (
              <th key={x[0]}>
                <b>{x[0]}</b> {x[1]}
              </th>
            );
          })}
        </tr>
      </thead>
      <tbody>
        {teams.map(function (tm, i) {
          var rowProps = onSelect
            ? {
                role: "button",
                tabIndex: 0,
                style: { cursor: "pointer" },
                "aria-label": "Filter findings by " + tm,
                title: "Filter findings by " + tm,
                onClick: function () {
                  onSelect(tm, null);
                },
                onKeyDown: kbd(function () {
                  onSelect(tm, null);
                }),
              }
            : {};
          return (
            <tr key={tm}>
              <th scope="row" {...rowProps}>
                <span
                  className="vl-team-dot"
                  style={{
                    background: "var(--chart-" + ((i % 6) + 1) + ")",
                  }}
                />
                {tm}
              </th>
              {RACI.map(function (x) {
                var v = (data[tm] || {})[x[0]] || 0;
                var step = v
                  ? [1, 2, 4, 5][Math.min(3, Math.floor((4 * v) / max))]
                  : 0;
                var cellProps =
                  onSelect && v > 0
                    ? {
                        role: "button",
                        tabIndex: 0,
                        style: { cursor: "pointer" },
                        "aria-label": tm + " " + x[1] + ": " + v,
                        title: tm + " · " + x[1] + " (" + v + ")",
                        onClick: function () {
                          onSelect(tm, x[0]);
                        },
                        onKeyDown: kbd(function () {
                          onSelect(tm, x[0]);
                        }),
                      }
                    : {};
                return (
                  <td
                    key={x[0]}
                    className={cx(
                      "vl-raci-cell",
                      "heat-" + step,
                      step >= 4 && "is-strong",
                    )}
                    {...cellProps}
                  >
                    {v || "·"}
                  </td>
                );
              })}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/* ---------- Sparkline ---------- */

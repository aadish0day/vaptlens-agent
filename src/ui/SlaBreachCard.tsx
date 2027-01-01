import React from "react";
import { Icon } from "@/ui/Icon";
import { SeverityMarker } from "@/ui/SeverityMarker";
import { SEV_LABEL, SEV_ORDER } from "@/ui/core";

var DEFAULT_SLA = {
  critical: 14,
  high: 30,
  medium: 90,
  low: 180,
  info: 360,
};

function slaWindowFor(sev, props) {
  if (props.windows && props.windows[sev]) {
    return { label: props.windows[sev], title: undefined };
  }
  var base =
    props.sla && Number(props.sla[sev]) > 0
      ? Number(props.sla[sev])
      : DEFAULT_SLA[sev];
  var vals = [base];
  var overrides = [];
  var tier = props.slaTier || {};
  Object.keys(tier)
    .sort()
    .forEach(function (t) {
      var v = tier[t] && Number(tier[t][sev]);
      if (v > 0) {
        overrides.push("Tier " + t + ": " + v + "d");
        if (vals.indexOf(v) < 0) vals.push(v);
      }
    });
  vals.sort(function (a, b) {
    return a - b;
  });
  var label =
    vals.length === 1
      ? vals[0] + "d"
      : vals[0] + "–" + vals[vals.length - 1] + "d";
  var title =
    vals.length > 1
      ? "Default: " + base + "d · " + overrides.join(" · ")
      : undefined;
  return { label: label, title: title };
}

/* ---------- SlaBreachCard (SlaBreachKpiWidget) ---------- */
export function SlaBreachCard(props) {
  var b = props.breakdown || {};
  var total =
    props.total != null
      ? props.total
      : SEV_ORDER.reduce(function (a, s) {
          return a + (b[s] || 0);
        }, 0);
  return (
    <div className="vl-kpi vl-slab">
      <div className="vl-kpi-head">
        <span className="vl-label">SLA breached</span>
        <Icon name="clock" size={16} />
      </div>
      <div
        className="vl-kpi-value"
        style={{
          color: total ? "var(--status-danger)" : "var(--status-ok)",
        }}
      >
        {total}
      </div>
      <div className="vl-slab-list">
        {SEV_ORDER.map(function (s) {
          var win = slaWindowFor(s, props);
          /* LB7: a severity the engine never holds to an SLA (Info by default) says so instead of "360d · 0" */
          var off = (props.exempt || ["info"]).indexOf(s) >= 0;
          if (off)
            return (
              <div key={s} className="vl-slab-row is-off" title={SEV_LABEL[s] + " findings aren't held to an SLA"}>
                <SeverityMarker severity={s} />
                <span>{SEV_LABEL[s]}</span>
                <span className="vl-slab-days">no SLA</span>
                <span className="vl-slab-n">—</span>
              </div>
            );
          return (
            <button
              key={s}
              type="button"
              className="vl-slab-row"
              disabled={!b[s]}
              onClick={function () {
                if (props.onSelect) props.onSelect(s);
              }}
            >
              <SeverityMarker severity={s} />
              <span>{SEV_LABEL[s]}</span>
              <span className="vl-slab-days" title={win.title}>
                {win.label}
              </span>
              <span className="vl-slab-n">{b[s] || 0}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

/* ---------- SlaProjectionTable (C.H.I.) ---------- */

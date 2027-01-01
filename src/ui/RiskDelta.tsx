import React from "react";
import { Icon } from "@/ui/Icon";
import { cx } from "@/ui/core";

/* ---------- RiskDelta ---------- */
export function RiskDelta(props) {
  /* LB4: two scans of different hosts have no delta to show; 0 % is neither better nor worse */
  var p = props.pct || 0,
    na = !!props.notComparable,
    better = !na && p < 0,
    flat = na || p === 0;
  return (
    <div className="vl-delta">
      <span className="vl-label">{props.label || "Net risk delta"}</span>
      <div className="vl-delta-main">
        {na ? null : <Icon name={flat ? "minus" : better ? "trend-down" : "trend-up"} size={20} />}
        <span className={cx("vl-delta-v", flat ? "is-flat" : better ? "is-better" : "is-worse")}>
          {na ? "—" : (p > 0 ? "+" : p < 0 ? "−" : "") + Math.abs(p) + "%"}
        </span>
        <span className="vl-delta-word">
          {na ? "Not comparable: no host in common" : better ? "Risk reduced" : p === 0 ? "No change" : "Risk increased"}
        </span>
      </div>
      <div className="vl-delta-ab">
        <span>
          <b>A</b> {props.baseline || "Baseline"}
          <i>{props.before != null ? "ΣCVSS " + props.before : ""}</i>
        </span>
        <Icon name="chevron-right" size={12} />
        <span>
          <b>B</b> {props.retest || "Re-test"}
          <i>{props.after != null ? "ΣCVSS " + props.after : ""}</i>
        </span>
      </div>
    </div>
  );
}

/* ---------- TopologyMap ---------- */

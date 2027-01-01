import React from "react";

/* ---------- RiskMeter ---------- */
export function RiskMeter(props) {
  var max = props.max || 100;
  /* L7: no score is 0, not width:NaN% */
  var pct = Math.max(0, Math.min(100, ((+props.score || 0) / max) * 100)) || 0;
  var band = props.band
    ? String(props.band).toLowerCase() === "severe"
      ? "critical"
      : String(props.band).toLowerCase()
    : /* same cut-offs as assetBand() in engine.ts, on the absolute score */
      props.score >= 850
      ? "critical"
      : props.score >= 700
        ? "high"
        : props.score >= 500
          ? "medium"
          : "low";
  return (
    <div className="vl-risk">
      <div className="vl-risk-top">
        <span className="vl-risk-host">{props.host}</span>
        {props.criticals ? (
          <span className="vl-risk-crit">{props.criticals + " crit"}</span>
        ) : null}
        <span className="vl-risk-score">{props.score}</span>
      </div>
      <div
        className="vl-risk-track"
        role="meter"
        aria-valuemin={0}
        aria-valuemax={max}
        aria-valuenow={props.score}
        aria-label={"Risk score for " + (props.host || "this asset")}
      >
        <div
          className={"vl-risk-fill vl-bg-" + band}
          style={{
            width: pct + "%",
          }}
        />
      </div>
    </div>
  );
}

/* ---------- KanbanCard ---------- */

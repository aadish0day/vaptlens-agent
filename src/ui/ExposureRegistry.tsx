import React from "react";
import { EmptyState } from "@/ui/EmptyState";
import { SeverityBadge } from "@/ui/SeverityBadge";
import { ThreatTag } from "@/ui/ThreatTag";

/* ---------- ExposureRegistry ---------- */
export function ExposureRegistry(props) {
  var items = props.items || [];
  if (!items.length) {
    return (
      <EmptyState
        title={props.emptyTitle || "No EOL or zero-day exposures."}
        hint={props.emptyHint}
      />
    );
  }
  return (
    <div className="vl-reg">
      {items.map(function (it, i) {
        return (
          <div key={(it.kind || "e") + "-" + it.name + "-" + i} className="vl-reg-row">
            <ThreatTag kind={it.kind === "zeroday" ? "zeroday" : "eol"} />
            <div className="vl-reg-main">
              <span className="vl-reg-name">{it.name}</span>
              {it.detail ? (
                <span className="vl-reg-detail">{it.detail}</span>
              ) : null}
            </div>
            <span className="vl-reg-stat">
              <b>{it.hosts}</b>
              {it.hosts === 1 ? " host" : " hosts"}
            </span>
            <span className="vl-reg-stat">
              {it.criticals ? (
                <SeverityBadge severity="critical" count={it.criticals} />
              ) : (
                <span className="vl-td-muted">No critical</span>
              )}
            </span>
          </div>
        );
      })}
    </div>
  );
}

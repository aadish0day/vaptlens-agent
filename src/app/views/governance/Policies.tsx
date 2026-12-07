import { SEV_LABEL } from "@/app/lib/common";
import { CUR } from "@/app/views/governance/utils";
import { SEV } from "@/lib/data";
import React, { useState } from "react";
import * as V from "@/ui";

export function Policies(p) {
  var ctx = p.ctx,
    pol = ctx.policy || {},
    ro = !ctx.isAdmin,
    roTip = ro ? "Only administrators change policy." : undefined,
    draftMax = useState<Record<string, string>>({}),
    draftVal = useState<Record<string, string>>({});
  function set(patch, what) {
    if (ro) return;
    ctx.setPolicy(Object.assign({}, pol, patch));
    ctx.log("POLICY", what);
  }
  function commitMax(s2) {
    var raw = draftMax[0][s2];
    if (raw === undefined) return;
    draftMax[1](function (prev) {
      var next = Object.assign({}, prev);
      delete next[s2];
      return next;
    });
    var cur = (pol.maxDays || {})[s2] || 365;
    var parsed = parseInt(raw, 10);
    var clamped = isNaN(parsed) ? cur : Math.max(1, Math.min(730, parsed));
    if (clamped === cur) return;
    var n = Object.assign({}, pol.maxDays);
    n[s2] = clamped;
    set(
      {
        maxDays: n,
      },
      "Max exception " + s2 + " → " + n[s2] + "d",
    );
  }
  function commitVal(t) {
    var raw = draftVal[0][t];
    if (raw === undefined) return;
    draftVal[1](function (prev) {
      var next = Object.assign({}, prev);
      delete next[t];
      return next;
    });
    var cur = (pol.assetValue || {})[t] != null ? (pol.assetValue || {})[t] : 0;
    var parsed = parseFloat(raw);
    var clamped = isNaN(parsed) ? cur : Math.max(0, Math.round(parsed));
    if (clamped === cur) return;
    var n = Object.assign({}, pol.assetValue);
    n[t] = clamped;
    set(
      {
        assetValue: n,
      },
      "Tier " + t + " asset value → " + n[t],
    );
  }
  return (
    <div className="grid-2">
      <V.WidgetCard title="Exception governance" draggable={false}>
        <p className="up-help">
          Maximum length of a risk acceptance, by severity. Longer requests are
          refused; renewals restart the clock.
        </p>
        <div className="pol-grid">
          {SEV.map(function (s2) {
            var cur = (pol.maxDays || {})[s2] || 365;
            return (
              <label key={s2} className="wb-field" title={roTip}>
                <span className="vl-label">{SEV_LABEL[s2] + " (days)"}</span>
                <input
                  type="number"
                  min={1}
                  max={730}
                  className="wb-select"
                  disabled={ro}
                  title={roTip}
                  value={
                    draftMax[0][s2] !== undefined
                      ? draftMax[0][s2]
                      : String(cur)
                  }
                  onChange={function (e) {
                    var raw = e.target.value;
                    draftMax[1](function (prev) {
                      var next = Object.assign({}, prev);
                      next[s2] = raw;
                      return next;
                    });
                  }}
                  onBlur={function () {
                    commitMax(s2);
                  }}
                  onKeyDown={function (e) {
                    if (e.key === "Enter") e.currentTarget.blur();
                  }}
                />
              </label>
            );
          })}
        </div>
        <V.Toggle
          label="Separation of duties: requesters can't approve their own requests"
          checked={pol.sod !== false}
          disabled={ro}
          title={roTip}
          onChange={function (v) {
            set(
              {
                sod: v,
              },
              "Separation of duties " + (v ? "on" : "off"),
            );
          }}
        />
        <V.Toggle
          label="Two-person rule: Critical and KEV acceptances need a second administrator"
          checked={!!pol.twoPerson}
          disabled={ro}
          title={roTip}
          onChange={function (v) {
            set(
              {
                twoPerson: v,
              },
              "Two-person approval " + (v ? "on" : "off"),
            );
          }}
        />
      </V.WidgetCard>
      <V.WidgetCard title="Risk in money" draggable={false}>
        <label className="wb-field" title={roTip}>
          <span className="vl-label">Currency</span>
          <select
            className="wb-select"
            disabled={ro}
            title={roTip}
            value={pol.currency || "USD"}
            onChange={function (e) {
              set(
                {
                  currency: e.target.value,
                },
                "Currency → " + e.target.value,
              );
            }}
          >
            {Object.keys(CUR).map(function (c) {
              return (
                <option key={c} value={c}>
                  {c + " " + CUR[c][0]}
                </option>
              );
            })}
          </select>
        </label>
        <p className="up-help">
          Value at stake per asset tier (revenue, data or replacement cost an
          incident could touch).
        </p>
        <div className="pol-grid">
          {[1, 2, 3].map(function (t) {
            var cur =
              (pol.assetValue || {})[t] != null ? (pol.assetValue || {})[t] : 0;
            return (
              <label key={t} className="wb-field" title={roTip}>
                <span className="vl-label">{"Tier " + t + " asset value"}</span>
                <input
                  type="number"
                  min={0}
                  step={1000}
                  className="wb-select"
                  disabled={ro}
                  title={roTip}
                  value={
                    draftVal[0][t] !== undefined ? draftVal[0][t] : String(cur)
                  }
                  onChange={function (e) {
                    var raw = e.target.value;
                    draftVal[1](function (prev) {
                      var next = Object.assign({}, prev);
                      next[t] = raw;
                      return next;
                    });
                  }}
                  onBlur={function () {
                    commitVal(t);
                  }}
                  onKeyDown={function (e) {
                    if (e.key === "Enter") e.currentTarget.blur();
                  }}
                />
              </label>
            );
          })}
        </div>
        {ro ? (
          <p className="up-help">Only administrators change policy.</p>
        ) : null}
      </V.WidgetCard>
    </div>
  );
}

import { Sel } from "@/app/views/dashboard/Sel";
import { WidgetBody } from "@/app/views/dashboard/WidgetBody";
import { autoTitle } from "@/app/views/dashboard/utils";
import {
  CHARTS,
  DIMS,
  DIM_LABEL,
  MEASURES,
  ORDERS,
  TIME_DIMS,
} from "@/lib/dash";
import React, { useState } from "react";
import * as V from "@/ui";

var DIM_OPTS = DIMS.map(function (d) {
  return [d[0], d[1]];
});

function isValidDim(g) {
  return Boolean(
    g &&
      DIMS.some(function (d) {
        return d[0] === g;
      }),
  );
}

var NO_GROUP_CHARTS = ["kpi", "slabreach", "hostrisk", "exposure", "heatmap"];

function normalizeCfg(cfg0) {
  var cfg = Object.assign({}, cfg0 || {});
  if (cfg.chart === "histogram") {
    cfg.group = "cvssBucket";
  } else if (cfg.chart === "heatmap") {
    cfg.group = "host";
  } else if (cfg.chart === "radar") {
    if (cfg.group !== "posture" && !isValidDim(cfg.group)) {
      cfg.group = "severity";
    }
  } else {
    if (cfg.group === "posture") {
      cfg.group = "severity";
    } else if (
      NO_GROUP_CHARTS.indexOf(cfg.chart) < 0 &&
      !isValidDim(cfg.group)
    ) {
      cfg.group = "severity";
    }
  }
  if (cfg.colorBy && cfg.colorBy === cfg.group) {
    delete cfg.colorBy;
  }
  return cfg;
}

function noop() {}

export function WidgetBuilder(p) {
  var w = useState(function () {
      return Object.assign({}, p.widget, {
        cfg: normalizeCfg(p.widget && p.widget.cfg),
      });
    }),
    cur = w[0],
    setW = w[1],
    c = cur.cfg;
  var pc = useState({}),
    previewCross = pc[0],
    setPreviewCross = pc[1];
  function previewSetCross(field, val) {
    setPreviewCross(function (prev) {
      var next = Object.assign({}, prev);
      if (val == null) delete next[field];
      else next[field] = val;
      return next;
    });
  }
  var previewDc = {
    ctx: Object.assign({}, p.dc && p.dc.ctx, {
      openHost: noop,
      showFindings: noop,
      openFinding: noop,
      setFilters: noop,
    }),
    bi: p.dc && p.dc.bi,
    f: Object.assign({}, p.dc && p.dc.f, {
      cross: previewCross,
    }),
    setCross: previewSetCross,
  };
  function setC(k, v) {
    setW(function (prev) {
      var nextCfg = Object.assign({}, prev.cfg);
      if (v === "" || v == null) delete nextCfg[k];
      else nextCfg[k] = v;
      return Object.assign({}, prev, {
        cfg: normalizeCfg(nextCfg),
      });
    });
  }
  var isPosture = c.chart === "radar" && c.group === "posture";
  var needsGroup = NO_GROUP_CHARTS.indexOf(c.chart) < 0;
  var fixedGroup = c.chart === "histogram";
  var groupOpts =
    c.chart === "radar"
      ? [["posture", "Risk posture (threat attributes)"]].concat(DIM_OPTS)
      : DIM_OPTS;
  return (
    <V.Modal
      title={p.widget.title ? "Edit widget" : "Widget builder"}
      subtitle="Pick a chart, what to group by and what to measure. The preview is live against the current filters."
      width="960px"
      onClose={p.onClose}
      footer={[
        <V.Button key="c" onClick={p.onClose}>
          Cancel
        </V.Button>,
        <V.Button
          key="s"
          variant="primary"
          onClick={function () {
            p.onSave(cur);
          }}
        >
          Save widget
        </V.Button>,
      ]}
    >
      <div className="wb">
        <div className="wb-form">
          <label className="wb-field">
            <span className="vl-label">Title</span>
            <input
              className="wb-select"
              id="wb-title"
              placeholder={autoTitle(c)}
              value={cur.title || ""}
              onChange={function (e) {
                var title = e.target.value;
                setW(function (prev) {
                  return Object.assign({}, prev, {
                    title: title,
                  });
                });
              }}
            />
          </label>
          <Sel
            id="wb-chart"
            label="Chart type"
            value={c.chart}
            options={CHARTS}
            onChange={function (v) {
              setC("chart", v);
            }}
          />
          {needsGroup ? (
            <Sel
              id="wb-group"
              label="Group by"
              value={
                fixedGroup
                  ? "cvssBucket"
                  : isPosture || isValidDim(c.group)
                    ? c.group
                    : DIM_OPTS[0][0]
              }
              options={groupOpts}
              onChange={function (v) {
                setC("group", v);
              }}
            />
          ) : null}
          {(needsGroup && !isPosture) || c.chart === "kpi" ? (
            <Sel
              id="wb-measure"
              label="Measure"
              value={c.measure || "count"}
              options={MEASURES}
              onChange={function (v) {
                setC("measure", v);
              }}
            />
          ) : null}
          {["bar", "line", "area"].indexOf(c.chart) >= 0 ? (
            <Sel
              id="wb-color"
              label="Split by (colour)"
              value={c.colorBy || ""}
              options={[["", "None"]].concat(
                DIM_OPTS.filter(function (d) {
                  return d[0] !== c.group;
                }),
              )}
              onChange={function (v) {
                setC("colorBy", v);
              }}
            />
          ) : null}
          {c.chart === "bar" && c.colorBy ? (
            <div className="wb-field">
              <span className="vl-label">Layout</span>
              <V.SegmentedControl
                label="Layout"
                options={["Stacked", "Grouped"]}
                value={c.stack === "grouped" ? "Grouped" : "Stacked"}
                onChange={function (v) {
                  setC("stack", v.toLowerCase());
                }}
              />
            </div>
          ) : null}
          {(needsGroup && !isPosture) || c.chart === "heatmap" ? (
            <Sel
              id="wb-top"
              label="Show top"
              value={String(c.topN || "")}
              options={[
                ["", "All"],
                ["5", "5"],
                ["8", "8"],
                ["10", "10"],
                ["20", "20"],
              ]}
              onChange={function (v) {
                setC("topN", v ? +v : "");
              }}
            />
          ) : null}
          {needsGroup && !isPosture ? (
            <Sel
              id="wb-sort"
              label="Sort"
              value={c.sort || "desc"}
              options={[
                ["desc", "Value, high to low"],
                ["asc", "Value, low to high"],
                ["label", "Label, A to Z"],
              ]}
              onChange={function (v) {
                setC("sort", v);
              }}
            />
          ) : null}
          {needsGroup && !isPosture && (ORDERS[c.group] || TIME_DIMS[c.group]) ? (
            <p className="up-help">
              {(DIM_LABEL[c.group] || "") + " keeps its natural order."}
            </p>
          ) : null}
        </div>
        <div className="wb-preview">
          <V.WidgetCard title={cur.title || autoTitle(c)} draggable={false}>
            <WidgetBody
              widgetId="preview"
              cfg={c}
              rows={p.rows}
              hist={p.hist}
              dc={previewDc}
            />
          </V.WidgetCard>
        </div>
      </div>
    </V.Modal>
  );
}

import { SEV_LABEL, count, nOf } from "@/app/lib/common";
import { exposureItems, historyRows, topHosts } from "@/app/views/dashboard/utils";
import { applyFilters } from "@/app/views/findings/utils";
import {
  GroupedBarChart,
  MEASURE_LABEL,
  TIME_DIMS,
  aggregate,
  computeMeasure,
  dimValue,
} from "@/lib/dash";
import { SEV } from "@/lib/data";
import React, { useId } from "react";
import * as V from "@/ui";

export function WidgetBody(p) {
  var uid = useId();
  var c = p.cfg || {},
    dc = p.dc,
    bi = dc.bi,
    ctx = dc.ctx,
    f = dc.f;
  var own = c.chart === "heatmap" ? "host" : c.group,
    src = c.history || TIME_DIMS[own] ? p.hist : p.rows;
  /* a chart ignores the cross-filter on its own dimension so it keeps showing every category */
  if (own && f.cross[own] != null)
    src = applyFilters(
      c.history || TIME_DIMS[own] ? historyRows(ctx) : ctx.active,
      f,
      bi,
      own,
      !!(c.history || TIME_DIMS[own]),
    );
  var xf =
    own &&
    !(
      c.history || TIME_DIMS[own]
    ); /* trend charts span every batch, so they do not cross-filter the latest scan */
  var sel = xf ? f.cross[own] : null,
    onSel = xf
      ? function (v) {
          dc.setCross(own, v);
        }
      : undefined;
  if (
    !src.length &&
    ["slabreach", "hostrisk", "exposure", "kpi"].indexOf(c.chart) < 0
  )
    return <V.EmptyState title="No findings match the current filters." />;
  var isSev = c.group === "severity";
  function colorOf(l, i) {
    return isSev ? undefined : "var(--chart-" + ((i % 6) + 1) + ")";
  }
  switch (c.chart) {
    case "kpi":
      return (
        <div
          className="w-kpi"
          role="button"
          tabIndex={0}
          style={{ cursor: "pointer" }}
          onClick={function () {
            if (ctx.showFindings) ctx.showFindings();
          }}
          onKeyDown={function (e) {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              if (ctx.showFindings) ctx.showFindings();
            }
          }}
        >
          <span className="w-kpi-v">
            {/* no finding has a CVSS score: say so, not "0" (BUG-P04-10) */}
            {/^(avg|max)Cvss$/.test(c.measure || "") &&
            !p.rows.some(function (r) {
              return r.cvss > 0;
            })
              ? "n/a"
              : computeMeasure(p.rows, c.measure || "count")}
          </span>
          <span className="vl-label">
            {MEASURE_LABEL[c.measure || "count"] +
              " · " +
              nOf(p.rows.length, "finding") +
              " in view"}
          </span>
        </div>
      );
    case "slabreach":
      var bd = {};
      SEV.forEach(function (s) {
        bd[s] = count(p.rows, function (x) {
          return x.sev === s && x.breached;
        });
      });
      return (
        <V.SlaBreachCard
          breakdown={bd}
          sla={ctx.sla}
          slaTier={ctx.slaTier}
          onSelect={function (s) {
            var lbl = SEV_LABEL[s];
            dc.setCross("severity", f.cross.severity === lbl ? null : lbl);
          }}
        />
      );
    case "hostrisk":
      /* D5: the host's asset score (0–1000, worst finding leads), as Asset Inventory ranks hosts */
      var hs = topHosts(p.rows, 5);
      if (!hs.length)
        return <V.EmptyState title="No findings match the current filters." />;
      return (
        <div className="stack">
          {hs.map(function (x) {
            return (
              <button
                key={x.host}
                type="button"
                className="meter-btn"
                onClick={function () {
                  ctx.openHost(x.host);
                }}
              >
                <V.RiskMeter
                  host={x.host}
                  score={x.score}
                  max={hs[0].score}
                  criticals={x.crit}
                />
              </button>
            );
          })}
        </div>
      );
    case "exposure":
      return (
        <V.ExposureBars
          total={p.rows.length}
          items={exposureItems(p.rows)}
        />
      );
    case "heatmap":
      var ag = aggregate(
        src,
        {
          group: "host",
          measure: "count",
          topN: c.topN || 8,
          sort: "desc",
        },
        bi,
      );
      return (
        <div className="scroll-x">
          <V.Heatmap
            selected={f.cross.host}
            onSelect={function (v) {
              dc.setCross("host", v);
            }}
            /* D6: a cell filters by its host and its severity; the same cell again clears both */
            cellSelected={f.cross.host && f.cross.severity ? f.cross.host + " " + SEV.find(function (s) { return SEV_LABEL[s] === f.cross.severity; }) : null}
            onCell={function (hh, s) {
              var same = f.cross.host === hh && f.cross.severity === SEV_LABEL[s];
              dc.setCross({ host: same ? null : hh, severity: same ? null : SEV_LABEL[s] });
            }}
            rows={ag.labels.map(function (hh) {
              var r = ag.groups[hh];
              return {
                host: hh,
                values: SEV.map(function (s) {
                  return count(r, function (x) {
                    return x.sev === s;
                  });
                }),
              };
            })}
          />
        </div>
      );
    case "scatter":
      var scatterGroup = c.group || "host";
      var agS = aggregate(
        src,
        {
          group: scatterGroup,
          measure: c.measure || "count",
          topN: c.topN || undefined,
          sort: c.sort || "desc",
        },
        bi,
      );
      /* LAG2: one point per spot (category, CVSS to 0.1, severity) with how many findings sit there, not one per
         finding: points on one spot were drawn over each other, and at 15k findings the chart was 64k DOM nodes, most of
         the page's memory outside the JS heap */
      var spots: Record<string, any> = {},
        scatterPoints: any[] = [];
      src.forEach(function (x) {
        if (!(x.cvss > 0)) return; /* no score is not a score of 0 */
        var vals = [].concat(dimValue(x, scatterGroup, bi));
        vals.forEach(function (cat) {
          if (agS.labels.indexOf(cat) < 0) return;
          var cv = Math.round(x.cvss * 10) / 10,
            k = cat + "\n" + cv + "\n" + x.sev,
            sp = spots[k];
          if (!sp) {
            sp = spots[k] = { category: cat, cvss: cv, severity: x.sev, name: x.name, n: 0 };
            scatterPoints.push(sp);
          }
          sp.n++;
        });
      });
      scatterPoints.forEach(function (sp) {
        if (sp.n > 1) sp.name = nOf(sp.n, "finding") + ", e.g. " + sp.name;
      });
      return (
        <div className={xf ? undefined : "vl-static"}>
          <V.ScatterChart
            static={!xf}
            categories={agS.labels}
            selected={sel}
            onSelect={onSel}
            points={scatterPoints}
          />
        </div>
      );
    case "radar":
      if (c.group === "posture") {
        var ax = [
            "Exploitable",
            "KEV",
            "Zero-day",
            "Ransomware",
            "EOL",
            "SLA breach",
          ],
          keys = [
            "exploitable",
            "kev",
            "zeroday",
            "ransomware",
            "eol",
            "breached",
          ];
        var ser = ctx.batches.slice(-2).map(function (b, i, arr) {
          var r = p.hist.filter(function (x) {
            return x.batch === b.id;
          });
          return {
            label:
              (bi && bi.batchLabel && bi.batchLabel[b.id]) ||
              b.label ||
              "Batch " + b.id,
            dashed: i < arr.length - 1,
            color: i < arr.length - 1 ? "var(--chart-6)" : "var(--chart-1)",
            values: keys.map(function (k) {
              return count(r, function (x) {
                return x[k];
              });
            }),
          };
        });
        var mx = Math.max.apply(
          null,
          [4].concat(
            ser.map(function (s) {
              return Math.max.apply(null, s.values);
            }),
          ),
        );
        var postureCross = {
          Exploitable: ["isExploitable", "Exploitable"],
          KEV: ["cisaKev", "CISA KEV"],
          "Zero-day": ["isZeroDay", "Zero-day"],
          Ransomware: ["ransomwareVector", "Ransomware threat"],
          EOL: ["isEol", "EOL/Obsolete"],
          "SLA breach": ["slaStatus", "Breached"],
        };
        var postureSel = ax.filter(function (label) {
          var pair = postureCross[label];
          return pair && f.cross[pair[0]] === pair[1];
        });
        return (
          <V.RadarChart
            axes={ax}
            series={ser}
            max={Math.ceil(mx / 2) * 2}
            selected={postureSel}
            onSelect={function (axis) {
              if (!axis) {
                ax.forEach(function (label) {
                  var pair = postureCross[label];
                  if (pair && f.cross[pair[0]] === pair[1])
                    dc.setCross(pair[0], null);
                });
                return;
              }
              var pair = postureCross[axis];
              if (!pair) return;
              dc.setCross(
                pair[0],
                f.cross[pair[0]] === pair[1] ? null : pair[1],
              );
            }}
          />
        );
      }
      var agR = aggregate(src, c, bi);
      var mxR = Math.max.apply(null, [1].concat(agR.values));
      return (
        <div className={xf ? undefined : "vl-static"}>
          <V.RadarChart
            static={!xf}
            selected={sel}
            onSelect={onSel}
            axes={agR.labels.slice(0, 8)}
            series={[
              {
                label: MEASURE_LABEL[c.measure || "count"],
                values: agR.values.slice(0, 8),
              },
            ]}
            max={Math.ceil(mxR)}
          />
        </div>
      );
  }
  var a: any = aggregate(src, c, bi);
  if (c.chart === "donut")
    return (
      <div className={xf ? undefined : "vl-static"}>
        <V.DonutChart
          static={!xf}
          selected={sel}
          onSelect={onSel}
          totalLabel={(MEASURE_LABEL[c.measure || "count"] || "").toLowerCase()}
          total={
            c.measure && c.measure !== "count"
              ? computeMeasure(src, c.measure)
              : undefined
          }
          data={a.labels.map(function (l, i) {
            return {
              label: l,
              value: a.values[i],
              severity: isSev ? String(l).toLowerCase() : undefined,
              color: colorOf(l, i),
            };
          })}
        />
      </div>
    );
  if (c.chart === "treemap")
    return (
      <div className={xf ? undefined : "vl-static"}>
        <V.Treemap
          static={!xf}
          selected={sel}
          onSelect={onSel}
          height={240}
          data={a.labels.map(function (l, i) {
            return {
              label: l,
              value: a.values[i],
              severity: isSev ? String(l).toLowerCase() : undefined,
            };
          })}
        />
      </div>
    );
  if (c.chart === "line" || c.chart === "area")
    return (
      <div className={xf ? undefined : "vl-static"}>
        <V.LineChart
          id={"w-" + String(p.widgetId || uid).replace(/[^a-zA-Z0-9_-]/g, "")}
          static={!xf}
          area={c.chart === "area"}
          selected={sel}
          onSelect={onSel}
          labels={a.labels}
          series={
            a.series || [
              {
                label: MEASURE_LABEL[c.measure || "count"],
                values: a.values,
              },
            ]
          }
          height={200}
        />
      </div>
    );
  if (a.series)
    return (
      <div className={xf ? undefined : "vl-static"}>
        {c.stack === "grouped" ? (
          <GroupedBarChart
            static={!xf}
            labels={a.labels}
            series={a.series}
            selected={sel}
            onSelect={onSel}
          />
        ) : (
          <V.StackedBarChart
            static={!xf}
            labels={a.labels}
            series={a.series}
            selected={sel}
            onSelect={onSel}
            height={200}
          />
        )}
      </div>
    );
  return (
    <div className={xf ? undefined : "vl-static"}>
      <V.BarChart
        static={!xf}
        selected={sel}
        onSelect={onSel}
        height={190}
        data={a.labels.map(function (l, i) {
          return {
            label: l,
            value: a.values[i],
            severity: isSev ? String(l).toLowerCase() : undefined,
            color: colorOf(l, i),
          };
        })}
      />
    </div>
  );
}

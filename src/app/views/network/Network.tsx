import { PageHead } from "@/app/components/PageHead";
import { openRow } from "@/app/components/utils";
import { hostProfiles } from "@/app/views/assets/utils";
import { subnetOf } from "@/lib/data";
import { assetBand } from "@/lib/engine";
import { nOf } from "@/app/lib/common";
import React, { useEffect, useState } from "react";
import * as V from "@/ui";

var FINDINGS_CAP = 8;
var SEV_LIST = ["critical", "high", "medium", "low", "info"];

/* ================= 6. Network ================= */
export function Network(ctx) {
  var hpAll = hostProfiles(ctx),
    sel = useState(hpAll.length ? hpAll[0].host : null),
    subFilter = useState("__all__"),
    portFilter = useState("__all__"),
    showAllFor = useState(null);

  if (hpAll.length === 0) {
    return (
      <div className="page">
        <PageHead
          title="Network Map"
          sub="Hosts grouped by network zone. Upload a scan or import assets to map your network."
        />
        <V.WidgetCard title="Subnet topology" draggable={false}>
          <V.EmptyState
            title="No hosts to map yet."
            hint="Upload a scan or import CMDB assets to populate network zones and host risk."
            action={
              ctx.openUpload ? (
                <V.Button
                  size="sm"
                  variant="primary"
                  icon="upload"
                  onClick={function () {
                    ctx.openUpload();
                  }}
                >
                  Upload scan
                </V.Button>
              ) : null
            }
          />
        </V.WidgetCard>
      </div>
    );
  }

  var subSet = {},
    portSet = {};
  hpAll.forEach(function (x) {
    subSet[subnetOf(x.host)] = 1;
    (x.rows || []).forEach(function (r) {
      portSet[r.port ? String(r.port) : "n/a"] = 1;
    });
  });
  var allSubnets = Object.keys(subSet).sort();
  var allPorts = Object.keys(portSet).sort(function (a, b) {
    if (a === "n/a") return 1;
    if (b === "n/a") return -1;
    var na = Number(a),
      nb = Number(b);
    if (!isNaN(na) && !isNaN(nb)) return na - nb;
    return a.localeCompare(b);
  });

  var subActive =
    subFilter[0] !== "__all__" && allSubnets.indexOf(subFilter[0]) >= 0
      ? subFilter[0]
      : "__all__";
  var portActive =
    portFilter[0] !== "__all__" && allPorts.indexOf(portFilter[0]) >= 0
      ? portFilter[0]
      : "__all__";
  var hasFilter = subActive !== "__all__" || portActive !== "__all__";

  function filterHp(nextSub, nextPort) {
    return hpAll.filter(function (x) {
      if (nextSub !== "__all__" && subnetOf(x.host) !== nextSub) return false;
      if (
        nextPort !== "__all__" &&
        !(x.rows || []).some(function (r) {
          return (r.port ? String(r.port) : "n/a") === nextPort;
        })
      )
        return false;
      return true;
    });
  }

  var hpFiltered = filterHp(subActive, portActive);

  useEffect(
    function () {
      if (
        sel[0] &&
        !hpFiltered.some(function (x) {
          return x.host === sel[0];
        })
      ) {
        sel[1](hpFiltered.length ? hpFiltered[0].host : null);
      }
    },
    [hpFiltered, sel[0]],
  );

  function syncSelection(nextList) {
    if (!sel[0]) return;
    if (
      !nextList.some(function (x) {
        return x.host === sel[0];
      })
    ) {
      sel[1](nextList.length ? nextList[0].host : null);
    }
  }

  function applySubFilter(nextSub) {
    subFilter[1](nextSub);
    syncSelection(filterHp(nextSub, portActive));
  }

  function applyPortFilter(nextPort) {
    portFilter[1](nextPort);
    syncSelection(filterHp(subActive, nextPort));
  }

  function resetFilters() {
    subFilter[1]("__all__");
    portFilter[1]("__all__");
    syncSelection(hpAll);
  }

  /* the map draws the 400 riskiest hosts (plus the selected one); a 20k-node SVG helps no one */
  var hp = hpFiltered.length > 400 ? hpFiltered.slice(0, 400) : hpFiltered;
  if (
    sel[0] &&
    !hp.some(function (x) {
      return x.host === sel[0];
    })
  ) {
    var sx = hpFiltered.find(function (x) {
      return x.host === sel[0];
    });
    if (sx) hp = hp.concat([sx]);
  }

  var subs = {};
  hp.forEach(function (x) {
    var s = subnetOf(x.host);
    var rowsForHost =
      portActive !== "__all__"
        ? (x.rows || []).filter(function (y) {
            return (y.port ? String(y.port) : "n/a") === portActive;
          })
        : x.rows || [];
    var worst =
      SEV_LIST.find(function (sv) {
        return rowsForHost.some(function (y) {
          return y.sev === sv;
        });
      }) || "info";
    (subs[s] = subs[s] || []).push({
      ip: x.host,
      count: rowsForHost.length,
      severity: worst,
    });
  });

  var prof = hp.find(function (x) {
    return x.host === sel[0];
  });
  var profRows = prof
    ? portActive !== "__all__"
      ? (prof.rows || []).filter(function (y) {
          return (y.port ? String(y.port) : "n/a") === portActive;
        })
      : prof.rows || []
    : [];
  var sortedRows = profRows.slice().sort(function (p, q) {
    return q.risk - p.risk;
  });
  var isExpanded = !!(prof && showAllFor[0] === prof.host);
  var visibleRows = isExpanded
    ? sortedRows
    : sortedRows.slice(0, FINDINGS_CAP);
  var zoneCount = Object.keys(subs).length;

  return (
    <div className="page">
      <PageHead
        title="Network Map"
        sub={
          zoneCount +
          (zoneCount === 1 ? " zone" : " zones") +
          " · " +
          hpFiltered.length +
          (hasFilter ? " of " + hpAll.length : "") +
          (hpFiltered.length === 1 ? " host" : " hosts") +
          " ever scanned" +
          (hpFiltered.length > hp.length
            ? " (map shows the " + hp.length + " riskiest)"
            : "") +
          ". Node size follows finding volume; fill is the worst severity."
        }
      />
      <div className="slicer" role="region" aria-label="Network filters">
        <div className="slicer-row">
          <V.Select
            label="Zone"
            placeholder="All zones"
            filterable={allSubnets.length > 6}
            value={subActive}
            options={[{ value: "__all__", label: "All zones (" + allSubnets.length + ")" }].concat(
              allSubnets.map(function (s) {
                return { value: s, label: s };
              }),
            )}
            onChange={applySubFilter}
          />
          <V.Select
            label="Port"
            placeholder="All ports"
            filterable={allPorts.length > 6}
            value={portActive}
            options={[{ value: "__all__", label: "All ports (" + allPorts.length + ")" }].concat(
              allPorts.map(function (p) {
                return {
                  value: p,
                  label: p === "n/a" ? "No port (n/a)" : "Port " + p,
                };
              }),
            )}
            onChange={applyPortFilter}
          />
          {subActive !== "__all__" ? (
            <V.FilterChip
              field="Zone"
              value={subActive}
              onRemove={function () {
                applySubFilter("__all__");
              }}
            />
          ) : null}
          {portActive !== "__all__" ? (
            <V.FilterChip
              field="Port"
              value={portActive === "n/a" ? "No port" : portActive}
              onRemove={function () {
                applyPortFilter("__all__");
              }}
            />
          ) : null}
          {hasFilter ? (
            <V.Button size="sm" variant="ghost" onClick={resetFilters}>
              Reset filters
            </V.Button>
          ) : null}
        </div>
      </div>
      <section className="grid-side">
        <V.WidgetCard title="Subnet topology" draggable={false}>
          {hp.length ? (
            <V.TopologyMap
              selected={prof ? prof.host : null}
              onSelect={function (ip) {
                sel[1](ip);
              }}
              selectedSubnet={subActive === "__all__" ? null : subActive}
              onSelectSubnet={function (name) {
                applySubFilter(name || "__all__");
              }}
              subnets={Object.keys(subs)
                .sort()
                .map(function (k) {
                  return {
                    name: k,
                    hosts: subs[k],
                  };
                })}
            />
          ) : (
            <V.EmptyState
              title="No hosts match the selected filters."
              hint="Try clearing the zone or port filter to view all mapped hosts."
              action={
                <V.Button size="sm" onClick={resetFilters}>
                  Reset filters
                </V.Button>
              }
            />
          )}
        </V.WidgetCard>
        <V.WidgetCard title="Node intelligence" draggable={false}>
          {prof ? (
            <div className="stack">
              <div className="node-head">
                <span className="node-ip">{prof.host}</span>
                <V.TierBadge tier={prof.tier} short={true} />
              </div>
              <span className="node-sub">
                {prof.device + " · " + prof.os + " · " + prof.owner}
              </span>
              <V.RiskMeter
                host={"Asset risk · " + assetBand(prof.score)}
                score={prof.score}
                max={1000}
              />
              {portActive !== "__all__" ? (
                <span
                  style={{
                    fontSize: "var(--text-xs)",
                    color: "var(--ink-muted)",
                  }}
                >
                  {"Showing " +
                    sortedRows.length +
                    " of " +
                    nOf(prof.rows.length, "finding") +
                    " on " +
                    (portActive === "n/a" ? "no port" : "port " + portActive)}
                </span>
              ) : null}
              {sortedRows.length ? (
                <div
                  className="stack-tight"
                  style={{ maxHeight: 280, overflowY: "auto" }}
                >
                  {visibleRows.map(function (x) {
                    return (
                      <div
                        {...Object.assign(
                          {
                            key: x.id,
                          },
                          openRow(ctx, x.key, "breach-item"),
                        )}
                      >
                        <V.SeverityBadge severity={x.sev} />
                        <span className="breach-name" title={x.name}>{x.name}</span>
                        {/* run 5: the same check on several ports (or, from a web scanner, several URLs on one port) reads
                            as one line repeated; the port and the URL path tell them apart */}
                        {(x.port && String(x.port) !== "0") || x.url ? (
                          <span
                            className="breach-host"
                            title={[x.port && String(x.port) !== "0" ? "port " + x.port : "", x.url || ""].filter(Boolean).join(" ")}
                          >
                            {[x.port && String(x.port) !== "0" ? "port " + x.port : "", x.url || ""].filter(Boolean).join(" ")}
                          </span>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              ) : (
                <span
                  style={{
                    fontSize: "var(--text-sm)",
                    color: "var(--ink-muted)",
                  }}
                >
                  No active findings on this host.
                </span>
              )}
              {sortedRows.length > FINDINGS_CAP ? (
                <V.Button
                  size="sm"
                  variant="ghost"
                  onClick={function () {
                    showAllFor[1](isExpanded ? null : prof.host);
                  }}
                >
                  {isExpanded
                    ? "Show fewer"
                    : "Show all " + nOf(sortedRows.length, "finding")}
                </V.Button>
              ) : null}
              <V.Button
                size="sm"
                onClick={function () {
                  ctx.openHost(prof.host);
                }}
              >
                Open host triage
              </V.Button>
            </div>
          ) : (
            <V.EmptyState
              title={
                hp.length
                  ? "Select a host on the map."
                  : "No hosts match the selected filters."
              }
            />
          )}
        </V.WidgetCard>
      </section>
    </div>
  );
}

/* ================= 7. Re-test ================= */

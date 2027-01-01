import { PageHead } from "@/app/components/PageHead";
import { FirstRun } from "@/app/views/dashboard/FirstRun";
import { SearchBox } from "@/app/components/SearchBox";
import {
  SEV_LABEL,
  count,
  hostLabel,
  tagsOf,
  uniq,
  toolName,
} from "@/app/lib/common";
import {
  canvasToPdfBlob,
  captureCanvas,
  saveFile,
  slug,
} from "@/app/lib/export";
import { EMPTY_FILTERS, biCtx } from "@/app/lib/filters";
import { SavedViews } from "@/app/views/dashboard/SavedViews";
import { byPosition, inGridOrder, packLayout } from "@/app/views/dashboard/layout";
import { WidgetBody } from "@/app/views/dashboard/WidgetBody";
import { WidgetBuilder } from "@/app/views/dashboard/WidgetBuilder";
import { GRID, autoTitle, exposureItems, filteredCsv, historyRows } from "@/app/views/dashboard/utils";
import { Findings } from "@/app/views/findings/Findings";
import { applyFilters } from "@/app/views/findings/utils";
import {
  CHART_LABEL,
  DEFAULT_LAYOUT,
  DEFAULT_WIDGETS,
  DIM_LABEL,
  TEMPLATES,
  TEMPLATE_THUMB,
} from "@/lib/dash";
import { AS_OF } from "@/lib/engine";
import React, { useEffect, useRef, useState } from "react";
import * as V from "@/ui";

/* V-DSH-09: the Auditor keeps its own layout (drag, resize: saved to its prefs) but doesn't build or remove widgets */
var DASH_RO =
  "Read-only: the Security Auditor role can rearrange its own dashboard, not build or remove widgets.";

export function Dashboard(ctx) {
  var f = ctx.filters,
    setF = ctx.setFilters,
    bi = biCtx(ctx);
  /* F4: a removed chip (or Clear all) takes its button away: focus the chip now at that place, else the first
     slicer control, instead of <body> */
  var chipsRef = useRef(null),
    chipAt = useRef(-1),
    slicerRef = useRef(null);
  useEffect(function () {
    if (chipAt.current < 0) return;
    var i = chipAt.current,
      a = document.activeElement;
    chipAt.current = -1;
    if (a && a !== document.body) return;
    var bs = chipsRef.current ? chipsRef.current.querySelectorAll("button") : [],
      t = bs[Math.min(i, bs.length - 1)] || (slicerRef.current && slicerRef.current.querySelector("input, button"));
    if (t) t.focus();
  });
  function set(k, v) {
    var o = Object.assign({}, f);
    o[k] = v;
    setF(o);
  }
  /* one field, or several at once ({ host, severity }: a heatmap cell, D6) */
  function setCross(field, val) {
    var c = Object.assign({}, f.cross),
      m = typeof field === "object" ? field : { [field]: val };
    Object.keys(m).forEach(function (k) {
      if (m[k] == null) delete c[k];
      else c[k] = m[k];
    });
    set("cross", c);
  }
  var rows = applyFilters(ctx.active, f, bi);
  var hist = applyFilters(
    historyRows(ctx),
    f,
    bi,
    null,
    true,
  );
  var hostN = {},
    portN = {};
  ctx.active.forEach(function (x) {
    hostN[x.host] = (hostN[x.host] || 0) + 1;
    var pk = x.port ? String(x.port) : "n/a";
    portN[pk] = (portN[pk] || 0) + 1;
  });
  var tools = uniq(
      ctx.active.map(function (x) {
        return x.tool;
      }),
    ),
    hostsAll = uniq(
      ctx.active.map(function (x) {
        return x.host;
      }),
    ),
    portsAll = uniq(
      ctx.active.map(function (x) {
        return x.port ? String(x.port) : "n/a";
      }),
    );
  var chips = [];
  f.sev.forEach(function (s) {
    chips.push(
      <V.FilterChip
        key={"s" + s}
        field="Severity"
        value={s}
        severity={s.toLowerCase()}
        onRemove={function () {
          set(
            "sev",
            f.sev.filter(function (x) {
              return x !== s;
            }),
          );
        }}
      />,
    );
  });
  f.tools.forEach(function (s) {
    chips.push(
      <V.FilterChip
        key={"t" + s}
        field="Tool"
        value={s}
        onRemove={function () {
          set(
            "tools",
            f.tools.filter(function (x) {
              return x !== s;
            }),
          );
        }}
      />,
    );
  });
  f.hosts.forEach(function (s) {
    chips.push(
      <V.FilterChip
        key={"h" + s}
        field="Host"
        value={s}
        onRemove={function () {
          set(
            "hosts",
            f.hosts.filter(function (x) {
              return x !== s;
            }),
          );
        }}
      />,
    );
  });
  f.ports.forEach(function (s) {
    chips.push(
      <V.FilterChip
        key={"p" + s}
        field="Port"
        value={s}
        onRemove={function () {
          set(
            "ports",
            f.ports.filter(function (x) {
              return x !== s;
            }),
          );
        }}
      />,
    );
  });
  if (f.since !== "All")
    chips.push(
      <V.FilterChip
        key="since"
        field="First seen"
        value={"last " + f.since}
        onRemove={function () {
          set("since", "All");
        }}
      />,
    );
  (f.bus || []).forEach(function (s2) {
    chips.push(
      <V.FilterChip
        key={"bu" + s2}
        field="Business unit"
        value={s2}
        onRemove={function () {
          set(
            "bus",
            f.bus.filter(function (x) {
              return x !== s2;
            }),
          );
        }}
      />,
    );
  });
  [
    ["kev", "CISA KEV"],
    ["kevOverdue", "KEV overdue"],
    ["ransom", "Ransomware"],
    ["zeroday", "0-Day"],
    ["eol", "EOL"],
    ["old", "> 6 months"],
    ["path", "Attack path"],
  ].forEach(function (x) {
    if (f[x[0]])
      chips.push(
        <V.FilterChip
          key={x[0]}
          value={x[1]}
          onRemove={function () {
            set(x[0], false);
          }}
        />,
      );
  });
  if (f.host)
    chips.push(
      <V.FilterChip
        key="hh"
        field="Host"
        value={f.host}
        onRemove={function () {
          set("host", null);
        }}
      />,
    );
  Object.keys(f.cross).forEach(function (k) {
    chips.push(
      <V.FilterChip
        key={"c" + k}
        field={DIM_LABEL[k] || k}
        value={f.cross[k]}
        severity={
          k === "severity" ? String(f.cross[k]).toLowerCase() : undefined
        }
        onRemove={function () {
          setCross(k, null);
        }}
      />,
    );
  });
  if (f.q)
    chips.push(
      <V.FilterChip
        key="q"
        field="Search"
        value={f.q}
        onRemove={function () {
          set("q", "");
        }}
      />,
    );
  function clear() {
    setF(Object.assign({}, EMPTY_FILTERS, { cross: {} }));
  }
  var breach = ctx.active
    .filter(function (x) {
      return x.exploitable || x.kev || x.zeroday;
    })
    .sort(function (a, b) {
      return b.risk - a.risk;
    })
    .slice(0, 10);
  var breached = count(rows, function (x) {
    return x.breached;
  });
  var bd = useState(null),
    builder = bd[0],
    setBuilder = bd[1];
  var gl = useState(false),
    gallery = gl[0],
    setGallery = gl[1];
  var bp = useState("lg"),
    gridBp = bp[0],
    setGridBp = bp[1];
  var dashCtx = {
    ctx: ctx,
    bi: bi,
    f: f,
    setCross: setCross,
  };
  function saveWidget(w) {
    var ws = ctx.dash.widgets.slice(),
      idx = ws.findIndex(function (x) {
        return x.i === w.i;
      }),
      lay = ctx.dash.layout.slice();
    if (idx >= 0) ws[idx] = w;
    else {
      ws.push(w);
      lay.push({
        i: w.i,
        x: 0,
        y: 999,
        w: w.w || 6,
        h: w.h || 8,
      });
    }
    ctx.setDash({
      v: 2,
      widgets: ws,
      layout: lay,
    });
  }
  /* the button alternative to dragging (WCAG 2.5.7, BUG-P11-06): move a widget one place earlier, or step its width */
  function nudgeWidget(id, kind) {
    var lay = ctx.dash.layout.map(function (l) {
      return Object.assign({}, l);
    });
    var order = lay.slice().sort(byPosition);
    var i = order.findIndex(function (l) {
      return l.i === id;
    });
    var me = order[i];
    if (!me) return;
    if (kind === "earlier") {
      if (!i) return;
      order[i] = order[i - 1];
      order[i - 1] = me;
    } else {
      var widths = [4, 6, 8, 12];
      me.w = widths[(widths.indexOf(me.w) + 1) % widths.length] || 6;
    }
    ctx.setDash({ v: 2, widgets: ctx.dash.widgets, layout: packLayout(order) });
  }
  function removeWidget(id) {
    var prev = ctx.dash;
    ctx.setDash({
      v: 2,
      widgets: ctx.dash.widgets.filter(function (x) {
        return x.i !== id;
      }),
      layout: ctx.dash.layout.filter(function (x) {
        return x.i !== id;
      }),
    });
    return prev;
  }
  var Grid = GRID();
  /* the first widget can't move earlier: its button is disabled, not dead */
  var firstWidget = (ctx.dash.layout.slice().sort(byPosition)[0] || {}).i;
  var dated = uniq(
    ctx.batches.map(function (b) {
      return b.date;
    }),
  ).length;
  var latestBatch = ctx.batches[ctx.batches.length - 1];
  var latestLabel =
    (latestBatch && bi.batchLabel[latestBatch.id]) ||
    (latestBatch && latestBatch.label) ||
    "";
  return (
    <div className="page">
      <PageHead
        title="Dashboard"
        sub={(function () {
          /* SA15: no second copy of the date when the label already has it; a long tool list is cut to three
             with the full list on hover (also listed per scan in the Data drawer) */
          var d = latestBatch && latestBatch.date;
          var tl =
            latestBatch && latestBatch.tools && latestLabel.indexOf(latestBatch.tools) < 0
              ? uniq(String(latestBatch.tools).split(/\s*\+\s*/).map(toolName))
              : [];
          return (
            <>
              {"Latest scan: " + latestLabel + (d && latestLabel.indexOf(d) < 0 ? " (" + d + ")" : "")}
              {tl.length ? (
                <span title={tl.length > 3 ? tl.join(", ") : undefined}>
                  {" · " + tl.slice(0, 3).join(", ") + (tl.length > 3 ? " and " + (tl.length - 3) + " more tools" : "")}
                </span>
              ) : null}
              {/* desktop only: phones can't drag or resize widgets */}
              <span className="dash-drag-hint">{". Drag widgets by their header, resize from the corner, click any chart mark to filter."}</span>
            </>
          );
        })()}
        actions={[
          <V.Button
            key="g"
            icon="template"
            restricted={ctx.readOnly}
            restrictedReason={DASH_RO}
            onClick={function () {
              setGallery(true);
            }}
          >
            Templates
          </V.Button>,
          <V.Button
            key="b"
            variant="secondary"
            icon="trend-up"
            restricted={ctx.readOnly}
            restrictedReason={DASH_RO}
            onClick={function () {
              setBuilder({
                i: "w-" + Date.now().toString(36),
                title: "",
                cfg: {
                  chart: "bar",
                  group: "host",
                  measure: "count",
                  topN: 10,
                  sort: "desc",
                },
              });
            }}
          >
            New widget
          </V.Button>,
          <V.DropdownMenu
            key="e"
            label="Export"
            icon="download"
            align="right"
            items={[
              {
                label: "Dashboard as PNG",
                icon: "download",
                hint: "2x",
                onSelect: function () {
                  var el = document.querySelector(".main .page");
                  ctx.toast({
                    title: "Capturing dashboard…",
                    tone: "info",
                  });
                  setTimeout(function () {
                    captureCanvas(
                      el,
                      getComputedStyle(document.body).backgroundColor,
                    )
                      .then(function (cv) {
                        return new Promise(function (res) {
                          cv.toBlob(res, "image/png");
                        });
                      })
                      .then(function (b) {
                        return saveFile(
                          ctx,
                          "vaptlens-dashboard-" +
                            slug(latestLabel) +
                            ".png",
                          b,
                        );
                      })
                      .catch(function (e) {
                        ctx.toast({
                          title: "Couldn't capture the dashboard",
                          message: e.message,
                          tone: "danger",
                        });
                      });
                  }, 60);
                },
              },
              {
                label: "Dashboard as PDF",
                icon: "file",
                hint: ".pdf",
                onSelect: function () {
                  var el = document.querySelector(".main .page");
                  ctx.toast({
                    title: "Building PDF…",
                    tone: "info",
                  });
                  setTimeout(function () {
                    captureCanvas(
                      el,
                      getComputedStyle(document.body).backgroundColor,
                    )
                      .then(function (cv) {
                        return saveFile(
                          ctx,
                          "vaptlens-dashboard-" +
                            slug(latestLabel) +
                            ".pdf",
                          canvasToPdfBlob(cv, true, el),
                        );
                      })
                      .catch(function (e) {
                        ctx.toast({
                          title: "Couldn't build the PDF",
                          message: e.message,
                          tone: "danger",
                        });
                      });
                  }, 60);
                },
              },
              {
                label: "Filtered findings",
                icon: "download",
                hint: ".csv",
                onSelect: function () {
                  saveFile(
                    ctx,
                    "vaptlens-findings-filtered.csv",
                    filteredCsv(rows, ctx),
                  );
                },
              },
              "-",
              {
                label: "Reset layout",
                onSelect: function () {
                  var prev = ctx.dash,
                    tid;
                  ctx.setDash({
                    v: 2,
                    widgets: DEFAULT_WIDGETS,
                    layout: DEFAULT_LAYOUT,
                  });
                  tid = ctx.toast({
                    title: "Layout reset",
                    action: {
                      label: "Undo",
                      onClick: function () {
                        ctx.setDash(prev);
                        ctx.dropToast(tid);
                      },
                    },
                  });
                },
              },
            ]}
          />,
        ]}
      />
      <FirstRun ctx={ctx} />
      <section className="grid-2 breach-row">
        {/* D10: it lists exploitable, KEV and zero-day findings only (breach, above), so the title says so */}
        <V.WidgetCard title="Highest-risk exploitable findings" draggable={false}>
          {breach.length ? (
            <V.BreachList
              onSelect={function (it, i) {
                ctx.openFinding(breach[i].key);
              }}
              items={breach.map(function (x) {
                return {
                  title: x.name,
                  host: hostLabel(x),
                  cve: (x.cves || [])[0],
                  risk: x.risk,
                  severity: x.sev,
                  tags: tagsOf(x)
                    .filter(function (t) {
                      return t !== "exploitable" && t !== "breached";
                    })
                    .slice(0, 2),
                };
              })}
            />
          ) : (
            <V.EmptyState title="No exploitable findings in the latest scan." />
          )}
        </V.WidgetCard>
        <V.WidgetCard title="Threat exposure" draggable={false}>
          <V.ExposureBars
            total={ctx.active.length}
            items={exposureItems(ctx.active)}
          />
        </V.WidgetCard>
      </section>
      <section className="slicer" ref={slicerRef}>
        <div className="slicer-row">
          <SearchBox
            value={f.q}
            onChange={function (v) {
              setF(function (prev) {
                return Object.assign({}, prev, {
                  q: v,
                });
              });
            }}
          />
          <SavedViews
            key="sv"
            filters={f}
            setFilters={setF}
            toast={ctx.toast}
            views={ctx.views}
            setViews={ctx.setViews}
          />
          <V.MultiSelect
            label="Severity"
            value={f.sev}
            onChange={function (v) {
              set("sev", v);
            }}
            options={["critical", "high", "medium", "low", "info"].map(
              function (s) {
                return {
                  value: SEV_LABEL[s],
                  severity: s,
                  count: count(ctx.active, function (x) {
                    return x.sev === s;
                  }),
                };
              },
            )}
          />
          <V.MultiSelect
            label="Tool"
            value={f.tools}
            onChange={function (v) {
              set("tools", v);
            }}
            options={tools.map(function (t) {
              return {
                value: t,
                count: count(ctx.active, function (x) {
                  return x.tool === t;
                }),
              };
            })}
          />
          <V.MultiSelect
            label="Host"
            value={f.hosts}
            onChange={function (v) {
              set("hosts", v);
            }}
            options={hostsAll.map(function (t) {
              return {
                value: t,
                count: hostN[t],
              };
            })}
          />
          <V.MultiSelect
            label="Business unit"
            value={f.bus || []}
            onChange={function (v) {
              set("bus", v);
            }}
            options={uniq(
              ctx.active.map(function (x) {
                return x.bu || "Unassigned";
              }),
            )
              .sort()
              .map(function (t) {
                return {
                  value: t,
                  count: count(ctx.active, function (x) {
                    return (x.bu || "Unassigned") === t;
                  }),
                };
              })}
          />
          <V.MultiSelect
            label="Port"
            value={f.ports}
            onChange={function (v) {
              set("ports", v);
            }}
            options={portsAll
              .sort(function (a, b) {
                return (+a || 1e9) - (+b || 1e9);
              })
              .map(function (t) {
                return {
                  value: t,
                  count: portN[t],
                };
              })}
          />
        </div>
        <div className="slicer-row">
          <V.Toggle
            label="CISA KEV"
            icon="flame"
            checked={f.kev}
            count={count(ctx.active, function (x) {
              return x.kev;
            })}
            onChange={function (v) {
              set("kev", v);
            }}
          />
          <V.Toggle
            label="Ransomware"
            icon="skull"
            checked={f.ransom}
            count={count(ctx.active, function (x) {
              return x.ransomware;
            })}
            onChange={function (v) {
              set("ransom", v);
            }}
          />
          <V.Toggle
            label="0-Day"
            icon="zap"
            checked={f.zeroday}
            count={count(ctx.active, function (x) {
              return x.zeroday;
            })}
            onChange={function (v) {
              set("zeroday", v);
            }}
          />
          <V.Toggle
            label="EOL"
            icon="clock"
            checked={f.eol}
            count={count(ctx.active, function (x) {
              return x.eol;
            })}
            onChange={function (v) {
              set("eol", v);
            }}
          />
          <V.Toggle
            label="Attack path"
            icon="route"
            checked={!!f.path}
            count={count(ctx.active, function (x) {
              return x.onPath;
            })}
            onChange={function (v) {
              set("path", v);
            }}
          />
          <V.Toggle
            label="KEV overdue"
            icon="flame"
            checked={!!f.kevOverdue}
            count={count(ctx.active, function (x) {
              return x.kev && x.kevDue && x.kevDue < AS_OF;
            })}
            onChange={function (v) {
              set("kevOverdue", v);
            }}
          />
          <V.Toggle
            label={"> 6 months"}
            checked={f.old}
            count={count(ctx.active, function (x) {
              return x.ageDays > 180;
            })}
            onChange={function (v) {
              set("old", v);
            }}
          />
          <span className="slicer-since">
            <span className="vl-label">First seen</span>
            <V.SegmentedControl
              label="First seen"
              options={["7 days", "15 days", "30 days", "6 months", "All"]}
              value={f.since}
              onChange={function (v) {
                set("since", v);
              }}
            />
          </span>
        </div>
        {chips.length ? (
          <div
            className="chips"
            role="group"
            aria-label="Filters in use"
            ref={chipsRef}
            onClickCapture={function (e) {
              var bt = (e.target as HTMLElement).closest("button");
              chipAt.current = bt ? [].indexOf.call(chipsRef.current.querySelectorAll("button"), bt) : -1;
            }}
          >
            {chips}
            {chips.length > 1 ? (
              <V.Button variant="ghost" size="sm" onClick={clear}>
                Clear all
              </V.Button>
            ) : null}
          </div>
        ) : null}
      </section>
      <section className="kpis">
        <V.KpiCard
          label="Active findings"
          value={rows.length}
          sub={
            count(rows, function (x) {
              return x.lifecycle === "New";
            }) + " new this scan · click for the list"
          }
          icon="shield"
          onClick={function () {
            ctx.showFindings();
          }}
        />
        <V.KpiCard
          label="Critical"
          value={count(rows, function (x) {
            return x.sev === "critical";
          })}
          tone="critical"
          sub="Click to filter"
          active={f.cross.severity === "Critical"}
          onClick={function () {
            setCross(
              "severity",
              f.cross.severity === "Critical" ? null : "Critical",
            );
          }}
        />
        <V.KpiCard
          label="SLA breached"
          value={breached}
          tone={breached ? "critical" : "ok"}
          sub={
            count(rows, function (x) {
              return x.atRisk;
            }) + " at risk ≤ 7 days"
          }
          icon="clock"
          active={f.cross.slaStatus === "Breached"}
          onClick={function () {
            setCross(
              "slaStatus",
              f.cross.slaStatus === "Breached" ? null : "Breached",
            );
          }}
        />
        <V.KpiCard
          label="Hosts affected"
          value={
            uniq(
              rows.map(function (x) {
                return x.host;
              }),
            ).length
          }
          sub={
            uniq(
              rows.map(function (x) {
                return x.subnet;
              }),
            ).length + " subnets · open Assets"
          }
          icon="server"
          onClick={function () {
            ctx.go("assets");
          }}
        />
      </section>
      {Grid ? (
        <Grid
          className={gridBp === "sm" ? "dash-grid is-sm" : "dash-grid"}
          layouts={{
            lg: ctx.dash.layout,
          }}
          breakpoints={{
            lg: 900,
            sm: 0,
          }}
          cols={{
            lg: 12,
            sm: 1,
          }}
          rowHeight={36}
          margin={[
            16, 16,
          ]} /* = --gap-grid, so dashboard gutters match every other view */
          containerPadding={[0, 0]}
          draggableHandle=".vl-card-head"
          draggableCancel="button, a, input, select"
          compactType="vertical"
          isResizable={gridBp !== "sm"}
          onBreakpointChange={function (nextBp) {
            setGridBp(nextBp);
          }}
          onLayoutChange={function (cur, all) {
            if (all && all.lg && all.lg.length === ctx.dash.widgets.length) {
              var norm = function (arr) {
                return arr
                  .slice()
                  .sort(function (a, b) {
                    return a.i < b.i ? -1 : a.i > b.i ? 1 : 0;
                  })
                  .map(function (l) {
                    return [l.i, l.x, l.y, l.w, l.h];
                  });
              };
              var changed =
                JSON.stringify(norm(all.lg)) !==
                JSON.stringify(norm(ctx.dash.layout));
              if (changed)
                ctx.setDash({
                  v: 2,
                  widgets: ctx.dash.widgets,
                  layout: all.lg.map(function (l) {
                    return {
                      i: l.i,
                      x: l.x,
                      y: l.y,
                      w: l.w,
                      h: l.h,
                    };
                  }),
                });
            }
          }}
        >
          {/* DOM order follows the grid, so screen readers and Tab read what is on screen */}
          {inGridOrder(ctx.dash.widgets, ctx.dash.layout).map(function (w) {
            return (
              <div
                key={w.i}
                data-grid={
                  ctx.dash.layout.find(function (l) {
                    return l.i === w.i;
                  }) || {
                    x: 0,
                    y: 999,
                    w: 6,
                    h: 8,
                  }
                }
              >
                <V.WidgetCard
                  title={w.title || autoTitle(w.cfg)}
                  actions={[
                    <button
                      key="up"
                      type="button"
                      className="vl-icon-btn w-btn"
                      aria-label={"Move " + (w.title || autoTitle(w.cfg)) + " earlier"}
                      title={w.i === firstWidget ? "Already the first widget" : "Move earlier"}
                      disabled={w.i === firstWidget}
                      onClick={function () {
                        nudgeWidget(w.i, "earlier");
                      }}
                    >
                      <V.Icon name="arrow-up" size={14} />
                    </button>,
                    gridBp === "sm" ? null : (
                      <button
                        key="w"
                        type="button"
                        className="vl-icon-btn w-btn"
                        aria-label={"Change the width of " + (w.title || autoTitle(w.cfg))}
                        title="Change width"
                        onClick={function () {
                          nudgeWidget(w.i, "width");
                        }}
                      >
                        <V.Icon name="columns" size={14} />
                      </button>
                    ),
                    <button
                      key="e"
                      type="button"
                      className="vl-icon-btn w-btn"
                      disabled={ctx.readOnly}
                      title={ctx.readOnly ? DASH_RO : "Edit widget"}
                      aria-label={"Edit " + (w.title || "widget")}
                      onClick={function () {
                        setBuilder(JSON.parse(JSON.stringify(w)));
                      }}
                    >
                      <V.Icon name="ellipsis" size={14} />
                    </button>,
                    <button
                      key="x"
                      type="button"
                      className="vl-icon-btn w-btn"
                      disabled={ctx.readOnly}
                      title={ctx.readOnly ? DASH_RO : "Remove widget"}
                      aria-label={"Remove " + (w.title || "widget")}
                      onClick={function () {
                        var prevD = removeWidget(w.i),
                          tid;
                        tid = ctx.toast({
                          action: {
                            label: "Undo",
                            onClick: function () {
                              ctx.setDash(prevD);
                              ctx.dropToast(tid);
                            },
                          },
                          title: "Widget removed",
                          message: w.title || autoTitle(w.cfg),
                        });
                      }}
                    >
                      <V.Icon name="x" size={14} />
                    </button>,
                  ]}
                >
                  <WidgetBody
                    widgetId={w.i}
                    cfg={w.cfg}
                    rows={rows}
                    hist={hist}
                    dc={dashCtx}
                  />
                </V.WidgetCard>
              </div>
            );
          })}
        </Grid>
      ) : (
        <V.Banner tone="warn" title="Layout engine didn't load">
          Widgets can't be arranged in this view.
        </V.Banner>
      )}
      {ctx.dash.widgets.length === 0 ? (
        <V.EmptyState
          title="No widgets on the canvas."
          action={
            <V.Button
              size="sm"
              onClick={function () {
                setGallery(true);
              }}
            >
              Add from templates
            </V.Button>
          }
        />
      ) : null}
      <Findings
        ctx={ctx}
        rows={rows}
        onClear={clear}
        title={"Findings · " + rows.length}
      />
      {builder ? (
        <WidgetBuilder
          widget={builder}
          rows={rows}
          hist={hist}
          dc={dashCtx}
          onClose={function () {
            setBuilder(null);
          }}
          onSave={function (w) {
            saveWidget(w);
            setBuilder(null);
            ctx.toast({
              title: "Widget saved",
              message: w.title || autoTitle(w.cfg),
            });
          }}
        />
      ) : null}
      {gallery ? (
        <V.Modal
          title="Template gallery"
          subtitle={
            TEMPLATES.length +
            " security widgets. Click one to add it to the bottom of the canvas."
          }
          width="900px"
          onClose={function () {
            setGallery(false);
          }}
        >
          <div className="tpl-grid">
            {TEMPLATES.map(function (t) {
              var locked = t.needsDates && dated < 2;
              return (
                <V.TemplateCard
                  key={t.key}
                  title={t.title}
                  description={t.description}
                  chart={
                    TEMPLATE_THUMB[t.cfg.chart] ||
                    (t.cfg.chart === "treemap" ? "heatmap" : "bar")
                  }
                  chartLabel={CHART_LABEL[t.cfg.chart]}
                  locked={locked}
                  lockReason="Needs at least 2 dated scan batches."
                  onAdd={function () {
                    saveWidget({
                      i: "w-" + t.key + "-" + Date.now().toString(36),
                      title: t.title,
                      cfg: t.cfg,
                      w: t.w,
                      h: t.h,
                    });
                    setGallery(false);
                    setGallery(false);
                    setTimeout(function () {
                      var els = document.querySelectorAll(
                        ".dash-grid .react-grid-item",
                      );
                      var last = els[els.length - 1];
                      if (last)
                        last.scrollIntoView({
                          behavior: "smooth",
                          block: "center",
                        });
                    }, 200);
                    ctx.toast({
                      title: t.title + " added",
                      message: "Scrolled to it at the end of the canvas.",
                    });
                  }}
                />
              );
            })}
          </div>
        </V.Modal>
      ) : null}
    </div>
  );
}

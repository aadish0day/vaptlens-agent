import React, { useEffect, useRef, useState } from "react";
import { ChartLegend } from "@/ui/ChartLegend";
import { Icon } from "@/ui/Icon";
import { SEV_LABEL, SEV_ORDER, cx, kbd, useSel } from "@/ui/core";

var SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

function clampZoom(z) {
  return Math.min(5, Math.max(0.5, Math.round(z * 100) / 100));
}

function shortIp(ip) {
  var s = String(ip || "");
  return s.length > 22 ? s.slice(0, 20) + "…" : s;
}

function hostLayout(hosts, baseAngle) {
  var list = hosts || [],
    n = list.length;
  if (!n) return { items: [], clusterR: 30 };
  if (n <= 7) {
    var r0 = 48,
      step = n === 1 ? 0 : Math.min(Math.PI / 4.5, (Math.PI * 1.15) / (n - 1));
    return {
      clusterR: r0 + 16,
      items: list.map(function (hst, j) {
        var b = baseAngle + (j - (n - 1) / 2) * step;
        return { hst: hst, dx: r0 * Math.cos(b), dy: r0 * Math.sin(b) };
      }),
    };
  }
  var usableArc = Math.PI * 1.72,
    items = [],
    idx = 0,
    k = 0,
    lastR = 48;
  while (idx < n) {
    var ringR = 48 + k * 28,
      cap = Math.max(7, Math.floor((usableArc * ringR) / 27)),
      m = Math.min(n - idx, cap),
      ringStep = usableArc / m,
      stagger = m > 1 && k % 2 === 1 ? ringStep * 0.25 : 0;
    for (var j = 0; j < m; j++) {
      var b =
        m === 1
          ? baseAngle
          : baseAngle - ((m - 1) * ringStep) / 2 + j * ringStep + stagger;
      items.push({
        hst: list[idx + j],
        dx: ringR * Math.cos(b),
        dy: ringR * Math.sin(b),
      });
    }
    lastR = ringR;
    idx += m;
    k++;
  }
  return { items: items, clusterR: lastR + 16 };
}

function estimateClusterR(n) {
  if (!n) return 30;
  if (n <= 7) return 64;
  var usableArc = Math.PI * 1.72,
    idx = 0,
    k = 0,
    lastR = 48;
  while (idx < n) {
    var ringR = 48 + k * 28,
      cap = Math.max(7, Math.floor((usableArc * ringR) / 27));
    lastR = ringR;
    idx += Math.min(n - idx, cap);
    k++;
  }
  return lastR + 16;
}

function placeSubnets(subnets, CX, CY) {
  var N = subnets.length;
  if (!N) return [];
  var radii = subnets.map(function (s) {
    return estimateClusterR((s.hosts || []).length);
  });
  var maxC = radii.reduce(function (m, r) {
    return Math.max(m, r);
  }, 48);
  if (N === 1) {
    var rOne = Math.max(115, radii[0] + 42);
    return [{ idx: 0, sx: CX, sy: CY - rOne, a: -Math.PI / 2 }];
  }
  var singleR = Math.max(
    125,
    maxC + 44,
    (maxC + 22) / Math.sin(Math.PI / N),
  );
  if (N <= 9 && singleR <= 265) {
    return subnets.map(function (_s, i) {
      var a = (i / N) * Math.PI * 2 - Math.PI / 2;
      return {
        idx: i,
        sx: CX + singleR * Math.cos(a),
        sy: CY + singleR * Math.sin(a),
        a: a,
      };
    });
  }
  /* Concentric subnet rings when subnets.length >= 8 and dense/wide or >= 10 */
  var placed = [],
    cursor = 0,
    ringIdx = 0,
    prevR = 0,
    prevMaxC = 0,
    cap = Math.min(7, Math.max(4, Math.ceil(N * 0.4)));
  while (cursor < N) {
    var count = Math.min(N - cursor, cap),
      chunkMaxC = 48;
    for (var c = 0; c < count; c++) {
      chunkMaxC = Math.max(chunkMaxC, radii[cursor + c]);
    }
    var minAng =
      count <= 1 ? 0 : (chunkMaxC + 22) / Math.sin(Math.PI / count);
    var ringR =
      ringIdx === 0
        ? Math.max(135, chunkMaxC + 46, minAng)
        : Math.max(prevR + prevMaxC + chunkMaxC + 54, minAng);
    var offset = (ringIdx % 2) * (Math.PI / Math.max(1, count));
    for (var j = 0; j < count; j++) {
      var a = (j / count) * Math.PI * 2 - Math.PI / 2 + offset;
      placed.push({
        idx: cursor + j,
        sx: CX + ringR * Math.cos(a),
        sy: CY + ringR * Math.sin(a),
        a: a,
      });
    }
    prevR = ringR;
    prevMaxC = chunkMaxC;
    cursor += count;
    ringIdx++;
    cap += 4;
  }
  return placed;
}

/* ---------- TopologyMap ---------- */
export function TopologyMap(props) {
  var subnets = props.subnets || [];
  var sel = useSel(props);
  var subSt = useState(props.selectedSubnet || null);
  var curSub = props.onSelectSubnet
    ? props.selectedSubnet == null
      ? null
      : props.selectedSubnet
    : subSt[0];
  var zoomSt = useState(1);
  var panSt = useState({ x: 0, y: 0 });
  var labelsSt = useState(false);
  var dragSt = useState(false);
  var focusSubSt = useState(null);
  var svgRef = useRef(null);
  var dragRef = useRef({
    active: false,
    startX: 0,
    startY: 0,
    panX: 0,
    panY: 0,
    moved: false,
  });
  var justDraggedRef = useRef(false);
  var viewRef = useRef({
    bx: 0,
    by: 0,
    bw: 640,
    bh: 480,
    vw: 640,
    vh: 480,
    vx: 0,
    vy: 0,
    zoom: 1,
  });

  function toggleSubnet(name) {
    if (props.static) return;
    var next = curSub === name ? null : name;
    if (props.onSelectSubnet) props.onSelectSubnet(next);
    else subSt[1](next);
  }

  var CX = 320,
    CY = 240;
  var placements = placeSubnets(subnets, CX, CY);
  var totalHosts = subnets.reduce(function (acc, s) {
    return acc + (s.hosts ? s.hosts.length : 0);
  }, 0);

  var minX = CX - 60,
    maxX = CX + 60,
    minY = CY - 60,
    maxY = CY + 60;
  var nodes = [],
    links = [],
    groups = [];

  placements.forEach(function (pl) {
    var i = pl.idx,
      s = subnets[i],
      sx = pl.sx,
      sy = pl.sy,
      a = pl.a;
    var lay = hostLayout(s.hosts, a),
      clusterR = lay.clusterR;
    var lblDist = clusterR + 16,
      lx = sx + lblDist * Math.cos(a),
      ly = sy + lblDist * Math.sin(a) + 4;
    var anchor: "start" | "middle" | "end" =
      Math.abs(Math.cos(a)) < 0.3
        ? "middle"
        : Math.cos(a) > 0
          ? "start"
          : "end";

    minX = Math.min(minX, sx - clusterR - 20, lx - (anchor === "end" ? 110 : anchor === "middle" ? 55 : 10));
    maxX = Math.max(maxX, sx + clusterR + 20, lx + (anchor === "start" ? 110 : anchor === "middle" ? 55 : 10));
    minY = Math.min(minY, sy - clusterR - 20, ly - 18);
    maxY = Math.max(maxY, sy + clusterR + 20, ly + 18);

    var isSubSel = curSub === s.name,
      subDim = curSub && !isSubSel,
      nHosts = (s.hosts || []).length;

    links.push(
      <line
        key={"l" + i}
        className="vl-topo-link"
        x1={CX}
        y1={CY}
        x2={sx}
        y2={sy}
        style={subDim ? { opacity: 0.3 } : undefined}
      />,
    );

    groups.push(
      <g
        key={"s" + i}
        role="button"
        tabIndex={0}
        aria-pressed={!!isSubSel}
        aria-label={
          "Zone " +
          s.name +
          ", " +
          nHosts +
          (nHosts === 1 ? " host" : " hosts")
        }
        style={{
          cursor: "pointer",
          outline: "none",
          opacity: subDim ? 0.45 : 1,
        }}
        onFocus={function (e) {
          var vis = true;
          try {
            vis = e.currentTarget.matches(":focus-visible");
          } catch (_err) {}
          if (vis) focusSubSt[1](s.name);
        }}
        onBlur={function () {
          focusSubSt[1](function (prev) {
            return prev === s.name ? null : prev;
          });
        }}
        onClick={function () {
          if (justDraggedRef.current) return;
          toggleSubnet(s.name);
        }}
        onKeyDown={kbd(function () {
          toggleSubnet(s.name);
        })}
      >
        <circle className="vl-topo-subnet" cx={sx} cy={sy} r={14} />
        {isSubSel ? (
          <circle cx={sx} cy={sy} r={18} className="vl-topo-ring" />
        ) : null}
        {focusSubSt[0] === s.name ? (
          <circle
            cx={sx}
            cy={sy}
            r={20}
            fill="none"
            stroke="var(--focus-ring)"
            strokeWidth={2}
          />
        ) : null}
        <title>
          {s.name +
            " · " +
            nHosts +
            (nHosts === 1 ? " host" : " hosts") +
            " (click to filter)"}
        </title>
      </g>,
      /* the label sits outside the button, so the button is only the zone's circle and nothing covers it;
         a click on the label still filters (mouse only: the button above carries the name) (BUG-P00-07) */
      <text
        key={"sl" + i}
        className="vl-topo-label"
        x={lx}
        y={ly}
        textAnchor={anchor}
        aria-hidden="true"
        style={{ cursor: "pointer", opacity: subDim ? 0.45 : 1 }}
        onClick={function () {
          if (justDraggedRef.current) return;
          toggleSubnet(s.name);
        }}
      >
        {s.name}
      </text>,
    );

    var topIp = null,
      topScore = -1;
    (s.hosts || []).forEach(function (hst) {
      var sc =
        (SEV_RANK[hst.severity] || 0) * 100000 + (hst.count || 0);
      if (sc > topScore) {
        topScore = sc;
        topIp = hst.ip;
      }
    });

    lay.items.forEach(function (item, j) {
      var hst = item.hst,
        hx = sx + item.dx,
        hy = sy + item.dy;
      var r = Math.min(12, 6 + Math.log2((hst.count || 0) + 1) * 2);
      links.push(
        <line
          key={"h" + i + "-" + j}
          className="vl-topo-hlink"
          x1={sx}
          y1={sy}
          x2={hx}
          y2={hy}
          style={subDim ? { opacity: 0.25 } : undefined}
        />,
      );
      var on = sel[0] === hst.ip,
        dim = (sel[0] && !on) || subDim;
      var showNodeLabel =
        labelsSt[0] ||
        zoomSt[0] >= 1.45 ||
        on ||
        totalHosts <= 10 ||
        (subnets.length <= 10 && hst.ip === topIp);
      nodes.push(
        <g
          key={hst.ip}
          className={cx("vl-topo-host", on && "is-sel", dim && "is-dim")}
          tabIndex={0}
          role="button"
          aria-pressed={!!on}
          aria-label={
            hst.ip + ", " + hst.count + " findings, worst " + hst.severity
          }
          onClick={function () {
            if (justDraggedRef.current) return;
            sel[1](hst.ip);
          }}
          onKeyDown={kbd(function () {
            sel[1](hst.ip);
          })}
        >
          <circle
            cx={hx}
            cy={hy}
            r={r}
            className={"vl-fill-" + (hst.severity || "info")}
          />
          {on ? (
            <circle cx={hx} cy={hy} r={r + 4} className="vl-topo-ring" />
          ) : null}
          {showNodeLabel ? (
            <text
              x={hx}
              y={hy + r + 10}
              textAnchor="middle"
              className="vl-topo-label"
              style={{
                fontSize: 9,
                pointerEvents: "none",
                paintOrder: "stroke",
                stroke: "var(--canvas)",
                strokeWidth: 3,
                strokeLinejoin: "round",
              }}
            >
              {shortIp(hst.ip)}
            </text>
          ) : null}
          <title>{hst.ip + " · " + hst.count + " findings"}</title>
        </g>,
      );
    });
  });

  /* Fit base viewBox preserving 4:3 aspect ratio */
  var pad = 20,
    rawW = Math.max(640, maxX - minX + pad * 2),
    rawH = Math.max(480, maxY - minY + pad * 2),
    bw = rawW,
    bh = rawH;
  if (bw / bh < 640 / 480) bw = bh * (640 / 480);
  else bh = bw * (480 / 640);
  var midX = (minX + maxX) / 2,
    midY = (minY + maxY) / 2,
    bx = midX - bw / 2,
    by = midY - bh / 2;

  var zoom = zoomSt[0],
    pan = panSt[0],
    vw = bw / zoom,
    vh = bh / zoom,
    vx = bx + (bw - vw) / 2 + pan.x,
    vy = by + (bh - vh) / 2 + pan.y;

  viewRef.current = {
    bx: bx,
    by: by,
    bw: bw,
    bh: bh,
    vw: vw,
    vh: vh,
    vx: vx,
    vy: vy,
    zoom: zoom,
  };

  useEffect(function () {
    var el = svgRef.current;
    if (!el) return;
    function onWheel(e) {
      e.preventDefault();
      var rect = el.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      var v = viewRef.current,
        factor = e.deltaY < 0 ? 1.15 : 1 / 1.15,
        nextZoom = clampZoom(v.zoom * factor);
      if (Math.abs(nextZoom - v.zoom) < 0.001) return;
      var rx = (e.clientX - rect.left) / rect.width,
        ry = (e.clientY - rect.top) / rect.height,
        worldX = v.vx + rx * v.vw,
        worldY = v.vy + ry * v.vh,
        nextVw = v.bw / nextZoom,
        nextVh = v.bh / nextZoom,
        nextVx = worldX - rx * nextVw,
        nextVy = worldY - ry * nextVh,
        baseVx = v.bx + (v.bw - nextVw) / 2,
        baseVy = v.by + (v.bh - nextVh) / 2;
      zoomSt[1](nextZoom);
      panSt[1]({ x: nextVx - baseVx, y: nextVy - baseVy });
    }
    el.addEventListener("wheel", onWheel, { passive: false });
    return function () {
      el.removeEventListener("wheel", onWheel);
    };
  }, []);

  function stepZoom(factor) {
    zoomSt[1](function (z) {
      return clampZoom(z * factor);
    });
  }

  function resetView() {
    zoomSt[1](1);
    panSt[1]({ x: 0, y: 0 });
  }

  return (
    <div className="vl-topo">
      <div
        className="row-wrap"
        style={{
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "var(--space-2)",
          gap: "var(--space-2)",
        }}
      >
        <span
          style={{
            fontSize: "var(--text-xs)",
            color: "var(--ink-muted)",
          }}
        >
          {subnets.length +
            (subnets.length === 1 ? " zone" : " zones") +
            " · " +
            totalHosts +
            (totalHosts === 1 ? " host" : " hosts") +
            " · drag to pan, scroll to zoom"}
        </span>
        <div
          className="row-wrap"
          style={{ alignItems: "center", gap: "var(--space-1)" }}
        >
          <button
            type="button"
            className="vl-btn vl-btn-ghost vl-btn-sm"
            aria-label="Zoom out"
            title="Zoom out"
            disabled={zoom <= 0.5}
            onClick={function () {
              stepZoom(1 / 1.35);
            }}
          >
            <Icon name="minus" size={14} />
          </button>
          <span
            aria-live="polite"
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: "var(--text-xs)",
              color: "var(--ink-muted)",
              minWidth: 42,
              textAlign: "center",
            }}
          >
            {Math.round(zoom * 100) + "%"}
          </span>
          <button
            type="button"
            className="vl-btn vl-btn-ghost vl-btn-sm"
            aria-label="Zoom in"
            title="Zoom in"
            disabled={zoom >= 5}
            onClick={function () {
              stepZoom(1.35);
            }}
          >
            <Icon name="plus" size={14} />
          </button>
          <button
            type="button"
            className="vl-btn vl-btn-ghost vl-btn-sm"
            aria-label="Reset zoom and pan"
            title="Reset zoom and pan"
            disabled={zoom === 1 && pan.x === 0 && pan.y === 0}
            onClick={resetView}
          >
            <Icon name="rotate-ccw" size={14} />
            Reset
          </button>
          <button
            type="button"
            className={cx(
              "vl-btn vl-btn-sm",
              labelsSt[0] ? "vl-btn-secondary" : "vl-btn-ghost",
            )}
            aria-pressed={labelsSt[0]}
            onClick={function () {
              labelsSt[1](function (v) {
                return !v;
              });
            }}
          >
            <Icon name="tag" size={14} />
            Labels
          </button>
        </div>
      </div>
      <svg
        ref={svgRef}
        viewBox={
          vx.toFixed(1) +
          " " +
          vy.toFixed(1) +
          " " +
          vw.toFixed(1) +
          " " +
          vh.toFixed(1)
        }
        width="100%"
        role="group"
        aria-label="Subnet topology"
        style={{
          maxWidth: "100%",
          overflow: "hidden",
          touchAction: "none",
          cursor: dragSt[0] ? "grabbing" : "grab",
          borderRadius: "var(--radius-md)",
        }}
        onPointerDown={function (e) {
          if (e.button !== 0) return;
          justDraggedRef.current = false;
          dragRef.current = {
            active: true,
            startX: e.clientX,
            startY: e.clientY,
            panX: panSt[0].x,
            panY: panSt[0].y,
            moved: false,
          };
        }}
        onPointerMove={function (e) {
          var d = dragRef.current;
          if (!d.active) return;
          var dx = e.clientX - d.startX,
            dy = e.clientY - d.startY;
          if (!d.moved && Math.hypot(dx, dy) > 4) {
            d.moved = true;
            dragSt[1](true);
            try {
              e.currentTarget.setPointerCapture(e.pointerId);
            } catch (_err) {}
          }
          if (!d.moved || !svgRef.current) return;
          var rect = svgRef.current.getBoundingClientRect();
          if (!rect.width || !rect.height) return;
          var v = viewRef.current;
          panSt[1]({
            x: d.panX - dx * (v.vw / rect.width),
            y: d.panY - dy * (v.vh / rect.height),
          });
        }}
        onPointerUp={function (e) {
          if (dragRef.current.moved) {
            justDraggedRef.current = true;
            setTimeout(function () {
              justDraggedRef.current = false;
            }, 0);
          }
          dragRef.current.active = false;
          dragSt[1](false);
          try {
            if (e.currentTarget.hasPointerCapture(e.pointerId)) {
              e.currentTarget.releasePointerCapture(e.pointerId);
            }
          } catch (_err) {}
        }}
        onPointerCancel={function () {
          dragRef.current.active = false;
          dragSt[1](false);
        }}
      >
        {links}
        {groups}
        <g>
          <circle className="vl-topo-core" cx={CX} cy={CY} r={22} />
          <text
            className="vl-topo-core-t"
            x={CX}
            y={CY + 4}
            textAnchor="middle"
          >
            SCAN
          </text>
        </g>
        {nodes}
      </svg>
      <ChartLegend
        items={SEV_ORDER.map(function (s) {
          return {
            label: SEV_LABEL[s],
            severity: s,
          };
        })}
      />
    </div>
  );
}

/* ---------- TemplateCard ---------- */

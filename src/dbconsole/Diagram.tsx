import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import * as V from "@/ui";
import { useReduced } from "@/ui/motion";
import { api, fmtN, tableHash, type ForeignKey, type TableInfo } from "./api";

type Col = { name: string; type: string; pk: boolean };
type T = { schema: string; name: string; kind: string; columns: Col[] };
type FK = ForeignKey & { schema: string; name: string };
type S = { tables: T[]; foreignKeys: FK[] };
type Box = { k: string; t: T; x: number; y: number; h: number; shown: Col[]; more: number };

/* geometry, in diagram units (1 = 1px at 100%) */
const W = 248, HEAD = 40, ROW = 24, PAD_B = 6, GAP_X = 136, GAP_Y = 28, MARGIN = 48, MAX_COLS = 12;
const key = (s: string, n: string) => s + "." + n;

/* Related tables in layers, left → right: a table sits one layer right of every table it references.
   Each layer is ordered by the average position of its neighbours (one sweep each way) to cut crossings,
   and centred vertically. Tables with no foreign keys either way go in a packed grid underneath. */
function layout(s: S, showLoose: boolean) {
  const parents = new Map<string, Set<string>>(), children = new Map<string, Set<string>>();
  for (const fk of s.foreignKeys) {
    const c = key(fk.schema, fk.name), p = key(fk.refSchema, fk.refTable);
    if (c === p) continue;
    (parents.get(c) || parents.set(c, new Set()).get(c)!).add(p);
    (children.get(p) || children.set(p, new Set()).get(p)!).add(c);
  }
  const byKey = new Map(s.tables.map((t) => [key(t.schema, t.name), t]));
  const related = s.tables.filter((t) => parents.has(key(t.schema, t.name)) || children.has(key(t.schema, t.name)));
  const loose = s.tables.filter((t) => !related.includes(t));

  const level = new Map<string, number>();
  const depth = (k: string, seen: Set<string>): number => {
    if (level.has(k)) return level.get(k)!;
    if (seen.has(k)) return 0; // cycle: break it here
    seen.add(k);
    const d = Math.max(-1, ...[...(parents.get(k) || [])].map((p) => depth(p, seen))) + 1;
    level.set(k, d);
    return d;
  };
  const layers: string[][] = [];
  for (const t of related) {
    const k = key(t.schema, t.name);
    (layers[depth(k, new Set())] ||= []).push(k);
  }
  const pos = new Map<string, number>();
  const index = () => layers.forEach((l) => l.forEach((k, i) => pos.set(k, i)));
  const bary = (k: string, nb: Map<string, Set<string>>) => {
    const n = [...(nb.get(k) || [])].filter((x) => pos.has(x));
    return n.length ? n.reduce((a, x) => a + pos.get(x)!, 0) / n.length : pos.get(k)!;
  };
  layers.forEach((l) => l.sort());
  index();
  for (let i = 1; i < layers.length; i++) (layers[i].sort((a, b) => bary(a, parents) - bary(b, parents)), index());
  for (let i = layers.length - 2; i >= 0; i--) (layers[i].sort((a, b) => bary(a, children) - bary(b, children)), index());

  const box = (k: string, x: number, y: number): Box => {
    const t = byKey.get(k)!;
    const more = Math.max(0, t.columns.length - MAX_COLS);
    const shown = more ? t.columns.slice(0, MAX_COLS) : t.columns;
    return { k, t, x, y, h: HEAD + (shown.length + (more ? 1 : 0)) * ROW + PAD_B, shown, more };
  };
  /* a layer taller than CAP wraps into extra columns, so a hub with many children stays on screen */
  const boxes = new Map<string, Box>();
  const hOf = (k: string) => box(k, 0, 0).h;
  const CAP = Math.max(900, ...related.map((t) => hOf(key(t.schema, t.name))));
  const cols: { keys: string[]; h: number; gapBefore: number }[] = [];
  layers.forEach((l, i) => {
    let cur: { keys: string[]; h: number; gapBefore: number } | null = null;
    for (const k of l) {
      const h = hOf(k);
      if (!cur || cur.h + GAP_Y + h > CAP) cols.push((cur = { keys: [], h: -GAP_Y, gapBefore: !cur && i ? GAP_X : 40 }));
      cur.keys.push(k);
      cur.h += h + GAP_Y;
    }
  });
  const tall = Math.max(0, ...cols.map((c) => c.h));
  let x = MARGIN;
  cols.forEach((c, i) => {
    if (i) x += c.gapBefore;
    let y = MARGIN + (tall - c.h) / 2;
    for (const k of c.keys) {
      const b = box(k, x, y);
      boxes.set(k, b);
      y += b.h + GAP_Y;
    }
    x += W;
  });
  let width = Math.max(x + MARGIN, MARGIN * 2 + W);
  let height = related.length ? MARGIN + tall + MARGIN : MARGIN;

  /* loose tables: shortest-column packing, at least as wide as the graph */
  let looseTop = 0;
  if (showLoose && loose.length) {
    looseTop = height + (related.length ? 24 : 0);
    const n = Math.max(Math.min(5, loose.length), Math.floor((width - MARGIN * 2 + 40) / (W + 40)));
    const colY = Array(n).fill(looseTop + 36);
    for (const t of loose) {
      const c = colY.indexOf(Math.min(...colY));
      const b = box(key(t.schema, t.name), MARGIN + c * (W + 40), colY[c]);
      boxes.set(b.k, b);
      colY[c] += b.h + GAP_Y;
    }
    width = Math.max(width, MARGIN * 2 + n * (W + 40) - 40);
    height = Math.max(...colY) + MARGIN - GAP_Y;
  }
  return { boxes, width, height, related: related.length, loose: loose.length, looseTop, parents, children };
}

const rowY = (b: Box, col: string) => {
  const i = b.shown.findIndex((c) => c.name === col);
  return b.y + HEAD + (i < 0 ? b.shown.length : i) * ROW + ROW / 2; // hidden column: the "+N more" row
};
const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

export function DiagramView(props: { tables: TableInfo[] }) {
  const [s, setS] = useState<S | null>(null);
  const [err, setErr] = useState("");
  const [showLoose, setShowLoose] = useState(() => localStorage.getItem("dbc-diagram-loose") !== "0");
  const [hover, setHover] = useState("");
  const [picked, setPicked] = useState("");
  const [view, setViewState] = useState({ x: 0, y: 0, k: 1 });
  const reduced = useReduced();
  /* `now` is what is drawn, `goal` is where an eased zoom is heading; panning moves both at once */
  const now = useRef(view), goal = useRef(view), raf = useRef(0);
  useEffect(() => () => cancelAnimationFrame(raf.current), []);
  function setView(next: typeof view | ((v: typeof view) => typeof view)) {
    const v = typeof next === "function" ? next(now.current) : next;
    cancelAnimationFrame(raf.current);
    raf.current = 0;
    now.current = goal.current = v;
    setViewState(v);
  }
  function easeTo(t: typeof view) {
    goal.current = t;
    if (reduced) return setView(t);
    if (raf.current) return; // a frame is already queued; it will read the new goal
    const tick = () => {
      const c = now.current, gl = goal.current;
      const n = { k: c.k + (gl.k - c.k) * 0.3, x: c.x + (gl.x - c.x) * 0.3, y: c.y + (gl.y - c.y) * 0.3 };
      const done = Math.abs(gl.k - n.k) < 0.002 && Math.abs(gl.x - n.x) < 0.5 && Math.abs(gl.y - n.y) < 0.5;
      now.current = done ? gl : n;
      setViewState(now.current);
      raf.current = done ? 0 : requestAnimationFrame(tick);
    };
    raf.current = requestAnimationFrame(tick);
  }
  const host = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);
  const fitted = useRef(false);

  const load = () => {
    setErr("");
    api<S>("schema").then(setS, (e) => setErr(e.message));
  };
  useEffect(load, []);
  const g = useMemo(() => (s ? layout(s, showLoose) : null), [s, showLoose]);
  const est = useMemo(() => new Map(props.tables.map((t) => [key(t.schema, t.name), t.est])), [props.tables]);

  /* Fit shows everything; the first view keeps text readable (≥ 60%) and starts at the top */
  const MIN_K = 0.1; /* SA20: 20% left a 39-table schema wider than a phone */
  function fit(minK = MIN_K, ease = true) {
    const el = host.current;
    if (!el || !g) return;
    const k = Math.min(1, Math.max(minK, Math.min(el.clientWidth / g.width, el.clientHeight / g.height)));
    const t = { k, x: Math.max(0, (el.clientWidth - g.width * k) / 2), y: Math.max(0, (el.clientHeight - g.height * k) / 2) };
    if (ease) easeTo(t);
    else setView(t); // the first view just appears
  }
  useLayoutEffect(() => {
    if (g && !fitted.current) (fitted.current = true), fit(0.6, false);
  }, [g]); // eslint-disable-line react-hooks/exhaustive-deps

  /* zoom around a point (screen coords inside the canvas); repeated steps build on the eased target */
  function zoomAt(f: number, cx?: number, cy?: number) {
    const el = host.current!, v = goal.current;
    const k = Math.min(2, Math.max(MIN_K, v.k * f));
    const px = cx ?? el.clientWidth / 2, py = cy ?? el.clientHeight / 2;
    easeTo({ k, x: px - ((px - v.x) * k) / v.k, y: py - ((py - v.y) * k) / v.k });
  }
  useEffect(() => {
    const el = host.current;
    if (!el) return;
    /* mouse wheel zooms at the cursor (as in most diagram tools); Shift+wheel pans sideways.
       deltaMode 1 = lines (Firefox), 2 = pages; each event is capped so a fast spin stays controlled. */
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const unit = e.deltaMode === 1 ? 33 : e.deltaMode === 2 ? el.clientHeight : 1;
      const dx = e.deltaX * unit, dy = e.deltaY * unit;
      if (e.shiftKey && !e.ctrlKey) return setView((v) => ({ ...v, x: v.x - (dx || dy) }));
      const r = el.getBoundingClientRect();
      const d = Math.max(-120, Math.min(120, dy));
      zoomAt(Math.exp(-d * (e.ctrlKey ? 0.01 : 0.002)), e.clientX - r.left, e.clientY - r.top); // ctrlKey = trackpad pinch: small deltas, more gain
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  });

  if (err) return <V.StateView kind="error" title="Couldn’t load the schema" action={<V.Button icon="refresh" onClick={load}>Try again</V.Button>}>{err}</V.StateView>;
  if (!s || !g) return <div className="dbc-center"><V.Spinner size={20} label="Loading schema" showLabel /></div>;
  if (!s.tables.length) return <V.StateView kind="empty" title="No tables yet">Create one with the + next to the table search.</V.StateView>;

  /* focus: the hovered or picked table, its neighbours and their lines; everything else dims */
  const focus = hover || picked;
  const near = new Set<string>(focus ? [focus, ...(g.parents.get(focus) || []), ...(g.children.get(focus) || [])] : []);
  const edges = s.foreignKeys
    .map((fk, i) => {
      const a = g.boxes.get(key(fk.schema, fk.name)), b = g.boxes.get(key(fk.refSchema, fk.refTable));
      if (!a || !b) return null;
      const y1 = rowY(a, fk.columns[0]), y2 = rowY(b, fk.refColumns[0]);
      const on = !!focus && (a.k === focus || b.k === focus);
      let d: string, x1: number, x2: number;
      if (a === b) {
        x1 = x2 = a.x + W;
        d = `M${x1},${y1} C${x1 + 48},${y1} ${x1 + 48},${y2} ${x2},${y2}`;
      } else {
        x1 = a.x;
        x2 = b.x + W;
        const dx = Math.max(56, Math.abs(x1 - x2) / 2);
        d = `M${x1},${y1} C${x1 - dx},${y1} ${x2 + dx},${y2} ${x2},${y2}`;
      }
      const label = `${fk.name}.${fk.columns.join(", ")} → ${fk.refTable}.${fk.refColumns.join(", ")}`;
      return { i, d, x1, y1, x2, y2, on, label, self: a === b };
    })
    .filter(Boolean) as { i: number; d: string; x1: number; y1: number; x2: number; y2: number; on: boolean; label: string; self: boolean }[];

  let dot = 24 * view.k; // dot grid moves with the diagram but never packs tighter than 16px
  while (dot < 16) dot *= 2;

  return (
    <>
      <div className="dbc-ph">
        <h2>Schema diagram</h2>
        <span className="dbc-meta dbc-faint">
          {fmtN(s.tables.length)} tables · {fmtN(s.foreignKeys.length)} foreign keys
        </span>
      </div>
      <div className="dbc-toolbar dbc-dgbar">
        <V.Checkbox
          label={`Show tables without relations (${g.loose})`}
          checked={showLoose}
          onChange={(on) => {
            localStorage.setItem("dbc-diagram-loose", on ? "1" : "0");
            fitted.current = false;
            setShowLoose(on);
          }}
        />
        <span className="dbc-dglegend dbc-hide-sm" aria-hidden="true">
          <V.Icon name="key" size={12} /> primary key
          <V.Icon name="link" size={12} /> foreign key
        </span>
        <span className="dbc-grow" />
        <span className="dbc-faint dbc-hide-sm dbc-dghint">Scroll to zoom · drag to pan</span>
        <V.ButtonGroup>
          <V.IconButton icon="minus" variant="secondary" label="Zoom out" onClick={() => zoomAt(1 / 1.25)} />
          <span className="dbc-zoom" aria-live="polite">{Math.round(view.k * 100)}%</span>
          <V.IconButton icon="plus" variant="secondary" label="Zoom in" onClick={() => zoomAt(1.25)} />
        </V.ButtonGroup>
        <V.Button icon="maximize" onClick={() => fit()}>Fit</V.Button>
      </div>
      <div
        ref={host}
        className={"dbc-canvas" + (drag.current ? " is-dragging" : "")}
        tabIndex={0}
        role="application"
        aria-roledescription="schema diagram"
        aria-label="Schema diagram. Scroll to zoom, drag or use the arrow keys to pan, plus and minus to zoom, 0 to fit. Tab to a table and press Enter to open it."
        onPointerDown={(e) => {
          if ((e.target as Element).closest("a")) return;
          drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
          (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
          setPicked("");
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (d) setView((v) => ({ ...v, x: d.vx + e.clientX - d.x, y: d.vy + e.clientY - d.y }));
        }}
        onScroll={(e) => {
          /* focusing a table scrolls the clipped canvas natively; turn that into a pan instead */
          const el = e.currentTarget, dx = el.scrollLeft, dy = el.scrollTop;
          if (!dx && !dy) return;
          el.scrollLeft = el.scrollTop = 0;
          setView((v) => ({ ...v, x: v.x - dx, y: v.y - dy }));
        }}
        onPointerUp={() => (drag.current = null)}
        onPointerCancel={() => (drag.current = null)}
        onKeyDown={(e) => {
          const step = 64;
          const m: Record<string, () => void> = {
            "+": () => zoomAt(1.25), "=": () => zoomAt(1.25), "-": () => zoomAt(1 / 1.25), "0": () => fit(),
            ArrowLeft: () => setView((v) => ({ ...v, x: v.x + step })), ArrowRight: () => setView((v) => ({ ...v, x: v.x - step })),
            ArrowUp: () => setView((v) => ({ ...v, y: v.y + step })), ArrowDown: () => setView((v) => ({ ...v, y: v.y - step })),
            Escape: () => setPicked(""),
          };
          if (e.target === e.currentTarget && m[e.key]) (e.preventDefault(), m[e.key]());
        }}
      >
        <svg width="100%" height="100%" className={focus ? "has-focus" : ""}>
          <defs>
            <pattern id="dbc-dots" width={dot} height={dot} patternUnits="userSpaceOnUse" x={view.x} y={view.y}>
              <circle cx={1} cy={1} r={1} className="dbc-dot" />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#dbc-dots)" />
          <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
            {g.loose && showLoose ? (
              <text x={MARGIN} y={g.looseTop + 12} className="dbc-dg-section">
                Tables without relations · {g.loose}
              </text>
            ) : null}
            {edges.map((e) => (
              <g key={e.i} className={"dbc-edge" + (e.on ? " is-on" : "")}>
                <path d={e.d}><title>{e.label}</title></path>
                <circle cx={e.x1} cy={e.y1} r={3.5} />
                <line x1={e.x2 + 6} y1={e.y2 - 6} x2={e.x2 + 6} y2={e.y2 + 6} />
              </g>
            ))}
            {[...g.boxes.values()].map((b) => {
              const fkCols = new Set(s.foreignKeys.filter((f) => key(f.schema, f.name) === b.k).map((f) => f.columns[0]));
              const rows = est.get(b.k);
              const dim = focus && !near.has(b.k);
              return (
                <a
                  key={b.k}
                  href={tableHash(b.t.schema, b.t.name)}
                  className={"dbc-node" + (focus === b.k ? " is-focus" : "") + (dim ? " is-dim" : "")}
                  onMouseEnter={() => setHover(b.k)}
                  onMouseLeave={() => setHover("")}
                  onFocus={() => setPicked(b.k)}
                  aria-label={`${b.t.schema}.${b.t.name}, ${b.t.columns.length} columns${rows != null ? `, about ${fmtN(rows)} rows` : ""}`}
                >
                  <rect x={b.x} y={b.y} width={W} height={b.h} className="dbc-node-box" />
                  <path d={`M${b.x},${b.y + HEAD} h${W}`} className="dbc-node-rule" />
                  <text x={b.x + 14} y={b.y + HEAD / 2} className="dbc-node-title">
                    {b.t.schema !== "public" ? <tspan className="dbc-node-faint">{b.t.schema}.</tspan> : null}
                    {clip(b.t.name, b.t.schema !== "public" ? 16 : 24)}
                  </text>
                  <text x={b.x + W - 14} y={b.y + HEAD / 2} className="dbc-node-meta">
                    {b.t.kind === "v" || b.t.kind === "m" ? "view" : rows != null ? "~" + fmtN(rows) : ""}
                  </text>
                  {b.shown.map((c, i) => {
                    const y = b.y + HEAD + i * ROW;
                    const fk = fkCols.has(c.name);
                    return (
                      <g key={c.name} className={c.pk ? "is-pk" : fk ? "is-fk" : ""}>
                        {c.pk || fk ? (
                          <g transform={`translate(${b.x + 12},${y + ROW / 2 - 6})`}>
                            <V.Icon name={c.pk ? "key" : "link"} size={12} />
                          </g>
                        ) : null}
                        <text x={b.x + 32} y={y + ROW / 2} className="dbc-node-col">{clip(c.name, 19)}</text>
                        <text x={b.x + W - 14} y={y + ROW / 2} className="dbc-node-type">{clip(c.type, 14)}</text>
                      </g>
                    );
                  })}
                  {b.more ? (
                    <text x={b.x + 32} y={b.y + HEAD + b.shown.length * ROW + ROW / 2} className="dbc-node-faint">
                      +{b.more} more columns
                    </text>
                  ) : null}
                </a>
              );
            })}
          </g>
        </svg>
        {!g.related && !showLoose ? (
          <div className="dbc-dgempty">
            <V.StateView kind="empty" size="sm" title="No foreign keys yet">Add one from a table’s Structure tab, or show the tables without relations.</V.StateView>
          </div>
        ) : null}
      </div>
    </>
  );
}

import React, { useMemo, useState } from "react";
import * as V from "@/ui";
import { fmtN } from "./api";

/* EXPLAIN (FORMAT JSON) output: { Plan, "Planning Time"?, "Execution Time"? } */
export type PlanNode = Record<string, any> & { "Node Type": string; Plans?: PlanNode[] };
export type Plan = { Plan: PlanNode; "Planning Time"?: number; "Execution Time"?: number };

/* Below a Gather, Actual Loops counts the processes running the node at once (workers + leader), and the times are
   per-process averages: divide by the process count to get wall time instead of summed CPU time. */
const procs = new WeakMap<PlanNode, number>();
export function markParallel(n: PlanNode, p = 1) {
  if (p > 1) procs.set(n, p);
  // ponytail: assumes the leader participates; with parallel_leader_participation=off the divisor is one too high
  const q = /^Gather/.test(n["Node Type"]) ? (n["Workers Launched"] ?? n["Workers Planned"] ?? 0) + 1 : p;
  for (const c of n.Plans || []) markParallel(c, q);
}
const total = (n: PlanNode) => ((n["Actual Total Time"] ?? 0) * (n["Actual Loops"] ?? 1)) / (procs.get(n) ?? 1);
/* time spent in this node alone (children subtracted), for finding the slow step. InitPlans run separately. */
export const self = (n: PlanNode) => Math.max(0, total(n) - (n.Plans || []).reduce((a, c) => a + (c["Parent Relationship"] === "InitPlan" ? 0 : total(c)), 0));
const selfCost = (n: PlanNode) => Math.max(0, (n["Total Cost"] ?? 0) - (n.Plans || []).reduce((a, c) => a + (c["Parent Relationship"] === "InitPlan" ? 0 : c["Total Cost"] ?? 0), 0));
function slowest(n: PlanNode): PlanNode {
  return (n.Plans || []).map(slowest).reduce((a, b) => (self(b) > self(a) ? b : a), n);
}
/* estimate vs actual: Plan Rows is per loop, like Actual Rows. Off = more than 10× either way; never-run nodes skipped */
function misestimate(n: PlanNode) {
  if (n["Actual Rows"] == null || !n["Actual Loops"]) return 0;
  const est = Math.max(n["Plan Rows"] ?? 0, 1), act = Math.max(n["Actual Rows"], 1);
  const f = act / est;
  return f > 10 || f < 0.1 ? f : 0;
}
const onText = (n: PlanNode) =>
  [n["Relation Name"] && (n.Schema && n.Schema !== "public" ? n.Schema + "." : "") + n["Relation Name"] + (n.Alias && n.Alias !== n["Relation Name"] ? " " + n.Alias : ""), n["Index Name"] && "index " + n["Index Name"], n["CTE Name"] && "CTE " + n["CTE Name"], n["Function Name"] && n["Function Name"] + "()"]
    .filter(Boolean)
    .join(" · ");
const title = (n: PlanNode) => (n["Partial Mode"] && n["Partial Mode"] !== "Simple" ? n["Partial Mode"] + " " : "") + n["Node Type"] + (n["Join Type"] && /Join|Nested Loop/.test(n["Node Type"]) && n["Join Type"] !== "Inner" ? " " + n["Join Type"] : "");

/* Graph geometry: every box has the same size; leaves get consecutive columns (post-order) and a parent sits centred
   over its first and last child, so boxes on one level never overlap and children are always below their parent. */
export const BOX = { w: 232, h: 104, gx: 24, gy: 48, pad: 16 };
export type PlanBox = { n: PlanNode; x: number; y: number; depth: number; parent: number };
export function layoutPlan(root: PlanNode) {
  const boxes: PlanBox[] = [];
  let leaf = 0;
  const walk = (n: PlanNode, depth: number, parent: number): number => {
    const i = boxes.push({ n, x: 0, y: BOX.pad + depth * (BOX.h + BOX.gy), depth, parent }) - 1;
    const kids = (n.Plans || []).map((c) => walk(c, depth + 1, i));
    boxes[i].x = kids.length ? (boxes[kids[0]].x + boxes[kids[kids.length - 1]].x) / 2 : BOX.pad + leaf++ * (BOX.w + BOX.gx);
    return i;
  };
  walk(root, 0, -1);
  const depth = Math.max(...boxes.map((b) => b.depth));
  return { boxes, width: BOX.pad * 2 + leaf * BOX.w + (leaf - 1) * BOX.gx, height: BOX.pad * 2 + (depth + 1) * BOX.h + depth * BOX.gy };
}

export function PlanView(props: { plan: Plan }) {
  const { plan } = props;
  const analyzed = plan.Plan["Actual Total Time"] != null;
  const hot = useMemo(() => (markParallel(plan.Plan), analyzed ? slowest(plan.Plan) : null), [plan, analyzed]);
  const [mode, setMode] = useState(() => (typeof matchMedia === "function" && matchMedia("(max-width: 767px)").matches ? "Tree" : "Graph"));
  return (
    <div className="dbc-plan">
      <div className="dbc-planhead">
        <p className="dbc-faint">
          {analyzed
            ? `Planning ${plan["Planning Time"]?.toFixed(2)} ms · execution ${plan["Execution Time"]?.toFixed(2)} ms. The statement ran inside a transaction that was rolled back.`
            : "Estimated plan: the query did not run. Tick Analyze for real row counts and timings."}
        </p>
        <V.SegmentedControl label="Plan view" options={["Graph", "Tree"]} value={mode} onChange={setMode} />
      </div>
      {mode === "Graph" ? (
        <Graph plan={plan} hot={hot} analyzed={analyzed} />
      ) : (
        <ul className="dbc-plantree">
          <Node n={plan.Plan} hot={hot} analyzed={analyzed} />
        </ul>
      )}
    </div>
  );
}

function Graph(props: { plan: Plan; hot: PlanNode | null; analyzed: boolean }) {
  const { plan, hot, analyzed } = props;
  const g = useMemo(() => layoutPlan(plan.Plan), [plan]);
  const [sel, setSel] = useState<number | null>(null);
  /* share bar: self time of the whole run (or self cost of the root's cost when only estimated) */
  const whole = analyzed ? plan["Execution Time"] || total(plan.Plan) || 1 : plan.Plan["Total Cost"] || 1;
  const picked = sel == null ? null : g.boxes[sel];
  return (
    <>
      <div className="dbc-pgraph" tabIndex={-1}>
        <div className="dbc-pgraph-in" style={{ width: g.width, height: g.height }}>
          <svg className="dbc-pedges" width={g.width} height={g.height} aria-hidden="true">
            {g.boxes.map((b, i) => {
              if (b.parent < 0) return null;
              const p = g.boxes[b.parent], x1 = p.x + BOX.w / 2, y1 = p.y + BOX.h, x2 = b.x + BOX.w / 2, y2 = b.y, my = y1 + BOX.gy / 2;
              const side = b.n["Parent Relationship"] === "InitPlan" || b.n["Parent Relationship"] === "SubPlan";
              return <path key={i} className={side ? "is-sub" : ""} d={`M${x1},${y1} V${my} H${x2} V${y2}`} />;
            })}
          </svg>
          {g.boxes.map((b, i) => {
            const n = b.n, off = analyzed ? misestimate(n) : 0, never = analyzed && n["Actual Loops"] === 0;
            const share = Math.min(1, (analyzed ? self(n) : selfCost(n)) / whole);
            const on = onText(n), rel = n["Subplan Name"] || (n["Parent Relationship"] === "InitPlan" || n["Parent Relationship"] === "SubPlan" ? n["Parent Relationship"] : "");
            return (
              <button
                key={i}
                type="button"
                className={"dbc-pbox" + (hot === n && self(n) > 0 ? " is-hot" : "") + (sel === i ? " is-sel" : "") + (never ? " is-never" : "")}
                style={{ left: b.x, top: b.y, width: BOX.w, height: BOX.h }}
                aria-pressed={sel === i}
                onClick={() => setSel(sel === i ? null : i)}
                title={title(n) + (on ? " on " + on : "")}
              >
                <span className="dbc-pbox-name">
                  <b>{title(n)}</b>
                  {rel ? <span className="dbc-faint"> {rel}</span> : null}
                </span>
                <span className="dbc-pbox-on dbc-faint">
                  {hot === n && self(n) > 0 ? <b className="dbc-pbox-hot">slowest step{on ? " · " : ""}</b> : null}
                  {on || (hot === n && self(n) > 0 ? "" : "\u00a0")}
                </span>
                <span className="dbc-pbox-rows">
                  est {fmtN(n["Plan Rows"])}
                  {analyzed ? (
                    never ? (
                      <span> · never executed</span>
                    ) : (
                      <span className={off ? "is-warn" : ""}>
                        {" "}
                        · actual {fmtN(n["Actual Rows"])}
                        {off ? ` (${off > 1 ? Math.round(off) + "× more" : Math.round(1 / off) + "× fewer"})` : ""}
                      </span>
                    )
                  ) : null}
                  {n["Actual Loops"] > 1 ? ` × ${fmtN(n["Actual Loops"])}` : ""}
                </span>
                <span className="dbc-pbox-share">
                  <span className="dbc-pbar" aria-hidden="true">
                    <span style={{ width: share * 100 + "%" }} />
                  </span>
                  <span>{analyzed ? self(n).toFixed(2) + " ms" : "cost " + Math.round(selfCost(n))} · {Math.round(share * 100)}%</span>
                </span>
              </button>
            );
          })}
        </div>
      </div>
      {picked ? <Props n={picked.n} onClose={() => setSel(null)} /> : <p className="dbc-faint dbc-phint">Select a step to see all its properties. {analyzed ? "The bar is the step’s share of the execution time, children excluded." : "The bar is the step’s share of the estimated cost."}</p>}
    </>
  );
}

/* every property EXPLAIN reported for one step (child plans left out) */
function Props(props: { n: PlanNode; onClose: () => void }) {
  const entries = Object.entries(props.n).filter(([k]) => k !== "Plans");
  return (
    <section className="dbc-pprops" aria-label={"Properties of " + props.n["Node Type"]}>
      <div className="dbc-pprops-head">
        <b>{title(props.n)}</b>
        <V.Button size="sm" variant="ghost" icon="x" onClick={props.onClose}>
          Close
        </V.Button>
      </div>
      <dl>
        {entries.map(([k, v]) => (
          <React.Fragment key={k}>
            <dt>{k}</dt>
            <dd>{typeof v === "object" ? (Array.isArray(v) && v.every((x) => typeof x !== "object") ? v.join(", ") : JSON.stringify(v)) : String(v)}</dd>
          </React.Fragment>
        ))}
      </dl>
    </section>
  );
}

function Node(props: { n: PlanNode; hot: PlanNode | null; analyzed: boolean }) {
  const { n, analyzed } = props;
  const on = onText(n);
  const cond = n["Index Cond"] || n["Hash Cond"] || n["Merge Cond"] || n["Join Filter"] || n.Filter;
  const actual = analyzed ? (n["Actual Rows"] ?? 0) * (n["Actual Loops"] ?? 1) : null;
  const off = analyzed && misestimate(n);
  return (
    <li>
      <div className={"dbc-pnode" + (props.hot === n && self(n) > 0 ? " is-hot" : "")}>
        <div className="dbc-pname">
          <b>{n["Node Type"]}</b>
          {n["Join Type"] && n["Node Type"].includes("Join") ? <span className="dbc-faint"> {n["Join Type"]}</span> : null}
          {on ? <span className="dbc-faint"> on {on}</span> : null}
          {props.hot === n && self(n) > 0 ? <span className="dbc-badge is-signal">slowest step</span> : null}
        </div>
        {cond ? <code>{cond}</code> : null}
        <div className="dbc-pstats">
          <span title="Estimated rows (per loop)">est {fmtN(n["Plan Rows"])} rows</span>
          {actual != null ? <span className={off ? "is-warn" : ""} title={off ? "The estimate is off by more than 10×: try ANALYZE on the table" : "Actual rows (all loops)"}>actual {fmtN(actual)}</span> : null}
          {analyzed ? <span title="Time in this step, children excluded">{self(n).toFixed(2)} ms</span> : null}
          {n["Actual Loops"] > 1 ? <span>{fmtN(n["Actual Loops"])} loops</span> : null}
          <span title="Planner cost (startup..total)">cost {n["Startup Cost"]}..{n["Total Cost"]}</span>
          {n["Shared Hit Blocks"] != null && (n["Shared Hit Blocks"] || n["Shared Read Blocks"]) ? <span title="Shared buffers hit / read from disk">buffers {fmtN(n["Shared Hit Blocks"])} hit · {fmtN(n["Shared Read Blocks"])} read</span> : null}
        </div>
      </div>
      {n.Plans?.length ? (
        <ul>
          {n.Plans.map((c, i) => <Node key={i} n={c} hot={props.hot} analyzed={analyzed} />)}
        </ul>
      ) : null}
    </li>
  );
}

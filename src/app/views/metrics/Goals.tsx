import { Field } from "@/app/auth/Field";
import { SEV_LABEL, nowIso, uniq } from "@/app/lib/common";
import { Sel } from "@/app/views/dashboard/Sel";
import { addDays } from "@/app/views/findings/utils";
import { GOAL_METRICS, goalStatus, goalValue } from "@/app/views/metrics/goals";
import { SEV } from "@/lib/data";
import { AS_OF, localDay } from "@/lib/engine";
import React, { useEffect, useState } from "react";
import * as V from "@/ui";

export function Goals(p) {
  var ctx = p.ctx,
    ed = useState(null),
    targetRaw = useState("");
  function openEd(goal) {
    ed[1](goal);
    targetRaw[1](
      goal ? String(goal.target != null ? goal.target : 0) : "",
    );
  }
  /* goals without a starting point get one now, so progress can move */
  useEffect(function () {
    if (ctx.readOnly) return;
    if (
      ctx.goals.some(function (g) {
        return g.baseline == null;
      })
    )
      ctx.setGoals(
        ctx.goals.map(function (g) {
          return g.baseline != null
            ? g
            : Object.assign({}, g, {
                baseline: goalValue(g, ctx),
                baselineAt: nowIso(),
              });
        }),
      );
  }, []);
  function blank() {
    return {
      id: "g-" + Date.now().toString(36),
      name: "",
      type: "time",
      metric: "count",
      target: 0,
      due: addDays(AS_OF || localDay(), 30),
      filter: {
        sev: ["critical"],
      },
      createdAt: nowIso(),
      createdBy: ctx.me.username,
    };
  }
  function save(g) {
    if (!g.name.trim() || (g.type === "time" && !g.due)) return;
    var rawT = targetRaw[0].trim(),
      parsedTarget = rawT === "" ? 0 : Math.max(0, Number(rawT));
    if (!isFinite(parsedTarget)) parsedTarget = 0;
    var gSave = Object.assign({}, g, {
      target: parsedTarget,
    });
    var cur = goalValue(gSave, ctx),
      old = ctx.goals.find(function (x) {
        return x.id === gSave.id;
      });
    var same =
      old &&
      old.metric === gSave.metric &&
      JSON.stringify(old.filter || {}) === JSON.stringify(gSave.filter || {});
    var n = Object.assign({}, gSave, {
      baselineAt: same && gSave.baselineAt ? gSave.baselineAt : nowIso(),
      baseline: same && gSave.baseline != null ? gSave.baseline : cur,
      due: gSave.type === "continuous" ? null : gSave.due,
    });
    ctx.setGoals(
      old
        ? ctx.goals.map(function (x) {
            return x.id === gSave.id ? n : x;
          })
        : ctx.goals.concat([n]),
    );
    ctx.log("GOAL", "Saved: " + gSave.name + " (target " + gSave.target + ")");
    openEd(null);
  }
  var g = ed[0];
  function setF(k, v) {
    var n = JSON.parse(JSON.stringify(g));
    if (v === "" || v == null || v === false || (Array.isArray(v) && !v.length))
      delete n.filter[k];
    else n.filter[k] = v;
    ed[1](n);
  }
  var bus = uniq(
    ctx.active
      .map(function (x) {
        return x.bu;
      })
      .filter(Boolean),
  );
  return (
    <V.WidgetCard
      title={"Goals · " + ctx.goals.length}
      draggable={false}
      actions={
        ctx.readOnly ? null : (
          <V.Button
            size="sm"
            icon="plus"
            onClick={function () {
              openEd(blank());
            }}
          >
            New goal
          </V.Button>
        )
      }
    >
      {g ? (
        <div className="dt-box goal-ed">
          <div className="eng-grid">
            <Field
              label="Goal"
              input={{
                value: g.name,
                placeholder:
                  "e.g. Zero critical findings on tier-1 assets by Q4",
                onChange: function (e) {
                  ed[1](
                    Object.assign({}, g, {
                      name: e.target.value,
                    }),
                  );
                },
              }}
            />
            <Sel
              label="Type"
              value={g.type}
              options={[
                ["time", "Time-bound (deadline)"],
                ["continuous", "Continuous (always hold)"],
              ]}
              onChange={function (v) {
                ed[1](
                  Object.assign({}, g, {
                    type: v,
                    due:
                      v === "time"
                        ? g.due || addDays(AS_OF || localDay(), 30)
                        : g.due,
                  }),
                );
              }}
            />
            <Sel
              label="Measure"
              value={g.metric}
              options={GOAL_METRICS}
              onChange={function (v) {
                ed[1](
                  Object.assign({}, g, {
                    metric: v,
                  }),
                );
              }}
            />
            <Field
              label="Target"
              input={{
                type: "number",
                min: 0,
                value: targetRaw[0],
                onChange: function (e) {
                  var raw = e.target.value;
                  targetRaw[1](raw);
                  if (raw.trim() !== "") {
                    var parsed = Number(raw);
                    if (isFinite(parsed) && parsed >= 0) {
                      ed[1](
                        Object.assign({}, g, {
                          target: parsed,
                        }),
                      );
                    }
                  }
                },
                onBlur: function () {
                  var raw = targetRaw[0].trim();
                  var parsed = raw === "" ? 0 : Math.max(0, Number(raw));
                  if (!isFinite(parsed)) parsed = 0;
                  targetRaw[1](String(parsed));
                  ed[1](
                    Object.assign({}, g, {
                      target: parsed,
                    }),
                  );
                },
              }}
            />
            {g.type === "time" ? (
              <Field
                label="Deadline"
                input={{
                  type: "date",
                  value: g.due || "",
                  min: AS_OF,
                  onChange: function (e) {
                    ed[1](
                      Object.assign({}, g, {
                        due: e.target.value,
                      }),
                    );
                  },
                }}
              />
            ) : (
              <span />
            )}
            {g.metric === "count" || g.metric === "breached" ? (
              <div className="wb-field eng-wide">
                <span className="vl-label">Which findings</span>
                <div className="row-wrap">
                  {SEV.map(function (s2) {
                    var on = (g.filter.sev || []).indexOf(s2) >= 0;
                    return (
                      <V.Checkbox
                        key={s2}
                        label={SEV_LABEL[s2]}
                        severity={s2}
                        checked={on}
                        onChange={function () {
                          var l = (g.filter.sev || []).filter(function (x) {
                            return x !== s2;
                          });
                          if (!on) l.push(s2);
                          setF("sev", l);
                        }}
                      />
                    );
                  })}
                  <V.Checkbox
                    label="CISA KEV"
                    checked={!!g.filter.kev}
                    onChange={function (v) {
                      setF("kev", v);
                    }}
                  />
                  <V.Checkbox
                    label="On attack path"
                    checked={!!g.filter.path}
                    onChange={function (v) {
                      setF("path", v);
                    }}
                  />
                </div>
                <div className="row-wrap">
                  <Sel
                    label="Business unit"
                    value={g.filter.bu || ""}
                    options={[["", "Any"]].concat(
                      bus.map(function (b) {
                        return [b, b];
                      }),
                    )}
                    onChange={function (v) {
                      setF("bu", v);
                    }}
                  />
                  <Sel
                    label="Tier"
                    value={String(g.filter.tier || "")}
                    options={[
                      ["", "Any"],
                      ["1", "Tier 1"],
                      ["2", "Tier 2"],
                      ["3", "Tier 3"],
                    ]}
                    onChange={function (v) {
                      setF("tier", v);
                    }}
                  />
                </div>
              </div>
            ) : null}
          </div>
          <p className="rule-desc">
            {"Now: " +
              (goalValue(g, ctx) == null ? "—" : goalValue(g, ctx)) +
              " → target " +
              (targetRaw[0].trim() === "" ? "—" : g.target) +
              (g.type === "time"
                ? g.due
                  ? g.due < AS_OF
                    ? " · that deadline has passed, pick a later one"
                    : " by " + g.due
                  : " (pick deadline)"
                : " (continuous)")}
          </p>
          <div className="row-wrap">
            <V.Button
              size="sm"
              onClick={function () {
                openEd(null);
              }}
            >
              Cancel
            </V.Button>
            <V.Button
              size="sm"
              variant="primary"
              disabled={
                !g.name.trim() ||
                (g.type === "time" && (!g.due || g.due < AS_OF)) /* a typed past date would be MISSED at once (BUG-P05-15) */
              }
              onClick={function () {
                save(g);
              }}
            >
              Save goal
            </V.Button>
          </div>
        </div>
      ) : null}
      {ctx.goals.length ? (
        <div className="goal-list">
          {ctx.goals.map(function (x) {
            var s2 = goalStatus(x, ctx);
            return (
              <div
                key={x.id}
                className={
                  "goal goal-" + s2.status.toLowerCase().replace(/\s+/g, "-")
                }
              >
                <div className="goal-h">
                  <V.Icon name="target" size={14} />
                  <div className="up-main">
                    <span className="up-name">{x.name}</span>
                    <span className="up-meta">
                      {(GOAL_METRICS.find(function (m) {
                        return m[0] === x.metric;
                      }) || ["", ""])[1] +
                        " · " +
                        (x.due ? "due " + x.due : "continuous")}
                    </span>
                  </div>
                  <span className="goal-v">
                    {(s2.value == null ? "—" : s2.value) + " / " + x.target}
                  </span>
                  <span className="goal-st">{s2.status}</span>
                </div>
                <div className="camp-bar">
                  <span
                    style={{
                      ["--pct" as any]: s2.pct + "%",
                    }}
                  />
                </div>
                {ctx.readOnly ? null : (
                  <div className="row-wrap">
                    <button
                      type="button"
                      className="up-edit"
                      aria-label={"Edit " + x.name}
                      onClick={function () {
                        openEd(JSON.parse(JSON.stringify(x)));
                      }}
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      className="up-edit"
                      aria-label={"Delete " + x.name}
                      onClick={function () {
                        if (ed[0] && ed[0].id === x.id) openEd(null);
                        ctx.setGoals(
                          ctx.goals.filter(function (y) {
                            return y.id !== x.id;
                          }),
                        );
                        ctx.listUndo(
                          ctx.setGoals,
                          x,
                          "Goal " + x.name + " deleted",
                        );
                        ctx.log("GOAL", "Deleted " + x.name);
                      }}
                    >
                      Delete
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <V.EmptyState
          title="No goals yet."
          hint={
            'Set a time-bound target ("zero KEV findings by 31 Oct") or a continuous one ("SLA compliance stays ≥ 90%") and track it here.'
          }
        />
      )}
    </V.WidgetCard>
  );
}

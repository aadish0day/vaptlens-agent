import { Rules } from "@/app/automation/Rules";
import { PageHead } from "@/app/components/PageHead";
import {
  COLS,
  fmtTime,
  hostLabel,
  nowIso,
  store,
  tagsOf,
} from "@/app/lib/common";
import { TopFixes } from "@/app/views/attack/TopFixes";
import { Campaigns } from "@/app/views/remediation/Campaigns";
import { TEAMS } from "@/lib/data";
import { topFixes } from "@/lib/engine";
import React, { useEffect, useRef, useState } from "react";
import * as V from "@/ui";
import { AnimatePresence, LayoutGroup, motion } from "motion/react";
import { LEAVE, NONE, useReduced } from "@/ui/motion";

/* a moved card flies to its new column, the rest close the gap (interior.dev reorder-list / filter-grid) */
var CARD = { type: "spring", stiffness: 520, damping: 40, mass: 0.6 } as const;
var SEV_ORDER = ["critical", "high", "medium", "low", "info"];
var COL_CAP = 60;

function byPriority(x, y) {
  return (
    SEV_ORDER.indexOf(x.sev) - SEV_ORDER.indexOf(y.sev) || y.risk - x.risk
  );
}

/* ================= 5. Remediation ================= */
export function Remediation(ctx) {
  var a = ctx.active.slice().sort(byPriority);
  var ad = useState(false),
    q = useState(""),
    teamF = useState("All"),
    colLim = useState({}),
    live = useState(""),
    rt = useState(function () {
      return store("vaptlens.remTab") || "Board";
    });
  function setTab(t) {
    rt[1](t);
    store("vaptlens.remTab", t);
  }
  useEffect(function () {
    function on(e) {
      if (e.detail) rt[1](e.detail);
    }
    window.addEventListener("vl-remtab", on);
    return function () {
      window.removeEventListener("vl-remtab", on);
    };
  }, []);
  var reduced = useReduced();
  var dg = useState(null),
    ov = useState(null);
  /* "Remediated" means fixed: it leaves the active queue and waits for a re-scan to verify (a scan that still finds it reopens it) */
  var activeKeys = {};
  a.forEach(function (x) {
    activeKeys[x.key] = 1;
  });
  var pending = ctx.data
    .filter(function (x) {
      var g0 = ctx.gov[x.key];
      return (
        x.batch === ctx.latest &&
        x.lifecycle !== "Fixed" &&
        g0 &&
        g0.fixed &&
        !activeKeys[x.key] &&
        ctx.stateOf(x.key) !== "fp" &&
        ctx.stateOf(x.key) !== "accepted"
      );
    })
    .sort(byPriority);
  function moveTo(x, to) {
    var from = ctx.g(x).status || "To Do";
    if (from === to) return;
    ctx.govUndoable(
      [x.key],
      function () {
        return to === "Remediated"
          ? {
              status: to,
              fixed: true,
              fixedAt: nowIso(),
              assigned: true,
            }
          : {
              status: to,
              fixed: false,
              fixedAt: null,
              assigned: true,
            };
      },
      {
        title: x.name + " → " + to,
        message:
          to === "Remediated"
            ? "Out of the active queue until a re-scan verifies it."
            : null,
      },
      "PATCH",
      x.name + " moved " + from + " → " + to,
    );
    live[1]("Moved " + x.name + " from " + from + " to " + to);
  }
  /* keyboard moves keep focus on the card in its new column (scoped to destination column so exiting AnimatePresence copies cannot steal focus) */
  var refocus = useRef<{ key: string; dir: number; to: string } | null>(null);
  useEffect(function () {
    var r = refocus.current;
    if (!r) return;
    refocus.current = null;
    var colEl = document.querySelector(
      '[data-kcol="' + CSS.escape(r.to) + '"]',
    );
    var sel = function (s2) {
      if (!colEl) return null;
      return colEl.querySelector(
        '[data-kmove="' + CSS.escape(r.key + ":" + s2) + '"]',
      ) as HTMLButtonElement | null;
    };
    var b: HTMLElement | null = sel(r.dir > 0 ? "forward" : "back");
    if (!b || (b as HTMLButtonElement).disabled)
      b = sel(r.dir > 0 ? "back" : "forward");
    if (!b || (b as HTMLButtonElement).disabled) b = sel("open");
    if (!b && colEl) {
      b = colEl.querySelector(
        '[data-kcol-more="' + CSS.escape(r.to) + '"]',
      ) as HTMLElement | null;
    }
    if (!b && colEl) b = colEl as HTMLElement;
    if (b) b.focus();
  });
  function move(x, dir) {
    var cur = ctx.g(x).status || "To Do";
    var to = COLS[Math.max(0, Math.min(3, COLS.indexOf(cur) + dir))];
    if (!to || to === cur) return;
    refocus.current = { key: x.key, dir: dir, to: to };
    moveTo(x, to);
  }
  function dropOn(c) {
    var k = dg[0];
    dg[1](null);
    ov[1](null);
    if (!k || ctx.readOnly) return;
    var x = a.concat(pending).find(function (y) {
      return y.key === k;
    });
    if (x) moveTo(x, c);
  }
  var qNorm = q[0].trim().toLowerCase();
  function matchesBoard(x) {
    var gg = ctx.g(x);
    if (teamF[0] !== "All" && gg.team !== teamF[0]) return false;
    if (!qNorm) return true;
    var hay = [
      x.name,
      hostLabel(x),
      x.sev,
      gg.ticket || "",
      gg.team || "",
      tagsOf(x).join(" "),
      (x.cves || []).join(" "),
    ]
      .join(" ")
      .toLowerCase();
    return hay.indexOf(qNorm) >= 0;
  }
  var aFilt = qNorm || teamF[0] !== "All" ? a.filter(matchesBoard) : a;
  var pendingFilt =
    qNorm || teamF[0] !== "All" ? pending.filter(matchesBoard) : pending;
  var stage = [0, 0, 0, 0, pendingFilt.length];
  aFilt.forEach(function (x) {
    var gg = ctx.g(x),
      st = gg.status || "To Do";
    if (st === "In Review") stage[3]++;
    else if (st === "In Progress") stage[2]++;
    else if (gg.assigned) stage[1]++;
    else stage[0]++;
  });
  return (
    <div className="page">
      <PageHead
        title="Remediation Board"
        sub={
          rt[0] === "Board"
            ? ctx.readOnly
              ? "Read-only: Security Auditors can't move cards."
              : "Drag cards between columns, or use the chevrons. Remediated cards leave the queue until a re-scan verifies them; a scan that still finds one reopens it. Every move is logged and can be undone."
            : rt[0] === "Top fixes"
              ? "The few fixes that remove the most risk."
              : rt[0] === "Campaigns"
                ? "Named remediation pushes with an owner, a due date and live progress."
                : "If-this-then-that automation for assignment, tagging and tickets."
        }
        actions={
          <V.Button
            variant="secondary"
            icon="file"
            onClick={function () {
              ad[1](true);
            }}
          >
            {"Audit trail · " + ctx.audit.length}
          </V.Button>
        }
      />
      <V.Tabs
        tabs={[
          {
            label: "Board",
          },
          {
            label: "Top fixes",
            count: Math.min(25, topFixes(ctx.active).length),
          },
          {
            label: "Campaigns",
            count: ctx.campaigns.length,
          },
          {
            label: "Rules",
            count: ctx.rules.filter(function (r) {
              return r.enabled !== false;
            }).length,
          },
        ]}
        value={rt[0]}
        onChange={setTab}
      />
      {rt[0] === "Top fixes" ? (
        <TopFixes ctx={ctx} />
      ) : rt[0] === "Campaigns" ? (
        <Campaigns ctx={ctx} />
      ) : rt[0] === "Rules" ? (
        <Rules ctx={ctx} />
      ) : null}
      {rt[0] === "Board" ? (
        <>
          <div
            aria-live="polite"
            aria-atomic="true"
            style={{
              position: "absolute",
              width: 1,
              height: 1,
              padding: 0,
              margin: -1,
              overflow: "hidden",
              clipPath: "inset(50%)",
              whiteSpace: "nowrap",
            }}
          >
            {live[0]}
          </div>
          <div className="row-wrap">
            <div style={{ flex: "1 1 220px", minWidth: 0 }}>
              <V.SearchInput
                label="Filter board cards"
                placeholder="Search finding, host, ticket, team, CVE…"
                value={q[0]}
                onChange={function (v) {
                  q[1](v);
                }}
              />
            </div>
            <label className="row-wrap">
              <span className="vl-label">Team</span>
              <select
                className="wb-select"
                aria-label="Filter by team"
                value={teamF[0]}
                onChange={function (e) {
                  teamF[1](e.target.value);
                }}
              >
                <option value="All">All teams</option>
                {TEAMS.map(function (t) {
                  return (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  );
                })}
              </select>
            </label>
            {qNorm || teamF[0] !== "All" ? (
              <V.Button
                size="sm"
                variant="ghost"
                onClick={function () {
                  q[1]("");
                  teamF[1]("All");
                }}
              >
                {"Clear (" + (aFilt.length + pendingFilt.length) + " shown)"}
              </V.Button>
            ) : null}
          </div>
          <V.PipelineStepper
            counts={stage}
            labels={[
              "Unassigned",
              "To Do",
              "In Progress",
              "In Review",
              "Remediated · awaiting re-scan",
            ]}
          />
        </>
      ) : null}
      {rt[0] === "Board" && ctx.fixedKeys.length ? (
        <p className="up-help">
          {ctx.fixedKeys.length +
            " more verified fixed by a re-scan (see Re-Test)."}
        </p>
      ) : null}
      {rt[0] !== "Board" ? null : (
        <LayoutGroup id="kanban">
          <section className="kanban">
            {COLS.map(function (c, ci) {
              var cards =
                c === "Remediated"
                  ? pendingFilt
                  : aFilt.filter(function (x) {
                      return (ctx.g(x).status || "To Do") === c;
                    });
              var lim = colLim[0][c] || COL_CAP;
              var shown = cards.slice(0, lim);
              return (
                <div
                  key={c}
                  data-kcol={c}
                  tabIndex={-1}
                  className={
                    "kcol" + (ov[0] === c ? " kanban-col is-drop" : "")
                  }
                  onDragOver={
                    ctx.readOnly
                      ? null
                      : function (e) {
                          e.preventDefault();
                          if (ov[0] !== c) ov[1](c);
                        }
                  }
                  onDragLeave={function (e) {
                    if (!e.currentTarget.contains(e.relatedTarget as Node))
                      ov[1](null);
                  }}
                  onDrop={function (e) {
                    e.preventDefault();
                    dropOn(c);
                  }}
                >
                  <div className="kcol-head">
                    <span className="vl-card-title">{c}</span>
                    <span className="kcol-n">{cards.length}</span>
                  </div>
                  <div className="kcol-body">
                    {cards.length > COL_CAP ? (
                      <p className="up-help">
                        {"Showing " +
                          shown.length +
                          " of " +
                          cards.length +
                          " by priority."}
                      </p>
                    ) : null}
                    <AnimatePresence initial={false} mode="popLayout">
                      {shown.length ? (
                        shown.map(function (x) {
                          var gg = ctx.g(x);
                          return (
                            <motion.div
                              key={x.key}
                              layout={!reduced}
                              layoutId={reduced ? undefined : "kc-" + x.key}
                              transition={reduced ? NONE : CARD}
                              initial={
                                reduced ? false : { opacity: 0, scale: 0.96 }
                              }
                              animate={{ opacity: 1, scale: 1 }}
                              exit={{
                                opacity: 0,
                                scale: 0.96,
                                transition: reduced ? NONE : LEAVE,
                              }}
                            >
                              <V.KanbanCard
                                severity={x.sev}
                                title={x.name}
                                host={hostLabel(x)}
                                ticket={gg.ticket}
                                tags={tagsOf(x).slice(0, 2)}
                                team={gg.team}
                                onOpen={function () {
                                  ctx.openFinding(x.key);
                                }}
                                dragging={dg[0] === x.key}
                                dragProps={
                                  ctx.readOnly
                                    ? null
                                    : {
                                        draggable: true,
                                        onDragStart: function (e) {
                                          try {
                                            e.dataTransfer.setData(
                                              "text/plain",
                                              x.key,
                                            );
                                            e.dataTransfer.effectAllowed =
                                              "move";
                                          } catch (er) {}
                                          dg[1](x.key);
                                        },
                                        onDragEnd: function () {
                                          dg[1](null);
                                          ov[1](null);
                                        },
                                      }
                                }
                                moveId={x.key}
                                backLabel={
                                  ci > 0
                                    ? "Move " + x.name + " to " + COLS[ci - 1]
                                    : "Move back"
                                }
                                forwardLabel={
                                  ci < 3
                                    ? "Move " + x.name + " to " + COLS[ci + 1]
                                    : "Move forward"
                                }
                                onBack={
                                  !ctx.readOnly && ci > 0
                                    ? function () {
                                        move(x, -1);
                                      }
                                    : undefined
                                }
                                onForward={
                                  !ctx.readOnly && ci < 3
                                    ? function () {
                                        move(x, 1);
                                      }
                                    : undefined
                                }
                              />
                            </motion.div>
                          );
                        })
                      ) : (
                        <motion.p
                          key="empty"
                          className="kcol-empty"
                          initial={{ opacity: 0 }}
                          animate={{ opacity: 1 }}
                          exit={{ opacity: 0, transition: NONE }}
                        >
                          No cards
                        </motion.p>
                      )}
                    </AnimatePresence>
                    {cards.length > shown.length || lim > COL_CAP ? (
                      <div className="row-wrap">
                        {cards.length > shown.length ? (
                          <button
                            type="button"
                            className="up-edit"
                            data-kcol-more={c}
                            onClick={function () {
                              colLim[1](function (prev) {
                                return Object.assign({}, prev, {
                                  [c]: (prev[c] || COL_CAP) + COL_CAP,
                                });
                              });
                            }}
                          >
                            {"Show " +
                              Math.min(COL_CAP, cards.length - shown.length) +
                              " more"}
                          </button>
                        ) : null}
                        {cards.length - shown.length > COL_CAP ? (
                          <button
                            type="button"
                            className="up-edit"
                            onClick={function () {
                              colLim[1](function (prev) {
                                return Object.assign({}, prev, {
                                  [c]: cards.length,
                                });
                              });
                            }}
                          >
                            {"Show all (" + cards.length + ")"}
                          </button>
                        ) : null}
                        {lim > COL_CAP ? (
                          <button
                            type="button"
                            className="up-edit"
                            onClick={function () {
                              colLim[1](function (prev) {
                                return Object.assign({}, prev, {
                                  [c]: COL_CAP,
                                });
                              });
                            }}
                          >
                            {"Show top " + COL_CAP}
                          </button>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                </div>
              );
            })}
          </section>
        </LayoutGroup>
      )}
      {ad[0] ? (
        <V.Drawer
          eyebrow="Governance"
          title="Audit trail"
          onClose={function () {
            ad[1](false);
          }}
        >
          {ctx.audit.length ? (
            ctx.audit.map(function (x, i) {
              return (
                <V.AuditLogRow
                  key={i}
                  action={x.action}
                  detail={x.detail}
                  role={x.user ? x.user + " · " + x.role : x.role}
                  at={x.at}
                  time={fmtTime(x.at)}
                />
              );
            })
          ) : (
            <V.EmptyState title="No governance actions yet." />
          )}
        </V.Drawer>
      ) : null}
    </div>
  );
}

/* ================= 6. Network ================= */

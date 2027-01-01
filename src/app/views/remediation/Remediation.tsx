import { Rules } from "@/app/automation/Rules";
import { PageHead } from "@/app/components/PageHead";
import {
  COLS,
  boardCol,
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
import { FINDINGS } from "@/lib/store";
import React, { useEffect, useRef, useState } from "react";
import * as V from "@/ui";
import { AnimatePresence, LayoutGroup, motion } from "motion/react";
import { LEAVE, NONE, useReduced } from "@/ui/motion";

/* a moved card flies to its new column, the rest close the gap (interior.dev reorder-list / filter-grid) */
var CARD = { type: "spring", stiffness: 520, damping: 40, mass: 0.6 } as const;
var SEV_ORDER = ["critical", "high", "medium", "low", "info"];
var COL_CAP_WIDE = 60;

function byPriority(x, y) {
  return (
    SEV_ORDER.indexOf(x.sev) - SEV_ORDER.indexOf(y.sev) || y.risk - x.risk
  );
}

/* ================= 5. Remediation ================= */
export function Remediation(ctx) {
  /* SA3: a phone column pages 25 cards at a time, like the findings cards */
  var COL_CAP = typeof matchMedia === "function" && matchMedia("(max-width: 767px)").matches ? 25 : COL_CAP_WIDE;
  var a = ctx.active.slice().sort(byPriority);
  var ad = useState(false),
    q = useState(""),
    teamF = useState("All"),
    colLim = useState({}),
    /* SA3: the one column a phone shows */
    phCol = useState("To Do"),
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
  /* server mode (ctx.big): the columns come from the server (screen/board), filtered and paged there. A card moved here
     changes column at once by its saved status (as below); the counts follow on the next load (bigTick) */
  var big = !!ctx.big,
    bd = useState<any>(null),
    bdLim = COLS.map(function (c) {
      return colLim[0][c] || COL_CAP;
    }).join(",");
  useEffect(
    function () {
      if (!big) return;
      var alive = true;
      var t = setTimeout(
        function () {
          FINDINGS.screen("board", { q: q[0].trim(), team: teamF[0] === "All" ? "" : teamF[0], lim: bdLim }).then(
            function (r) {
              if (!alive) return;
              movedRem.current = {};
              bd[1](r);
            },
            function () {},
          );
        },
        bd[0] ? 250 : 0,
      );
      return function () {
        alive = false;
        clearTimeout(t);
      };
    },
    [big, ctx.bigTick || 0, q[0].trim(), teamF[0], bdLim],
  );
  /* server mode: cards this page moved to Remediated since the board last loaded (they leave the open columns now) */
  var movedRem = useRef<Record<string, number>>({});
  var bcols = big && bd[0] ? bd[0].cols : null,
    loaded = [];
  if (big) {
    var srvPend = {};
    if (bcols) {
      bcols.Remediated.rows.forEach(function (x) {
        srvPend[x.key] = 1;
      });
      loaded = [].concat.apply(
        [],
        COLS.map(function (c) {
          return bcols[c].rows;
        }),
      );
    }
    a = loaded
      .filter(function (x) {
        var gg = ctx.g(x);
        /* BRD1: an open card the server found again after it was marked remediated (x.regressed) stays open */
        return srvPend[x.key] ? !gg.fixed : !(gg.fixed && gg.status === "Remediated") || (x.regressed && !movedRem.current[x.key]);
      })
      .sort(byPriority);
  }
  /* Top fixes and Campaigns need every open finding in the page: not in server mode yet */
  var tab = big && (rt[0] === "Top fixes" || rt[0] === "Campaigns") ? "Board" : rt[0];
  var dg = useState(null),
    ov = useState(null),
    /* F5: the dragged card's own column is not a drop target */
    dragFrom = useRef(null),
    hintTop = useRef(0);
  /* "Remediated" means fixed: it leaves the active queue and waits for a re-scan to verify (a scan that still finds it reopens it) */
  var activeKeys = {};
  a.forEach(function (x) {
    activeKeys[x.key] = 1;
  });
  var pending = big
    ? loaded.filter(function (x) {
        return !activeKeys[x.key];
      })
    : ctx.data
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
  /* the column a card is in: an open card by boardCol (BRD1), a card waiting for a re-scan by its saved status */
  function colOf(x) {
    var st = ctx.g(x).status;
    return activeKeys[x.key] ? boardCol(st) : st || "To Do";
  }
  function reopened(x) {
    return !!activeKeys[x.key] && ctx.g(x).status === "Remediated";
  }
  function moveTo(x, to) {
    var from = colOf(x);
    if (from === to) return;
    if (to === "Remediated") movedRem.current[x.key] = 1;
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
    var cur = colOf(x);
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
  /* server mode: the server has filtered */
  var filt = !big && (qNorm || teamF[0] !== "All");
  var aFilt = filt ? a.filter(matchesBoard) : a;
  var pendingFilt = filt ? pending.filter(matchesBoard) : pending;
  var stage = [0, 0, 0, 0, pendingFilt.length];
  aFilt.forEach(function (x) {
    var gg = ctx.g(x),
      st = gg.status || "To Do";
    if (st === "In Review") stage[3]++;
    else if (st === "In Progress") stage[2]++;
    else if (gg.assigned) stage[1]++;
    else stage[0]++;
  });
  if (bcols) stage = bd[0].stage.slice();
  function colCards(c) {
    return c === "Remediated"
      ? pendingFilt
      : aFilt.filter(function (x) {
          return colOf(x) === c;
        });
  }
  /* a column's size; in server mode the server's count, corrected for the cards moved since it counted */
  function colTotal(c, cards) {
    if (!bcols) return cards.length;
    return Math.max(cards.length, bcols[c].n + cards.length - bcols[c].rows.length);
  }
  return (
    <div className="page">
      <PageHead
        title="Remediation Board"
        sub={
          tab === "Board"
            ? ctx.readOnly
              ? "Read-only: Security Auditors can't move cards."
              : "Drag cards between columns, or use the chevrons. Remediated cards leave the queue until a re-scan verifies them; a scan that still finds one reopens it. Every move is logged and can be undone."
            : tab === "Top fixes"
              ? "The few fixes that remove the most risk."
              : tab === "Campaigns"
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
            count: topFixes(ctx.active).length,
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
        ].filter(function (t) {
          return !big || (t.label !== "Top fixes" && t.label !== "Campaigns");
        })}
        value={tab}
        onChange={setTab}
      />
      {tab === "Top fixes" ? (
        <TopFixes ctx={ctx} />
      ) : tab === "Campaigns" ? (
        <Campaigns ctx={ctx} />
      ) : tab === "Rules" ? (
        <Rules ctx={ctx} />
      ) : null}
      {tab === "Board" ? (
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
                {"Clear (" +
                  COLS.reduce(function (n, c) {
                    return n + colTotal(c, colCards(c));
                  }, 0) +
                  " shown)"}
              </V.Button>
            ) : null}
          </div>
          <V.PipelineStepper
            label="Findings by remediation stage"
            counts={stage}
            /* LB5: the To Do column holds both first counts; say so (assigned = a team was assigned, by hand or a rule) */
            labels={[
              "To Do · not assigned",
              "To Do · team assigned",
              "In Progress",
              "In Review",
              "Remediated · awaiting re-scan",
            ]}
          />
        </>
      ) : null}
      {tab === "Board" && (bcols ? bd[0].fixed.n : ctx.fixedKeys.length) ? (
        <p className="up-help">
          {(function () {
            /* LB6: fixedKeys also holds findings marked remediated by hand; only the engine's Fixed are verified by a
               re-scan. Re-Test compares two picked scans, so it isn't where these are listed */
            var nf = bcols ? bd[0].fixed.n : ctx.fixedKeys.length;
            var ver = bcols
              ? bd[0].fixed.verified
              : ctx.fixedKeys.filter(function (k) {
                  return ((ctx.eng.findings || {})[k] || {}).state === "fixed";
                }).length;
            var hand = nf - ver;
            return (
              nf +
              " more fixed: " +
              ver +
              " verified by a re-scan" +
              (hand ? ", " + hand + " marked remediated by hand" : "") +
              "."
            );
          })()}
        </p>
      ) : null}
      {tab !== "Board" ? null : (
        <LayoutGroup id="kanban">
          {/* SA3: below 768 px one column at a time; this control picks it (hidden on wider screens) */}
          {(function () {
            var opts = COLS.map(function (c) {
              var n = colTotal(c, colCards(c));
              return c + " · " + n;
            });
            return (
              <div className="kanban-pick">
                <V.SegmentedControl
                  label="Board column"
                  options={opts}
                  value={opts[Math.max(0, COLS.indexOf(phCol[0]))]}
                  onChange={function (x) {
                    phCol[1](COLS[opts.indexOf(x)] || "To Do");
                  }}
                />
              </div>
            );
          })()}
          <section className="kanban">
            {COLS.map(function (c, ci) {
              var cards = colCards(c);
              var total = colTotal(c, cards);
              var lim = colLim[0][c] || COL_CAP;
              /* server mode: the server sent the first lim (at most 1,000 a column) */
              var shown = big ? cards : cards.slice(0, lim);
              return (
                <div
                  key={c}
                  data-kcol={c}
                  tabIndex={-1}
                  className={
                    "kcol" + (ov[0] === c ? " kanban-col is-drop" : "") + (c !== phCol[0] ? " is-phone-off" : "")
                  }
                  onDragOver={
                    ctx.readOnly
                      ? null
                      : function (e) {
                          if (dragFrom.current === c) return;
                          e.preventDefault();
                          if (ov[0] !== c) {
                            /* columns stretch to the longest one: put the hint where the column is in view */
                            hintTop.current = Math.max(0, -e.currentTarget.getBoundingClientRect().top);
                            ov[1](c);
                          }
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
                    <span className="kcol-n">{total}</span>
                  </div>
                  {ov[0] === c ? (
                    /* F5: say what the drop does; the card takes its place by priority, so no insertion line */
                    <p className="kcol-drop-hint" aria-hidden="true" style={{ top: "calc(" + hintTop.current + "px + var(--space-16))" }}>
                      {"Drop to move to " + c}
                    </p>
                  ) : null}
                  <div className="kcol-body">
                    {total > COL_CAP ? (
                      <p className="up-help">
                        {"Showing " +
                          shown.length +
                          " of " +
                          total +
                          " by priority."}
                      </p>
                    ) : null}
                    <AnimatePresence initial={false} mode="popLayout">
                      {shown.length ? (
                        shown.map(function (x) {
                          var gg = ctx.g(x);
                          /* M7: no motion in a column of more than 50 cards (every card would re-measure) */
                          var still = reduced || shown.length > 50;
                          return (
                            <motion.div
                              key={x.key}
                              layout={!still}
                              layoutId={still ? undefined : "kc-" + x.key}
                              transition={still ? NONE : CARD}
                              initial={
                                still ? false : { opacity: 0, scale: 0.96 }
                              }
                              animate={{ opacity: 1, scale: 1 }}
                              exit={{
                                opacity: 0,
                                scale: 0.96,
                                transition: still ? NONE : LEAVE,
                              }}
                            >
                              <V.KanbanCard
                                severity={x.sev}
                                title={x.name}
                                host={hostLabel(x)}
                                ticket={gg.ticket}
                                tags={(reopened(x) ? ["reopened"] : []).concat(tagsOf(x)).slice(0, 2)}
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
                                          dragFrom.current = c;
                                        },
                                        onDragEnd: function () {
                                          dg[1](null);
                                          ov[1](null);
                                          dragFrom.current = null;
                                        },
                                      }
                                }
                                moveId={x.key}
                                backTitle={ci > 0 ? "Move to " + COLS[ci - 1] : undefined}
                                forwardTitle={ci < 3 ? "Move to " + COLS[ci + 1] : undefined}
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
                        <motion.div
                          key="empty"
                          className="kcol-empty"
                          initial={{ opacity: 0 }}
                          animate={{ opacity: 1 }}
                          exit={{ opacity: 0, transition: NONE }}
                        >
                          {/* run 6: an empty column says how a card gets here, not just "No cards"; in server mode,
                              before the board has loaded, rows in the shape of cards instead */}
                          {big && !bcols ? (
                            <V.Skeleton variant="rows" rows={3} />
                          ) : (
                            <V.StateView kind="no-results" size={56} level={2} title={"Nothing in " + COLS[ci]}>
                              {ctx.readOnly
                                ? "No findings are at this stage."
                                : "Drag a card here, or use the arrows on a card to move it."}
                            </V.StateView>
                          )}
                        </motion.div>
                      )}
                    </AnimatePresence>
                    {total > shown.length || lim > COL_CAP ? (
                      <div className="row-wrap">
                        {total > shown.length && (!big || shown.length < 1000) ? (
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
                              Math.min(COL_CAP, total - shown.length) +
                              " more"}
                          </button>
                        ) : null}
                        {total - shown.length > COL_CAP && (!big || total <= 1000) ? (
                          <button
                            type="button"
                            className="up-edit"
                            onClick={function () {
                              colLim[1](function (prev) {
                                return Object.assign({}, prev, {
                                  [c]: total,
                                });
                              });
                            }}
                          >
                            {"Show all (" + total + ")"}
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

import { nOf } from "@/app/lib/common";
import { ApprovalsModal } from "@/app/automation/ApprovalsModal";
import { RO_REASON, count, nowIso, uniq } from "@/app/lib/common";
import { saveFile } from "@/app/lib/export";
import { EMPTY_FILTERS, biCtx } from "@/app/lib/filters";
import { DIM_LABEL } from "@/lib/dash";
import { syncJiraCsv } from "@/app/lib/integrations";
import { BulkBar } from "@/app/views/findings/BulkBar";
import { Detail } from "@/app/views/findings/Detail";
import { LibraryModal } from "@/app/views/findings/LibraryModal";
import {
  TABLE_COLS,
  applyFilters,
  jiraCsv,
  openVexDoc,
  snowCsv,
  workCsv,
  toRow,
} from "@/app/views/findings/utils";
import { localDay } from "@/lib/engine";
import { readFileText } from "@/lib/store";
import React, {
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { AS_OF } from "@/lib/engine";
import * as V from "@/ui";

var ADV_KEY = "vaptlens.advfilter.v1";
/* fields the advanced filter can test; values come from advField so derived data (owner, CVE list) works too */
export var ADV_FIELDS = [
  {
    key: "sev",
    label: "Severity",
    type: "enum",
    options: [
      { value: "critical", label: "Critical" },
      { value: "high", label: "High" },
      { value: "medium", label: "Medium" },
      { value: "low", label: "Low" },
      { value: "info", label: "Info" },
    ],
  },
  { key: "cvss", label: "CVSS", type: "number" },
  { key: "risk", label: "Risk score", type: "number" },
  { key: "epss", label: "EPSS %", type: "number" },
  { key: "kev", label: "CISA KEV", type: "bool" },
  { key: "ransomware", label: "Ransomware use", type: "bool" },
  { key: "exploitable", label: "Exploit available", type: "bool" },
  {
    key: "exposure",
    label: "Exposure",
    type: "enum",
    options: [
      { value: "internet", label: "Internet" },
      { value: "internal", label: "Internal" },
    ],
  },
  {
    key: "tier",
    label: "Asset tier",
    type: "enum",
    options: [
      { value: 1, label: "Tier 1" },
      { value: 2, label: "Tier 2" },
      { value: 3, label: "Tier 3" },
    ],
  },
  {
    key: "ssvc",
    label: "SSVC decision",
    type: "enum",
    options: ["Act", "Attend", "Track*", "Track"],
  },
  { key: "host", label: "Host", type: "text" },
  { key: "name", label: "Finding", type: "text" },
  { key: "cve", label: "CVE", type: "text" },
  { key: "tool", label: "Scanner", type: "text" },
  { key: "owner", label: "Owner team", type: "text" },
  { key: "ageDays", label: "Age (days)", type: "number" },
  { key: "daysLeft", label: "SLA days left", type: "number" },
  { key: "firstSeen", label: "First seen", type: "date" },
  /* B4: the rest of what a finding holds */
  { key: "lastSeen", label: "Last seen", type: "date" },
  { key: "port", label: "Port", type: "number" },
  { key: "pluginId", label: "Rule ID", type: "text" },
  { key: "cwe", label: "CWE", type: "text" },
  { key: "owasp", label: "OWASP category", type: "text" },
  { key: "url", label: "Page / path", type: "text" },
  { key: "desc", label: "Description text", type: "text" },
  { key: "sol", label: "Solution text", type: "text" },
  { key: "evidence", label: "Evidence text", type: "text" },
  { key: "refs", label: "Reference link", type: "text" },
  { key: "lifecycle", label: "Lifecycle", type: "text" },
  { key: "status", label: "Workflow status", type: "text" },
  { key: "ticket", label: "Ticket", type: "text" },
  { key: "tags", label: "Tag", type: "text" },
  { key: "eol", label: "End of life", type: "bool" },
  { key: "zeroday", label: "No vendor fix (zero-day)", type: "bool" },
  { key: "breached", label: "SLA breached", type: "bool" },
  { key: "atRisk", label: "SLA due within 7 days", type: "bool" },
];
function PHONE_LIST() {
  return (
    typeof matchMedia === "function" && matchMedia("(max-width: 767px)").matches
  );
}

export function advField(f, k, ctx) {
  switch (k) {
    case "epss":
      return f.epss == null ? null : Math.round(f.epss * 1000) / 10;
    case "ssvc":
      return f.ssvc ? f.ssvc.decision : "";
    case "cve":
      return (f.cves || []).join(" ");
    case "owner":
      return ctx.g ? ctx.g(f).team : "";
    case "cwe":
    case "refs":
      return (f[k] || []).join(" ");
    case "status":
    case "ticket":
      return ctx.g ? ctx.g(f)[k] || "" : "";
    case "tags":
      return ctx.g ? (ctx.g(f).tags || []).join(" ") : "";
    default:
      return f[k];
  }
}

/* the dashboard filters in force, as short "Field: value" phrases (empty when none) */
function appliedFilters(f) {
  if (!f) return [];
  var out = [];
  if (f.q) out.push('Search "' + f.q + '"');
  [
    ["sev", "Severity"],
    ["tools", "Tool"],
    ["hosts", "Host"],
    ["ports", "Port"],
    ["bus", "Business unit"],
  ].forEach(function (x) {
    if ((f[x[0]] || []).length) out.push(x[1] + ": " + f[x[0]].join(", "));
  });
  if (f.host) out.push("Host: " + f.host);
  if (f.since && f.since !== EMPTY_FILTERS.since) out.push("First seen: last " + f.since);
  [
    ["kev", "CISA KEV"],
    ["kevOverdue", "KEV overdue"],
    ["ransom", "Ransomware"],
    ["zeroday", "0-Day"],
    ["eol", "EOL"],
    ["old", "> 6 months"],
    ["path", "Attack path"],
  ].forEach(function (x) {
    if (f[x[0]]) out.push(x[1]);
  });
  Object.keys(f.cross || {}).forEach(function (k) {
    out.push((DIM_LABEL[k] || k) + ": " + f.cross[k]);
  });
  return out;
}

export function Findings(p) {
  var ctx = p.ctx,
    gn = useState(false),
    dn = useState("default"),
    ra = useState(false),
    /* SA2: a phone gets the findings as cards, 25 at a time */
    pg = useState(PHONE_LIST() ? 25 : 100),
    /* U06: the first frame gets 25 rows, the rest of the page the frame after (100 rows at once was most of a
       230 ms task at 4x CPU when the dashboard opened) */
    warm = useState(false),
    lib = useState(false),
    sv = [ctx.queue || "Active", ctx.setQueue],
    apv = useState(false),
    jin = useRef(null),
    sel = useState([]),
    adv = useState(false),
    qry = useState(function () {
      try {
        return (
          JSON.parse(localStorage.getItem(ADV_KEY) || "null") || {
            match: "all",
            rules: [],
          }
        );
      } catch (e) {
        return { match: "all", rules: [] };
      }
    });
  function setQry(q) {
    qry[1](q);
    try {
      localStorage.setItem(ADV_KEY, JSON.stringify(q));
    } catch (e) {}
  }
  function jiraSync(file) {
    if (!file) return;
    readFileText(file)
      .then(function (t) {
        var r = syncJiraCsv(t, ctx),
          ks = Object.keys(r.patches);
        ctx.setGov(function (o) {
          var n = Object.assign({}, o);
          ks.forEach(function (k) {
            var pt = Object.assign({}, r.patches[k]);
            if (o[k] && o[k].fixed && pt.fixed) {
              delete pt.fixed;
              delete pt.fixedAt;
            }
            n[k] = Object.assign({}, o[k] || {}, pt);
          });
          return n;
        });
        ctx.log(
          "TICKET-SYNC",
          file.name +
            ": " +
            r.matched +
            " issues matched, " +
            r.done +
            " done (pending re-scan), " +
            r.unmatched +
            " not from VAPTLens",
          Object.keys(r.patches).slice(0, 50),
        );
        ctx.toast({
          title: "Jira statuses synced",
          message:
            r.matched +
            " matched · " +
            r.done +
            " done → pending verification · " +
            r.unmatched +
            " ignored",
        });
      })
      .catch(function (e) {
        ctx.toast({
          title: "Couldn't read that Jira export",
          message: e.message,
          tone: "danger",
        });
      });
  }
  var reqN = count(ctx.data, function (f) {
    var g0 = ctx.gov[f.key];
    return (
      f.batch === ctx.latest &&
      f.lifecycle !== "Fixed" &&
      g0 &&
      (g0.state === "requested" || !!g0.pendingRenewal)
    );
  });
  /* the Accepted & FP queue honours the same dashboard filters as the active one */
  var parkedF = useMemo(
    function () {
      return applyFilters(ctx.parked, ctx.filters, biCtx(ctx));
    },
    [ctx.parked, ctx.filters, ctx.batches, ctx.gov],
  );
  /* U08: the Fixed queue: one row per finding App counts as fixed (ctx.fixedKeys: fixed by a later scan, or marked
     remediated and not seen again), the row that closed it (its fix date), same dashboard filters */
  var fixedF = useMemo(
    function () {
      var want = {},
        pos = {},
        best = {};
      (ctx.fixedKeys || []).forEach(function (k) {
        want[k] = 1;
      });
      ctx.batches.forEach(function (b, i) {
        pos[b.id] = i;
      });
      ctx.data.forEach(function (f) {
        if (!want[f.key]) return;
        var b = best[f.key],
          fx = f.lifecycle === "Fixed";
        if (
          !b ||
          (fx &&
            (b.lifecycle !== "Fixed" ||
              String(f.fixedAt || "") >= String(b.fixedAt || ""))) ||
          (!fx &&
            b.lifecycle !== "Fixed" &&
            (pos[f.batch] || 0) >= (pos[b.batch] || 0))
        )
          best[f.key] = f;
      });
      var out = applyFilters(
        Object.keys(best).map(function (k) {
          /* marked remediated by hand: the row has no fixedAt (only a closing scan sets it); the date is the mark's */
          var r = best[k],
            g1 = ctx.gov[k];
          return r.lifecycle !== "Fixed" && !r.fixedAt && g1 && g1.fixedAt
            ? Object.assign({}, r, { fixedAt: g1.fixedAt })
            : r;
        }),
        ctx.filters,
        biCtx(ctx),
      );
      out.total = Object.keys(best).length; /* for the "N of M" line at the table (U1) */
      return out;
    },
    [ctx.data, ctx.fixedKeys, ctx.filters, ctx.batches, ctx.gov],
  );
  var src0 = sv[0] === "Active" ? p.rows : sv[0] === "Fixed" ? fixedF : parkedF;
  /* U1 (page audit): the dashboard's search and filters are saved with the account and also narrow this list;
     say so at the table, with the count before filtering and a way to clear them */
  var fsum = appliedFilters(ctx.filters),
    fall = sv[0] === "Active" ? ctx.active.length : sv[0] === "Fixed" ? fixedF.total : ctx.parked.length;
  var advN = (qry[0].rules || []).filter(V.qbComplete).length;
  var src = useMemo(
    function () {
      return advN
        ? src0.filter(function (f) {
            return V.qbMatch(
              qry[0],
              f,
              function (x, k) {
                return advField(x, k, ctx);
              },
              AS_OF,
            );
          })
        : src0;
    },
    [src0, qry[0], advN, ctx.gov],
  );
  useEffect(function () {
    var id = requestAnimationFrame(function () {
      warm[1](true);
    });
    return function () {
      cancelAnimationFrame(id);
    };
  }, []);
  useEffect(
    function () {
      sel[1]([]);
    },
    [sv[0], ctx.filters, qry[0]],
  );
  function remediateAll() {
    var keys = uniq(
        p.rows.map(function (x) {
          return x.key;
        }),
      ),
      at = nowIso();
    ctx.govUndoable(
      keys,
      function () {
        return {
          fixed: true,
          fixedAt: at,
          status: "Remediated",
          assigned: true,
        };
      },
      {
        title: nOf(keys.length, "finding") + " remediated",
        message:
          "Pending verification: the next scan that still finds one reopens it.",
      },
      "PATCH",
      nOf(keys.length, "finding") +
        " marked remediated (Remediate all) — pending re-scan verification",
    );
    ra[1](false);
  }
  var viewKeysN = uniq(
    p.rows.map(function (x) {
      return x.key;
    }),
  ).length;
  var rows = src.map(function (f) {
    return toRow(f, ctx);
  });
  if (gn[0]) {
    var by = {},
      hs = {};
    rows.forEach(function (r) {
      var k = r.name.toLowerCase(),
        hh = r._f ? r._f.host : r.host;
      if (!by[k]) {
        by[k] = Object.assign({}, r, {
          merged: 1,
        });
        hs[k] = {};
        hs[k][hh] = 1;
      } else {
        by[k].merged += 1;
        hs[k][hh] = 1;
        var nh = Object.keys(hs[k]).length;
        by[k].host = nh > 1 ? nOf(nh, "host") : by[k].host;
      }
    });
    rows = Object.values(by);
  }
  var shown = rows.slice(
    0,
    pg[0],
  ); /* for the "Showing N of M" line; the table itself sorts all rows, then shows the first pg[0] */
  return (
    <V.WidgetCard
      title={
        (sv[0] === "Active"
          ? fsum.length
            ? "Findings · " + p.rows.length
            : p.title || "Findings"
          : sv[0] === "Fixed"
            ? "Fixed · " + fixedF.length
            : "Accepted & false positives · " + parkedF.length) + (fsum.length ? " of " + fall : "")
      }
      draggable={false}
      actions={[
        <V.SegmentedControl
          key="v"
          label="Queue"
          options={[
            "Active",
            "Accepted & FP · " + parkedF.length,
            "Fixed · " + fixedF.length,
          ]}
          value={
            sv[0] === "Active"
              ? "Active"
              : sv[0] === "Fixed"
                ? "Fixed · " + fixedF.length
                : "Accepted & FP · " + parkedF.length
          }
          onChange={function (x) {
            sv[1](
              x === "Active"
                ? "Active"
                : x.indexOf("Fixed") === 0
                  ? "Fixed"
                  : "Parked",
            );
          }}
        />,
        <V.DropdownMenu
          key="x"
          label="Export & Tickets"
          icon="ticket"
          align="left"
          items={[
            {
              label: "Open and decided findings, with notes",
              hint: ".csv",
              onSelect: function () {
                /* active and accepted/FP together: decisions live mostly on the parked ones */
                var all = p.rows.concat(parkedF);
                if (advN)
                  all = all.filter(function (f) {
                    return V.qbMatch(
                      qry[0],
                      f,
                      function (x, k) {
                        return advField(x, k, ctx);
                      },
                      AS_OF,
                    );
                  });
                saveFile(
                  ctx,
                  "vaptlens-findings-work-" + localDay() + ".csv",
                  workCsv(all, ctx),
                );
              },
            },
            {
              label: "Fixed findings, with fix dates",
              hint: ".csv",
              onSelect: function () {
                saveFile(
                  ctx,
                  "vaptlens-findings-fixed-" + localDay() + ".csv",
                  workCsv(fixedF, ctx),
                );
              },
            },
            "-",
            {
              label: "Decisions as OpenVEX",
              hint: ".json",
              onSelect: function () {
                saveFile(
                  ctx,
                  "vaptlens-decisions-" + localDay() + ".openvex.json",
                  openVexDoc(p.rows.concat(parkedF), ctx),
                );
              },
            },
            {
              label: "Jira import CSV",
              hint: ".csv",
              onSelect: function () {
                saveFile(
                  ctx,
                  "vaptlens-jira-" + localDay() + ".csv",
                  jiraCsv(src, ctx),
                );
              },
            },
            {
              label: "ServiceNow import CSV",
              hint: ".csv",
              onSelect: function () {
                saveFile(
                  ctx,
                  "vaptlens-servicenow-" + localDay() + ".csv",
                  snowCsv(src, ctx),
                );
              },
            },
            "-",
            {
              label: "Sync statuses from a Jira CSV export…",
              onSelect: function () {
                if (ctx.readOnly) {
                  ctx.toast({
                    title: RO_REASON,
                    tone: "info",
                  });
                  return;
                }
                if (jin.current) jin.current.click();
              },
            },
          ]}
        />,
        <V.Button
          key="adv"
          size="sm"
          variant={adv[0] || advN ? "secondary" : "ghost"}
          icon="filter"
          aria-expanded={adv[0]}
          aria-controls="adv-filter"
          onClick={function () {
            adv[1](!adv[0]);
          }}
        >
          {"Advanced filter"}
          {advN ? (
            <V.CountBadge count={advN} tone="signal" label="rules" />
          ) : null}
        </V.Button>,
        <V.Button
          key="l"
          size="sm"
          variant="ghost"
          icon="book"
          onClick={function () {
            lib[1](true);
          }}
        >
          {"Library · " + ctx.library.length}
        </V.Button>,
        <V.MultiSelect
          key="cols"
          label="Columns"
          value={TABLE_COLS.filter(function (c) {
            return (ctx.cols || []).indexOf(c.key) >= 0;
          }).map(function (c) {
            return c.label;
          })}
          options={TABLE_COLS.map(function (c) {
            return c.label;
          })}
          onChange={function (v) {
            ctx.setCols(
              TABLE_COLS.filter(function (c) {
                return v.indexOf(c.label) >= 0;
              }).map(function (c) {
                return c.key;
              }),
            );
          }}
        />,
        <V.Toggle
          key="g"
          label="Group noise"
          checked={gn[0]}
          onChange={gn[1]}
        />,
        <V.SegmentedControl
          key="d"
          label="Row density"
          options={["Compact", "Default", "Comfortable"]}
          value={
            {
              compact: "Compact",
              default: "Default",
              comfortable: "Comfortable",
            }[dn[0]]
          }
          onChange={function (x) {
            dn[1](x.toLowerCase());
          }}
        />,
        /* C7 (design pass): what you do with the whole view sits last, set apart from what you see and how it looks */
        (ctx.isAdmin && reqN) || sv[0] === "Active" ? (
          <span key="acts" className="fv-acts">
            {ctx.isAdmin && reqN ? (
              <V.Button
                key="ap"
                size="sm"
                variant="secondary"
                icon="shield"
                onClick={function () {
                  apv[1](true);
                }}
              >
                {"Approvals · " + reqN}
              </V.Button>
            ) : null}
            {sv[0] === "Active" ? (
              <V.Button
                key="r"
                size="sm"
                variant="secondary"
                icon="check"
                title="Mark every finding in this view as remediated (asks first)"
                restricted={ctx.readOnly}
                restrictedReason={RO_REASON}
                disabled={!ctx.readOnly && !p.rows.length}
                onClick={function () {
                  ra[1](true);
                }}
              >
                {"Mark " + viewKeysN + " remediated…"}
              </V.Button>
            ) : null}
          </span>
        ) : null,
      ]}
    >
      <span
        id="findings-top"
        className="anchor-top"
        tabIndex={-1}
        aria-label="Findings table"
      />
      {/* U03b: the one confirm pattern (was an inline banner of its own) */}
      <V.ConfirmDialog
        open={!!ra[0]}
        title={
          "Mark " +
          nOf(
            uniq(
              p.rows.map(function (x) {
                return x.key;
              }),
            ).length,
            "finding",
          ) +
          " in this view as remediated?"
        }
        confirmLabel="Remediate"
        onCancel={function () {
          ra[1](false);
        }}
        onConfirm={remediateAll}
      >
        <p>
          They move to Resolved and leave the active posture until a later scan
          still finds them, which reopens them as regressions. Each change is
          logged.
        </p>
      </V.ConfirmDialog>
      {adv[0] ? (
        <div className="adv-filter" id="adv-filter">
          <V.QueryBuilder
            fields={ADV_FIELDS}
            value={qry[0]}
            onChange={setQry}
            count={src.length}
          />
        </div>
      ) : advN ? (
        <div className="adv-summary" role="status">
          <span className="up-help">
            Advanced filter: {V.qbSummary(qry[0], ADV_FIELDS)}
          </span>
          <button
            type="button"
            className="up-edit"
            onClick={function () {
              adv[1](true);
            }}
          >
            Edit
          </button>
          <button
            type="button"
            className="up-edit"
            onClick={function () {
              setQry({ match: qry[0].match, rules: [] });
            }}
          >
            Clear
          </button>
        </div>
      ) : null}
      {!ctx.readOnly && !gn[0] && sv[0] !== "Fixed" && sel[0].length ? (
        <BulkBar
          ctx={ctx}
          picked={(function () {
            var S = new Set(sel[0]);
            return src.filter(function (f) {
              return S.has(f.id);
            });
          })()}
          total={src.length}
          onSelectAll={function () {
            sel[1](
              src.map(function (f) {
                return f.id;
              }),
            );
          }}
          onDone={function () {
            sel[1]([]);
          }}
        />
      ) : null}
      {fsum.length ? (
        <div className="adv-summary fv-applied" role="status">
          <span className="up-help">
            {"Filtered: " + fsum.join(" · ") + " — showing " + src0.length + " of " + fall + "."}
          </span>
          <button type="button" className="up-edit" onClick={p.onClear}>
            Clear filters
          </button>
        </div>
      ) : null}
      <div className="table-bleed">
        <V.VulnTable
          rows={rows}
          limit={warm[0] ? pg[0] : Math.min(pg[0], 25)}
          extraCols={TABLE_COLS.filter(function (c) {
            return (ctx.cols || []).indexOf(c.key) >= 0;
          })}
          sort={
            ctx.sortPref &&
            (["severity", "name", "host", "cvss", "lifecycle", "tool"].indexOf(
              ctx.sortPref.key,
            ) >= 0 ||
              (ctx.cols || []).indexOf(ctx.sortPref.key) >= 0)
              ? ctx.sortPref
              : undefined
          }
          onSortChange={ctx.setSortPref}
          selectable={!ctx.readOnly && !gn[0] && sv[0] !== "Fixed"}
          selected={sel[0]}
          onSelectChange={sel[1]}
          density={dn[0] === "default" ? undefined : dn[0]}
          renderDetail={function (r) {
            return <Detail row={r} ctx={ctx} />;
          }}
          /* owner, 31 Dec: a row opens its details inline under it, as before (no onOpen = VulnTable's inline
             expansion); the drawer stays for palette, inbox and shared #f- links */
          onClearFilters={p.onClear}
        />
      </div>
      {rows.length > shown.length ? (
        <div className="more-row">
          <span className="up-help">
            {"Showing " + shown.length + " of " + rows.length}
          </span>
          <V.Button
            size="sm"
            onClick={function () {
              pg[1](pg[0] + (PHONE_LIST() ? 25 : 200));
            }}
          >
            {"Show " + (PHONE_LIST() ? 25 : 200) + " more"}
          </V.Button>
          <V.Button
            size="sm"
            variant="ghost"
            onClick={function () {
              pg[1](1e9);
            }}
          >
            Show all
          </V.Button>
        </div>
      ) : null}
      {lib[0] ? (
        <LibraryModal
          ctx={ctx}
          onClose={function () {
            lib[1](false);
          }}
        />
      ) : null}
      <input
        ref={jin}
        type="file"
        accept=".csv"
        hidden={true}
        onChange={function (e) {
          jiraSync(e.target.files[0]);
          e.target.value = "";
        }}
      />
      {apv[0] ? (
        <ApprovalsModal
          ctx={ctx}
          onClose={function () {
            apv[1](false);
          }}
        />
      ) : null}
    </V.WidgetCard>
  );
}

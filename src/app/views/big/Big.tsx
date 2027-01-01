import { nOf } from "@/app/lib/common";
import { useBigFinding } from "@/app/components/FindingDrawer";
import { Detail } from "@/app/views/findings/Detail";
/* Scale design stage 5: screens for a workspace shown from the server (past bigRows() stored findings). The browser
   holds no findings here: it asks the server for counts, the top lists and one page of findings at a time
   (FINDINGS in store.ts), so memory and work stay the same however much scan data the workspace has. */
import React, { useEffect, useRef, useState } from "react";
import * as V from "@/ui";
import { FINDINGS, WS } from "@/lib/store";
import { engineFromRows } from "@/app/views/big/allRows";
import { SEV_LABEL, VIEWS } from "@/app/lib/common";
import { PageHead } from "@/app/components/PageHead";

var SEVS = ["critical", "high", "medium", "low", "info"];
var STATES = [
  { value: "active", label: "Open" },
  { value: "parked", label: "False positive / accepted" },
  { value: "fixed", label: "Fixed" },
  { value: "all", label: "All" },
];
var SORTS = [
  { value: "risk", label: "Risk" },
  { value: "sev", label: "Severity" },
  { value: "last_seen", label: "Last seen" },
  { value: "first_seen", label: "First seen" },
  { value: "name", label: "Name" },
  { value: "host", label: "Host" },
];
var PAGE = 50;

/* the server's build state, said plainly: numbers are from the last complete build until the new one is in */
export function BigStatus(p) {
  var st = p.status;
  if (!st) return null;
  if (!st.built)
    return (
      <V.Alert tone="info" title="Working out this workspace's findings">
        {"The server is counting " +
          (p.rows || 0).toLocaleString() +
          " stored findings. This page fills in when it's done."}
        <V.LoadingState className="big-wait" label={"Building findings from " + (p.rows || 0).toLocaleString() + " stored"} />
      </V.Alert>
    );
  if (!st.current)
    return (
      <V.Alert tone="info" title="Updating">
        {"These numbers are from " +
          String(st.builtAt || "")
            .slice(0, 16)
            .replace("T", " ") +
          "; the latest change is being worked in."}
        <V.LoadingState className="big-wait" label="Working in the latest change" />
      </V.Alert>
    );
  return null;
}

/* summary from the server, refreshed while a build runs and after each change the page makes */
export function useSummary(ctx) {
  var s = useState<any>(null),
    e = useState<string>("");
  var tick = ctx.bigTick || 0;
  useEffect(
    function () {
      var alive = true,
        t: any = null;
      if (!ctx.big) return;
      function load() {
        FINDINGS.summary().then(
          function (r) {
            if (!alive) return;
            s[1](r);
            e[1]("");
            if (r && r.status && (r.status.building || !r.status.current))
              t = setTimeout(load, 5000);
          },
          function (er) {
            if (alive) e[1](er.message || "Couldn't load the summary.");
          },
        );
      }
      load();
      return function () {
        alive = false;
        clearTimeout(t);
      };
    },
    [tick],
  );
  return { summary: s[0], error: e[0] };
}

/* a server-mode screen's numbers (FINDINGS.screen), loaded again after each change and while a build runs; null in
   normal mode (the hook is called either way, as hooks must be) */
/* run 6: a server-mode screen waiting for its numbers shows its heading and rows in the shape of what is coming,
   not the page drawn empty ("0 hosts") and then jumping when the numbers land */
export function BigWait(p) {
  return (
    <div className="page" aria-busy="true">
      <PageHead title={p.title} />
      <V.Skeleton variant="rows" rows={8} />
    </div>
  );
}

export function useBigScreen(ctx, kind) {
  var s = useState<any>(null),
    e = useState<string>("");
  var tick = ctx.bigTick || 0;
  useEffect(
    function () {
      var alive = true,
        t: any = null;
      if (!ctx.big) return;
      function load() {
        FINDINGS.screen(kind).then(
          function (r) {
            if (!alive) return;
            s[1](r);
            e[1]("");
            if (r && r.status && (r.status.building || !r.status.current))
              t = setTimeout(load, 5000);
          },
          function (er) {
            if (alive) e[1](er.message || "Couldn't load this screen.");
          },
        );
      }
      load();
      return function () {
        alive = false;
        clearTimeout(t);
      };
    },
    [tick, !!ctx.big, kind],
  );
  return { data: s[0], error: e[0] };
}

/* one page of findings from the server (a screen's short list: breached, a host's riskiest); { rows, total } */
export function useBigList(ctx, params) {
  var s = useState<any>(null);
  var key = JSON.stringify(params || null);
  useEffect(
    function () {
      var alive = true;
      if (!ctx.big || !params) return;
      FINDINGS.list(params).then(
        function (r) {
          if (alive) s[1](r);
        },
        function () {
          if (alive) s[1]({ rows: [], total: 0, error: true });
        },
      );
      return function () {
        alive = false;
      };
    },
    [ctx.bigTick || 0, !!ctx.big, key],
  );
  return s[0];
}

export function BigDashboard(ctx) {
  var sm = useSummary(ctx),
    m = sm.summary;
  if (sm.error && !m)
    return (
      <V.Alert
        tone="danger"
        title="Couldn't load this workspace from the server"
      >
        {sm.error}
      </V.Alert>
    );
  return (
    /* run 5: the page wrapper and heading every screen has (one h1, and the section gap between the KPI rows
       and the cards below) */
    <div className="page">
      <PageHead title="Dashboard" />
      <BigStatus status={m && m.status} rows={ctx.big && ctx.big.rows} />
      <section className="kpis">
        <V.KpiCard
          label="Open findings"
          value={m ? m.active : "…"}
          sub={m ? nOf(m.hosts, "host") : ""}
        />
        <V.KpiCard
          label="Critical"
          value={m ? m.bySev.critical : "…"}
          tone="danger"
          sub={m ? m.bySev.high + " high" : ""}
        />
        <V.KpiCard
          label="SLA breached"
          value={m ? m.breached : "…"}
          tone="warning"
        />
        <V.KpiCard label="Known exploited (KEV)" value={m ? m.kev : "…"} />
        <V.KpiCard label="Threat index" value={m ? m.threat : "…"} />
        <V.KpiCard
          label="Fixed"
          value={m ? m.fixed : "…"}
          sub={m ? m.parked + " false positive or accepted" : ""}
        />
      </section>
      {m ? (
        <div className="grid-2">
          <V.WidgetCard title="Top risks">
            <BigRows rows={m.top} ctx={ctx} />
          </V.WidgetCard>
          <V.WidgetCard title="Hosts with the most open findings">
            <div className="scroll-x">
              <table className="vl-table">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Open</th>
                    <th>Top risk</th>
                  </tr>
                </thead>
                <tbody>
                  {m.byHost.map(function (h) {
                    return (
                      <tr key={h.host}>
                        <td className="vl-mono">{h.host}</td>
                        <td>{h.n.toLocaleString()}</td>
                        <td>{h.risk == null ? "–" : Math.round(h.risk)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </V.WidgetCard>
        </div>
      ) : (
        <V.Skeleton />
      )}
      <BigFindings ctx={ctx} />
    </div>
  );
}

/* a row opens its details inline under it, as the normal-mode findings table does (owner, 31 Dec) */
function BigInlineDetail(p) {
  var b = useBigFinding(p.fkey, p.ctx);
  if (b.err)
    return (
      <V.Alert tone="danger" title="Couldn't load the finding">
        {b.err}
      </V.Alert>
    );
  if (b.state === null) return <V.Skeleton />;
  if (!b.row)
    return (
      <V.Alert tone="info" title="Finding not found">
        It may have been removed by a newer import.
      </V.Alert>
    );
  return <Detail row={{ _f: b.row, id: b.row.id }} ctx={b.ctx} />;
}

function BigRows(p) {
  var op = useState<string | null>(null);
  function toggle(k) {
    op[1](op[0] === k ? null : k);
  }
  /* at 390 px the five columns are wider than the card: the table scrolls inside it, the page doesn't; an open
     row's details stay as wide as the card (big-scroll + the .vl-tr-detail sticky rule) */
  return (
    <div className="scroll-x big-scroll">
      <table className="vl-table">
        <thead>
          <tr>
            <th>
              <span className="vl-sr">Details</span>
            </th>
            <th>Severity</th>
            <th>Finding</th>
            <th>Host</th>
            <th>Risk</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody>
          {(p.rows || []).map(function (f) {
            var open = op[0] === f.key;
            return (
              <React.Fragment key={f.key}>
                <tr
                  className={"is-clickable" + (open ? " is-open" : "")}
                  onClick={function () {
                    toggle(f.key);
                  }}
                >
                  <td className="vl-td-tog">
                    <button
                      type="button"
                      className="vl-row-toggle"
                      aria-expanded={open}
                      aria-label={(open ? "Collapse " : "Expand ") + f.name}
                      title={open ? "Hide details" : "Show details"}
                    >
                      <V.Icon
                        name={open ? "chevron-down" : "chevron-right"}
                        size={14}
                      />
                    </button>
                  </td>
                  <td>
                    <V.SeverityBadge severity={f.sev} />
                  </td>
                  <td>{f.name}</td>
                  <td className="vl-mono">{f.host}</td>
                  <td>
                    {typeof f.risk === "number" ? Math.round(f.risk) : "–"}
                  </td>
                  <td>
                    {f.lifecycle + (f.unverified ? " (not re-scanned)" : "")}
                  </td>
                </tr>
                {open ? (
                  <tr className="vl-tr-detail">
                    <td colSpan={6}>
                      <div>
                        <BigInlineDetail fkey={f.key} ctx={p.ctx} />
                      </div>
                    </td>
                  </tr>
                ) : null}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/* the findings list: filters, sort and one page at a time from the server */
export function BigFindings(p) {
  var ctx = p.ctx;
  var f = useState<any>({
      state: "active",
      sev: [],
      q: "",
      sort: "sev" /* severity first, then risk, like the normal-mode table (owner, 31 Dec: B22) */,
      kev: false,
      breached: false,
    }),
    flt = f[0],
    setFlt = f[1];
  var pg = useState(1),
    page = pg[0],
    setPage = pg[1];
  var res = useState<any>(null),
    err = useState(""),
    busy = useState(false);
  var seq = useRef(0);
  useEffect(
    function () {
      var n = ++seq.current;
      busy[1](true);
      FINDINGS.list({
        state: flt.state,
        sev: flt.sev.join(","),
        q: flt.q,
        sort: flt.sort,
        kev: flt.kev ? 1 : "",
        breached: flt.breached ? 1 : "",
        offset: (page - 1) * PAGE,
        limit: PAGE,
      }).then(
        function (r) {
          if (n !== seq.current) return;
          res[1](r);
          err[1]("");
          busy[1](false);
        },
        function (e) {
          if (n !== seq.current) return;
          err[1](e.message || "Couldn't load findings.");
          busy[1](false);
        },
      );
    },
    [flt, page, ctx.bigTick || 0],
  );
  function set(k, v) {
    setFlt(Object.assign({}, flt, { [k]: v }));
    setPage(1);
  }
  var r = res[0];
  return (
    <section className="card" aria-busy={busy[0]}>
      <div className="row-wrap">
        <h2 className="card-t">
          {"Findings · " + (r ? r.total.toLocaleString() : "…")}
        </h2>
        <V.Select
          label="Show"
          value={flt.state}
          options={STATES}
          onChange={(v) => set("state", v)}
        />
        <V.MultiSelect
          label="Severity"
          options={SEVS.map(function (s) {
            return { value: s, label: SEV_LABEL[s] || s };
          })}
          value={flt.sev}
          onChange={(v) => set("sev", v || [])}
        />
        <V.SearchInput
          label="Search name, host or key"
          placeholder="Search"
          debounce={300}
          value={flt.q}
          onSearch={(v) => set("q", v || "")}
          onChange={(v) => (typeof v === "string" ? set("q", v) : null)}
        />
        <V.Select
          label="Sort by"
          value={flt.sort}
          options={SORTS}
          onChange={(v) => set("sort", v)}
        />
        <V.Checkbox
          label="KEV only"
          checked={flt.kev}
          onChange={(v) => set("kev", !!v)}
        />
        <V.Checkbox
          label="SLA breached"
          checked={flt.breached}
          onChange={(v) => set("breached", !!v)}
        />
      </div>
      {err[0] ? (
        <V.Alert tone="danger" title="Couldn't load findings">
          {err[0]}
        </V.Alert>
      ) : null}
      {r ? <BigRows rows={r.rows} ctx={ctx} /> : <V.Skeleton />}
      {r && r.total > PAGE ? (
        <V.Pagination
          total={r.total}
          pageSize={PAGE}
          page={page}
          onChange={setPage}
          label="Findings pages"
        />
      ) : null}
    </section>
  );
}

/* every stored row, for the screens that work on all findings (Metrics, Attack paths, Priority, Network, Re-test,
   Governance): loaded once for each server build */
var rowsCache: any = { key: "", p: null };
export function loadAllRows(tick, batches) {
  var key = WS.current() + " " + tick;
  if (rowsCache.key !== key) {
    var pages: any[] = [];
    var next = function (after) {
      return FINDINGS.rows(after).then(function (r) {
        pages.push(r);
        return r.next ? next(r.next) : pages;
      });
    };
    rowsCache = {
      key: key,
      p: next("").then(function () {
        return { eng: engineFromRows(pages, batches), status: pages[0].status };
      }),
    };
    rowsCache.p.catch(function () {
      rowsCache.key = "";
    });
  }
  return rowsCache.p;
}
export function useAllRows(on, tick, batches) {
  var st = useState<any>({ eng: null, err: "" });
  useEffect(
    function () {
      var alive = true,
        t: any = null;
      if (!on) return;
      function load() {
        loadAllRows(tick, batches).then(
          function (r) {
            if (!alive) return;
            st[1]({ eng: r.eng, err: "" });
            if (r.status && (r.status.building || !r.status.current)) {
              rowsCache.key = "";
              t = setTimeout(load, 5000);
            }
          },
          function (er) {
            if (alive) st[1]({ eng: null, err: er.message || "Couldn't load the findings." });
          },
        );
      }
      load();
      return function () {
        alive = false;
        clearTimeout(t);
      };
    },
    [on, tick, batches],
  );
  return st[0];
}

/* shown while those rows load (a few seconds on a very large workspace) */
export function BigLoading(ctx) {
  var v = VIEWS.find(function (x) {
    return x[0] === ctx.route;
  });
  return (
    <div className="page">
      {/* U6: the screen keeps its own heading (h1) while its content waits */}
      <PageHead title={v ? v[1] : "VAPTLens"} />
      {ctx.err ? (
        <V.Alert tone="danger" title="Couldn't load findings">
          {ctx.err}
        </V.Alert>
      ) : (
        <div role="status">
          <p className="up-help">{"Loading " + ((ctx.big && ctx.big.rows) || 0).toLocaleString() + " stored findings…"}</p>
          <V.Skeleton />
        </div>
      )}
    </div>
  );
}

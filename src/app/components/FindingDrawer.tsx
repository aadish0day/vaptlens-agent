import { SEV_LABEL, hostLabel, makeStore, nOf } from "@/app/lib/common";
import { findingByKey } from "@/app/lib/export";
import { EMPTY_FILTERS } from "@/app/lib/filters";
import { vlLabel, vlLabel32 } from "@/app/lib/integrations";
import { Detail } from "@/app/views/findings/Detail";
import { lifeLabel } from "@/app/views/findings/utils";
import React, { useEffect, useState, useSyncExternalStore } from "react";
import { FINDINGS } from "@/lib/store";
import * as V from "@/ui";

/* scale design stage 5: in a workspace shown from the server the finding is fetched (its row with the long fields and
   its history), and Detail gets a context holding just that finding, so every decision works as before */
/* perf (SA10): which finding is open lives outside App's state, so opening or closing the drawer re-renders only
   this host, not every view (it was a 220–313 ms long task at 4× CPU). App keeps calling the same setter. */
export var findingStore = makeStore(null);
export function FindingDrawerHost(p) {
  var open = useSyncExternalStore(findingStore.sub, findingStore.get);
  return open ? (
    <FindingDrawer ctx={p.ctx} open={open} onClose={p.onClose} />
  ) : null;
}
export function FindingDrawer(p) {
  return p.ctx.big ? <BigFindingDrawer {...p} /> : <FindingDrawerIn {...p} />;
}
/* server mode: one finding from the server (row + engine finding) and the ctx its Detail needs; shared by the
   drawer and the inline expansion of the server-mode tables. state: null loading, false not found, else {row, finding} */
export function useBigFinding(key, ctx0) {
  var st = useState<any>(null),
    err = useState("");
  useEffect(
    function () {
      if (!key) return;
      var alive = true;
      FINDINGS.one(key).then(
        function (r) {
          if (alive) st[1](r);
        },
        function (e) {
          if (alive)
            err[1](
              e.status === 404 ? "" : e.message || "Couldn't load the finding.",
            );
          if (alive && e.status === 404) st[1](false);
        },
      );
      return function () {
        alive = false;
      };
    },
    [key, ctx0.bigTick],
  );
  var r = st[0] || null;
  var ctx = r
    ? Object.assign({}, ctx0, {
        /* App's open list keeps "not re-scanned" findings too */
        active: r.row.lifecycle !== "Fixed" ? [r.row] : [],
        data: [r.row],
        eng: Object.assign({}, ctx0.eng, {
          findings: { [r.row.key]: r.finding },
        }),
      })
    : ctx0;
  return { state: st[0], err: err[0], ctx: ctx, row: r ? r.row : null };
}
function BigFindingDrawer(p) {
  var key = p.open.key;
  var b = useBigFinding(key, p.ctx);
  if (!key) return <FindingDrawerIn {...p} row={null} />;
  if (b.err)
    return (
      <V.Drawer title="Couldn't load the finding" onClose={p.onClose}>
        <V.Alert tone="danger" title="The server didn't answer">
          {b.err}
        </V.Alert>
      </V.Drawer>
    );
  if (b.state === null)
    return (
      <V.Drawer title="Loading…" onClose={p.onClose}>
        <V.Skeleton />
      </V.Drawer>
    );
  return <FindingDrawerIn {...p} ctx={b.ctx} row={b.row} />;
}
function FindingDrawerIn(p) {
  var ctx = p.ctx,
    key = p.open.key;
  /* links made before a host merge (old key) or with the older 32-bit label still resolve */
  if (!key && p.open.label) {
    var L0 = p.open.label,
      ks0 = Object.keys(ctx.eng.findings);
    key =
      ks0.find(function (k) {
        return vlLabel(k) === L0;
      }) ||
      ks0.find(function (k) {
        return [k].concat((ctx.gov[k] || {}).oldKeys || []).some(function (k2) {
          return vlLabel(k2) === L0 || vlLabel32(k2) === L0;
        });
      });
  }
  var f =
    p.row !== undefined
      ? p.row
      : p.open.row
        ? p.open.row
        : key
          ? findingByKey(ctx, key)
          : null;
  if (!f)
    return (
      <V.Drawer title="Finding not found" onClose={p.onClose}>
        <V.EmptyState
          title="This finding isn't in the current workspace."
          hint="The link may point to data that was deleted, or to another workspace."
        />
      </V.Drawer>
    );
  var hist = (ctx.eng.findings[f.key] || {}).history || [];
  var list = p.open && p.open.list,
    at = list
      ? list.findIndex(function (x) {
          return x && x.key === f.key;
        })
      : -1;
  function step(d) {
    var n = list[at + d];
    if (n) ctx.openFinding(n.key, n, list);
  }
  return (
    <V.Drawer
      eyebrow={
        SEV_LABEL[f.sev] +
        " · " +
        f.tool +
        (f.lifecycle ? " · " + lifeLabel(f, ctx) : "")
      }
      title={f.name}
      onClose={p.onClose}
      meta={[
        <button
          key="h"
          type="button"
          className="up-edit vl-mono"
          onClick={function () {
            ctx.openHost(f.host);
          }}
        >
          {hostLabel(f)}
        </button>,
        hist.length ? (
          <span key="s" className="up-meta">
            {"seen in " +
              hist.filter(function (x) {
                return x[1] !== "Fixed" && x[1] !== "Not re-scanned";
              }).length +
              " of " +
              nOf(ctx.batches.length, "scan")}
          </span>
        ) : null,
      ]}
      footer={[
        <V.Button
          key="c"
          size="sm"
          icon="paperclip"
          onClick={function () {
            var u = location.href.split("#")[0] + "#f-" + vlLabel(f.key);
            var done = function () {
              ctx.toast({
                title: "Link copied",
                message:
                  "It opens this finding for anyone with access to this workspace.",
              });
            };
            try {
              navigator.clipboard.writeText(u).then(done, function () {
                ctx.toast({
                  title: "Copy this link",
                  message: u,
                  tone: "info",
                });
              });
            } catch (e) {
              ctx.toast({
                title: "Copy this link",
                message: u,
                tone: "info",
              });
            }
          }}
        >
          Copy link
        </V.Button>,
        <V.Button
          key="d"
          size="sm"
          variant="ghost"
          onClick={function () {
            ctx.setFilters(
              Object.assign({}, EMPTY_FILTERS, {
                q: f.name,
              }),
            );
            ctx.showFindings();
          }}
        >
          Show similar in table
        </V.Button>,
        /* previous / next in the footer: first focus stays where it was (the drawer focuses its second control) */
        at >= 0 ? (
          <span
            key="n"
            className="fd-nav"
            role="group"
            aria-label="Findings in this list"
          >
            <V.IconButton
              icon="chevron-left"
              size="sm"
              label="Previous finding"
              disabled={at === 0}
              onClick={function () {
                step(-1);
              }}
            />
            <span className="up-meta" aria-live="polite">
              {at + 1 + " of " + list.length}
            </span>
            <V.IconButton
              icon="chevron-right"
              size="sm"
              label="Next finding"
              disabled={at === list.length - 1}
              onClick={function () {
                step(1);
              }}
            />
          </span>
        ) : null,
      ]}
    >
      <Detail
        row={{
          _f: f,
          id: f.id,
        }}
        ctx={ctx}
      />
    </V.Drawer>
  );
}
/* keyboard shortcuts overlay (?) */

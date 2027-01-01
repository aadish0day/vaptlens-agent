import { nOf, store } from "@/app/lib/common";
import { AUTH } from "@/lib/auth";
import React, { useState } from "react";
import * as V from "@/ui";

/* U08: the first administrator's setup steps, on the dashboard until they're done or dismissed (this browser, this
   user). Each step opens the panel that already does it; a step shows as done when the data says so. */
export function FirstRun(p) {
  var ctx = p.ctx,
    key = "vaptlens.firstrun.hidden." + ctx.me.username,
    hidden = useState(function () {
      return !!store(key);
    });
  if (!ctx.isAdmin || hidden[0]) return null;
  var steps = [
    {
      t: "Add the people who work on findings",
      done: (AUTH.directory || []).length > 1,
      act: "Add users",
      run: ctx.openUsers,
    },
    {
      t: "Upload a scan",
      done: (ctx.batches || []).length > 0,
      act: "Upload scan",
      run: function () {
        ctx.openUpload();
      },
    },
    {
      t: "Check the SLA windows (days to fix each severity)",
      done: !!(ctx.policy && ctx.policy.sla),
      act: "SLA & RACI",
      run: function () {
        ctx.go("sla");
      },
    },
    {
      t: "Give hosts an owner team",
      done: Object.keys(ctx.assets || {}).some(function (h) {
        return ctx.assets[h] && ctx.assets[h].owner;
      }),
      act: "Asset Inventory",
      run: function () {
        ctx.go("assets");
      },
    },
  ];
  var left = steps.filter(function (s) {
    return !s.done;
  }).length;
  if (!left) return null;
  function hide() {
    store(key, 1);
    hidden[1](true);
    /* the card and its button are gone: keep keyboard focus on the page, not the document body */
    requestAnimationFrame(function () {
      var h = document.querySelector<HTMLElement>(".main .page-title");
      if (h) h.focus({ preventScroll: true });
    });
  }
  return (
    <section className="first-run" aria-labelledby="first-run-t">
      <div className="first-run-head">
        <h2 id="first-run-t" className="first-run-t">
          {"Set up VAPTLens · " + nOf(left, "step") + " left"}
        </h2>
        <V.Button size="sm" variant="ghost" onClick={hide}>
          Hide this
        </V.Button>
      </div>
      <ol className="first-run-list">
        {steps.map(function (s, i) {
          return (
            <li key={s.t} className={s.done ? "is-done" : undefined}>
              {s.done ? (
                <V.Icon name="check-circle" size={18} />
              ) : (
                <span className="first-run-n" aria-hidden="true">
                  {i + 1}
                </span>
              )}
              <span className="first-run-step">
                {s.t}
                {s.done ? <span className="vl-sr"> (done)</span> : null}
              </span>
              {s.done ? null : (
                <V.Button size="sm" onClick={s.run}>
                  {s.act}
                </V.Button>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}

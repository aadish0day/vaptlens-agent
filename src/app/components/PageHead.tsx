import { VIEWS } from "@/app/lib/common";
import React, { useLayoutEffect, useRef, useState } from "react";

export function PageHead(p) {
  var no = VIEWS.findIndex(function (v) {
    return v[1] === p.title || (p.title === "SLA & RACI" && v[0] === "sla");
  });
  return (
    <div className="page-head">
      <div>
        <span className="page-eyebrow">
          {(no >= 0 ? String(no + 1).padStart(2, "0") + " / " : "") + p.title.toUpperCase()}
        </span>
        <h1 className="page-title" tabIndex={-1}>
          {p.title}
        </h1>
        {p.sub ? <PageSub sub={p.sub} /> : null}
      </div>
      {p.actions ? <div className="page-actions">{p.actions}</div> : null}
    </div>
  );
}

/* run 6 (owner asked): on phones a long description pushed every screen down (Attack Paths 7 lines). The CSS clamps
   it to three lines below 768 px; when that cuts text, "Read more" opens it (and "Show less" closes it). Desktop and
   screen readers get the whole text either way (the clamp only hides overflow visually). */
function PageSub(p) {
  var ref = useRef<HTMLParagraphElement | null>(null),
    open = useState(false),
    cut = useState(false);
  useLayoutEffect(
    function () {
      var el = ref.current;
      if (!el) return;
      function check() {
        if (!open[0]) cut[1](el.scrollHeight - el.clientHeight > 1);
      }
      check();
      window.addEventListener("resize", check);
      return function () {
        window.removeEventListener("resize", check);
      };
    },
    [p.sub, open[0]],
  );
  return (
    <>
      <p ref={ref} className={"page-sub" + (open[0] ? " is-open" : "")}>
        {p.sub}
      </p>
      {cut[0] || open[0] ? (
        <button
          type="button"
          className="page-sub-more"
          aria-expanded={open[0]}
          onClick={function () {
            open[1](!open[0]);
          }}
        >
          {open[0] ? "Show less" : "Read more"}
        </button>
      ) : null}
    </>
  );
}

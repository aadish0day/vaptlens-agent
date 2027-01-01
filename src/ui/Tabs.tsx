import React, { useEffect, useRef, useState } from "react";
import { cx } from "@/ui/core";
import { motion } from "motion/react";
import { GLIDE, NONE, useReduced } from "@/ui/motion";

/* ---------- Tabs (ported from interior.dev tabs: gliding indicator, keyboard nav) ---------- */
export function Tabs(props) {
  var tabs = props.tabs || [];
  var st = useState(props.defaultValue || (tabs[0] && tabs[0].label));
  var val = props.value != null ? props.value : st[0];
  var reduced = useReduced();
  var layoutId = React.useId();
  var btnRefs = useRef<(HTMLButtonElement | null)[]>([]);
  /* run 6: a tab row wider than its box scrolls; fade the edge that has more tabs past it, so it shows it scrolls */
  var listRef = useRef<HTMLDivElement | null>(null);
  useEffect(function () {
    var el = listRef.current;
    if (!el) return;
    function mark() {
      var more = el.scrollWidth - el.clientWidth;
      el.setAttribute("data-more", more <= 1 ? "" : (el.scrollLeft > 1 ? "start " : "") + (el.scrollLeft < more - 1 ? "end" : ""));
    }
    mark();
    el.addEventListener("scroll", mark, { passive: true });
    var ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(mark) : null;
    if (ro) ro.observe(el);
    return function () {
      el.removeEventListener("scroll", mark);
      if (ro) ro.disconnect();
    };
  }, [tabs.length]);

  function select(lbl) {
    st[1](lbl);
    if (props.onChange) props.onChange(lbl);
  }

  function focusTab(idx) {
    var t = tabs[idx];
    if (!t) return;
    select(t.label);
    var btn = btnRefs.current[idx];
    if (btn) btn.focus();
  }

  function onKeyDown(e) {
    var curIdx = tabs.findIndex(function (t) {
      return t.label === val;
    });
    if (curIdx < 0 || !tabs.length) return;
    if (e.key === "ArrowRight") {
      e.preventDefault();
      focusTab((curIdx + 1) % tabs.length);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      focusTab((curIdx - 1 + tabs.length) % tabs.length);
    } else if (e.key === "Home") {
      e.preventDefault();
      focusTab(0);
    } else if (e.key === "End") {
      e.preventDefault();
      focusTab(tabs.length - 1);
    }
  }

  return (
    <div
      ref={listRef}
      className="vl-tabs"
      role="tablist"
      aria-label={props.label}
      onKeyDown={onKeyDown}
    >
      {tabs.map(function (t, i) {
        var on = t.label === val;
        return (
          <button
            key={t.label}
            ref={function (el) {
              btnRefs.current[i] = el;
            }}
            type="button"
            role="tab"
            aria-selected={on}
            tabIndex={on ? 0 : -1}
            className={cx("vl-tab", on && "is-on")}
            onClick={function () {
              select(t.label);
            }}
          >
            {on ? (
              <motion.span
                layoutId={layoutId}
                className="vl-tab-indicator"
                transition={reduced ? NONE : GLIDE}
              />
            ) : null}
            <span className="vl-tab-label">{t.label}</span>
            {t.count != null ? (
              <span className="vl-tab-count">{t.count}</span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

/* ---------- DropdownMenu ---------- */

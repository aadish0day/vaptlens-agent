import React, { useState } from "react";
import { Checkbox } from "@/ui/Checkbox";
import { Icon } from "@/ui/Icon";
import { cx, menuKeys, useLayer } from "@/ui/core";

/* ---------- MultiSelect ---------- */
export function MultiSelect(props) {
  var opts = props.options || [];
  var searchable =
    props.searchable != null ? !!props.searchable : opts.length > 12;
  var ctrl = props.value !== undefined;
  var st = useState(props.defaultValue || []);
  var sel = ctrl ? props.value : st[0];
  var o = useState(!!props.defaultOpen);
  var q = useState("");
  var query = q[0],
    setQuery = q[1];
  function toggle(v) {
    var next =
      sel.indexOf(v) >= 0
        ? sel.filter(function (x) {
            return x !== v;
          })
        : sel.concat([v]);
    if (!ctrl) st[1](next);
    if (props.onChange) props.onChange(next);
  }
  var summary =
    sel.length === 0
      ? props.placeholder || "All"
      : sel.length === 1
        ? sel[0]
        : sel.length + " selected";
  var wrap = React.useRef(null),
    trig = React.useRef(null);
  function close(focus) {
    o[1](false);
    setQuery("");
    if (focus && trig.current) trig.current.focus();
  }
  useLayer(
    o[0],
    function (why) {
      close(why === "escape");
    },
    wrap,
  );
  var needle = searchable ? query.trim().toLowerCase() : "";
  var filtered = needle
    ? opts.filter(function (op) {
        var v = typeof op === "string" ? op : op.value;
        var lbl = typeof op === "string" ? op : op.label || v;
        return (
          String(lbl).toLowerCase().indexOf(needle) >= 0 ||
          String(v).toLowerCase().indexOf(needle) >= 0
        );
      })
    : opts;
  var MAX_ITEMS = 200;
  var shown = filtered.slice(0, MAX_ITEMS);
  var extra = filtered.length - shown.length;
  return (
    <div className="vl-ms" ref={wrap}>
      <button
        type="button"
        ref={trig}
        className={cx("vl-ms-trigger", o[0] && "is-open")}
        aria-expanded={o[0]}
        aria-haspopup="listbox"
        onClick={function () {
          if (o[0]) close(false);
          else o[1](true);
        }}
        onKeyDown={function (e) {
          if (e.key === "ArrowDown" && !o[0]) {
            e.preventDefault();
            o[1](true);
            setTimeout(function () {
              var c =
                wrap.current && wrap.current.querySelector(".vl-ms-menu input");
              if (c) c.focus();
            }, 0);
          }
        }}
      >
        {props.label ? (
          <span className="vl-ms-label">{props.label}</span>
        ) : null}
        <span className="vl-ms-value">{summary}</span>
        <Icon name="chevron-down" size={14} />
      </button>
      {o[0] ? (
        <div
          className="vl-ms-menu"
          role="listbox"
          aria-multiselectable="true"
          onKeyDown={function (e) {
            var t: any = e.target;
            if (t && t.classList && t.classList.contains("vl-ms-search-input")) {
              return;
            }
            if (searchable && e.key === "ArrowUp" && wrap.current) {
              var first = wrap.current.querySelector(".vl-ms-item input");
              if (first && document.activeElement === first) {
                e.preventDefault();
                var si = wrap.current.querySelector(".vl-ms-search-input");
                if (si) si.focus();
                return;
              }
            }
            menuKeys(e, ".vl-ms-item input");
          }}
        >
          {searchable ? (
            <div className="vl-ms-search">
              <Icon name="search" size={14} />
              <input
                type="text"
                autoFocus
                className="vl-ms-search-input"
                value={query}
                placeholder={
                  props.searchPlaceholder ||
                  (props.label
                    ? "Filter " + props.label.toLowerCase() + "…"
                    : "Filter…")
                }
                aria-label={
                  props.label ? "Filter " + props.label : "Filter options"
                }
                onChange={function (e) {
                  setQuery(e.target.value);
                }}
                onKeyDown={function (e) {
                  if (e.key === "ArrowDown" && wrap.current) {
                    var first = wrap.current.querySelector(".vl-ms-item input");
                    if (first) {
                      e.preventDefault();
                      e.stopPropagation();
                      first.focus();
                    }
                  } else if (e.key === "Home" || e.key === "End") {
                    e.stopPropagation();
                  }
                }}
              />
              {query ? (
                <button
                  type="button"
                  className="vl-ms-search-clear"
                  aria-label="Clear filter"
                  onClick={function () {
                    setQuery("");
                    var si =
                      wrap.current &&
                      wrap.current.querySelector(".vl-ms-search-input");
                    if (si) si.focus();
                  }}
                >
                  <Icon name="x" size={12} />
                </button>
              ) : null}
            </div>
          ) : null}
          <div className="vl-ms-list">
            {shown.length === 0 ? (
              <div className="vl-ms-empty">No matches</div>
            ) : (
              shown.map(function (op) {
                var v = typeof op === "string" ? op : op.value;
                return (
                  <div key={v} className="vl-ms-item">
                    <Checkbox
                      label={typeof op === "string" ? op : op.label || v}
                      severity={op.severity}
                      count={op.count}
                      checked={sel.indexOf(v) >= 0}
                      onChange={function () {
                        toggle(v);
                      }}
                    />
                  </div>
                );
              })
            )}
          </div>
          {extra > 0 ? (
            <div className="vl-ms-hint">
              {"Showing " +
                shown.length +
                " of " +
                filtered.length +
                " — type to narrow"}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/* ---------- Modal ---------- */
/* controlled-or-internal chart selection: pass selected + onSelect(labelOrNull) to cross-filter */
/* Enter / Space activate an SVG mark the way a click does */

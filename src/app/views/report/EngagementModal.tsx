import { nowIso, uniq } from "@/app/lib/common";
import { ENG_DEFAULT } from "@/app/views/report/utils";
import { imageToDataUrl } from "@/lib/store";
import React, { useRef, useState } from "react";
import * as V from "@/ui";

var ENG_META_KEYS = { status: 1, approvedAt: 1, approvedBy: 1, editedBy: 1 };

function engDiffers(a, b, skipMeta?) {
  var keys = uniq(Object.keys(a || {}).concat(Object.keys(b || {})));
  return keys.some(function (k) {
    if (skipMeta && ENG_META_KEYS[k]) return false;
    return ((a && a[k]) || "") !== ((b && b[k]) || "");
  });
}

export function EngagementModal(p) {
  var ctx = p.ctx,
    e0 = Object.assign({}, ENG_DEFAULT, ctx.engagement || {}),
    es = useState(e0),
    e = es[0],
    lg = useRef(null);
  function set(k, v) {
    var n = Object.assign({}, e);
    n[k] = v;
    es[1](n);
  }
  function field(k, label, type, ph?) {
    return (
      <label className="wb-field">
        <span className="vl-label">{label}</span>
        <input
          className="wb-select"
          type={type || "text"}
          placeholder={ph || ""}
          disabled={ctx.readOnly}
          value={e[k] || ""}
          onChange={function (ev) {
            set(k, ev.target.value);
          }}
        />
      </label>
    );
  }
  return (
    <V.Modal
      title="Engagement details"
      onCloseGuard={
        engDiffers(e, e0)
          ? "Discard your changes to the engagement details?"
          : null
      }
      subtitle="Printed on the report cover and in every export. Saved with this workspace on your VAPTLens server."
      width="760px"
      onClose={p.onClose}
      footer={[
        <V.Button key="c" onClick={p.onClose}>
          Cancel
        </V.Button>,
        <V.Button
          key="s"
          variant="primary"
          disabled={ctx.readOnly}
          onClick={function () {
            /* mirrors checkEngagement in server/server.mjs: only an administrator approves, never the person
               who edited it (separation of duties), and any edit after approval sends it back to review */
            var prevE = ctx.engagement || {},
              prev = prevE.status,
              prevNorm = Object.assign({}, ENG_DEFAULT, prevE),
              nextNorm = Object.assign({}, ENG_DEFAULT, e),
              changed = engDiffers(nextNorm, prevNorm, true),
              next = Object.assign({}, e),
              sod = (ctx.policy || {}).sod !== false;
            if (changed) next.editedBy = ctx.me.username;
            if (prev === "Approved" && next.status === "Approved" && changed) {
              next.status = "In review";
              next.approvedBy = "";
              ctx.toast({
                title: "Report moved back to In review",
                message:
                  "It changed after approval, so an administrator has to approve it again.",
                tone: "info",
              });
            }
            if (next.status === "Approved" && prev !== "Approved") {
              var why = !ctx.isAdmin
                ? "Only an administrator can approve the report."
                : sod && (changed || prevE.editedBy === ctx.me.username)
                  ? "You edited it, so another administrator has to approve it (separation of duties)."
                  : "";
              if (why) {
                ctx.toast({
                  title: why,
                  message: "Saved as In review.",
                  tone: "info",
                });
                next.status = "In review";
              }
            }
            if (next.status === "Approved" && prev !== "Approved") {
              next.approvedAt = nowIso();
              next.approvedBy = ctx.me.username;
            }
            if (next.status !== "Approved") {
              next.approvedAt = "";
              next.approvedBy = "";
            }
            ctx.setEngagement(next);
            ctx.log(
              "ENGAGEMENT",
              (next.client || "Engagement") +
                " saved · " +
                next.status +
                (next.reviewer ? " · reviewer " + next.reviewer : ""),
            );
            p.onClose();
          }}
        >
          Save
        </V.Button>,
      ]}
    >
      <div className="eng-grid">
        {field("client", "Client", "text", "Client name")}
        {field(
          "project",
          "Engagement",
          "text",
          "External & web application VAPT",
        )}
        {field("testers", "Testers", "text", "Tester names")}
        {field("classification", "Classification", "text", "Confidential")}
        {field("start", "Start date", "date")}
        {field("end", "End date", "date")}
        <label className="wb-field eng-wide">
          <span className="vl-label">Scope</span>
          <textarea
            className="sum-edit"
            rows={3}
            disabled={ctx.readOnly}
            placeholder="In-scope ranges, URLs, exclusions, test windows…"
            value={e.scopeText}
            onChange={function (ev) {
              set("scopeText", ev.target.value);
            }}
          />
        </label>
        <label className="wb-field eng-wide">
          <span className="vl-label">Methodology</span>
          <textarea
            className="sum-edit"
            rows={3}
            disabled={ctx.readOnly}
            placeholder="e.g. OWASP WSTG v4.2, PTES, NIST SP 800-115; authenticated and unauthenticated testing…"
            value={e.methodology}
            onChange={function (ev) {
              set("methodology", ev.target.value);
            }}
          />
        </label>
        {field("reviewer", "Reviewer (QA sign-off)", "text", "Lead consultant")}
        <label className="wb-field">
          <span className="vl-label">Report status</span>
          <select
            className="wb-select"
            disabled={ctx.readOnly}
            value={e.status}
            onChange={function (ev) {
              set("status", ev.target.value);
            }}
          >
            {["Draft", "In review", "Approved"].map(function (o) {
              return (
                <option
                  key={o}
                  value={o}
                  disabled={
                    o === "Approved" &&
                    !ctx.isAdmin &&
                    (ctx.engagement || {}).status !== "Approved"
                  }
                >
                  {o +
                    (o === "Approved" && !ctx.isAdmin
                      ? " (administrator)"
                      : "")}
                </option>
              );
            })}
          </select>
        </label>
        <div className="wb-field eng-wide">
          <span className="vl-label">Client logo (optional)</span>
          <div className="row-wrap">
            {e.logo ? (
              <img className="eng-logo" src={e.logo} alt="Client logo" />
            ) : null}
            <V.Button
              size="sm"
              icon="upload"
              disabled={ctx.readOnly}
              onClick={function () {
                lg.current.click();
              }}
            >
              {e.logo ? "Replace" : "Upload logo"}
            </V.Button>
            {e.logo ? (
              <V.Button
                size="sm"
                variant="ghost"
                disabled={ctx.readOnly}
                onClick={function () {
                  set("logo", "");
                }}
              >
                Remove
              </V.Button>
            ) : null}
            <input
              ref={lg}
              type="file"
              accept="image/*"
              hidden={true}
              disabled={ctx.readOnly}
              onChange={function (ev) {
                var f = ev.target.files && ev.target.files[0];
                ev.target.value = "";
                if (f)
                  imageToDataUrl(f)
                    .then(function (u) {
                      set("logo", u);
                    })
                    .catch(function (err) {
                      ctx.toast({
                        title: "Couldn't load logo",
                        message:
                          err && err.message ? err.message : String(err),
                        tone: "danger",
                      });
                    });
              }}
            />
          </div>
        </div>
      </div>
    </V.Modal>
  );
}

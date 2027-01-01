import { AuditTrail } from "@/app/components/AuditTrail";
import { saveFile, toCsv } from "@/app/lib/export";
import { localDay } from "@/lib/engine";
import { AUDIT } from "@/lib/store";
import React, { useEffect, useState } from "react";
import * as V from "@/ui";

/* U08: the workspace's audit log (search, filters, chain check, CSV, restored history): moved here from SLA & RACI so
   it has a page of its own (Audit log) */
export function AuditPanel(p) {
  var ctx = p.ctx,
    vr = useState(null),
    arc = useState([]),
    auditLen = (ctx.audit && ctx.audit.length) || 0,
    auditHead =
      auditLen && ctx.audit[0]
        ? ctx.audit[0].hash || ctx.audit[0].at || auditLen
        : "";
  useEffect(
    function () {
      vr[1](null);
    },
    [auditLen, auditHead],
  );
  useEffect(function () {
    AUDIT.archive().then(
      function (a) {
        arc[1](Array.isArray(a) ? a : []);
      },
      function () {},
    );
  }, []);
  return (
    <V.WidgetCard
      title="Entries"
      draggable={false}
      actions={[
        <V.Button
          key="x"
          size="sm"
          variant="ghost"
          icon="download"
          onClick={function () {
            saveFile(
              ctx,
              "vaptlens-audit-log-" + localDay() + ".csv",
              toCsv(
                [
                  [
                    "at",
                    "user",
                    "role",
                    "action",
                    "detail",
                    "ref_json",
                    "prev_hash",
                    "hash",
                  ],
                ].concat(
                  ctx.audit
                    .slice()
                    .reverse()
                    .map(function (x) {
                      return [
                        x.at,
                        x.user || "",
                        x.role,
                        x.action,
                        x.detail,
                        x.ref ? JSON.stringify(x.ref) : "",
                        x.prev || "",
                        x.hash || "",
                      ];
                    }),
                ),
              ),
            );
          }}
        >
          Export CSV
        </V.Button>,
        arc[0].length ? (
          <V.Button
            key="a"
            size="sm"
            variant="ghost"
            icon="download"
            title="Audit entries that came with restored backups, kept as read-only history"
            onClick={function () {
              var rows = [["source_workspace", "restored_at", "chain_verified", "seq", "at", "user", "role", "action", "detail", "prev_hash", "hash"]];
              arc[0].forEach(function (a) {
                (a.entries || []).forEach(function (e) {
                  rows.push([a.source_workspace, a.restored_at, a.verified ? "yes" : "NO", e.seq, e.at, e.username || "", e.role || "", e.action, e.detail || "", e.prev || "", e.hash || ""]);
                });
              });
              saveFile(ctx, "vaptlens-audit-archive-" + localDay() + ".csv", toCsv(rows));
            }}
          >
            {"Restored history · " +
              arc[0].reduce(function (n, a) {
                return n + (a.entries || []).length;
              }, 0)}
          </V.Button>
        ) : null,
        <V.Button
          key="v"
          size="sm"
          variant="ghost"
          icon="shield-check"
          onClick={function () {
            AUDIT.verify().then(vr[1], function (e) {
              ctx.toast({
                title: "Couldn't verify the audit log",
                message: e.message,
                tone: "danger",
              });
            });
          }}
        >
          {vr[0]
            ? vr[0].ok
              ? "Chain intact · " + vr[0].n
              : "Tampered at #" + vr[0].at
            : "Verify chain"}
        </V.Button>,
      ]}
    >
      {ctx.audit.length ? (
        <AuditTrail ctx={ctx} />
      ) : (
        <V.EmptyState
          title="No governance actions yet."
          hint="Assignments, tickets and status changes are logged here (last 500)."
        />
      )}
    </V.WidgetCard>  );
}

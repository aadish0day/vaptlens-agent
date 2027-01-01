import { AuditPanel } from "@/app/components/AuditPanel";
import { PageHead } from "@/app/components/PageHead";
import { WS } from "@/lib/store";
import React from "react";

/* U08: the audit log page; every role can read the workspace's log (the server checks workspace access) */
export function AuditLog(ctx) {
  return (
    <div className="page audit-page">
      <PageHead
        title="Audit log"
        sub={
          "Every decision, assignment, ticket and import in " +
          WS.current() +
          ", in a hash chain the server writes. Verify the chain, or export it for an auditor."
        }
      />
      <AuditPanel ctx={ctx} />
    </div>
  );
}

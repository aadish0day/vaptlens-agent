import React from "react";
import * as V from "@/ui";

/* U08: full-page states for a page your role can't open (403) and an address that matches no page (404) */
export function ErrorPage(p) {
  var ctx = p.ctx,
    forbidden = p.kind === "forbidden";
  return (
    <div className="page error-page">
      <V.StateView
        kind={forbidden ? "forbidden" : "not-found"}
        page={true}
        title={forbidden ? "Your role can't open " + (p.what || "this page") : "No such page"}
        action={
          <V.Button
            variant="primary"
            onClick={function () {
              ctx.goPage("dashboard");
            }}
          >
            Go to the dashboard
          </V.Button>
        }
      >
        {forbidden
          ? "You're signed in as " + ctx.role + ". An administrator can change your role if you need this."
          : "That link doesn't match a page in VAPTLens. It may be from an older version, or mistyped."}
      </V.StateView>
    </div>
  );
}

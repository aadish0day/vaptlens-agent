import { PageHead } from "@/app/components/PageHead";
import { FirstRun } from "@/app/views/dashboard/FirstRun";
import { VIEWS } from "@/app/lib/common";
import React from "react";
import * as V from "@/ui";

export function NoData(ctx) {
  var v = VIEWS.find(function (x) {
    return x[0] === ctx.route;
  });
  return (
    <div className="page">
      <PageHead
        title={v ? v[1] : "Dashboard"}
        sub={
          (ctx.readOnly
            ? "No scan data has been loaded yet. An administrator or remediation lead uploads scans; "
            : "No scan data is loaded. Upload scans to start; ") +
          "this view fills in from them."
        }
      />
      {ctx.route === "dashboard" ? <FirstRun ctx={ctx} /> : null}
      <div className="nodata">
        {ctx.readOnly ? (
          <V.EmptyState
            title="No scan data in this workspace"
            hint="Only an administrator or remediation lead can upload scans."
          />
        ) : (
          <>
            <h2 className="nodata-t">No scans in this workspace yet</h2>
            {/* the dropzone's own "Choose files" opens the upload dialog: one button, not two */}
            <V.FileDropzone
              onBrowse={ctx.openUpload}
              onFiles={function (files) {
                ctx.openUpload(files);
              }}
            />
          </>
        )}
      </div>
    </div>
  );
}

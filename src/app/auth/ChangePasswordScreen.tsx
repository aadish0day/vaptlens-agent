import { AuthShell, firstProblem } from "@/app/auth/AuthShell";
import { Field } from "@/app/auth/Field";
import { PwMeter } from "@/app/auth/PwMeter";
import { AUTH, passwordIssues } from "@/lib/auth";
import React, { useState } from "react";

export function ChangePasswordScreen(p) {
  var cur = useState(""),
    a = useState(""),
    b = useState(""),
    busy = useState(false),
    err = useState("");
  var issues = passwordIssues(a[0], p.user.username),
    ok = !!cur[0] && !issues.length && a[0] === b[0];
  return (
    <AuthShell
      title="Set a new password"
      sub="An administrator created or reset this account. Choose your own password before continuing."
      cta="Save password"
      busy={busy[0]}
      err={err[0]}
      onSubmit={function () {
        if (!ok) {
          err[1](
            !cur[0]
              ? firstProblem("Enter the temporary password you were given.", 0)
              : issues.length
                ? firstProblem("The new password needs " + issues.join(", ") + ".", 1)
                : firstProblem("The passwords don't match.", 2),
          );
          return;
        }
        err[1]("");
        busy[1](true);
        AUTH.changePassword(cur[0], a[0]).then(p.onDone, function (e) {
          busy[1](false);
          err[1](e.message);
        });
      }}
    >
      <Field
        label="Temporary password"
        input={{
          type: "password",
          value: cur[0],
          autoComplete: "current-password",
          autoFocus: true,
          onChange: function (e) {
            cur[1](e.target.value);
          },
        }}
      />
      <Field
        label="New password"
        input={{
          type: "password",
          value: a[0],
          autoComplete: "new-password",
          onChange: function (e) {
            a[1](e.target.value);
          },
        }}
      />
      <PwMeter value={a[0]} username={p.user.username} />
      <Field
        label="Repeat password"
        input={{
          type: "password",
          value: b[0],
          autoComplete: "new-password",
          onChange: function (e) {
            b[1](e.target.value);
          },
        }}
      />
    </AuthShell>
  );
}

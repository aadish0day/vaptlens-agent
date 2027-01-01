import React from "react";
import * as V from "@/ui";

/* S7: a password typed here crosses the network unencrypted when the page came over plain HTTP from another machine
   (this machine's own loopback address is fine) */
export function plainHttpOverNetwork(loc) {
  return loc.protocol === "http:" && !/^(localhost|127(\.\d+){3}|\[::1\]|::1)$/i.test(loc.hostname);
}

/* SA18: the submit button stays enabled; a form that isn't ready says what's missing and puts the cursor there.
   `field` counts the form's inputs from 0 */
export function firstProblem(msg, field) {
  var el = document.querySelectorAll(".lock-card input")[field] as HTMLElement;
  if (el) el.focus();
  return msg;
}

export function AuthShell(p) {
  return (
    <div className="lock">
      <form
        className="lock-card"
        onSubmit={function (e) {
          e.preventDefault();
          p.onSubmit();
        }}
        noValidate={true}
      >
        <div className="lock-brand">
          <V.Logo size={26} />
        </div>
        <h1 className="lock-t">{p.title}</h1>
        {p.sub ? <p className="lock-s">{p.sub}</p> : null}
        {plainHttpOverNetwork(location) ? (
          <V.Alert tone="warning" title="This connection isn't encrypted">
            Your password and the workspace data travel in plain text on this network. An administrator can turn on
            HTTPS: <code>docker compose --profile https up -d</code> with <code>VL_HOSTNAME</code> set (README, “HTTPS”).
          </V.Alert>
        ) : null}
        {p.children}
        {/* why you're here (signed out, idle): news, not an error */}
        {p.note && !p.err ? <V.Alert tone="info">{p.note}</V.Alert> : null}
        {p.err ? (
          <p className="lock-err" role="alert">
            {p.err}
          </p>
        ) : null}
        <V.Button
          variant="primary"
          type="submit"
          disabled={p.disabled}
          loading={!!p.busy}
          aria-label={p.busy ? p.busyLabel || "Working…" : undefined}
        >
          {p.cta}
        </V.Button>
        {p.foot || null}
      </form>
    </div>
  );
}

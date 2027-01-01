import { nOf } from "@/app/lib/common";
import { count, uniq } from "@/app/lib/common";
import { canonHost } from "@/lib/engine";
import React, { useState } from "react";
import * as V from "@/ui";

/* other names the same machine goes by (FQDN, NetBIOS, old IP): their findings fold onto this host */
export function HostAliases(q) {
  var p = q.p,
    v = useState(""),
    cf = useState(null),
    hostLow = String(p.host || "").toLowerCase(),
    mine = Object.keys(p.aliases || {}).filter(function (a) {
      return canonHost(a, p.aliases) === hostLow;
    });
  /* merging hosts can't be undone: administrators only, after a preview of what moves */
  function add(e) {
    e.preventDefault();
    var a = v[0].trim().toLowerCase(),
      aliases = p.aliases || {},
      host = String(p.host || "").toLowerCase();
    if (!a) return;
    if (a === host) {
      p.toast({
        title: "A host cannot be aliased to itself",
        tone: "danger",
      });
      cf[1](null);
      return;
    }
    if (String(aliases[a] || "").toLowerCase() === host) {
      p.toast({
        title: a + " is already an alias for " + p.host,
      });
      v[1]("");
      cf[1](null);
      return;
    }
    if (canonHost(host, aliases) === a) {
      p.toast({
        title: "That name already points here the other way",
        message: "Remove the alias on " + a + " first.",
        tone: "danger",
      });
      cf[1](null);
      return;
    }
    if (aliases[host]) {
      p.toast({
        title: p.host + " is already aliased to " + aliases[host],
        message:
          "Remove the alias on " +
          p.host +
          " first, or add " +
          a +
          " on " +
          canonHost(host, aliases) +
          " instead.",
        tone: "danger",
      });
      cf[1](null);
      return;
    }
    var chained = Object.keys(aliases).filter(function (k) {
      return canonHost(k, aliases) === a && k !== a;
    });
    if (chained.length) {
      p.toast({
        title: "Other aliases already point to " + a,
        message:
          "Remove " +
          chained.join(", ") +
          " on " +
          a +
          " first, or re-add them directly to " +
          p.host +
          ".",
        tone: "danger",
      });
      cf[1](null);
      return;
    }
    var other =
      aliases[a] && String(aliases[a]).toLowerCase() !== host
        ? aliases[a]
        : null;
    /* the preview opens the confirm dialog */
    var rows0 = uniq(
      p.data
        .filter(function (x) {
          return String(x.host || "").toLowerCase() === a;
        })
        .map(function (x) {
          return x.key;
        }),
    );
    cf[1]({
      a: a,
      n: rows0.length,
      d: count(rows0, function (k) {
        return !!p.gov[k];
      }),
      other: other,
    });
  }
  return (
    <div className="wb-field">
      <span className="vl-label">Also known as</span>
      {mine.length ? (
        <div className="row-wrap">
          {mine.map(function (a) {
            return (
              <span key={a} className="alias-chip vl-mono">
                {a}
                {!p.isAdmin ? null : (
                  <button
                    type="button"
                    className="vl-icon-btn"
                    aria-label={"Remove alias " + a}
                    onClick={function () {
                      p.removeAlias(a);
                    }}
                  >
                    <V.Icon name="x" size={12} />
                  </button>
                )}
              </span>
            );
          })}
        </div>
      ) : (
        <span className="up-help">
          No aliases. Nessus and Nmap hostnames are added automatically.
        </span>
      )}
      {!p.isAdmin ? (
        <span className="up-help">Administrators can add aliases.</span>
      ) : (
        <form className="sv-form" onSubmit={add}>
          <input
            className="wb-select"
            value={v[0]}
            placeholder="web01.corp.local"
            aria-label="Add an alias"
            onChange={function (e) {
              v[1](e.target.value);
              cf[1](null);
            }}
          />
          <V.Button size="sm" type="submit" disabled={!v[0].trim()}>
            Add alias
          </V.Button>
        </form>
      )}
      {/* U03b: the one confirm pattern; the inline "Confirm merge" sat where "Add alias" was, so a double click merged
          before the preview could be read */}
      <V.ConfirmDialog
        open={!!cf[0]}
        title={cf[0] ? "Merge " + cf[0].a + " into " + p.host + "?" : ""}
        confirmLabel="Merge hosts"
        onCancel={function () {
          cf[1](null);
        }}
        onConfirm={function () {
          var a = cf[0].a;
          cf[1](null);
          p.addAliases([[a, p.host]], "manual");
          v[1]("");
        }}
      >
        {cf[0] ? (
          <p>
            {(cf[0].other
              ? "Warning: " +
                cf[0].a +
                " is currently aliased to " +
                cf[0].other +
                ". Confirming reassigns it to " +
                p.host +
                " (stealing it from " +
                cf[0].other +
                "). "
              : "") +
              (cf[0].n
                ? "Merges " +
                  nOf(cf[0].n, "finding") + " and " + nOf(cf[0].d, "decision") + " from " +
                  cf[0].a +
                  " into " +
                  p.host +
                  ". This can't be undone."
                : "No findings on " +
                  cf[0].a +
                  " yet; future scans will fold into " +
                  p.host +
                  ".")}
          </p>
        ) : null}
      </V.ConfirmDialog>
    </div>
  );
}

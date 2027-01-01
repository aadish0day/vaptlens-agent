import React from "react";
import * as V from "@/ui";
import type { CveIntel, LinkedRecord } from "@/lib/store";

/* The one threat-intel section of a finding. One CVE is the identity; every source keeps its
   own ID, linked under it, with where it came from and when it was last checked.
   Missing data is "unknown", never "clean". */

var STALE_DAYS = 7;

function ageDays(iso) {
  if (!iso) return null;
  var t = Date.parse(iso);
  return isNaN(t) ? null : (Date.now() - t) / 86400000;
}

function checkedLabel(iso) {
  var d = ageDays(iso);
  if (d === null) return "link only, not fetched";
  if (d < 1) return "checked today";
  return "checked " + Math.floor(d) + "d ago";
}

function edbNum(id) {
  return String(id).replace(/^edb-/i, "");
}

/* Servers older than the linked-records change send intel without `linked`: rebuild the
   basic rows from the fields they do send, so the section never goes blank. */
function fallbackRows(cve: string, intel: CveIntel): LinkedRecord[] {
  var kevState = intel.kev && intel.kev.state ? intel.kev.state : intel.kev && intel.kev.listed ? "listed" : "unknown";
  var rows: LinkedRecord[] = [
    { source: "NVD", id: cve, url: "https://nvd.nist.gov/vuln/detail/" + cve, link: "explicit", via: "CVE identifier", verify: false },
    { source: "MITRE CVE", id: cve, url: "https://www.cve.org/CVERecord?id=" + cve, link: "explicit", via: "CVE identifier", verify: false },
  ];
  (intel.exploits || []).forEach(function (e) {
    rows.push({ source: "Exploit-DB", id: "EDB-" + edbNum(e.id), url: e.url || "https://www.exploit-db.com/exploits/" + edbNum(e.id), link: "explicit", via: "Exploit-DB dataset", verify: false });
  });
  rows.push({ source: "CISA KEV", id: cve, url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", link: "explicit", via: "KEV catalog", verify: false, state: kevState });
  rows.push({ source: "FIRST EPSS", id: cve, url: "https://api.first.org/data/v1/epss?cve=" + cve, link: "explicit", via: "EPSS", verify: false, state: intel.epss && typeof intel.epss.score === "number" ? "listed" : "unknown" });
  return rows;
}

/* What the source says, in one line. */
function valueOf(r: LinkedRecord, intel: CveIntel, scannerKev?: boolean, otherCves?: number): { text: string; tone?: string } {
  if (r.source === "NVD") {
    if (typeof intel.cvss !== "number") return { text: "No CVSS on file yet" };
    return { text: "CVSS " + intel.cvss.toFixed(1) + (intel.severity ? " · " + intel.severity : "") + (intel.version ? " (v" + intel.version + ")" : "") };
  }
  if (r.source === "Exploit-DB") {
    var e = (intel.exploits || []).find(function (x) {
      return "EDB-" + edbNum(x.id) === r.id;
    });
    var meta = e ? [e.platform, e.type, e.date || r.date, e.author].filter(Boolean).join(" · ") : r.date || "";
    var title = (e && e.title) || r.note || "";
    return { text: title + (title && meta ? " · " : "") + meta };
  }
  if (r.source === "CISA KEV") {
    var k = intel.kev || ({} as any);
    if (r.state === "listed")
      return { text: "Known exploited" + (k.due ? " · fix due " + k.due : "") + (k.ransom ? " · ransomware use" : ""), tone: "danger" };
    if (r.state === "not_listed")
      if (!scannerKev) return { text: "Not listed" };
      /* the scanner flags the finding, not one CVE: with several, another of them may be the listed one */
      return otherCves
        ? { text: "Not listed under this CVE. The scanner's KEV flag is for the whole finding: check its other CVE" + (otherCves > 1 ? "s" : "") + "." }
        : { text: "Not in this server's catalog, but the scanner flags KEV. Check the KEV feed date.", tone: "warn" };
    return { text: "Unknown: KEV feed not loaded on this server. Absence is not evidence of safety.", tone: "warn" };
  }
  if (r.source === "FIRST EPSS") {
    var ep = intel.epss || {};
    if (typeof ep.score !== "number") return { text: "No score yet" };
    var pct = typeof ep.percentile === "number" ? (ep.percentile <= 1 ? ep.percentile * 100 : ep.percentile) : null;
    return { text: (ep.score * 100).toFixed(2) + "% chance of exploitation in 30 days" + (pct !== null ? " · " + pct.toFixed(1) + " percentile" : "") };
  }
  return { text: r.note || "" };
}

var MORE = [
  ["EUVD", "https://euvd.enisa.europa.eu/vulnerabilities?search="],
  ["CIRCL", "https://vulnerability.circl.lu/vuln/"],
  ["Rapid7", "https://www.rapid7.com/db/search/?q="],
  ["Packet Storm", "https://packetstormsecurity.com/search/?q="],
  ["ZDI", "https://www.zerodayinitiative.com/advisories/search/?q="],
  ["OSV", "https://osv.dev/list?q="],
];

export function LinkedRecords(props: {
  cve: string;
  cves?: string[];
  onPick?: (cve: string) => void;
  intel?: CveIntel;
  loading: boolean;
  failed: boolean;
  refreshing: boolean;
  readOnly: boolean;
  scannerKev?: boolean;
  onRefresh: () => void;
}) {
  var intel = props.intel;
  if (!props.cve) return null;
  var rows: LinkedRecord[] = intel ? (intel.linked && intel.linked.length ? intel.linked : fallbackRows(props.cve, intel)) : [];
  var cves = props.cves || [props.cve];

  var picker =
    cves.length > 1 ? (
      <div className="lr-cves" role="group" aria-label="CVE">
        {cves.map(function (c) {
          return (
            <button
              key={c}
              type="button"
              className={"lr-cve vl-mono" + (c === props.cve ? " is-on" : "")}
              aria-pressed={c === props.cve}
              onClick={function () {
                props.onPick && props.onPick(c);
              }}
            >
              {c}
            </button>
          );
        })}
      </div>
    ) : null;

  var edbCount = rows.filter(function (r) {
    return r.source === "Exploit-DB";
  }).length;
  var lastEdb = -1;
  rows.forEach(function (r, i) {
    if (r.source === "Exploit-DB") lastEdb = i;
  });
  var staleCount = rows.filter(function (r) {
    var d = ageDays(r.checked);
    return d !== null && d > STALE_DAYS;
  }).length;
  var verifyCount = rows.filter(function (r) {
    return r.verify;
  }).length;

  var head = (
    <div className="lr-h">
      <div>
        <h3 className="lr-title">Threat intelligence</h3>
        <div className="lr-sub">
          {rows.length ? (
            <>
              {rows.length} sources for <span className="vl-mono">{props.cve}</span>
              {verifyCount ? " · " + verifyCount + " to verify" : ""}
              {staleCount ? " · " + staleCount + " stale" : ""}
            </>
          ) : (
            <span className="vl-mono">{props.cve}</span>
          )}
        </div>
      </div>
      <button
        type="button"
        className="vl-btn vl-btn-sm vl-btn-secondary"
        onClick={props.onRefresh}
        disabled={props.refreshing || props.readOnly || (intel && intel.offline)}
        title={
          props.readOnly
            ? "Read-only roles can't refresh intelligence."
            : intel && intel.offline
              ? "This server is in offline mode."
              : "Re-fetch NVD and EPSS for " + props.cve
        }
      >
        {props.refreshing ? "Refreshing…" : "Refresh"}
      </button>
    </div>
  );

  var body;
  if (props.loading && !rows.length) {
    body = (
      <div aria-busy="true">
        <div className="lr-skel" />
        <div className="lr-skel" />
        <div className="lr-skel" />
      </div>
    );
  } else if (props.failed && !rows.length) {
    body = (
      <V.Alert tone="error">
        Couldn't load threat intelligence for {props.cve}. The server didn't answer.
        <button type="button" className="vl-btn vl-btn-sm vl-btn-secondary lr-retry" onClick={props.onRefresh}>
          Retry
        </button>
      </V.Alert>
    );
  } else if (!rows.length) {
    body = <V.EmptyState title="No intelligence yet" hint={"Refresh to look up " + props.cve + " on the server."} />;
  } else {
    body = (
      <>
        {props.failed ? <V.Alert tone="warning">Refresh failed. Showing the last result from the server.</V.Alert> : null}
        {intel && intel.offline ? (
          <V.Alert tone="info">Offline mode: showing cached data only. Nothing is fetched from public sources.</V.Alert>
        ) : null}
        <ul className="lr-list">
          {rows.map(function (r, i) {
            /* after the last Exploit-DB row (or before KEV when there is none), link the full
               Exploit-DB search: the local dataset can hold fewer than exploit-db.com lists */
            var edbAt = lastEdb >= 0 ? lastEdb : rows.findIndex(function (x) { return x.source === "CISA KEV"; });
            var more =
              i === edbAt ? (
                <li key="edb-more" className="lr-row lr-more">
                  <span className="lr-src">Exploit-DB</span>
                  <span className="lr-id">
                    <a className="ti-link" href={"https://www.exploit-db.com/search?cve=" + encodeURIComponent(props.cve.replace(/^CVE-/i, ""))} target="_blank" rel="noreferrer">
                      {edbCount ? "See all exploits on Exploit-DB ↗" : "Search Exploit-DB ↗"}
                    </a>
                  </span>
                  <span className="lr-via">
                    <span className="lr-meta">
                      {(edbCount ? edbCount + " in this server's copy" : "None in this server's copy" + (cves.length > 1 ? " for this CVE (check the others)" : "")) +
                        (intel && intel.offline
                          ? " · offline mode uses a bundled sample, so exploit-db.com may list more"
                          : " · exploit-db.com may list newer ones")}
                    </span>
                  </span>
                </li>
              ) : null;
            var v = valueOf(r, intel, props.scannerKev, cves.length - 1);
            var isKev = r.state === "listed" && r.source === "CISA KEV";
            var age = ageDays(r.checked);
            var stale = age !== null && age > STALE_DAYS;
            var row = (
              <li key={r.source + r.id + i} className={"lr-row" + (isKev ? " is-kev" : "")}>
                <span className="lr-src">{r.source}</span>
                <span className="lr-id">
                  <a href={/^https?:\/\//i.test(String(r.url || "")) ? r.url : undefined} target="_blank" rel="noreferrer" className="vl-mono" title={"Open in " + r.source}>
                    {r.id}
                  </a>
                  <V.CopyButton text={r.id} iconOnly={true} label={"Copy " + r.id} />
                </span>
                <span className="lr-tags">
                  {r.link === "parsed" ? (
                    <span className="vl-badge ti-badge is-off" title={"Found in " + r.via}>
                      From reference
                    </span>
                  ) : null}
                  {r.verify ? <span className="vl-badge ti-badge is-danger">Verify</span> : null}
                  {stale ? <span className="vl-badge ti-badge is-warn">Stale</span> : null}
                </span>
                <span className="lr-via">
                  {v.text ? <span className={"lr-val" + (v.tone ? " is-" + v.tone : "")}>{v.text}</span> : null}
                  <span className="lr-meta">
                    {r.via} · {checkedLabel(r.checked)}
                  </span>
                </span>
              </li>
            );
            return lastEdb >= 0 ? [row, more] : [more, row];
          })}
        </ul>
      </>
    );
  }

  return (
    <div className="lr" aria-label="Threat intelligence">
      {head}
      {picker}
      {body}
      <p className="lr-foot">
        <span>More on {props.cve}:</span>
        {MORE.map(function (m) {
          return (
            <a key={m[0]} className="ti-link" href={m[1] + encodeURIComponent(props.cve)} target="_blank" rel="noreferrer">
              {m[0]} ↗
            </a>
          );
        })}
      </p>
      <p className="lr-note-foot">
        A linked record is research, not proof: a published exploit or advisory does not confirm this host is exploitable.
      </p>
    </div>
  );
}

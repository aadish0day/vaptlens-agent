/* CSV shared by the browser (src/app/lib/save.ts re-exports csvCell) and the server's streamed exports, so both write
   the same cells. Spreadsheet formula injection guard (OWASP): a cell starting with = + - @ | % (or tab / CR / LF before
   one) is prefixed with ', unless it is a plain number */
export function csvCell(v) {
  v = (v == null ? "" : String(v)).replace(/\0/g, "");
  var trimmed = v.trimStart();
  if (!/^[+\-]?\d+(\.\d+)?$/.test(trimmed) && (/^[=+\-@|%]/.test(trimmed) || /^[=+\-@\t\r\n|%]/.test(v))) {
    v = "'" + trimmed;
  }
  return /[",\r\n\t;]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
}
export const csvLine = (cells) => cells.map(csvCell).join(",") + "\r\n";

/* the Executive Report's Findings ledger: one row per open finding, riskiest first */
export const LEDGER_HEAD = [
  "rank", "severity", "finding", "host", "port", "cvss", "vector", "epss", "risk", "ssvc", "sla", "cves", "cwe", "owasp",
  "pci_dss", "iso_27001", "nist_800_53", "tool", "owner", "first_seen",
  /* E8: the rest of what a finding holds */
  "last_seen", "status", "rule_id", "url", "kev", "exploit_signal", "description", "solution", "evidence", "references",
];
const SEV_NAME = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
/* x: the finding (row with its long fields), team: its owner (governance team, else the rule's), cm: complianceOf(x) */
export function ledgerRow(x, i, team, cm) {
  return [
    i + 1, SEV_NAME[x.sev], x.name, x.host, x.port, x && x.cvss > 0 ? x.cvss.toFixed(1) : "—", x.vector || "", x.epss != null ? x.epss : "",
    x.risk, x.ssvc ? x.ssvc.decision : "", x.sev === "info" ? "No SLA" : x.breached ? "Breached" : x.daysLeft + "d left",
    (x.cves || []).join(" "), (x.cwe || []).join(" "), x.owasp || "", cm.pci.join(" "), cm.iso.join(" "), cm.nist.join(" "), x.tool, team,
    x.firstSeen, x.lastSeen || "", x.lifecycle || "", x.pluginId || "", x.url || "", x.kev ? "yes" : "", x.exploitable ? "yes" : "",
    x.desc, x.sol, x.evidence || "", (x.refs || []).join(" "),
  ];
}

/* the evidence pack for auditors (browser: buildEvidencePack; server mode: GET /api/ws/:ws/export/evidence/:id) */
export const PACK_FILES = [
  " findings-active.csv   every open finding with risk, SSVC, SLA and compliance mapping",
  " findings-history.csv  every finding's lifecycle across scans",
  " exceptions.csv        accepted risks and false positives with approver and reason",
  " scans.csv             scan batches, dates, tools and host scope",
  " audit-log.csv         governance audit trail with SHA-256 chain",
  " kpis.csv              program metrics",
  " digest.md             weekly digest",
  " evidence/             screenshots attached to findings",
];
export const PACK_ACTIVE_HEAD = [
  "key", "severity", "finding", "host", "port", "cvss", "vector", "epss", "kev", "risk", "ssvc", "lifecycle", "first_seen", "sla_days",
  "days_left", "breached", "owner", "ticket", "status", "cves", "cwe", "owasp", "pci_dss", "iso_27001", "nist_800_53", "tool",
];
/* the status shown for a finding (BRD1 follow-up, owner): marked remediated and not found again = Remediated; an open
   finding saved as Remediated (a later scan found it again) shows To Do, as the Board puts it (boardCol). Display only:
   the saved status is untouched. gg: { status, fixed } (App's ctx.g), x: the row (lifecycle, regressed) */
export function shownStatus(gg, x) {
  const s = (gg && gg.status) || "To Do";
  if (gg && gg.fixed && !(x && x.regressed)) return "Remediated";
  return s === "Remediated" && x && x.lifecycle !== "Fixed" ? "To Do" : s;
}
/* gg: { team, ticket, status } (App's ctx.g), cm: complianceOf(x), life: lifeLabel(x) */
export function packActiveRow(x, gg, cm, life) {
  return [
    x.key, x.sev, x.name, x.host, x.port, x.cvss || "", x.vector || "", x.epss != null ? x.epss : "", x.kev ? "yes" : "", x.risk,
    x.ssvc ? x.ssvc.decision : "", life, x.firstSeen, x.slaDays, x.daysLeft, x.breached ? "yes" : "", gg.team, gg.ticket || "", shownStatus(gg, x),
    (x.cves || []).join(" "), (x.cwe || []).join(" "), x.owasp || "", cm.pci.join(" "), cm.iso.join(" "), cm.nist.join(" "), x.tool,
  ];
}
/* lifeLabel (findings/utils.ts) for an open finding: never false positive or accepted */
export const openLife = (x) => (x.regressed ? "Reopened" : x.unverified ? "Not re-scanned" : x.lifecycle);
export const PACK_HISTORY_HEAD = ["key", "finding", "host", "first_seen", "last_seen", "state", "reopened", "fix_cycles", "history"];
/* f: the finding (engine eng.findings[k]) with history [[scan, lifecycle], …] */
export function packHistoryRow(k, f) {
  return [
    k, f.name, f.host, f.firstSeen, f.lastSeen, f.state, f.reopenCount,
    (f.cycles || []).map((c) => c.start + "→" + c.end).join(" "),
    (f.history || []).map((x) => x[1]).join(" > "),
  ];
}
export const PACK_EXC_HEAD = ["key", "finding", "host", "decision", "in_latest_scan", "treatment", "reason", "requested_by", "approved_by", "until", "at"];
/* x: the decision (gov[k]), f: the finding or {}, state: govState(gov, k) */
export function packExcRow(k, x, f, state, inLatest) {
  return [
    k, f.name || "", f.host || "", x.state === "requested" ? "pending " + (x.requestedState || "accepted") : state || x.state,
    inLatest ? "yes" : "no", x.treatment || "", x.reason || "", x.by || "", x.approvedBy || "", x.until || "", x.at || "",
  ];
}
export const isException = (x) => !!x && (x.state === "fp" || x.state === "accepted" || x.state === "requested");
export const PACK_SCANS_HEAD = ["id", "label", "date", "tools", "file", "full_scope", "hosts_in_scope", "imported_at", "imported_by"];
export const packScanRow = (b, scopeN) => [b.id, b.label, b.date, b.tools, b.file || "", b.full ? "yes" : "", scopeN, b.importedAt || "", b.importedBy || ""];
export const PACK_AUDIT_HEAD = ["at", "user", "role", "action", "detail", "ref_json", "prev_hash", "hash"];
export const packAuditRow = (x) => [x.at, x.user || "", x.role, x.action, x.detail, x.ref ? JSON.stringify(x.ref) : "", x.prev || "", x.hash || ""];
export const packKpis = (m, threat) => [
  ["metric", "value"], ["mttr_days", m.mttrAll], ["sla_compliance_pct", m.slaCompliance], ["recurrence_pct", m.recurrence],
  ["coverage_pct", m.coverage], ["acceptance_rate_pct", m.acceptanceRate], ["kev_overdue", m.kevOverdue], ["open", m.open],
  ["verified_closed", m.closed], ["threat_index", threat],
];

/* stable 64-bit label per finding (djb2 + FNV-1a): Jira label, evidence file name and deep-link token */
export function vlLabel(k) {
  var a = 5381,
    b = 2166136261;
  for (var i = 0; i < k.length; i++) {
    var c = k.charCodeAt(i);
    a = ((a << 5) + a + c) >>> 0;
    b = Math.imul(b ^ c, 16777619) >>> 0;
  }
  return "vl-" + a.toString(36) + b.toString(36);
}
const slugOf = (x) => String(x).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
/* an evidence picture's name in the pack */
export const packEvidenceName = (k, i) => "evidence/" + slugOf(k).slice(0, 48) + "-" + vlLabel(k).slice(3) + "-" + (i + 1) + ".jpg";

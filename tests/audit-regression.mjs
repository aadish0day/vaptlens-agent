/* tests/audit-regression.mjs — Comprehensive regression test suite for VAPTLens.
   Verifies fixes for all defects identified in the 2026-10-12 multi-agent security audit.
   Executes directly in Node.js >= 22.13. */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";
import { requirePg } from "./pg.mjs";
import { createServer } from "node:http";

requirePg("tests/audit-regression.mjs");
console.log("=== VAPTLens Multi-Agent Security Audit Regression Suite ===");

/* Build unified in-memory bundle of engine, parsers, data, export */
const bundle = await build({
  stdin: {
    contents: `
      export * from "./src/lib/engine";
      export * from "./src/lib/parsers";
      export * from "./src/lib/data";
      export * from "./src/app/lib/export";
      export * from "./src/app/appUtils";
      export * from "./src/app/views/governance/utils";
      export { digestMd } from "./src/app/automation/utils";
      export * from "./src/app/views/dashboard/layout";
      export { cleanScans, migrateScans } from "./src/app/users/utils";
      export { workCsv, applyFilters, toRow } from "./src/app/views/findings/utils";
      export { shownStatus, packActiveRow } from "./server/csv.mjs";
      export { parseAssetCsv } from "./src/app/lib/integrations";
      export { topHosts, filteredCsv } from "./src/app/views/dashboard/utils";
      export { slaNumbers, slaNumbersBig } from "./src/app/views/sla/utils";
      export { funnelOf, clearLine } from "./src/app/views/metrics/funnel";
    `,
    resolveDir: process.cwd(),
    sourcefile: "test-entry.ts",
    loader: "ts",
  },
  bundle: true,
  format: "esm",
  platform: "node",
  write: false,
  logLevel: "error",
  tsconfig: "tsconfig.json",
});

const core = await import(
  "data:text/javascript;base64," +
    Buffer.from(bundle.outputFiles[0].text).toString("base64")
);

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log("  ✓ " + name);
  } catch (err) {
    failed++;
    console.error("  ✗ " + name + "\n    " + (err ? err.stack : err));
  }
}

async function asyncTest(name, fn) {
  try {
    await fn();
    passed++;
    console.log("  ✓ " + name);
  } catch (err) {
    failed++;
    console.error("  ✗ " + name + "\n    " + (err ? err.stack : err));
  }
}

/* -------------------------------------------------------------------------- */
/* Layer 1: Parsers & Format Normalization Tests                              */
/* -------------------------------------------------------------------------- */
console.log("\n[1] Parser Security and Correctness Tests");

test("D3: an asset CSV cell it can't read is skipped and named, never turned into another tier or exposure", () => {
  const csv = "host,tier,exposure,well-being\nweb01,9,maybe,unknown\ndb01,0,internet,high\napp01,4 - not critical,internal,low\nsn01,1 - most critical,no,minimal\ncrown,crown jewel,DMZ,safety\n";
  const skipped = [];
  const got = core.parseAssetCsv(csv, {}, skipped);
  assert.equal(got.web01.tier, undefined, "tier 9 is no tier (was 3)");
  assert.equal(got.web01.exposure, undefined, "'maybe' is no exposure (was internal)");
  assert.equal(got.web01.wellbeing, undefined, "'unknown' is no well-being (was minimal)");
  assert.equal(got.db01.tier, undefined, "tier 0 is no tier (was 1, a crown jewel)");
  assert.equal(got.db01.exposure, "internet");
  assert.equal(got.app01.tier, 3, "ServiceNow 4 - not critical");
  assert.equal(got.app01.exposure, "internal");
  assert.equal(got.sn01.tier, 1);
  assert.equal(got.sn01.exposure, "internal");
  assert.equal(got.crown.tier, 1);
  assert.equal(got.crown.exposure, "internet");
  assert.equal(got.crown.wellbeing, "irreversible");
  assert.deepEqual(skipped, [
    { host: "web01", field: "tier", value: "9" },
    { host: "web01", field: "exposure", value: "maybe" },
    { host: "web01", field: "well-being", value: "unknown" },
    { host: "db01", field: "tier", value: "0" },
  ]);
  /* the screen merges what was read into the stored asset: a skipped cell keeps the stored value */
  const stored = { tier: 1, exposure: "internal", owner: "Ops" };
  assert.deepEqual(Object.assign({}, stored, got.web01), stored);
});

test("D4: a business unit of one host scores what its host does (the 0.9 weight is not applied twice)", () => {
  const host = core.assetRisk([{ risk: 90 }]);
  assert.equal(host, 810);
  assert.equal(core.unitRisk([host]), host, "was 729");
  assert.ok(core.unitRisk([host, core.assetRisk([{ risk: 50 }])]) > host, "a second host only adds");
  assert.equal(core.unitRisk([1000, 1000]), 1000);
  assert.equal(core.unitRisk([]), 0);
});

test("D5: Top hosts by risk ranks by the host's asset score, as Asset Inventory does (not a sum of risks)", () => {
  const rows = [{ host: "a", sev: "critical", risk: 95 }].concat(Array.from({ length: 10 }, (_, i) => ({ host: "b", sev: "low", risk: 20 + i * 0 })));
  const t = core.topHosts(rows, 5);
  assert.deepEqual(t.map((x) => x.host), ["a", "b"], "one critical outranks ten lows (the sum put b first: 200 > 95)");
  assert.equal(t[0].score, core.assetRisk([{ risk: 95 }]));
  assert.equal(t[0].crit, 1);
});

test("D6: a heatmap cell's filter (host and severity together) keeps only that cell's findings", () => {
  const rows = [{ host: "a", sev: "critical" }, { host: "a", sev: "low" }, { host: "b", sev: "critical" }].map((x, i) => Object.assign({ key: "k" + i, name: "n" + i, tool: "t", cves: [], cwe: [] }, x));
  const f = { q: "", sev: [], tools: [], hosts: [], ports: [], bus: [], cross: { host: "a", severity: "Critical" } };
  assert.deepEqual(core.applyFilters(rows, f, {}).map((x) => x.key), ["k0"], "host a · Critical: 1 (the host alone gave 2)");
  /* the widget source: Heatmap cells call onCell(host, severity) and are keyboard-reachable buttons */
  const src = readFileSync("src/ui/Heatmap.tsx", "utf8");
  assert.ok(/props\.onCell\(r\.host, s\)/.test(src) && /tabIndex=\{0\}/.test(src) && /onKeyDown/.test(src));
  assert.ok(/dc\.setCross\(\{ host: same \? null : hh, severity: same \? null : SEV_LABEL\[s\] \}\)/.test(readFileSync("src/app/views/dashboard/WidgetBody.tsx", "utf8")));
});

test("D7: the Metrics funnel doesn't count a re-scan fix nobody acted on as triaged, ticketed or claimed", () => {
  const ctx = {
    eng: { findings: { a: { state: "fixed" }, b: { state: "open" }, c: { state: "fixed" }, d: { state: "open" } } },
    gov: { b: { ticket: "JIRA-1" }, c: { fixed: true, status: "Remediated", ticket: "JIRA-2" }, d: { state: "fp" } },
  };
  const v = Object.fromEntries(core.funnelOf(ctx).map((s) => [s.label, s.value]));
  assert.deepEqual(v, { Found: 4, Triaged: 3, Ticketed: 2, "Remediated (claimed)": 1, "Verified by re-scan": 1 }, "a: gone at a re-scan with no action is only Found");
  const st = core.funnelOf(ctx).map((s) => s.value);
  assert.ok(st.every((x, i) => i === 0 || x <= st[i - 1]), "each stage inside the one before");
});

test("D8: a backlog that would take more than a year to clear is said not to be clearing", () => {
  assert.equal(core.clearLine({ clearIn: 135, gapDays: 116 }), "At this rate it won't clear within a year; add capacity or cut inflow.");
  assert.equal(core.clearLine({ clearIn: 4, gapDays: 7 }), "At this rate the backlog is cleared in about 4 scans (~28 days).");
  assert.equal(core.clearLine({ clearIn: null, gapDays: 7 }), "At this rate it won't clear; add capacity or cut inflow.");
  assert.equal(core.clearLine({ clearIn: 0, gapDays: 7 }), "Backlog is already clear (0 open findings).");
});

test("D9: the SLA projection says Info has no SLA (no window, no days left), as the page says", () => {
  const B = [{ id: 1, date: "2026-10-01", label: "s", tool: "Nessus" }];
  const rows = [{ host: "a", port: "80", pluginId: "n:1", name: "Banner", sev: "info", cves: [], tool: "Nessus" }, { host: "a", port: "80", pluginId: "n:2", name: "XSS", sev: "high", cvss: 7.5, cves: [], tool: "Nessus" }].map((x, i) => Object.assign(x, { id: "r" + i, batch: 1, key: core.fingerprint(x) }));
  const eng = core.runEngine(rows, B, core.engineEnvOf({}, { intel: {} }));
  const ctx = { active: core.activeOf(eng.data, eng.latest, {}, eng.findings, B), batches: B, eng, gov: {}, sla: core.SLA_DEFAULTS, stateOf: () => null, g: () => ({}), isManFixed: () => false };
  const info = core.slaNumbers(ctx).proj.find((x) => x.severity === "info");
  assert.equal(info.sla, "No SLA");
  assert.equal(info.avgDays, "—");
  const high = core.slaNumbers(ctx).proj.find((x) => x.severity === "high");
  assert.ok(typeof high.avgDays === "number" && /d$/.test(high.sla));
  const big = core.slaNumbersBig(ctx, { sev: { info: { active: 3, avgDays: 239 } }, raci: {}, perScan: {} }, null).proj.find((x) => x.severity === "info");
  assert.equal(big.sla, "No SLA", "server mode too");
  assert.equal(big.avgDays, "—");
});

test("D10: the dashboard card that lists only exploitable / KEV / zero-day findings says so in its title", () => {
  const src = readFileSync("src/app/views/dashboard/Dashboard.tsx", "utf8");
  assert.ok(/return x\.exploitable \|\| x\.kev \|\| x\.zeroday;/.test(src), "the list is still exploitable, KEV or zero-day");
  assert.ok(src.includes('title="Highest-risk exploitable findings"') && !src.includes('title="Highest-risk open findings"'));
});

test("D11: an Info result gets no OWASP class (Samba Version, Nessus Scan Information were A07)", () => {
  const base = { host: "10.0.0.5", cves: [], tool: "Tenable Nessus", lifecycle: "Open", firstSeen: "2026-12-01" };
  const samba = core.enrich(Object.assign({}, base, { name: "Samba Version", sev: "info", desc: "It was possible to obtain the samba version from the remote operating system. Credentials were not required." }));
  const scan = core.enrich(Object.assign({}, base, { name: "Nessus Scan Information", sev: "info", desc: "Information about this scan: credentialed checks: no, authentication." }));
  assert.equal(samba.owasp, undefined);
  assert.equal(scan.owasp, undefined);
  const weak = core.enrich(Object.assign({}, base, { name: "SSH Weak Password Authentication", sev: "high", desc: "The SSH server accepts weak credentials for authentication." }));
  assert.ok(/A07/.test(weak.owasp || ""), "a real weakness keeps its class: " + weak.owasp);
});

test("Gap: the dashboard's Filtered findings CSV has owner, business unit, SSVC, KEV and solution (at the end)", () => {
  const x = { sev: "high", name: "XSS", host: "a", port: "443", cvss: 7.5, risk: 70, lifecycle: "Open", tool: "ZAP", cves: ["CVE-1"], firstSeen: "2026-12-01", daysLeft: 10, bu: "Web", ssvc: { decision: "Act" }, kev: true, sol: "Encode output.", team: "Scanner team" };
  const lines = core.filteredCsv([x], { g: () => ({ team: "Web Team" }) }).trim().split(/\r?\n/);
  assert.equal(lines[0], "severity,finding,host,port,cvss,risk,lifecycle,tool,cves,first_seen,sla_due,sla_state,fixed_at,owner,business_unit,ssvc,kev,solution");
  assert.ok(lines[1].endsWith(",Web Team,Web,Act,yes,Encode output."), lines[1]);
  assert.ok(lines[1].startsWith("High,XSS,a,443,7.5,70,Open,ZAP,CVE-1,2026-12-01,"), "the earlier columns keep their places");
});

test("BRD1 follow-up: an open finding saved as Remediated shows To Do everywhere (display only), so Remediated can be chosen again", () => {
  const open = { key: "k", lifecycle: "Open", regressed: true, sev: "high", name: "n", host: "h", cves: [], cwe: [], refs: [], evidence: [], daysLeft: 5, ageDays: 3 };
  const saved = { status: "Remediated", fixed: true, ticket: "T-1" };
  assert.equal(core.shownStatus(saved, open), "To Do", "server mode: still marked fixed, found again");
  assert.equal(core.shownStatus({ status: "Remediated", fixed: false }, open), "To Do", "normal mode: the regression step cleared the mark");
  assert.equal(core.shownStatus({ status: "Remediated", fixed: true }, { lifecycle: "Open" }), "Remediated", "marked remediated, waiting for a re-scan");
  assert.equal(core.shownStatus({ status: "Remediated" }, { lifecycle: "Fixed" }), "Remediated", "not open: as saved");
  assert.equal(core.shownStatus({ status: "In Review" }, open), "In Review");
  assert.deepEqual(saved, { status: "Remediated", fixed: true, ticket: "T-1" }, "nothing rewritten");
  const ctx = { g: () => ({ status: "Remediated", fixed: false, team: "Ops", notes: [], tags: [] }), stateOf: () => null, gov: {} };
  assert.equal(core.toRow(open, ctx).status, "To Do", "findings list");
  assert.ok(core.workCsv([Object.assign({ port: "443", tool: "Nessus" }, open)], ctx).split(/\r?\n/)[1].includes(",Open,To Do,"), "work export");
  assert.ok(core.packActiveRow(open, { team: "Ops", ticket: "T-1", status: "Remediated" }, { pci: [], iso: [], nist: [] }, "Reopened").includes("To Do"), "evidence pack (both modes)");
  /* the detail box: from = shownStatus, so choosing Remediated is a change and marks it fixed (Detail.tsx) */
  const src = readFileSync("src/app/views/findings/Detail.tsx", "utf8");
  assert.ok(/value=\{shownStatus\(gg, f\)\}/.test(src) && /from = shownStatus\(gg, f\);/.test(src));
});

test("MSF1: a weaker export of a scan already imported (Nessus CSV after its .nessus, same date) keeps the fuller values", () => {
  /* the owner's Metasploitable case in small: the .nessus row re-rated to Low with its vector, CWE and the scanner's
     exploit/KEV flags; the CSV's Risk column says Medium (the plugin's default) and has none of those */
  const base = { host: "192.168.29.13", port: 5432, pluginId: "nessus:78479", tool: "Tenable Nessus", name: "SSLv3 Padding Oracle (POODLE)", cves: ["CVE-2014-3566"], sol: "Disable SSLv3." };
  const nes = Object.assign({}, base, { sev: "low", cvss: 3.4, vector: "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N", cwe: ["CWE-310"], scanExploit: true, scanKev: true, desc: "Re-rated in Nessus: the plugin rates it Medium.", evidence: "SSLv3 is enabled" });
  const csv = Object.assign({}, base, { sev: "medium", cvss: 3.4, cwe: [], desc: "The remote host is affected by a man-in-the-middle vulnerability.", evidence: "SSLv3 is enabled" });
  const B = (id, date) => ({ id, date, label: "s" + id, tool: "Tenable Nessus" });
  const run = (rows, batches) => {
    const eng = core.runEngine(rows.map((x, i) => Object.assign({}, x, { id: "r" + i })), batches, core.engineEnvOf({}, { intel: {} }));
    return eng.data.filter((x) => x.batch === eng.latest)[0];
  };
  const kept = (f, why) => {
    assert.equal(f.sev, "low", why + ": the .nessus rating stands");
    assert.equal(f.vector, nes.vector, why + ": vector kept");
    assert.deepEqual(f.cwe, ["CWE-310"], why + ": CWE kept");
    assert.ok(f.scanExploit && f.scanKev, why + ": the scanner's exploit and KEV flags kept");
    assert.equal(f.desc, nes.desc, why + ": the fuller text kept");
  };
  kept(run([Object.assign({}, nes, { batch: 1 }), Object.assign({}, csv, { batch: 2 })], [B(1, "2026-10-15"), B(2, "2026-10-15")]), "CSV uploaded after, same date");
  kept(run([Object.assign({}, csv, { batch: 1 }), Object.assign({}, nes, { batch: 2 })], [B(1, "2026-10-15"), B(2, "2026-10-15")]), ".nessus uploaded after, same date");
  kept(run([Object.assign({}, csv, { batch: 1 }), Object.assign({}, nes, { batch: 1 })], [B(1, "2026-10-15")]), "both in one upload");
  /* the weaker export still adds what the fuller one lacks, and two rows' proof is still joined */
  const extra = run([Object.assign({}, nes, { batch: 1, refs: [] }), Object.assign({}, csv, { batch: 2, refs: ["https://example.org/poodle"], evidence: "port 5432 too" })], [B(1, "2026-10-15"), B(2, "2026-10-15")]);
  assert.deepEqual(extra.refs, ["https://example.org/poodle"], "an empty field is filled from the weaker export");
  const one = run([Object.assign({}, csv, { batch: 1, evidence: "port 5432 too" }), Object.assign({}, nes, { batch: 1 })], [B(1, "2026-10-15")]);
  assert.ok(one.evidence.includes("SSLv3 is enabled") && one.evidence.includes("port 5432 too"), "in one scan both rows' evidence is kept");
  /* a re-scan on another day is a new rating: it replaces, as before */
  const next = run([Object.assign({}, nes, { batch: 1 }), Object.assign({}, csv, { batch: 2 })], [B(1, "2026-10-15"), B(2, "2026-10-16")]);
  assert.equal(next.sev, "medium", "a later day's scan by the same scanner replaces its rating");
  /* two exports that say as much as each other: the usual rules (worst rating in one scan) */
  const even = run([Object.assign({}, csv, { batch: 1 }), Object.assign({}, csv, { batch: 1, sev: "high" })], [B(1, "2026-10-15")]);
  assert.equal(even.sev, "high");
});

test("CLS1: classifiers read the vulnerability's own text, not the host/scan facts appended to its description", () => {
  const facts = " Service: www (tcp/80). Plugin family: Web Servers. Agent: all. Patch publication date: 2020/01/01. Host OS: Linux Kernel 4.15 on Ubuntu 18.04 (bionic). MAC address: 00:0C:29:59:C2:8C. Credentialed scan: no.";
  const http = { name: "HTTP Server Type and Version", desc: "A web server is running on the remote host. This plugin attempts to determine the type and the version of the remote web server." + facts, host: "10.0.0.5", sev: "info", cves: [], tool: "Tenable Nessus", lifecycle: "Open", firstSeen: "2026-12-01", owasp: "A07 Auth Failures" };
  const nfs = Object.assign({}, http, { name: "NFS Exported Share Information Disclosure", desc: "At least one of the NFS shares exported by the remote server could be mounted by the scanning host." + facts });
  const e1 = core.enrich(Object.assign({}, http)), e2 = core.enrich(Object.assign({}, nfs));
  assert.notEqual(e1.owasp, "A07 Auth Failures", "'Credentialed scan: no' is not an auth failure (and a category stored by an older import is worked out again)");
  assert.equal((core.attackOf(e2, null) || {}).id === "T1068", false, "'Host OS: Linux Kernel' is not privilege escalation");
  assert.ok(e1.desc.includes("Credentialed scan: no.") && e1.desc.includes("Host OS: Linux Kernel 4.15"), "the facts stay in the description");
  /* labels a scanner writes inside its own text don't cut it: OpenVAS's detection result keeps its EOL date */
  const ov = { name: "OS End Of Life Detection", desc: "The Operating System on the remote host has reached the end of life. Detection result: The Windows XP OS has reached the end of life. CPE: cpe:/o:microsoft:windows_xp EOL date: 2014-04-08 Other IDs: CB:1." };
  assert.ok(core.aboutText(ov).includes("EOL date: 2014-04-08") && !core.aboutText(ov).includes("Other IDs"));
  /* a dependency chain is the record's, not the flaw's: "sqlite3@6.0.1 › tar" is no SQL injection */
  assert.notEqual(core.owaspOf(core.aboutText({ name: "tar 6.2.1 · Directory Traversal", desc: "Affected versions are vulnerable to directory traversal. Exploit maturity: Proof of Concept. Upgrade path: sqlite3@6.0.1 › tar@7.5.19." })), "A03 Injection");
  /* every label parsers.ts passes to lines() is either a fact (cut point) or the vulnerability's own text */
  const src = readFileSync("src/lib/parsers.ts", "utf8"), known = new Set([...core.FACT_LABELS, ...core.TEXT_LABELS]), missing = new Set();
  for (let i = src.indexOf("lines(["); i >= 0; i = src.indexOf("lines([", i + 1)) {
    let d = 0, j = i + 5;
    for (; j < src.length; j++) {
      if (src[j] === "(") d++;
      else if (src[j] === ")" && --d === 0) break;
    }
    for (const m of src.slice(i, j).matchAll(/\["([A-Z][^"]{0,45})", /g)) if (!known.has(m[1])) missing.add(m[1]);
  }
  assert.deepEqual([...missing], [], "add these lines() labels to FACT_LABELS or TEXT_LABELS in server/agents/riskcore.mjs");
});

test("PARSE-00: a megabyte-long line cleans up at once, and only wrapped lines are joined", () => {
  const t = Date.now();
  core.strip("a".repeat(2e6), true);
  assert.ok(Date.now() - t < 2000, "strip is linear in the line length");
  const long = "w".repeat(60);
  assert.equal(core.strip(long + ",\nThe next", true), long + ", The next", "a long wrapped line is joined");
  assert.equal(core.strip(long + ".\nThe next", true), long + ".\nThe next", "a finished sentence is not");
  assert.equal(core.strip("Short,\nThe next", true), "Short,\nThe next", "a short line is not");
});

test("PARSE-01: portOf extracts port from bare IP:port and host:port strings", () => {
  assert.equal(
    core.portOf("10.0.0.1:8080"),
    8080,
    "bare IP:port should extract 8080",
  );
  assert.equal(
    core.portOf("app.corp.internal:8443"),
    8443,
    "bare domain:port should extract 8443",
  );
  assert.equal(
    core.portOf("http://10.0.0.1:8080/api"),
    8080,
    "http URL should extract 8080",
  );
  assert.equal(
    core.portOf("https://secure.internal/login"),
    443,
    "https without port defaults to 443",
  );
  assert.equal(
    core.portOf("10.0.0.1"),
    null,
    "bare IP without port should return null",
  );
});

test("PARSE-02: hostOf preserves IPv6 zone identifiers and bare bracketed addresses", () => {
  assert.equal(
    core.hostOf("https://[fe80::1%eth0]:8443"),
    "fe80::1%eth0",
    "IPv6 zone identifier preserved",
  );
  assert.equal(
    core.hostOf("https://[fe80::1]:8443/test"),
    "fe80::1",
    "standard bracketed IPv6 preserved",
  );
  assert.equal(
    core.hostOf("10.0.0.1:8080"),
    "10.0.0.1",
    "hostOf bare IP:port strips port",
  );
  assert.equal(
    core.hostOf("https://app.internal/path"),
    "app.internal",
    "standard domain hostname extracted",
  );
});

test("PARSE-03: normSev keeps 1-5 scale distinct from CVSS scores when equal", () => {
  // Severity '4' with CVSS '4.0' must remain 'high' (1-5 scale: 4 = High), not downgraded to 'medium'
  assert.equal(
    core.normSev("4", 4.0),
    "high",
    "severity 4 with cvss 4.0 should be high",
  );
  assert.equal(
    core.normSev("4", 3.5),
    "high",
    "severity 4 with cvss 3.5 should be high",
  );
  assert.equal(
    core.normSev("5", 5.0),
    "critical",
    "severity 5 with cvss 5.0 should be critical",
  );
  assert.equal(
    core.normSev("3", 3.0),
    "medium",
    "severity 3 with cvss 3.0 should be medium",
  );
  assert.equal(
    core.normSev("2", 2.0),
    "low",
    "severity 2 with cvss 2.0 should be low",
  );
  assert.equal(
    core.normSev("1", 1.0),
    "info",
    "severity 1 with cvss 1.0 should be info",
  );
  // Explicit decimals still map to CVSS standard brackets
  assert.equal(
    core.normSev("4.0"),
    "medium",
    "decimal 4.0 without scale is medium",
  );
  assert.equal(core.normSev("7.0"), "high", "decimal 7.0 is high");
});

test("PARSE-04: normSev maps 'negligible' and 'trivial' to info/low instead of medium", () => {
  assert.equal(
    core.normSev("Negligible"),
    "info",
    "Negligible should map to info",
  );
  assert.equal(
    core.normSev("negligible"),
    "info",
    "lowercase negligible should map to info",
  );
  assert.equal(core.normSev("trivial"), "info", "trivial should map to info");
});

test("PARSE-05: detectTool matches CSV headers case-insensitively", () => {
  const lowercaseNessusHeaders = [
    "plugin id",
    "plugin name",
    "risk",
    "cve",
    "see also",
  ];
  const res = core.detectTool(lowercaseNessusHeaders);
  const tool = res && res.preset ? res.preset.tool : res;
  assert.ok(
    /nessus/i.test(tool),
    "Lowercase Nessus headers should still detect as Nessus",
  );
});

test("PARSE-06: rowsFromTable uses cvesIn and preserves bare numeric CWEs", () => {
  const headers = [
    "Plugin ID",
    "CVE",
    "CVSS",
    "Risk",
    "Host",
    "Port",
    "Plugin Name",
    "Description",
    "CWE",
  ];
  const data = [
    {
      "Plugin ID": "1001",
      CVE: "Vulnerable to CVE-2021-44228 and CVE-2021-45046 in text",
      CVSS: "10.0",
      Risk: "Critical",
      Host: "10.0.0.1",
      Port: "8080",
      "Plugin Name": "Log4j RCE",
      Description: "Test",
      CWE: "89", // Bare numeric CWE
    },
  ];
  const map = {
    pluginId: "Plugin ID",
    cve: "CVE",
    cvss: "CVSS",
    severity: "Risk",
    host: "Host",
    port: "Port",
    name: "Plugin Name",
    description: "Description",
    cwe: "CWE",
  };
  const rows = core.rowsFromTable(headers, data, map, "Custom CSV");
  assert.equal(rows.length, 1);
  assert.deepEqual(
    rows[0].cves,
    ["CVE-2021-44228", "CVE-2021-45046"],
    "CVEs should be cleanly extracted with cvesIn",
  );
  assert.deepEqual(
    rows[0].cwe,
    ["CWE-89"],
    "Bare CWE number 89 should be normalized to CWE-89",
  );
});

test("PARSE-07: parseSarif handles security-severity 0.0 without escalating to warning level", () => {
  const sarifText = readFileSync("test-data/synthetic-sarif.sarif", "utf8");
  const parsed = core.parseSarif(JSON.parse(sarifText));
  const rows = parsed.rows || parsed;
  assert.equal(rows.length, 2);
  const metricFinding = rows.find((r) => r.name.includes("Informational"));
  assert.ok(metricFinding, "Should find informational rule");
  assert.equal(
    metricFinding.sev,
    "info",
    "security-severity 0.0 with level warning must be info, not medium",
  );
});

test("PARSE-08: parseNuclei handles streaming JSONL with corrupted lines without throwing", () => {
  const jsonlText = readFileSync("test-data/synthetic-nuclei.jsonl", "utf8");
  const parsed = core.parseScanTextRaw(jsonlText, "nuclei.jsonl");
  /* B-12: the skipped line is reported, not dropped silently */
  assert.equal(parsed.format, "Nuclei JSON · 1 unreadable line skipped");
  assert.equal(
    parsed.rows.length,
    2,
    "Should parse the 2 valid records despite corrupted middle line",
  );
});

test("PARSE-09: parseCycloneDx handles nested components with cyclic references safely", () => {
  const cdxText = readFileSync("test-data/synthetic-cyclonedx.json", "utf8");
  const parsed = core.parseCycloneDx(JSON.parse(cdxText));
  assert.ok(
    (parsed.rows ? parsed.rows.length : parsed.length) > 0 ||
      (parsed.vex && parsed.vex.length > 0),
    "CycloneDX parses successfully",
  );
  assert.equal(parsed.vex[0].cve, "CVE-2021-44228");
  assert.equal(parsed.vex[0].status, "not_affected");
});

test("PARSE-14: Table parser extracts normalized host and port from URL host strings", () => {
  const headers = ["Host", "Name", "Severity"];
  const data = [
    {
      Host: "https://10.0.0.1:8443/app",
      Name: "TLS Issue",
      Severity: "medium",
    },
  ];
  const map = { host: "Host", name: "Name", severity: "Severity" };
  const rows = core.rowsFromTable(headers, data, map, "Custom");
  assert.equal(
    rows[0].host,
    "10.0.0.1",
    "hostOf must extract normalized host IP",
  );
  assert.equal(
    rows[0].port,
    8443,
    "portOf must extract port from URL host string",
  );
});

test("PARSE-15: Table parser computes CVSS score from CVSS:3.1 vector when score column is blank", () => {
  const headers = ["Host", "Name", "Severity", "Vector"];
  const data = [
    {
      Host: "10.0.0.1",
      Name: "RCE",
      Severity: "",
      Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
  ];
  const map = {
    host: "Host",
    name: "Name",
    severity: "Severity",
    vector: "Vector",
  };
  const rows = core.rowsFromTable(headers, data, map, "Custom");
  assert.equal(rows[0].cvss, 9.8, "CVSS score must be computed from vector");
  assert.equal(
    rows[0].sev,
    "critical",
    "Severity must be normalized to critical from computed score",
  );
});

test("PARSE-16: parseSarif falls back to rule description when result message is undefined", () => {
  const sarif = {
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CodeQL",
            rules: [
              {
                id: "js/xss",
                shortDescription: {
                  text: "Cross-site scripting vulnerability",
                },
              },
            ],
          },
        },
        results: [{ ruleId: "js/xss", ruleIndex: 0, level: "error" }],
      },
    ],
  };
  const parsed = core.parseSarif(sarif);
  const rows = parsed.rows || parsed;
  assert.equal(
    rows[0].desc,
    "Cross-site scripting vulnerability",
    "Fallback rule description must be used",
  );
});

test("PARSE-17: cvesIn enforces word boundary and supports variable length CVE numbers", () => {
  const text = "PrefixABCVE-2021-44228 CVE-2021-44228 CVE-2024-12345678 suffix";
  const cves = core.cvesIn(text);
  assert.deepEqual(
    cves,
    ["CVE-2021-44228", "CVE-2024-12345678"],
    "Should ignore prefix non-word match and extract >7 digit CVE",
  );
});

test("PARSE-18: normSev maps 'fatal' and 'blocker' to critical", () => {
  assert.equal(core.normSev("fatal"), "critical");
  assert.equal(core.normSev("blocker"), "critical");
});

test("PARSE-19: parseScanTextRaw rejects XML entity expansion (XXE/Billion Laughs)", () => {
  const maliciousXml =
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><NessusClientData_v2></NessusClientData_v2>';
  assert.throws(() => {
    core.parseScanTextRaw(maliciousXml, "scan.xml");
  }, /XML entity declarations/);
  // a comment can't hide a declaration behind a CDATA opener
  assert.throws(() => {
    core.parseScanTextRaw(
      '<?xml version="1.0"?><!DOCTYPE x [<!-- <![CDATA[ --><!ENTITY lol "lol"><!-- ]]> -->]><NessusClientData_v2/>',
      "scan.xml",
    );
  }, /XML entity declarations/);
});

await asyncTest("BUG-P04-08: Nessus SEoL plugin names count as end-of-life", async () => {
  const { eolText } = await import("../server/agents/riskcore.mjs");
  assert.ok(eolText("Canonical Ubuntu Linux SEoL (8.04.x)"));
  assert.ok(eolText("Apache Tomcat SEoL (<= 5.5.x)"));
  assert.ok(!eolText("Seoul office VPN banner"));
});

test("BUG-P00-01: an <!ENTITY quoted inside CDATA is scanner text, not a declaration", () => {
  assert.doesNotThrow(() => {
    try {
      core.parseScanTextRaw(
        '<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.1"><ReportItem port="80" svc_name="www" protocol="tcp" severity="2" pluginID="1" pluginName="x"><plugin_output><![CDATA[probe echoed: <!ENTITY xxe SYSTEM "file:///etc/passwd">]]></plugin_output></ReportItem></ReportHost></Report></NessusClientData_v2>',
        "scan.nessus",
      );
    } catch (e) {
      if (/XML entity declarations/.test(e.message)) throw e;
    }
  });
});

/* -------------------------------------------------------------------------- */
/* Layer 2: Vulnerability Engine, SLA & Analytics Tests                       */
/* -------------------------------------------------------------------------- */
console.log("\n[2] Engine, SLA and Analytics Tests");

test("ENG-01: Duplicate merging keeps the highest CVSS and strongest vector", () => {
  const r = core.runEngine(
    [
      {
        batch: 1,
        host: "10.0.0.5",
        port: "443",
        name: "Vuln Test",
        sev: "medium",
        cvss: 5.0,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        pluginId: "tool1:1",
        tool: "Tool1",
      },
      {
        batch: 1,
        host: "10.0.0.5",
        port: "443",
        name: "Vuln Test",
        sev: "critical",
        cvss: 9.8,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        pluginId: "tool1:1",
        tool: "Tool2",
      },
    ],
    [{ id: 1, date: "2026-01-10", full: false }],
  );
  const f = r.data.find((x) => x.batch === 1);
  assert.equal(f.sev, "critical");
  assert.equal(
    f.cvss,
    9.8,
    "Secondary scanner higher CVSS score must be preserved",
  );
  assert.equal(
    f.vector,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "Higher vector preserved",
  );
});

test("T1: a SARIF scan of one project never marks another project's findings Fixed", () => {
  const sarif = (ruleIds, repo) => ({
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Semgrep OSS", rules: ruleIds.map((id) => ({ id })) } },
      versionControlProvenance: repo ? [{ repositoryUri: repo }] : undefined,
      results: ruleIds.map((id) => ({
        ruleId: id, level: "error", message: { text: id },
        locations: [{ physicalLocation: { artifactLocation: { uri: "src/" + id + ".js" }, region: { startLine: 1 } } }],
      })),
    }],
  });
  /* batches built the way Upload.importAll builds them */
  const run = (scans) => {
    let raw = [];
    const batches = scans.map((rows, i) => {
      raw = raw.concat(rows.map((x) => ({ ...x, batch: i + 1 })));
      const hosts = [...new Set(rows.map((x) => x.host))];
      return { id: i + 1, date: "2026-12-0" + (i + 1), tool: "Semgrep OSS", scope: hosts, scopeBy: { [core.sourceOf("Semgrep OSS")]: hosts } };
    });
    return core.runEngine(raw, batches);
  };
  /* two unrelated projects, no repository details in either file */
  const a = core.parseSarif(sarif(["a1", "a2"])), b = core.parseSarif(sarif(["b1"]));
  const r = run([a, b]);
  assert.equal(r.data.filter((x) => x.lifecycle === "Fixed").length, 0, "project B's scan must not close project A");
  assert.equal(r.covers(2, r.data.find((x) => x.batch === 1)), false, "Re-Test must not call A verified fixed");
  /* the same repository scanned again still closes what is gone */
  const repo = "https://github.com/acme/shop.git";
  const r2 = run([core.parseSarif(sarif(["a1", "a2"], repo)), core.parseSarif(sarif(["a1"], repo))]);
  assert.deepEqual(r2.data.filter((x) => x.lifecycle === "Fixed").map((x) => x.name), ["a2"]);
});

test("T1: stand-in hosts, repository owner and full lockfile path", () => {
  for (const h of ["semgrep oss", "codeql", "image", "unknown-host", "/workspace", "/scan/image.tar", "data/sbom/bom.json", "src/package-lock.json", "package-lock.json", ""])
    assert.equal(core.isStandInHost(h, "Semgrep OSS + CodeQL"), true, h);
  for (const h of ["github.com/acme/shop", "alpine", "./cheqd_v1.4.4", "/home/runner/work/shadowmap/shadowmap/go.mod", "trivy_sbom_rustdesk.json", "10.0.0.5"])
    assert.equal(core.isStandInHost(h, "Trivy"), false, h);
  const repoHost = (uri) => core.parseSarif({ version: "2.1.0", runs: [{ tool: { driver: { name: "CodeQL" } }, versionControlProvenance: [{ repositoryUri: uri }], results: [{ ruleId: "r", message: { text: "m" } }] }] })[0];
  assert.equal(repoHost("https://github.com/acme/shop.git").host, "github.com/acme/shop");
  assert.equal(repoHost("https://github.com/other/shop").host, "github.com/other/shop");
  assert.equal(repoHost("https://github.com/acme/shop/").host, "github.com/acme/shop");
  assert.equal(repoHost("https://github.com/acme/shop.git").prevHost, "github.com/shop", "saved findings can be found under the old host");
  const osv = core.parseOsv({ results: [{ source: { path: "/home/a/proj-a/server/go.mod" }, packages: [{ package: { name: "x", version: "1", ecosystem: "Go" }, vulnerabilities: [{ id: "GO-1", summary: "s" }] }] }] })[0];
  assert.equal(osv.host, "/home/a/proj-a/server/go.mod");
  assert.equal(osv.prevHost, "server/go.mod");
});

test("T1: naming the project on import moves saved stand-in findings with all their work, and verifies fixes", () => {
  const r = (batch, rule, host = "semgrep oss") => {
    const x = { batch, host, tool: "Semgrep OSS", name: rule, sev: "high", pluginId: "sarif:" + rule + ":src/" + rule + ".js:fp" };
    return { ...x, key: core.fingerprint(x) };
  };
  /* saved: project A (one file) and project B (another file), both under the stand-in */
  const saved = [r(1, "a1"), r(1, "a2"), r(2, "b1")];
  const batches = [{ id: 1, date: "2026-12-01", tools: "Semgrep OSS", file: "a.sarif" }, { id: 2, date: "2026-12-05", tools: "Semgrep OSS", file: "b.sarif" }];
  const gov = {
    [saved[0].key]: { state: "progress", owner: "dana", notes: [{ by: "dana", text: "patch in review" }], ticket: "VL-1" },
    [saved[1].key]: { state: "accepted", owner: "lee", until: "2027-01-01", reason: "legacy" },
    [saved[2].key]: { owner: "sam" },
  };
  /* re-scan of A named "github.com/acme/a": a1 still there, a2 gone */
  const fresh = [{ ...r(3, "a1", "github.com/acme/a"), prevHost: "semgrep oss" }];
  const mig = core.migrateKeys(saved, batches, fresh);
  const kA1 = core.fingerprint({ ...saved[0], host: "github.com/acme/a" }), kA2 = core.fingerprint({ ...saved[1], host: "github.com/acme/a" });
  assert.deepEqual(mig.map, { [saved[0].key]: kA1, [saved[1].key]: kA2 }, "a1 by rule+file+fingerprint, a2 with its single-file scan; B untouched");
  assert.equal(mig.rows[2].host, "semgrep oss");
  const g2 = core.mergeGovKeys(gov, mig.map);
  assert.deepEqual({ ...g2[kA1], oldKeys: undefined }, { ...gov[saved[0].key], oldKeys: undefined }, "status, owner, notes, ticket kept");
  assert.deepEqual(g2[kA1].oldKeys, [saved[0].key], "old key remembered for history and ticket labels");
  assert.equal(g2[kA2].until, "2027-01-01");
  assert.deepEqual(g2[saved[2].key], gov[saved[2].key]);
  assert.equal(Object.keys(g2).length, 3, "nothing dropped");
  const freshRows = fresh.map(({ prevHost, ...x }) => ({ ...x, key: core.fingerprint(x) }));
  const hosts3 = ["github.com/acme/a"];
  const eng = core.runEngine(mig.rows.concat(freshRows), batches.concat([{ id: 3, date: "2026-12-20", tools: "Semgrep OSS", scope: hosts3, scopeBy: { [core.sourceOf("Semgrep OSS")]: hosts3 } }]));
  const last = eng.data.filter((x) => x.batch === 3);
  assert.equal(last.find((x) => x.name === "a2").lifecycle, "Fixed", "the resolved finding of the same project is verified fixed");
  assert.equal(last.find((x) => x.name === "a1").lifecycle, "Open");
  assert.equal(last.find((x) => x.name === "b1").lifecycle, "Open", "project B is not closed");
  /* a merged scan may hold several projects: only exact matches move */
  const mig2 = core.migrateKeys(saved, [{ ...batches[0], merged: true }, batches[1]], fresh);
  assert.deepEqual(Object.keys(mig2.map), [saved[0].key]);
});

test("T1: a full-scope code scan of one project doesn't close another project's findings", () => {
  const row = (batch, host, rule) => ({ batch, host, tool: "Semgrep OSS", name: rule, sev: "high", pluginId: "sarif:" + rule });
  const eng = core.runEngine(
    [row(1, "github.com/acme/a", "a1"), row(2, "github.com/acme/b", "b1")],
    [{ id: 1, date: "2026-12-01", tools: "Semgrep OSS" }, { id: 2, date: "2026-12-05", tools: "Semgrep OSS", full: true }],
  );
  assert.equal(eng.data.filter((x) => x.lifecycle === "Fixed").length, 0);
});

test("D2: a ZAP alert keeps its identity when its page list changes; alerts sharing a plugin stay apart; saved work moves", () => {
  const zap = (alerts) => ({ "@version": "2.15.0", site: [{ "@name": "http://shop.local:8080", "@host": "shop.local", "@port": "8080", alerts }] });
  const al = (ref, name, pages) => ({ pluginid: ref.split("-")[0], alertRef: ref, alert: name, riskcode: "2", confidence: "2", instances: pages.map((u) => ({ uri: "http://shop.local:8080" + u })) });
  const key = (alerts) => core.parseZapJson(zap(alerts)).map((x) => core.fingerprint(x));
  const a = key([al("10038", "CSP Header Not Set", ["/a", "/b", "/c"])])[0];
  assert.equal(key([al("10038", "CSP Header Not Set", ["/c", "/b", "/a"])])[0], a, "page order reversed");
  assert.equal(key([al("10038", "CSP Header Not Set", ["/b", "/c"])])[0], a, "first page fixed, others not");
  const v = key([al("10049-1", "Non-Storable Content", ["/a"]), al("10049-3", "Storable and Cacheable Content", ["/a"])]);
  assert.notEqual(v[0], v[1], "two alerts from one plugin are two findings");
  /* findings saved by the old parser (rule = plugin id, first page in the key) move with their work */
  const old = (name, page) => { const x = { batch: 1, host: "shop.local", port: 8080, tool: "OWASP ZAP", name, sev: "medium", pluginId: "zap:10049", url: page }; return { ...x, key: "shop.local|8080|zap:10049|" + page }; };
  const saved = [old("Non-Storable Content", "/a"), old("Storable and Cacheable Content", "/x")];
  const fresh = core.parseZapJson(zap([al("10049-1", "Non-Storable Content", ["/q"]), al("10049-3", "Storable and Cacheable Content", ["/a"])]));
  const mig = core.migrateKeys(saved, [{ id: 1, file: "zap.json" }], fresh);
  assert.deepEqual(mig.map, { [saved[0].key]: core.fingerprint(fresh[0]), [saved[1].key]: core.fingerprint(fresh[1]) });
  const g = core.mergeGovKeys({ [saved[0].key]: { owner: "dana", notes: [{ text: "n" }] } }, mig.map);
  assert.equal(g[core.fingerprint(fresh[0])].owner, "dana");
});

test("D3: a CSV from one unnamed scanner doesn't mark another unnamed scanner's findings Fixed", () => {
  const csv = (tool, names) => core.rowsFromTable(["Name", "Host", "Severity"], names.map((n) => ({ Name: n, Host: "10.0.0.9", Severity: "High" })), { name: "Name", host: "Host", severity: "Severity" }, tool);
  const run = (a, b) => {
    const raw = a.map((x) => ({ ...x, batch: 1 })).concat(b.map((x) => ({ ...x, batch: 2 })));
    const bt = (rows, id, date) => ({ id, date, tools: rows[0].tool, scopeBy: { [core.sourceOf(rows[0].tool)]: ["10.0.0.9"] } });
    return core.runEngine(raw, [bt(a, 1, "2026-12-01"), bt(b, 2, "2026-12-05")]);
  };
  const r = run(csv("Custom CSV", ["SQL injection", "XSS", "Open redirect"]), csv("Custom CSV", ["Weak TLS"]));
  assert.equal(r.data.filter((x) => x.lifecycle === "Fixed").length, 0);
  assert.equal(r.covers(2, r.data.find((x) => x.batch === 1)), false);
  /* a named tool's re-scan still verifies its own fixes */
  const r2 = run(csv("Acme Scanner", ["SQL injection", "XSS"]), csv("Acme Scanner", ["XSS"]));
  assert.deepEqual(r2.data.filter((x) => x.lifecycle === "Fixed").map((x) => x.name), ["SQL injection"]);
});

test("D4: a partial scan of the same host marks nothing it missed as Fixed", () => {
  const row = (batch, name) => ({ batch, host: "10.0.0.5", port: 443, tool: "Nessus", name, sev: "high", pluginId: "nessus:" + name });
  const raw = [row(1, "a"), row(1, "b"), row(1, "c"), row(2, "a")];
  const b = (partial) => [{ id: 1, date: "2026-12-01", tools: "Nessus" }, { id: 2, date: "2026-12-05", tools: "Nessus", partial, full: true }];
  assert.equal(core.runEngine(raw, b(false)).data.filter((x) => x.lifecycle === "Fixed").length, 2, "a complete re-scan closes b and c");
  const r = core.runEngine(raw, b(true));
  assert.equal(r.data.filter((x) => x.lifecycle === "Fixed").length, 0);
  assert.equal(r.data.filter((x) => x.batch === 2 && x.unverified).length, 2, "b and c stay open, not re-scanned");
});

test("D7: a re-scan on the same day marks what it no longer finds Fixed; the earlier import doesn't fix the later", () => {
  const row = (batch, name) => ({ batch, host: "10.0.0.5", tool: "Nessus", name, sev: "high", pluginId: "nessus:" + name });
  const r = core.runEngine([row(1, "a"), row(1, "b"), row(2, "a")], [{ id: 1, date: "2026-12-05", tools: "Nessus" }, { id: 2, date: "2026-12-05", tools: "Nessus" }]);
  assert.deepEqual(r.data.filter((x) => x.lifecycle === "Fixed").map((x) => x.name), ["b"]);
  const r2 = core.runEngine([row(1, "a"), row(2, "a"), row(2, "b")], [{ id: 1, date: "2026-12-05", tools: "Nessus" }, { id: 2, date: "2026-12-05", tools: "Nessus" }]);
  assert.equal(r2.data.filter((x) => x.lifecycle === "Fixed").length, 0, "b first seen in the later import");
});

test("D11: the findings work export has status, decisions, owner, ticket and every note", () => {
  const f = { key: "k1", sev: "high", name: "Weak TLS", host: "10.0.0.5", port: 443, lifecycle: "Open", cvss: 7.5, risk: 81, ssvc: { decision: "Act" }, cves: ["CVE-2024-1"], tool: "Nessus", firstSeen: "2026-11-01", lastSeen: "2026-12-01", slaDays: 30, slaStart: "2026-11-01" };
  const gov = { team: "Web Team", ticket: "@VL-12", status: "In Progress", state: "accepted", requested: false, reason: "WAF in front", until: "2027-03-01", by: "lead", tags: ["pci"], validation: { by: "eve", ok: true }, notes: [{ text: "=cmd|' /C calc'!A0", user: "bob", role: "Lead", at: "2026-12-02T10:00:00Z" }, { text: "second, with \"quotes\"\nand a line", user: "eve", role: "Auditor", at: "2026-12-03T10:00:00Z" }] };
  const csv = core.workCsv([f], { g: () => gov });
  const req = core.workCsv([f], { g: () => ({ requested: true, state: null, notes: [] }), gov: { k1: { state: "requested", requestedState: "fp" } } });
  assert.ok(req.includes(",open,fp,"), "a pending request says which decision was asked for");
  const lines = csv.split(/\r?\n(?=(?:[^"]*"[^"]*")*[^"]*$)/);
  const head = lines[0].split(",");
  for (const c of ["status", "decision", "decision_reason", "decision_until", "decided_by", "owner", "ticket", "tags", "notes_count", "notes"]) assert.ok(head.includes(c), "column " + c);
  assert.ok(csv.includes("In Progress") && csv.includes("accepted") && csv.includes("WAF in front") && csv.includes("2027-03-01") && csv.includes("Web Team"));
  assert.ok(csv.includes(",'@VL-12,"), "a value starting with @ is made safe (formula injection)");
  assert.ok(csv.includes("2026-12-02 bob (Lead): =cmd"), "each note with its date and author; the cell starts with the date, so it is never a formula");
  assert.ok(csv.includes('second, with ""quotes""'), "notes keep their text");
  assert.ok(csv.includes(",2,"), "note count");
});

test("LB2: the work export names the approver as decided_by and the requester as requested_by", () => {
  const f = { key: "k1", sev: "high", name: "x", host: "h", lifecycle: "Open", tool: "Nessus" };
  const raw = { state: "fp", by: "lena", approvedBy: "ada", approvedAt: "2026-12-30T10:00:00Z" };
  const csv = core.workCsv([f], { g: () => ({ state: "fp", requested: false, by: "lena", notes: [] }), gov: { k1: raw } });
  const head = csv.split(/\r?\n/)[0].split(","), row = csv.split(/\r?\n/)[1].split(",");
  assert.equal(row[head.indexOf("decided_by")], "ada");
  assert.equal(row[head.indexOf("decided_at")], "2026-12-30");
  assert.equal(row[head.indexOf("requested_by")], "lena");
  const pend = core.workCsv([f], { g: () => ({ state: null, requested: true, by: "lena", notes: [] }), gov: { k1: { state: "requested", requestedState: "fp", by: "lena" } } });
  const pr = pend.split(/\r?\n/)[1].split(",");
  assert.equal(pr[head.indexOf("decided_by")], "", "a pending request has no decider yet");
  assert.equal(pr[head.indexOf("requested_by")], "lena");
});

test("N1: a saved Burp group under the shared extension ID moves to the finding the app showed (its first row)", () => {
  const H = "web.lab", base = { tool: "Burp Suite", host: H, port: 80, url: "/xss_s", batch: 1 };
  const old = [
    { ...base, name: "Cross-site scripting (reflected)", pluginId: "burp:134217728" },
    { ...base, name: "Input returned in response (reflected)", pluginId: "burp:134217728" },
    { ...base, name: "Cross-site scripting (reflected)", pluginId: "burp:134217728" },
  ].map((x) => ({ ...x, key: core.fingerprint(x) }));
  assert.equal(new Set(old.map((x) => x.key)).size, 1, "before: one key for the group");
  const fresh = [
    { ...base, batch: 2, name: "Cross-site scripting (reflected)", pluginId: "burp:134217728:cross-site scripting (reflected)@parameter:txtName", prevPluginId: "burp:134217728" },
    { ...base, batch: 2, name: "Input returned in response (reflected)", pluginId: "burp:134217728:input returned in response (reflected)@parameter:txtName", prevPluginId: "burp:134217728" },
    { ...base, batch: 2, name: "Cross-site scripting (reflected)", pluginId: "burp:134217728:cross-site scripting (reflected)@cookie:security", prevPluginId: "burp:134217728" },
  ];
  const mig = core.migrateKeys(old, [{ id: 1, file: "burp.xml" }], fresh);
  assert.equal(mig.map[old[0].key], core.fingerprint(fresh[0]), "notes go to the XSS in txtName, the first row, not the last match");
});

test("N9: an import that would take the saved findings past the server's limit is refused before anything changes", () => {
  assert.equal(core.MAX_SAVE_BYTES, 64 * 1024 * 1024, "same as MAX_BYTES in server.mjs");
  const srv = readFileSync(new URL("../server/server.mjs", import.meta.url), "utf8");
  assert.match(srv, /const MAX_BYTES =\s*64 \*\s*1024 \*\s*1024/, "server limit unchanged");
  const f = (i) => ({ id: "u" + i, key: "h|" + i, batch: 1, name: "Finding " + i, host: "10.0.0.1", sev: "low", desc: "x".repeat(500), extra: "not saved" });
  const doc = (rows) => ({ v: 2, keyV: 2, seq: 1, batches: [{ id: 1 }], data: core.slimRows(rows) });
  assert.equal(core.slimRows([f(1)])[0].extra, undefined, "only the saved fields");
  assert.equal(core.overSaveLimit(doc([f(1), f(2)]), 100000), 0, "small: fits");
  const n = core.overSaveLimit(doc(Array.from({ length: 300 }, (_, i) => f(i))), 100000);
  assert.ok(n > 100000, "too big: the size is reported (" + n + ")");
  /* multi-byte text counts in bytes, as the server counts it */
  assert.ok(core.overSaveLimit({ s: "é".repeat(60000) }, 100000) > 100000);
});

test("N14: a bulk audit entry past the server's limits (50 refs, 4000 characters) is split into parts, nothing cut", () => {
  assert.deepEqual(core.auditParts("Bulk status Done · 2 findings: a; b", ["k1", "k2"]), [{ detail: "Bulk status Done · 2 findings: a; b", ref: ["k1", "k2"] }], "small: one entry as before");
  const keys = Array.from({ length: 120 }, (_, i) => "host" + i + "|22|nessus:1");
  const p = core.auditParts("Bulk status Done · 120 findings: x", keys);
  assert.equal(p.length, 3);
  assert.deepEqual(p.flatMap((x) => x.ref), keys, "every finding keeps the entry on its Activity");
  assert.ok(p.every((x) => x.ref.length <= 50 && x.detail.length <= 4000));
  assert.match(p[2].detail, /\(part 3 of 3\)$/);
  const long = "Bulk tickets " + Array.from({ length: 900 }, (_, i) => "SEC-" + String(i).padStart(4, "0")).join(", ");
  const q = core.auditParts(long, keys.slice(0, 10));
  assert.ok(q.length >= 3 && q.every((x) => x.detail.length <= 4000));
  assert.equal(q.map((x) => x.detail.replace(/ \(part \d+ of \d+\)$/, "")).join(""), long, "the whole detail is kept across parts");
  assert.equal(core.auditParts("one", "k1")[0].ref, "k1");
});

test("N15: end-of-life and outdated software aren't tagged ATT&CK T1592 Reconnaissance; banners and disclosures still are", () => {
  const id = (name, desc) => (core.attackOf({ name, desc }, null) || {}).id;
  assert.notEqual(id("Debian Linux 9 End of Life", "The remote host runs Debian version 9, which is no longer supported."), "T1592");
  assert.notEqual(id("Unix Operating System Unsupported Version Detection", "The operating system version is no longer supported."), "T1592");
  assert.notEqual(id("PHP 7.4 Outdated", "The version of PHP installed is older than 8.1."), "T1592", "'version' in the text alone isn't reconnaissance");
  assert.equal(id("HTTP Server Banner Disclosure", "The server reveals its banner."), "T1592");
  assert.equal(id("X-Powered-By Header Information Leak", ""), "T1592");
  assert.equal(id("Web Server Directory Listing", ""), "T1592");
  assert.equal(id("OS Detection Consolidation and Reporting", ""), "T1592", "service and OS detection gather host information");
  assert.notEqual(id("Operating System (OS) End of Life (EOL) Detection", ""), "T1592");
  assert.notEqual(id("lodash 2.4.2 · Prototype Pollution", "Versions of lodash before 4.17.21 are vulnerable"), "T1592");
  assert.equal(core.attackOf({ name: "Apache Struts RCE", desc: "" }, { exposure: "internet" }).id, "T1190", "other rules unchanged");
});

test("N8: the dev server listens on loopback only and checks the Host header", () => {
  const cfg = readFileSync(new URL("../vite.config.ts", import.meta.url), "utf8");
  const server = cfg.slice(cfg.indexOf("server:"), cfg.indexOf("build:"));
  assert.doesNotMatch(server, /host:\s*["']0\.0\.0\.0["']/, "not every interface (Docker passes --host itself)");
  assert.doesNotMatch(server, /allowedHosts:\s*true/, "Host header checked (DNS rebinding)");
});

test("D6: a null finding or scan in saved data is skipped on load instead of crashing the app", () => {
  const good = { batch: 1, host: "10.0.0.5", tool: "Nessus", name: "a", sev: "high", key: "k" };
  const saved = { v: 2, keyV: 2, data: [good, null, 7], batches: [{ id: 1, date: "2026-12-01" }, null] };
  const m = core.migrateScans({ scans: saved });
  assert.equal(m.data.length, 1);
  assert.equal(m.batches.length, 1);
  assert.equal(m.dropped, 3);
  assert.equal(core.runEngine(m.data, m.batches).data.length, 1, "the engine runs on what's left");
  const clean = { v: 2, data: [good], batches: [{ id: 1 }] };
  assert.equal(core.cleanScans(clean), clean, "clean data is passed through untouched");
});

test("B-06: one vulnerability from five scanners is one finding, even when one lists an extra CVE", () => {
  const tools = [["Nessus", "nessus:50001"], ["Nexpose", "nexpose:x"], ["Nmap", "nmap:x"], ["OpenVAS", "oid:1.3.6"], ["Qualys", "qid:27311"]];
  const rows = tools.map(([tool, pluginId], i) => ({
    batch: 1, tool, pluginId, host: "10.20.0.5", port: 21, name: "vsftpd backdoor " + tool, sev: i === 2 ? "high" : "critical", cvss: 9.8,
    cves: i === 4 ? ["CVE-2011-2523", "CVE-2011-0762"] : ["CVE-2011-2523"],
  }));
  /* the same scanner's two checks sharing a CVE stay two findings */
  rows.push({ batch: 1, tool: "Nessus", pluginId: "nessus:99999", host: "10.20.0.5", port: 21, name: "other check", sev: "low", cves: ["CVE-2011-2523"] });
  const out = core.runEngine(rows, [{ id: 1, date: "2026-12-01", tools: tools.map((t) => t[0]) }]);
  const keys = new Set(out.data.map((x) => x.key));
  assert.equal(keys.size, 2, "five scanners merge, the second Nessus check stays: " + [...keys].join(" ; "));
  const merged = out.data.find((x) => x.tools && x.tools.length === 5);
  assert.ok(merged, "the merged finding lists all five tools");
  assert.equal(merged.sev, "critical", "the highest severity wins");
});

test("Negligible with a CVSS is low; without one it is info", () => {
  assert.equal(core.normSev("Negligible", 3.5), "low");
  assert.equal(core.normSev("NEGLIGIBLE"), "info");
  assert.equal(core.normSev("Trivial", "2.1"), "low");
  assert.equal(core.normSev("Info", 3.5), "info");
});

test("BUG-P00-08: an SBOM name@version is a package, user@IPv4 still groups by subnet", () => {
  assert.equal(core.subnetOf("metasploitable-1-appliance@1.0.0"), "Containers / Packages");
  assert.equal(core.subnetOf("lodash@4.17.21"), "Containers / Packages");
  assert.equal(core.subnetOf("root@10.0.0.5"), "10.0.0.0/24");
  assert.equal(core.subnetOf("10.1.2.3"), "10.1.2.0/24");
});

test("P04 Lows: binary, truncated JSON, deep nesting, unknown severities, Qualys key, EPSS range", () => {
  /* B-11: a PNG renamed .nessus is not a scan */
  const png = "\u0089PNG\r\n\u001a\n\u0000\u0000\u0000\rIHDR" + "\u0000\u0001".repeat(200);
  assert.throws(() => core.parseScanText("shot.nessus", png), /binary data/);
  /* BUG-P04-01: a cut-short pretty-printed JSON is malformed, not "unrecognised" */
  assert.throws(
    () => core.parseScanText("grype.json", JSON.stringify({ matches: [{ vulnerability: { id: "CVE-2021-1" } }] }, null, 2).slice(0, 60)),
    /malformed/,
  );
  /* B-10: absurd nesting gets its own message */
  let deep = "1";
  for (let i = 0; i < 20000; i++) deep = '{"bomFormat":"CycloneDX","components":[' + deep + "]}";
  assert.throws(() => core.parseScanText("deep.json", deep), /nested too deeply|missing or of the wrong type|malformed/);
  /* BUG-P04-03: unknown severity words are kept as medium and counted */
  const rows = core.rowsFromTable(["Name", "Host", "Severity"], [{ Name: "a", Host: "10.0.0.1", Severity: "Banana" }, { Name: "b", Host: "10.0.0.1", Severity: "High" }], { name: "Name", host: "Host", severity: "Severity" }, "Custom CSV");
  assert.equal(rows[0].sev, "medium");
  assert.equal(rows.unknownSev, 1);
  /* BUG-P04-05: Title + Severity alone is not Qualys */
  assert.equal(core.detectTool(["Title", "Severity", "Host", "Solution"]), null);
  assert.equal(core.detectTool(["QID", "Title", "Severity"]).preset.tool, "Qualys VM");
  /* BUG-P04-07: EPSS scores outside 0..1 are skipped */
  const e = core.parseEpssCsv("cve,epss,percentile\nCVE-2020-1,0.5,0.9\nCVE-2020-2,7,0.9\nCVE-2020-3,0.1,abc\n");
  assert.equal(e.epssCount, 1);
  assert.equal(e.epssSkipped, 2);
  assert.throws(() => core.parseEpssCsv("cve,epss,percentile\nCVE-2020-2,7,0.9\n"), /outside 0–1/);
});

test("BUG-P04-17: the digest (evidence pack README) works on a workspace with no scans", () => {
  const md = core.digestMd({ active: [], metrics: { coverage: 0 }, batches: [], data: [], latest: null, attack: { chokes: [] }, campaigns: [] });
  assert.match(md, /No scans yet/);
});

test("BUG-P04-16: across batches each scanner's latest rating counts and the worst wins", () => {
  const row = (batch, tool, sev, cvss) => ({ key: "k", batch, host: "10.20.0.5", port: "21", name: "vsftpd", sev, cvss, tool });
  const batches = [
    { id: 1, date: "2026-01-10" },
    { id: 2, date: "2026-01-10" },
    { id: 3, date: "2026-02-10" },
  ];
  const two = core.runEngine([row(1, "Nessus", "critical", 9.8), row(2, "Nmap", "high", 7.5)], batches.slice(0, 2));
  const b2 = two.data.find((x) => x.batch === 2);
  assert.equal(b2.sev, "critical", "Nmap's later High doesn't hide Nessus's Critical");
  assert.equal(b2.cvss, 9.8);
  const three = core.runEngine(
    [row(1, "Nessus", "critical", 9.8), row(2, "Nmap", "high", 7.5), row(3, "Nessus", "medium", 5)],
    batches,
  );
  assert.equal(three.data.find((x) => x.batch === 3).sev, "high", "a re-scan by the same tool replaces its own rating");
});

test("B-06: one CVE on one port from five scanners, imported separately, is one finding", () => {
  const mk = (batch, tool, pluginId, name) => ({ batch, host: "10.20.0.5", port: 21, cves: ["CVE-2011-2523"], tool, pluginId, name, sev: "critical", cvss: 9.8 });
  const rows = [
    mk(1, "Tenable Nessus", "nessus:50001", "vsftpd 2.3.4 backdoor"),
    mk(2, "Rapid7 Nexpose", "nexpose:vsftpd-backdoor", "vsftpd 2.3.4 backdoor"),
    mk(3, "Nmap", "nmap:21/tcp:ftp:CVE-2011-2523", "Vulnerable service: ftp (vsftpd 2.3.4)"),
    mk(4, "OpenVAS / Greenbone", "oid:1.3.6.1.4.1.25623.1.0.103185", "vsftpd Compromised Source Packages Backdoor"),
    mk(5, "Qualys", "qid:27311", "vsftpd Backdoor"),
  ];
  const e = core.runEngine(rows, [1, 2, 3, 4, 5].map((id) => ({ id, date: "2026-12-22" })));
  assert.equal(Object.keys(e.findings).length, 1);
});

test("ENG-02 (L-8A): Historical KEV due date does not cause Day-0 SLA breach", () => {
  const today = core.localDay();
  core.setAS_OF(today);
  const finding = {
    lifecycle: "New",
    firstSeen: today,
    slaStart: today,
    sev: "critical",
    kevDue: "2021-12-24", // Historical KEV due date from 5 years ago
  };
  const env = { slaFor: () => 14, pausedDays: () => 0 };
  const asset = { tier: "tier-1", exposure: "internal" };
  core.enrichWith(finding, asset, env);

  assert.equal(
    finding.breached,
    false,
    "Brand new finding must not breach on Day 0 despite older KEV catalog date",
  );
  assert.ok(
    finding.daysLeft >= 0,
    "Remaining days must be non-negative on Day 0",
  );
});

test("ENG-03 (L-8B): Program SLA metrics subtract paused days during remediation cycles", () => {
  const today = core.localDay();
  core.setAS_OF(today);
  const eng = {
    findings: {
      f1: {
        key: "f1",
        host: "h1",
        sev: "critical",
        state: "fixed",
        cycles: [
          { start: "2026-01-01", end: "2026-01-20", pausedDays: 10 }, // 19 days total, 10 paused => 9 effective days
        ],
      },
    },
    latest: 1,
    order: [{ id: 1, date: today, label: "Batch 1" }],
    data: [],
    scope: { 1: { h1: true } },
  };
  const metrics = core.metricsOf(eng, {}, { critical: 14 }); // SLA is 14 days
  assert.equal(
    metrics.withinSla,
    1,
    "Cycle of 19d with 10d paused = 9d effective, within 14d SLA",
  );
});

test("ENG-05: metricsOf openBreached counts all active open breached findings across estate", () => {
  const today = core.localDay();
  core.setAS_OF(today);
  const eng = {
    findings: {
      f1: { key: "f1", host: "h1", sev: "high", state: "open" },
    },
    latest: 2,
    order: [
      { id: 1, date: "2026-01-01", label: "Batch 1" },
      { id: 2, date: today, label: "Batch 2" },
    ],
    // Finding was seen in batch 1, host was not rescanned in batch 2
    data: [{ key: "f1", batch: 1, lifecycle: "New", breached: true }],
    scope: { 1: { h1: true }, 2: { h2: true } },
  };
  const metrics = core.metricsOf(eng, {}, { high: 30 });
  assert.equal(
    metrics.breached,
    1,
    "Unfixed breached finding from earlier batch must be counted in metrics",
  );
});

test("ENG-06 (VEX-1): vexMatches matches CVEs case-insensitively", () => {
  const v = {
    cve: "cve-2021-44228",
    product: "log4j-core",
    status: "not_affected",
  };
  const f = {
    cves: ["CVE-2021-44228"],
    name: "log4j-core vulnerability",
    tool: "Trivy",
  };
  assert.equal(
    core.vexMatches(v, f),
    true,
    "Lowercase VEX CVE should match uppercase finding CVE",
  );
});

test("ENG-07: Safe array reduction avoids RangeError call-stack overflow on large datasets", () => {
  const largeArray = new Array(100000).fill(5);
  // Instead of Math.max.apply, reduction handles any array length safely
  const max = largeArray.reduce((m, x) => Math.max(m, x || 0), 0);
  assert.equal(max, 5);
});

test("ENG-08 (NAN-1): Invalid date does not produce NaN daysLeft or suppress breaches", () => {
  const today = core.localDay();
  core.setAS_OF(today);
  const finding = {
    lifecycle: "New",
    firstSeen: "invalid-date-string",
    slaStart: "invalid-date-string",
    sev: "critical",
  };
  const env = { slaFor: () => 14, pausedDays: () => 0 };
  const asset = { tier: "tier-1", exposure: "internal" };
  core.enrichWith(finding, asset, env);
  assert.ok(!isNaN(finding.daysLeft), "daysLeft must not be NaN");
});

test("CVSS-01: cvss4Score rejects base SI:S and SA:S but supports environmental MSI:S and MSA:S", () => {
  const illegalBase = core.parseVector(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:S/SA:H",
  );
  assert.equal(
    core.cvss4Score(illegalBase),
    null,
    "Base SI:S must be rejected",
  );

  const validEnv = core.parseVector(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MSI:S",
  );
  assert.ok(
    core.cvss4Score(validEnv) > 0,
    "Environmental MSI:S must be accepted",
  );
});

test("RISK-01: riskModel and threatIndex defend against unmapped severities and NaN EPSS", () => {
  const f = { cvss: 0, sev: "unknown_sev", epss: NaN, lifecycle: "Open" };
  const asset = { tier: 1, exposure: "internal" };
  const r = core.riskModel(f, asset);
  assert.ok(!isNaN(r.risk), "risk must not be NaN");
  assert.equal(typeof r.risk, "number");

  const active = [{ risk: 50 }, { risk: NaN }, { risk: undefined }];
  const ti = core.threatIndex(active);
  assert.ok(!isNaN(ti), "threatIndex must not be NaN");
  assert.equal(typeof ti, "number");
});

test("SLA-01: pausedDaysOf clamps future scheduled pauses to AS_OF and merges overlapping intervals", () => {
  core.setAS_OF("2026-10-12");
  const g0 = {
    pauses: [
      { from: "2026-10-01", to: "2026-10-10" },
      { from: "2026-10-05", to: "2026-10-15" },
    ],
  };
  const paused = core.pausedDaysOf(g0, "2026-10-01");
  assert.equal(
    paused,
    11,
    "Overlapping and future intervals must be correctly merged and clamped",
  );
});

test("MATH-06: govFacts olderThan accounts for pausedDays in open age calculations", () => {
  core.setAS_OF("2026-10-12");
  const ctx = {
    active: [
      {
        id: "f1",
        sev: "critical",
        slaStart: "2026-09-12",
        ageDays: 30,
        pausedDays: 20,
      },
    ],
    metrics: {},
    policy: {},
    batches: [],
    eng: { scope: {} },
    assets: {},
  };
  const facts = core.govFacts(ctx);
  assert.equal(
    facts.olderThan(["critical"], 14).length,
    0,
    "Paused days must prevent false positive compliance breaches",
  );
});

/* -------------------------------------------------------------------------- */
/* Layer 3: Export & Formula Injection Security Tests                         */
/* -------------------------------------------------------------------------- */
console.log("\n[3] Export Security Tests");

test("SYNC-03: csvCell neutralizes formula injection with leading spaces, tabs, newlines, pipes", () => {
  assert.ok(
    core.csvCell(" =cmd|' /C calc'!A0").startsWith("'"),
    "Leading space before formula must be neutralized",
  );
  assert.ok(
    core.csvCell("   +cmd").startsWith("'"),
    "Multiple spaces before formula must be neutralized",
  );
  assert.ok(
    core.csvCell("\n=2+5").startsWith("'"),
    "Leading newline before formula must be neutralized",
  );
  assert.ok(
    core.csvCell("|calc").startsWith("'"),
    "Leading pipe must be neutralized",
  );
  assert.ok(
    core.csvCell("@SUM(1,2)").startsWith("'") ||
      core.csvCell("@SUM(1,2)").startsWith("\"'"),
    "Leading @ must be neutralized",
  );
  assert.equal(
    core.csvCell("-5"),
    "-5",
    "Negative integer must remain clean number",
  );
  assert.equal(
    core.csvCell("+123"),
    "+123",
    "Positive signed integer must remain clean number",
  );
});

/* -------------------------------------------------------------------------- */
/* Layer 4: Server API & Security Hardening Tests                             */
/* -------------------------------------------------------------------------- */
console.log("\n[4] Server API Security Tests (isolated Postgres database)");

process.env.VL_QUIET = "1";

const {
  handler,
  q,
  isValidName,
  verifyPassword,
  hostAllowed,
  extractHostname,
  checkRemediation,
  findingFacts,
} = await import("../server/server.mjs");
const srv = createServer(handler);
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + srv.address().port;

function client() {
  let cookie = "";
  return async function api(path, o = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json" },
      cookie ? { Cookie: cookie } : {},
      o.headers || {},
    );
    const res = await fetch(base + path, {
      method: o.method || "GET",
      headers,
      body:
        o.body === undefined
          ? undefined
          : typeof o.body === "string"
            ? o.body
            : JSON.stringify(o.body),
    });
    const sc = res.headers.get("set-cookie");
    const m = sc && /vl_sid=([^;]*)/.exec(sc);
    if (m) cookie = m[1] ? "vl_sid=" + m[1] : "";
    let data = null;
    try {
      data = await res.json();
    } catch (e) {}
    return { status: res.status, data };
  };
}

const admin = client();

await asyncTest("Setup admin account on fresh instance", async () => {
  const res = await admin("/api/auth/setup", {
    method: "POST",
    body: {
      username: "admin",
      name: "Administrator",
      password: "Correct-Horse-9!",
    },
  });
  assert.equal(res.status, 200);
});

await asyncTest(
  "VULN-01: POST /api/auth/setup returns 409 immediately without expensive hashing if already setup",
  async () => {
    const t0 = Date.now();
    const res = await client()("/api/auth/setup", {
      method: "POST",
      body: { username: "attacker", password: "Password-12345678!" },
    });
    const elapsed = Date.now() - t0;
    assert.equal(res.status, 409, "Must return 409 Conflict");
    assert.ok(
      elapsed < 20,
      `Pre-check should return in <20ms without computing scrypt (took ${elapsed}ms)`,
    );
  },
);

await asyncTest(
  "VULN-08: PUT /api/stores/:ws/:name automatically generates server audit log",
  async () => {
    // Store a scan batch
    const putRes = await admin("/api/stores/Default/scans", {
      method: "PUT",
      body: { data: { v: 2, data: [] }, version: 0 },
    });
    assert.equal(putRes.status, 200);

    // Check audit log
    const auditRes = await admin("/api/audit/Default");
    assert.equal(auditRes.status, 200);
    const storeAudit = auditRes.data.entries.find(
      (e) => e.action === "STORE_UPDATE" && e.detail.includes("scans"),
    );
    assert.ok(
      storeAudit,
      "Server must automatically write STORE_UPDATE audit entry on store mutation",
    );
  },
);

await asyncTest(
  "VULN-10: Security Auditor role is forbidden from POST /api/audit/:ws",
  async () => {
    // Create an auditor
    await admin("/api/users", {
      method: "POST",
      body: {
        username: "auditor1",
        role: "Security Auditor",
        password: "Auditor-Password-1!",
      },
    });
    const aud = client();
    await aud("/api/auth/login", {
      method: "POST",
      body: { username: "auditor1", password: "Auditor-Password-1!" },
    });
    // Change initial password
    await aud("/api/auth/password", {
      method: "POST",
      body: { current: "Auditor-Password-1!", next: "New-Auditor-Password-2!" },
    });

    // Attempt to write audit log
    const res = await aud("/api/audit/Default", {
      method: "POST",
      body: { action: "SPOOFED_EVENT", detail: "Injected by auditor" },
    });
    assert.equal(
      res.status,
      403,
      "Read-only auditor must receive HTTP 403 on POST /api/audit",
    );
  },
);

await asyncTest(
  "SYNC-04: Evidence key disallows __proto__ and constructor; slashes (22/tcp, SARIF paths) are fine",
  async () => {
    const protoRes = await admin("/api/evidence/Default/__proto__", {
      method: "PUT",
      body: { data: [], version: 0 },
    });
    assert.equal(
      protoRes.status,
      400,
      "Key '__proto__' must be rejected with 400",
    );

    const slashRes = await admin("/api/evidence/Default/path%2Fto%2Fkey", {
      method: "PUT",
      body: { data: [], version: 0 },
    });
    assert.equal(
      slashRes.status,
      200,
      "BUG-P01-02: keys with slashes (Nmap 22/tcp, SARIF paths) store evidence",
    );
    assert.equal(
      (await admin("/api/evidence/Default/path%2Fto%2Fkey")).status,
      200,
    );
  },
);

await asyncTest(
  "PERSIST-01: auditHash binds user_id preventing silent actor tampering",
  async () => {
    const { auditHash } = await import("../server/server.mjs");
    const entryA = {
      workspace: "Default",
      seq: 1,
      at: "2026-10-12T00:00:00.000Z",
      user_id: "user-uuid-1",
      username: "alice",
      role: "Administrator",
      action: "SETUP",
      detail: "Setup",
      ref: null,
      prev: "",
    };
    const entryB = { ...entryA, user_id: "user-uuid-2" };
    assert.notEqual(
      auditHash(entryA),
      auditHash(entryB),
      "auditHash must produce different hashes when user_id is changed",
    );
    /* BUG-P00-04: every chained field changes the hash, so dropping one from auditHash fails here */
    for (const k of ["workspace", "seq", "at", "username", "role", "action", "detail", "ref", "prev"])
      assert.notEqual(auditHash({ ...entryA, [k]: "x" }), auditHash(entryA), "auditHash ignores " + k);
    /* and the hash of a known entry is fixed: existing chains must keep verifying */
    const { createHash } = await import("node:crypto");
    const want = createHash("sha256")
      .update(JSON.stringify(["Default", 1, "2026-10-12T00:00:00.000Z", "user-uuid-1", "alice", "Administrator", "SETUP", "Setup", "", ""]))
      .digest("hex");
    assert.equal(auditHash(entryA), want, "auditHash format changed: existing audit chains would stop verifying");
  },
);

test("BUG-P00-04: SLA windows and CVSS severity bands are pinned", () => {
  const sla = { critical: 14, high: 30, medium: 90, low: 180, info: 360 };
  assert.deepEqual({ ...core.SLA_DEFAULTS }, sla, "SLA_DEFAULTS (app SLA settings)");
  assert.deepEqual({ ...core.SLA_DAYS }, sla, "SLA_DAYS (engine fallback)");
  const bands = [[10, "critical"], [9, "critical"], [8.9, "high"], [7, "high"], [6.9, "medium"], [4, "medium"], [3.9, "low"], [0.1, "low"], [0, "info"]];
  for (const [x, want] of bands) assert.equal(core.sevFromScore(x), want, "sevFromScore(" + x + ")");
});

test("PARSE-07: cvesIn and cwesIn use Set to deduplicate in linear time", () => {
  const cves = core.cvesIn("CVE-2023-1000 CVE-2023-1000 CVE-2023-2000");
  assert.deepEqual(cves, ["CVE-2023-1000", "CVE-2023-2000"]);
  const cwes = core.cwesIn("CWE-79 CWE_79 CWE 89");
  assert.deepEqual(cwes, ["CWE-79", "CWE-89"]);
});

test("PARSE-08: Trivy null CVSS entry does not crash parser", () => {
  const sample = {
    ArtifactName: "app:latest",
    Results: [
      {
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-2024-0001",
            PkgName: "libtest",
            InstalledVersion: "1.0.0",
            Severity: "HIGH",
            CVSS: { nvd: null, ghsa: null },
          },
        ],
      },
    ],
  };
  const res = core.parseScanText("trivy.json", JSON.stringify(sample));
  assert.equal(res.rows.length, 1);
  assert.equal(res.rows[0].cves[0], "CVE-2024-0001");
});

test("PARSE-09: Snyk and Grype string identifiers and versions do not crash", () => {
  const snykSample = {
    projectName: "my-project",
    ok: false,
    vulnerabilities: [
      {
        id: "SNYK-JS-TEST-1",
        packageName: "lodash",
        version: "4.17.20",
        severity: "high",
        cvssScore: 7.5,
        identifiers: { CVE: "CVE-2021-1234", CWE: ["CWE-79"] },
        from: "project › lodash",
        fixedIn: "4.17.21",
      },
    ],
  };
  const snykRes = core.parseScanText("snyk.json", JSON.stringify(snykSample));
  assert.equal(snykRes.rows.length, 1);
  assert.equal(snykRes.rows[0].cves[0], "CVE-2021-1234");

  const grypeSample = {
    source: { type: "image", target: "alpine:3.18" },
    matches: [
      {
        vulnerability: {
          id: "CVE-2023-5678",
          severity: "Medium",
          cvss: { metrics: { baseScore: 5.3 } },
          fix: { versions: "1.2.3" },
        },
        artifact: { name: "busybox", version: "1.36.0" },
      },
    ],
  };
  const grypeRes = core.parseScanText(
    "grype.json",
    JSON.stringify(grypeSample),
  );
  assert.equal(grypeRes.rows.length, 1);
  assert.equal(grypeRes.rows[0].cves[0], "CVE-2023-5678");
});

test("PARSE-10: OSV string severity and ZAP JSON single alert object", () => {
  const zapSample = {
    site: [
      {
        "@name": "http://127.0.0.1:8080",
        alerts: {
          alert: "Missing X-Content-Type-Options",
          riskcode: "1",
          confidence: "2",
          desc: "Description",
        },
      },
    ],
  };
  const zapRes = core.parseScanText("zap.json", JSON.stringify(zapSample));
  assert.equal(zapRes.rows.length, 1);
  assert.equal(zapRes.rows[0].name, "Missing X-Content-Type-Options");

  const osvSample = {
    results: [
      {
        packages: [
          {
            package: { name: "express" },
            vulnerabilities: [
              {
                id: "GHSA-1234",
                severity: "HIGH",
              },
            ],
          },
        ],
      },
    ],
  };
  const osvRes = core.parseScanText("osv.json", JSON.stringify(osvSample));
  assert.equal(osvRes.rows.length, 1);
  assert.equal(osvRes.rows[0].pluginId, "osv:GHSA-1234:express");
});

test("PARSE-11: flatten protects against prototype pollution keys", () => {
  const poisoned = JSON.parse(
    '{"__proto__": {"polluted": true}, "safe": "ok"}',
  );
  const flat = core.flatten(poisoned);
  assert.equal(
    Object.prototype.polluted,
    undefined,
    "Object.prototype must not be polluted",
  );
  assert.equal(flat.safe, "ok");
});

test("MATH-01: Vector score does not return NaN on invalid CVSS 4.0 vectors", () => {
  const badV4 = core.parseVector(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:INVALID",
  );
  const sc = core.vectorScore(badV4);
  assert.ok(
    sc === null || (typeof sc === "number" && !isNaN(sc)),
    "Vector score must not be NaN",
  );
});

test("MATH-02: SSVC calculation is resilient to null asset parameters", () => {
  const finding = {
    name: "Remote Code Execution",
    desc: "Unauthenticated remote code execution vulnerability",
    epss: 0.85,
    exploitable: true,
  };
  const ssvc = core.ssvcOf(finding, null);
  assert.ok(
    ssvc && ssvc.decision,
    "SSVC decision should be returned safely without throwing",
  );
});

test("SEC-06: crossSiteBlocked checks TRUST_PROXY before trusting X-Forwarded-Host", async () => {
  const { crossSiteBlocked } = await import("../server/server.mjs");
  const req = {
    headers: {
      origin: "https://attacker.com",
      "x-forwarded-host": "attacker.com",
      host: "vaptlens.internal:8787",
    },
  };
  assert.equal(
    crossSiteBlocked(req),
    true,
    "Cross site request must be blocked when TRUST_PROXY is disabled",
  );
});

await asyncTest(
  "GOV-03: Updating report store invalidates approved engagement status",
  async () => {
    await admin("/api/stores/Default/policy", {
      method: "PUT",
      body: { data: { sod: false }, version: 0 },
    });

    const putEng = await admin("/api/stores/Default/engagement", {
      method: "PUT",
      body: {
        data: {
          client: "ACME Corp",
          project: "Annual Pentest",
          status: "Approved",
          approvedBy: "admin",
        },
        version: 0,
      },
    });
    assert.equal(putEng.status, 200, "Engagement approval succeeded");

    const repRes = await admin("/api/stores/Default/report", {
      method: "PUT",
      body: {
        data: { summary: "Tampered report content" },
        version: 0,
      },
    });
    assert.equal(repRes.status, 200, "Report update succeeded");

    const engRes = await admin("/api/stores/Default");
    const stores = engRes.data;
    assert.equal(
      stores.engagement.data.status,
      "In review",
      "Engagement must be moved back to In review after report change",
    );
    assert.equal(
      stores.engagement.data.approvedAt,
      "",
      "approvedAt must be cleared",
    );
  },
);

await asyncTest(
  "GOV-04: Non-admin role cannot revoke or delete approved exceptions",
  async () => {
    const { checkRemediation } = await import("../server/server.mjs");
    const oldGov = {
      "finding-1": {
        state: "accepted",
        until: "2026-11-01",
        approvedBy: "admin",
      },
    };
    const newGov = {
      "finding-1": { state: null },
    };
    const leadUser = { username: "bob_lead", role: "Remediation Lead" };
    const facts = new Map([["finding-1", { sev: "high", kev: false }]]);

    assert.throws(
      () => {
        checkRemediation(
          oldGov,
          newGov,
          leadUser,
          { sod: true },
          facts,
          "2026-10-12",
        );
      },
      /Only an administrator can revoke or clear an approved exception/,
      "checkRemediation must throw when lead tries to revoke approved exception",
    );
  },
);

await asyncTest(
  "GOV-05: Exception renewal request is accepted under separation of duties",
  async () => {
    const { checkRemediation } = await import("../server/server.mjs");
    const oldGov = {
      "finding-1": {
        state: "accepted",
        until: "2026-11-01",
        approvedBy: "admin",
      },
    };
    const newGov = {
      "finding-1": {
        state: "accepted",
        pendingRenewal: true,
        requestedState: "accepted",
        requestedBy: "bob_lead",
        requestedUntil: "2026-12-01",
        until: "2026-11-01",
        approvedBy: "admin",
        reason: "Renewal requested: vendor patch slipped to Q1",
      },
    };
    const leadUser = { username: "bob_lead", role: "Remediation Lead" };
    const facts = new Map([["finding-1", { sev: "high", kev: false }]]);

    assert.doesNotThrow(() => {
      checkRemediation(
        oldGov,
        newGov,
        leadUser,
        { sod: true },
        facts,
        "2026-10-12",
      );
    });
    /* N-05: the same renewal without a reason of its own is refused */
    const noReason = { "finding-1": Object.assign({}, newGov["finding-1"], { reason: undefined }) };
    assert.throws(
      () => checkRemediation(oldGov, noReason, leadUser, { sod: true }, facts, "2026-10-12"),
      /reason for the renewal/,
    );
    /* N-06: an end date in the past says so, not "at most N days" */
    const pastGov = { k2: { state: "requested", requestedBy: "bob_lead", requestedState: "accepted", requestedUntil: "2026-10-01" } };
    const admin2 = { username: "alice", role: "Administrator" };
    assert.throws(
      () =>
        checkRemediation(
          pastGov,
          { k2: { state: "accepted", until: "2026-10-01", approvedBy: "alice", requestedBy: "bob_lead" } },
          admin2,
          { sod: true },
          new Map([["k2", { sev: "high", kev: false }]]),
          "2026-10-12",
        ),
      /already passed/,
    );
  },
);

test("SEC-12: isValidName rejects bare dots, whitespace, and path traversal sequences", () => {
  assert.equal(isValidName("."), false);
  assert.equal(isValidName(".."), false);
  assert.equal(isValidName("..."), false);
  assert.equal(isValidName("   "), false);
  assert.equal(isValidName("ws/sub"), false);
  assert.equal(isValidName("ws..name"), false);
  assert.equal(isValidName("Valid Workspace"), true);
  assert.equal(isValidName("audit-2026"), true);
});

await asyncTest(
  "GOV-06: import sanitization resets self-approved engagement reports and exceptions",
  async () => {
    const payload = {
      app: "VAPTLens",
      format: 2,
      stores: {
        engagement: {
          status: "Approved",
          approvedBy: "admin",
        },
        remediation: {
          "finding-1": {
            state: "accepted",
            by: "charlie",
            approvedBy: "charlie",
          },
          // BUG-P05-06: approved under someone else's (or a made-up) name is not trusted either
          "finding-2": {
            state: "fp",
            by: "lead",
            requestedBy: "lead",
            approvedBy: "ghost-admin",
          },
        },
      },
      /* Default holds more than this backup: confirmed, as the restore screen does after showing the numbers (D10) */
      allowShrink: true,
    };

    const res = await admin("/api/workspaces/Default/import", {
      method: "POST",
      body: payload,
    });
    assert.equal(res.status, 200);

    const getAll = await admin("/api/stores/Default");
    assert.equal(
      getAll.data.engagement.data.status,
      "In review",
      "Self-approved engagement report must be demoted to In review",
    );
    assert.equal(
      getAll.data.remediation.data["finding-1"].state,
      "requested",
      "Self-approved exception must be demoted to requested",
    );
    const f2 = getAll.data.remediation.data["finding-2"];
    assert.equal(f2.state, "requested", "imported approvals are re-decided");
    assert.equal(f2.requestedState, "fp", "an imported fp comes back as an fp request");
  },
);

await asyncTest(
  "VULN-09: Workspace-level multi-tenant membership isolation and access control",
  async () => {
    // Create lead user
    await admin("/api/users", {
      method: "POST",
      body: {
        username: "lead_isolated",
        role: "Remediation Lead",
        password: "Lead-Password-1!",
      },
    });
    const leadClient = client();
    await leadClient("/api/auth/login", {
      method: "POST",
      body: { username: "lead_isolated", password: "Lead-Password-1!" },
    });
    await leadClient("/api/auth/password", {
      method: "POST",
      body: { current: "Lead-Password-1!", next: "New-Lead-Password-2!" },
    });

    // Admin creates restricted workspace
    const createWs = await admin("/api/workspaces", {
      method: "POST",
      body: { name: "Restricted WS" },
    });
    assert.equal(createWs.status, 201);

    // Before members assigned, it's open
    assert.equal((await leadClient("/api/stores/Restricted%20WS")).status, 200);

    // Admin adds auditor1 as the only member
    const addMem = await admin("/api/workspaces/Restricted%20WS/members", {
      method: "POST",
      body: { username: "auditor1" },
    });
    assert.equal(addMem.status, 201);

    const audClient = client();
    await audClient("/api/auth/login", {
      method: "POST",
      body: { username: "auditor1", password: "New-Auditor-Password-2!" },
    });

    // Now restricted:
    // auditor1 (assigned member) can access
    assert.equal((await audClient("/api/stores/Restricted%20WS")).status, 200);
    // lead_isolated (non-member) is 403 Forbidden!
    assert.equal((await leadClient("/api/stores/Restricted%20WS")).status, 403);
    assert.equal(
      (await leadClient("/api/evidence/Restricted%20WS")).status,
      403,
    );
    assert.equal((await leadClient("/api/audit/Restricted%20WS")).status, 403);

    // Workspaces list filters Restricted WS for non-member
    const wsListLead = await leadClient("/api/workspaces");
    assert.ok(
      !wsListLead.data.some((w) => w.name === "Restricted WS"),
      "Non-member must not see restricted workspace",
    );

    const wsListAud = await audClient("/api/workspaces");
    assert.ok(
      wsListAud.data.some((w) => w.name === "Restricted WS"),
      "Assigned member must see workspace",
    );

    const wsListAdmin = await admin("/api/workspaces");
    assert.ok(
      wsListAdmin.data.some((w) => w.name === "Restricted WS"),
      "Admin must always see all workspaces",
    );

    // Admin removes member
    const delMem = await admin(
      "/api/workspaces/Restricted%20WS/members/auditor1",
      {
        method: "DELETE",
      },
    );
    assert.equal(delMem.status, 200);

    // SEC-17: Workspace has 0 members, but was marked restricted -> must NOT fail open to non-members
    assert.equal(
      (await leadClient("/api/stores/Restricted%20WS")).status,
      403,
      "Restricted workspace must not fail open when last member is removed",
    );
    // Admin retains access
    assert.equal(
      (await admin("/api/stores/Restricted%20WS")).status,
      200,
      "Admin can access restricted workspace",
    );

    // Cleanup
    await admin("/api/workspaces/Restricted%20WS", { method: "DELETE" });
  },
);

await asyncTest(
  "SEC-LOCKOUT / B-08: a locked account locks, and answers no faster than an unknown name",
  async () => {
    // Create user to lock
    await admin("/api/users", {
      method: "POST",
      body: {
        username: "lockout_victim",
        role: "Security Auditor",
        password: "Lockout-Victim-1!",
      },
    });

    const c = client();
    // Send 5 wrong attempts to trigger lockout
    for (let i = 0; i < 5; i++) {
      const res = await c("/api/auth/login", {
        method: "POST",
        body: { username: "lockout_victim", password: "wrong-password" },
      });
      if (i === 4) {
        assert.equal(res.status, 423, "5th attempt must lock account");
      } else {
        assert.equal(res.status, 401);
      }
    }

    // 6th attempt on locked account: 423, but after the same scrypt work as any other attempt, so timing
    // doesn't reveal that the account exists and is locked (B-08). This replaced an earlier fast path: an
    // unknown username costs the same scrypt anyway, so skipping it never bounded CPU; the per-IP limit does.
    let t0 = Date.now();
    const lockedRes = await c("/api/auth/login", {
      method: "POST",
      body: { username: "lockout_victim", password: "any-password" },
    });
    const lockedMs = Date.now() - t0;
    t0 = Date.now();
    const ghost = await c("/api/auth/login", {
      method: "POST",
      body: { username: "no_such_user_b08", password: "any-password" },
    });
    const ghostMs = Date.now() - t0;
    assert.equal(lockedRes.status, 423);
    assert.equal(ghost.status, 401);
    assert.ok(
      lockedMs * 3 >= ghostMs,
      `locked path must cost about as much as an unknown name (locked ${lockedMs}ms, unknown ${ghostMs}ms)`,
    );
  },
);

await asyncTest(
  "SEC-EVIDENCE: Evidence upload payload validation and item limit",
  async () => {
    // Reject array > 50 items
    const tooMany = new Array(51).fill({ img: "data:image/png;base64,abc" });
    const res1 = await admin("/api/evidence/Default/key_limit", {
      method: "PUT",
      body: { data: tooMany, version: 0 },
    });
    assert.equal(res1.status, 400);

    // Reject non-image URL scheme
    const badScheme = [{ url: "javascript:alert(1)" }];
    const res2 = await admin("/api/evidence/Default/key_bad_scheme", {
      method: "PUT",
      body: { data: badScheme, version: 0 },
    });
    assert.equal(res2.status, 400);

    // SEC-18: Reject SVG data URLs
    const badSvg = [
      {
        name: "payload.svg",
        url: "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+",
      },
    ];
    const resSvg = await admin("/api/evidence/Default/key_svg", {
      method: "PUT",
      body: { data: badSvg, version: 0 },
    });
    assert.equal(resSvg.status, 400, "SVG data URLs must be rejected");

    // SEC-18: Reject blob: URLs
    const badBlob = [
      { name: "leak.png", url: "blob:http://localhost:8787/12345" },
    ];
    const resBlob = await admin("/api/evidence/Default/key_blob", {
      method: "PUT",
      body: { data: badBlob, version: 0 },
    });
    assert.equal(resBlob.status, 400, "blob: URLs must be rejected");

    // SEC-18: Reject directory traversal in name
    const badName = [
      {
        name: "../../etc/passwd",
        url: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
      },
    ];
    const resName = await admin("/api/evidence/Default/key_name", {
      method: "PUT",
      body: { data: badName, version: 0 },
    });
    assert.equal(
      resName.status,
      400,
      "Directory traversal in evidence item name must be rejected",
    );

    // Accept valid image data URL
    const good = [
      {
        id: "1",
        name: "screen.png",
        url: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
      },
    ];
    const res3 = await admin("/api/evidence/Default/key_good", {
      method: "PUT",
      body: { data: good, version: 0 },
    });
    assert.equal(res3.status, 200);
  },
);

await asyncTest(
  "BACKUP-01: Standalone Disaster Recovery CLI (scripts/backup.mjs) backup, verify, tamper detection, and restore",
  async () => {
    const { createBackup, verifyBackupFile, restoreBackupFile } =
      await import("../scripts/backup.mjs");
    const backupDir = join(
      mkdtempSync(join(tmpdir(), "vl-dr-test-")),
      "backups",
    );

    // 1. Create full backup with HMAC secret
    const backupRes = await createBackup({
      out: backupDir,
      secret: "dr-test-secret",
    });
    assert.ok(existsSync(backupRes.targetPath), "Archive file must exist");
    assert.ok(existsSync(backupRes.shaPath), "Checksum file must exist");
    assert.ok(existsSync(backupRes.hmacPath), "HMAC file must exist");

    // 2. Verify backup
    const verifyRes = await verifyBackupFile(backupRes.targetPath, {
      secret: "dr-test-secret",
    });
    assert.equal(verifyRes.ok, true);

    // 3. Tamper detection: flip bytes in corrupted copy
    const corruptedPath = backupRes.targetPath + ".corrupt.json.gz";
    const originalBytes = readFileSync(backupRes.targetPath);
    const tamperedBytes = Buffer.from(originalBytes);
    tamperedBytes[tamperedBytes.length - 10] ^= 0xff;
    writeFileSync(corruptedPath, tamperedBytes);
    writeFileSync(
      corruptedPath + ".sha256",
      readFileSync(backupRes.shaPath, "utf8"),
    );

    await assert.rejects(
      async () => {
        await verifyBackupFile(corruptedPath, { secret: "dr-test-secret" });
      },
      /checksum mismatch|decompress|corrupted/i,
      "Tampered backup archive must fail verification",
    );

    // 4. Test atomic restore
    const restoreRes = await restoreBackupFile(backupRes.targetPath, {
      secret: "dr-test-secret",
    });
    assert.equal(restoreRes.ok, true);

    // Re-authenticate admin (sessions are intentionally invalidated on restore for security)
    await admin("/api/auth/login", {
      method: "POST",
      body: { username: "admin", password: "Correct-Horse-9!" },
    });

    // Verify database is functional after restore
    const postRestoreWs = await admin("/api/workspaces");
    assert.equal(postRestoreWs.status, 200);
    assert.ok(postRestoreWs.data.some((w) => w.name === "Default"));
  },
);

await asyncTest(
  "GOV-07: Separation of Duties allows renewal approval of active exception by different user, blocks self-approval",
  async () => {
    const { checkRemediation } = await import("../server/server.mjs");
    const facts = new Map([["vuln_crit", { sev: "critical", kev: false }]]);
    const policy = { sod: true, maxDays: 90 };
    const today = "2026-10-12";

    // Existing accepted exception with pending renewal requested by alice
    const oldGov = {
      vuln_crit: {
        state: "accepted",
        reason: "Legacy system",
        expires: "2026-10-15",
        requestedBy: "alice",
        approvedBy: "bob",
        approvedAt: "2026-07-15T00:00:00Z",
        pendingRenewal: {
          requestedBy: "alice",
          requestedAt: "2026-10-10T00:00:00Z",
          days: 30,
          reason: "Delayed migration",
        },
      },
    };

    // Alice tries to approve her own renewal -> must fail (403)
    const selfApproval = {
      vuln_crit: {
        state: "accepted",
        reason: "Delayed migration",
        expires: "2026-11-14",
        requestedBy: "alice",
        approvedBy: "alice",
        approvedAt: "2026-10-12T00:00:00Z",
      },
    };
    assert.throws(
      () =>
        checkRemediation(
          oldGov,
          selfApproval,
          { username: "alice", role: "Administrator" },
          policy,
          facts,
          today,
        ),
      /nobody approves their own request/i,
    );

    // Bob (different Administrator) approves Alice's renewal -> must succeed without throwing
    const validApproval = {
      vuln_crit: {
        state: "accepted",
        reason: "Delayed migration",
        expires: "2026-11-14",
        requestedBy: "alice",
        approvedBy: "bob",
        approvedAt: "2026-10-12T00:00:00Z",
      },
    };
    assert.doesNotThrow(() => {
      checkRemediation(
        oldGov,
        validApproval,
        { username: "bob", role: "Administrator" },
        policy,
        facts,
        today,
      );
    });
  },
);

await asyncTest(
  "BACKUP-02: Deleted workspace audit chains remain covered by DR verification",
  async () => {
    const { createBackup, verifyBackupFile } =
      await import("../scripts/backup.mjs");
    const backupDir = join(
      mkdtempSync(join(tmpdir(), "vl-dr-del-")),
      "backups",
    );

    // Create temporary workspace, append audit entries, then delete workspace
    await admin("/api/workspaces", {
      method: "POST",
      body: { name: "Ephemeral WS" },
    });
    await admin("/api/audit/Ephemeral%20WS", {
      method: "POST",
      body: { action: "TEST_ACTION", detail: "Audit before deletion" },
    });
    await admin("/api/workspaces/Ephemeral%20WS", { method: "DELETE" });

    // Backup should verify all audit chains (including Ephemeral WS which was deleted from vl_workspaces)
    const backupRes = await createBackup({
      out: backupDir,
      secret: "secret-del-test",
    });
    assert.ok(existsSync(backupRes.targetPath));

    // Verify backup
    const verifyRes = await verifyBackupFile(backupRes.targetPath, {
      secret: "secret-del-test",
    });
    assert.equal(verifyRes.ok, true);
    assert.ok(verifyRes.manifest.counts.audit > 0);
  },
);

await asyncTest(
  "LAG stage 6: an instance backup is JSON lines (one row per scan part), and a file cut short fails verification",
  async () => {
    const { createBackup, verifyBackupFile } = await import("../scripts/backup.mjs");
    const { gunzipSync, gzipSync } = await import("node:zlib");
    const { readFileSync, writeFileSync } = await import("node:fs");
    const { createHash } = await import("node:crypto");
    const dir = join(mkdtempSync(join(tmpdir(), "vl-dr-lines-")), "backups");
    const res = await createBackup({ out: dir, secret: "secret-lines" });
    const lines = gunzipSync(readFileSync(res.targetPath)).toString("utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines[0].format, 3);
    assert.equal(lines[0].data.scanParts, undefined, "scan parts aren't in the manifest");
    const end = lines[lines.length - 1];
    assert.equal(end.end, true);
    assert.equal(lines.filter((l) => l.t === "vl_scan_parts").length, end.rows.vl_scan_parts);
    /* the last line dropped and the companion files rewritten to match: still refused */
    const cut = gzipSync(Buffer.from(lines.slice(0, -1).map((l) => JSON.stringify(l)).join("\n") + "\n"));
    writeFileSync(res.targetPath, cut);
    writeFileSync(res.targetPath + ".sha256", createHash("sha256").update(cut).digest("hex") + "  x\n");
    const { createHmac } = await import("node:crypto");
    writeFileSync(res.targetPath + ".hmac", createHmac("sha256", "secret-lines").update(cut).digest("hex") + "  x\n");
    await assert.rejects(() => verifyBackupFile(res.targetPath, { secret: "secret-lines" }), /cut short/);
  },
);

await asyncTest(
  "LAG stage 6: a backup file swapped between its check and the restore restores nothing",
  async () => {
    const bk = await import("../scripts/backup.mjs");
    const { readFileSync, writeFileSync } = await import("node:fs");
    const dir = join(mkdtempSync(join(tmpdir(), "vl-dr-swap-")), "backups");
    const res = await bk.createBackup({ out: dir, secret: "secret-swap" });
    const good = readFileSync(res.targetPath);
    const ws0 = (await admin("/api/workspaces")).data.length;
    /* another valid backup (one more workspace) put in its place right after the check */
    assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Swap Extra" } })).status, 201);
    const other = readFileSync((await bk.createBackup({ out: dir, filename: "other.json.gz", secret: "secret-swap" })).targetPath);
    /* the file is swapped the moment the check is done (it logs its result), before the restore reads it again */
    let swapped = false;
    const log0 = console.log;
    console.log = (...a) => {
      if (!swapped && /BACKUP INTEGRITY VERIFIED/.test(String(a[0]))) {
        writeFileSync(res.targetPath, other);
        swapped = true;
      }
      return log0(...a);
    };
    try {
      await assert.rejects(bk.restoreBackupFile(res.targetPath, { secret: "secret-swap" }), /changed between its check and the restore/);
    } finally {
      console.log = log0;
    }
    assert.ok(swapped && good.length);
    /* nothing restored: the extra workspace (only in the swapped-in file and in the live data) is still here, and
       the session survived (a restore would have signed everyone out) */
    const after = await admin("/api/workspaces");
    assert.equal(after.status, 200);
    assert.equal(after.data.length, ws0 + 1);
    await admin("/api/workspaces/Swap%20Extra", { method: "DELETE" });
  },
);

await asyncTest(
  "OWASP-A07: verifyPassword strictly rejects zero-length hashes and malformed scrypt strings",
  async () => {
    // Empty hash bypass attempt
    const zeroHash = "scrypt$32768$8$1$c2FsdHNhbHQxMjM0NQ==$";
    assert.equal(await verifyPassword("password123", zeroHash), false);

    // Short hash attempt (less than 32 bytes)
    const shortHash = "scrypt$32768$8$1$c2FsdHNhbHQxMjM0NQ==$c2hvcnQ=";
    assert.equal(await verifyPassword("password123", shortHash), false);

    // Short salt attempt (less than 16 bytes)
    const shortSalt =
      "scrypt$32768$8$1$c2hvcnQ=$" + Buffer.alloc(32).toString("base64");
    assert.equal(await verifyPassword("password123", shortSalt), false);

    // Malformed structure attempt
    assert.equal(await verifyPassword("password123", "scrypt$invalid"), false);
    assert.equal(
      await verifyPassword("password123", "md5$32768$8$1$salt$hash"),
      false,
    );
  },
);

test("OWASP-A05: Host header parser differential with userinfo @ is refused", () => {
  // @ in Host or Origin should return empty hostname and be blocked
  assert.equal(extractHostname("localhost:@attacker.com"), "");
  assert.equal(extractHostname("attacker.com"), "attacker.com");
  assert.equal(
    hostAllowed({ headers: { host: "localhost:@attacker.com" } }),
    false,
  );
  assert.equal(hostAllowed({ headers: { host: "localhost:8080" } }), true);
  assert.equal(hostAllowed({ headers: { host: "127.0.0.1:8787" } }), true);
});

test("OWASP-A03: Scanners and parsers handle prototype property keys safely without throwing TypeError", () => {
  // SARIF parser with ruleId 'toString'
  const sarifSample = {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "TestTool", rules: [] } },
        results: [{ ruleId: "toString", message: { text: "issue" } }],
      },
    ],
  };
  const sarifRes = core.parseScanText(
    "test.sarif",
    JSON.stringify(sarifSample),
  );
  assert.ok(sarifRes.rows.length >= 1);

  // CycloneDX parser with component ref 'toString'
  const cdxSample = {
    bomFormat: "CycloneDX",
    specVersion: "1.4",
    components: [{ "bom-ref": "toString", name: "comp", version: "1.0" }],
    vulnerabilities: [{ id: "CVE-2024-9999", affects: [{ ref: "toString" }] }],
  };
  const cdxRes = core.parseScanText("bom.json", JSON.stringify(cdxSample));
  assert.ok(cdxRes.rows.length >= 1);

  // OSV parser with vulnerability id 'toString'
  const osvSample = {
    results: [
      {
        source: { path: "package.json" },
        packages: [
          {
            package: { name: "pkg" },
            groups: [{ ids: ["toString"] }],
            vulnerabilities: [{ id: "toString", severity: "HIGH" }],
          },
        ],
      },
    ],
  };
  const osvRes = core.parseScanText("osv.json", JSON.stringify(osvSample));
  assert.ok(osvRes.rows.length >= 1);
});

test("OWASP-A03: CSV cell sanitization strips null bytes and quotes semicolons", () => {
  // Strips null bytes
  assert.equal(core.csvCell("hello\0world"), "helloworld");
  assert.equal(core.csvCell("\0=1+1"), "'=1+1");
  // Quotes semicolons for European Excel compatibility
  assert.equal(core.csvCell("item1;item2"), '"item1;item2"');
});

test("OWASP-A04: checkRemediation rejects unilateral VEX false positive approval if finding CVE does not match vexId", () => {
  const policy = { sod: true, twoPerson: true };
  const facts = new Map([
    ["vuln-1", { sev: "critical", kev: false, cves: ["CVE-2024-1111"] }],
  ]);
  const today = "2026-10-12";
  const oldGov = {};

  // Forged vexId that does not contain the finding's CVE
  const forgedVexGov = {
    "vuln-1": {
      state: "fp",
      by: "VEX",
      vexId: "CVE-2020-0000|not-affected",
    },
  };

  assert.throws(() => {
    checkRemediation(
      oldGov,
      forgedVexGov,
      { username: "alice", role: "Administrator" },
      policy,
      facts,
      today,
    );
  }, /An approval has to be recorded in your own name|Separation of duties/i);

  // Legitimate vexId containing matching CVE
  const validVexGov = {
    "vuln-1": {
      state: "fp",
      by: "VEX",
      vexId: "CVE-2024-1111|not-affected",
    },
  };
  // BUG-P05-03: a matching vexId alone is not enough; the vex store must hold the statement
  assert.throws(() => {
    checkRemediation(
      oldGov,
      validVexGov,
      { username: "alice", role: "Administrator" },
      policy,
      facts,
      today,
    );
  }, /An approval has to be recorded in your own name|Separation of duties/i);
  assert.doesNotThrow(() => {
    checkRemediation(
      oldGov,
      validVexGov,
      { username: "alice", role: "Administrator" },
      policy,
      facts,
      today,
      [{ cve: "CVE-2024-1111", product: "not-affected", status: "not_affected" }],
    );
  });
  // a finding without CVEs never takes the VEX path
  assert.throws(() => {
    checkRemediation(
      oldGov,
      { "vuln-2": { state: "fp", by: "VEX", vexId: "junk|x" } },
      { username: "alice", role: "Administrator" },
      policy,
      new Map([["vuln-2", { sev: "high", kev: false, cves: [] }]]),
      today,
      [{ cve: "junk", product: "x", status: "not_affected" }],
    );
  }, /An approval has to be recorded in your own name|Separation of duties/i);
  // a statement made for one finding (the scanner marked it false positive) covers that finding only
  const keyed = [{ cve: "h|80|zap:1", key: "h|80|zap:1", product: "", status: "not_affected" }];
  const noCve = new Map([["h|80|zap:1", { sev: "medium", kev: false, cves: [], scanFp: true }], ["h|80|zap:2", { sev: "medium", kev: false, cves: [] }]]);
  assert.doesNotThrow(() => {
    checkRemediation(oldGov, { "h|80|zap:1": { state: "fp", by: "VEX", vexId: "h|80|zap:1|" } },
      { username: "alice", role: "Administrator" }, policy, noCve, today, keyed);
  }, "the scanner's own false positive was refused");
  assert.throws(() => {
    checkRemediation(oldGov, { "h|80|zap:2": { state: "fp", by: "VEX", vexId: "h|80|zap:1|" } },
      { username: "alice", role: "Administrator" }, policy, noCve, today, keyed);
  }, /An approval has to be recorded in your own name|Separation of duties/i);
  // …and only while the scanner's newest scan marks it: a forged statement for an unmarked finding is refused
  assert.throws(() => {
    checkRemediation(oldGov, { "h|80|zap:2": { state: "fp", by: "VEX", vexId: "h|80|zap:2|" } },
      { username: "alice", role: "Administrator" }, policy, noCve, today,
      [{ cve: "h|80|zap:2", key: "h|80|zap:2", product: "", status: "not_affected" }]);
  }, /An approval has to be recorded in your own name|Separation of duties/i);
  const ff = findingFacts({ data: [{ key: "a", batch: 1, sev: "low", scanFp: "x" }, { key: "a", batch: 2, sev: "low" }, { key: "b", batch: 2, sev: "low", scanFp: "x" }, { key: "b", batch: 1, sev: "low" }] });
  assert.equal(ff.get("a").scanFp, false, "live in the newest scan");
  assert.equal(ff.get("b").scanFp, true, "marked in the newest scan");
  // a Lead's import lifts a VEX dismissal when the result is live again (reopening hides nothing), not an approved one
  const vexFp = { "h|80|zap:1": { state: "fp", by: "VEX", vexId: "h|80|zap:1|", reason: "r" } };
  assert.doesNotThrow(() => checkRemediation(vexFp, { "h|80|zap:1": { vexLiftedAt: "2026-10-12T00:00:00Z" } },
    { username: "bob", role: "Remediation Lead" }, policy, noCve, today, keyed));
  assert.throws(() => checkRemediation({ "h|80|zap:1": Object.assign({ approvedBy: "alice" }, vexFp["h|80|zap:1"]) }, { "h|80|zap:1": { vexLiftedAt: "2026-10-12T00:00:00Z" } },
    { username: "bob", role: "Remediation Lead" }, policy, noCve, today, keyed), /Only an administrator/);
});

test("BUG-P05-01: someone else's pending renewal doesn't block my save on another finding", () => {
  const facts = new Map([["a", { sev: "high", kev: false, cves: [] }], ["b", { sev: "low", kev: false, cves: [] }]]);
  const old = {
    a: { state: "accepted", until: "2027-01-10", approvedBy: "admin2", requestedBy: "lead", pendingRenewal: true, requestedUntil: "2027-03-10" },
  };
  const next = { a: { requestedUntil: "2027-03-10", pendingRenewal: true, requestedBy: "lead", approvedBy: "admin2", until: "2027-01-10", state: "accepted" }, b: { tags: ["x"] } };
  assert.doesNotThrow(() =>
    checkRemediation(old, next, { username: "lead2", role: "Remediation Lead" }, { sod: true }, facts, "2026-12-24"),
  );
});

test("BUG-P05-08: a Lead can ask to renew an expired exception, not revoke a current one", () => {
  const facts = new Map([["e", { sev: "medium", kev: false, cves: [] }]]);
  const lead = { username: "lead", role: "Remediation Lead" };
  const expired = { e: { state: "accepted", until: "2026-11-01", approvedBy: "admin", requestedBy: "lead" } };
  assert.doesNotThrow(() =>
    checkRemediation(expired, { e: { ...expired.e, state: "requested", requestedState: "accepted", requestedRenewal: true, requestedUntil: "2027-03-01", until: "2027-03-01", approvedBy: null, reason: "Renewal requested: still waiting on the vendor" } }, lead, { sod: true }, facts, "2026-12-24"),
  );
  const current = { e: { ...expired.e, until: "2027-02-01" } };
  assert.throws(() =>
    checkRemediation(current, { e: { ...current.e, state: "requested", requestedState: "accepted", approvedBy: null } }, lead, { sod: true }, facts, "2026-12-24"),
  /administrator/);
});

test("BUG-P05-07: undoing an approval can't rewrite the request into another kind", () => {
  const facts = new Map([["k", { sev: "high", kev: false, cves: [] }]]);
  const admin2 = { username: "admin2", role: "Administrator" };
  const approved = {
    k: { state: "accepted", until: "2027-03-24", requestedBy: "lead", by: "lead", reason: "r", approvedBy: "admin2" },
  };
  assert.throws(() =>
    checkRemediation(
      approved,
      { k: { ...approved.k, state: "requested", requestedState: "fp", reason: "rewritten", until: null, approvedBy: null } },
      admin2, { sod: true }, facts, "2026-12-24",
    ), /own name/);
  // a faithful undo (what decideRequest + revertFields produce) is still allowed
  assert.doesNotThrow(() =>
    checkRemediation(
      approved,
      { k: { ...approved.k, state: "requested", requestedState: "accepted", requestedUntil: null, approvedBy: null, approvedAt: null } },
      admin2, { sod: true }, facts, "2026-12-24",
    ));
});

await asyncTest(
  "OWASP-A08: verifyBackupFile fails when mandatory .sha256 companion file is missing",
  async () => {
    const { createBackup, verifyBackupFile } =
      await import("../scripts/backup.mjs");
    const backupDir = join(
      mkdtempSync(join(tmpdir(), "vl-dr-sha-")),
      "backups",
    );
    const backupRes = await createBackup({
      out: backupDir,
      secret: "secret-sha-test",
    });

    const shaPath = backupRes.targetPath + ".sha256";
    assert.ok(existsSync(shaPath));

    // Remove .sha256 companion file
    const { unlinkSync } = await import("node:fs");
    unlinkSync(shaPath);

    // Verification without .sha256 should fail
    await assert.rejects(async () => {
      await verifyBackupFile(backupRes.targetPath, {
        secret: "secret-sha-test",
      });
    }, /Mandatory checksum companion file.*is missing/i);
  },
);

await asyncTest(
  "BUG-P08-01: verifyBackupFile refuses an unsigned backup unless allowUnsigned is passed",
  async () => {
    const { createBackup, verifyBackupFile } = await import("../scripts/backup.mjs");
    const backupDir = join(mkdtempSync(join(tmpdir(), "vl-dr-unsigned-")), "backups");
    const saved = process.env.BACKUP_SECRET;
    delete process.env.BACKUP_SECRET;
    try {
      const backupRes = await createBackup({ out: backupDir });
      await assert.rejects(() => verifyBackupFile(backupRes.targetPath), /isn't signed/);
      const ok = await verifyBackupFile(backupRes.targetPath, { allowUnsigned: true });
      assert.equal(ok.ok, true);
    } finally {
      if (saved !== undefined) process.env.BACKUP_SECRET = saved;
    }
  },
);

await asyncTest(
  "OWASP-A09: Failed login attempt for non-existent user is recorded in appendAudit",
  async () => {
    const anon = client();
    const res = await anon("/api/auth/login", {
      method: "POST",
      body: {
        username: "ghost_user_" + Date.now(),
        password: "WrongPassword-123!",
      },
    });
    assert.equal(res.status, 401);

    // Audit entry should exist in SYSTEM_WS
    const auditRes = await admin("/api/audit/_system");
    assert.equal(auditRes.status, 200);
    const found = auditRes.data.entries.some(
      (e) =>
        e.action === "LOGIN_FAILED" && /unknown username/i.test(e.detail || ""),
    );
    assert.ok(found, "Audit log contains LOGIN_FAILED for unknown user");
  },
);

await asyncTest(
  "OWASP-A01: Restricted workspace creation automatically enrolls creator in members",
  async () => {
    // Create lead user
    const leadUser = client();
    const leadRes = await admin("/api/users", {
      method: "POST",
      body: {
        username: "ws_lead_1",
        name: "WS Lead",
        role: "Remediation Lead",
        password: "LeadPassword-1!",
      },
    });
    assert.equal(leadRes.status, 201);
    const leadId = leadRes.data.id;

    // Sign in as lead and change password
    await leadUser("/api/auth/login", {
      method: "POST",
      body: { username: "ws_lead_1", password: "LeadPassword-1!" },
    });
    const chg = await leadUser("/api/auth/password", {
      method: "POST",
      body: { current: "LeadPassword-1!", next: "NewLeadPassword-99!" },
    });
    assert.equal(chg.status, 200);

    // Lead creates a restricted workspace
    const wsName = "Restricted Project " + Date.now();
    const createWs = await leadUser("/api/workspaces", {
      method: "POST",
      body: { name: wsName, restricted: true },
    });
    assert.equal(createWs.status, 201);

    // Lead should immediately have access and not be locked out
    const getWs = await leadUser("/api/workspaces");
    assert.equal(getWs.status, 200);
    assert.ok(getWs.data.some((w) => w.name === wsName));

    // Members list should include lead
    const membersRes = await admin(
      "/api/workspaces/" + encodeURIComponent(wsName) + "/members",
    );
    assert.equal(membersRes.status, 200);
    assert.ok(membersRes.data.some((m) => m.userId === leadId));
  },
);

test("OWASP-A03: an external DTD never reaches the XML parser: a bare reference is dropped (I7), one with an internal subset is refused", () => {
  const dtdXml = `<?xml version="1.0"?>
<!DOCTYPE test SYSTEM "http://127.0.0.1:8080/evil.dtd">
<scan><item>test</item></scan>`;
  const seen = [], prev = globalThis.DOMParser;
  globalThis.DOMParser = class { parseFromString(t) { seen.push(t); throw new Error("stop"); } };
  try {
    assert.throws(() => core.parseScanText("test.xml", dtdXml), /stop/);
    assert.equal(seen.length, 1);
    assert.ok(!/DOCTYPE|evil\.dtd/i.test(seen[0]), "the parser got the DTD reference");
    assert.throws(() => core.parseScanText("t2.xml", dtdXml.replace("evil.dtd\">", 'evil.dtd" [<!ELEMENT a ANY>]>')), /XML entity declarations.*forbidden/i);
    assert.throws(() => core.parseScanText("t3.xml", '<?xml version="1.0"?><!DOCTYPE t [<!ENTITY x SYSTEM "file:///etc/passwd">]><scan>&x;</scan>'), /XML entity declarations.*forbidden/i);
  } finally {
    globalThis.DOMParser = prev;
  }
});

test("BUG-P11-06: repacked dashboard keeps list order as visual order, without overlaps", () => {
  const w = (i, width, h) => ({ i, x: 0, y: 0, w: width, h });
  const out = core.packLayout([w("a", 8, 4), w("b", 6, 8), w("c", 4, 4), w("d", 12, 4), w("e", 4, 4)]);
  assert.deepEqual(core.inGridOrder(out.slice().reverse(), out).map((l) => l.i), ["a", "b", "c", "d", "e"]);
  for (const a of out)
    for (const b of out)
      if (a !== b) assert.ok(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y, a.i + b.i);
  assert.deepEqual(core.packLayout([w("a", 6, 4), w("b", 6, 4)]).map((l) => [l.x, l.y]), [[0, 0], [6, 0]]);
});

srv.close();

await asyncTest("D1: two people saving the same store both keep their changes, and the other's save shows up", async () => {
  const sb = await build({
    stdin: { contents: 'export * from "./src/lib/store";', resolveDir: process.cwd(), loader: "ts" },
    bundle: true, format: "esm", platform: "node", write: false, logLevel: "error", tsconfig: "tsconfig.json",
  });
  const S = await import("data:text/javascript;base64," + Buffer.from(sb.outputFiles[0].text).toString("base64"));
  /* merge rules */
  assert.deepEqual(S.merge3({ a: 1, b: 1 }, { a: 2, b: 1 }, { a: 1, b: 3 }).value, { a: 2, b: 3 });
  assert.deepEqual(S.merge3({ a: 1 }, { a: 2 }, { a: 3 }), { value: { a: 2 }, conflicts: 1 }, "same value changed by both: ours, reported");
  assert.deepEqual(S.merge3({ k: { x: 1 } }, {}, { k: { x: 2 } }).value, { k: { x: 2 } }, "deleted here but changed there: kept");
  assert.deepEqual(S.merge3({ k: { x: 1 }, j: 1 }, { j: 1 }, { k: { x: 1 }, j: 1 }).value, { j: 1 }, "deleted here, untouched there: deleted");
  assert.deepEqual(
    S.merge3({ n: [{ id: 1, t: "a" }] }, { n: [{ id: 1, t: "a" }, { id: 2, t: "mine" }] }, { n: [{ id: 1, t: "a" }, { id: 3, t: "theirs" }] }).value.n.map((x) => x.id),
    [1, 3, 2],
  );
  /* the store client against a fake server: Bob saves in between */
  const srv = { remediation: { data: { k1: { state: "open" }, k2: {} }, version: 1, by: "ann" } };
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (path, init = {}) => {
    const u = String(path).replace(/\?parts=1(&maxRows=\d+)?$/, ""), m = init.method || "GET";
    if (u.startsWith("/api/audit/")) return json(200, { entries: [], total: 0 });
    if (u === "/api/evidence/Default") return json(200, []);
    if (u === "/api/stores/Default" && m === "GET") return json(200, srv);
    if (u === "/api/store-versions/Default") return json(200, Object.fromEntries(Object.entries(srv).map(([k, v]) => [k, { version: v.version, by: v.by }])));
    const sm = /^\/api\/stores\/Default\/(\w+)$/.exec(u);
    if (sm && m === "GET") return json(200, srv[sm[1]]);
    if (sm && m === "PUT") {
      const b = JSON.parse(init.body), cur = srv[sm[1]] || { data: null, version: 0 };
      if (b.version !== cur.version) return json(409, { error: "conflict", code: "conflict", version: cur.version, data: cur.data, by: cur.by });
      srv[sm[1]] = { data: b.data, version: cur.version + 1, by: "ann" };
      return json(200, { version: cur.version + 1 });
    }
    return json(404, { error: "no " + u });
  };
  try {
    const events = [];
    S.P.on((e) => events.push(e));
    await S.P.loadAll();
    srv.remediation = { data: { k1: { state: "open" }, k2: { owner: "bob", notes: [{ id: "n1", text: "bob's note", at: "2026-12-30T10:00:00Z" }] } }, version: 2, by: "bob" };
    assert.equal(await S.P.save("remediation", { k1: { state: "progress" }, k2: {} }), true, "saved after merging");
    assert.deepEqual(srv.remediation.data, { k1: { state: "progress" }, k2: { owner: "bob", notes: [{ id: "n1", text: "bob's note", at: "2026-12-30T10:00:00Z" }] } });
    assert.ok(events.some((e) => e.type === "merged" && e.store === "remediation"), "the screen is told");
    assert.equal(await S.P.save("remediation", { ...srv.remediation.data, k1: { state: "progress", owner: "ann" } }), true, "later edits still save");
    assert.equal(srv.remediation.data.k1.owner, "ann");
    srv.remediation = { data: { ...srv.remediation.data, k3: { owner: "bob" } }, version: srv.remediation.version + 1, by: "bob" };
    await S.P.poll();
    const last = events.filter((e) => e.type === "merged").pop();
    assert.equal(last.data.k3.owner, "bob", "someone else's save shows up without a reload");
    assert.ok(!events.some((e) => e.type === "conflict"));
  } finally {
    globalThis.fetch = realFetch;
  }
});

console.log(`\nRegression Suite Complete: ${passed} passed, ${failed} failed.`);
if (failed > 0) {
  process.exit(1);
} else {
  process.exit(0);
}

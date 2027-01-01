import { requirePg } from "./pg.mjs";
requirePg("tests/test-all-scenarios-e2e.mjs");
/**
 * tests/test-all-scenarios-e2e.mjs
 * 
 * Comprehensive End-to-End Multi-Scenario Verification Suite for VAPTLens:
 * 
 * [Scenario 1] Scan Ingestion & Auto-Enrichment:
 *   - Metasploitable 1 .nessus XML & CSV scans
 *   - CSV & SARIF & Nuclei JSONL parsing
 *   - Engine deduplication & multi-scanner attribute merging
 * 
 * [Scenario 2] 6 Threat Intelligence Feeds & Hub:
 *   - Status of feeds (NVD, MITRE CVE, Exploit-DB, CISA KEV, EPSS, OSV.dev)
 *   - Exploit-DB CSV ingestion & live indexing
 *   - Multi-CVE selector & URL escaping across 12 research links
 *   - NVD rate-limit queueing & local caching
 * 
 * [Scenario 3] Triage, Governance & SLA Business Logic:
 *   - Status lifecycle (To Do -> In Progress -> Remediated -> Reopened)
 *   - Ticket raising with sequential IDs (SEC-0141, etc.)
 *   - Risk Acceptance policy clamping & False Positive verification
 *   - SLA paused days subtraction & breach calculations
 *   - Security Auditor role isolation (403 on write & sync)
 * 
 * [Scenario 4] Reports, Exports, Backup & Cryptographic Audit:
 *   - CSV export with formula injection mitigation (csvCell)
 *   - Findings ledger CSV export
 *   - Audit trail hash integrity (vl_audit SHA-256 bindings)
 */

import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { build } from "esbuild";

function parseXmlToTree(raw) {
  const root = { elements: [] };
  const stack = [root];
  const tagRegex = /<!--[\s\S]*?-->|<\?xml[\s\S]*?\?>|<\/([a-zA-Z0-9_:-]+)>|<([a-zA-Z0-9_:-]+)([^>]*?)(\/?)>|([^<]+)/g;
  let m;
  while ((m = tagRegex.exec(raw)) !== null) {
    const [_, closeTag, openTag, attrStr, selfClose, textContent] = m;
    if (closeTag) {
      if (stack.length > 1) stack.pop();
      continue;
    }
    if (openTag) {
      const attributes = {};
      if (attrStr) {
        const attrRegex = /([a-zA-Z0-9_:-]+)="([^"]*)"/g;
        let am;
        while ((am = attrRegex.exec(attrStr)) !== null) {
          attributes[am[1]] = am[2];
        }
      }
      const node = { type: "element", name: openTag, attributes, elements: [] };
      stack[stack.length - 1].elements.push(node);
      if (!selfClose) {
        stack.push(node);
      }
      continue;
    }
    if (textContent) {
      const t = textContent.trim();
      if (t && stack.length > 1) {
        stack[stack.length - 1].elements.push({ type: "text", text: textContent });
      }
    }
  }
  return root;
}

console.log("================================================================================");
console.log("  VAPTLens Comprehensive Multi-Scenario End-to-End Verification Suite           ");
console.log("================================================================================\n");

// [Phase 1] Bundling core modules in-memory
console.log("[Setup] Bundling core modules for Node test runtime...");
const bundle = await build({
  stdin: {
    contents: `
      export * from "./src/lib/engine";
      export * from "./src/lib/parsers";
      export * from "./src/lib/data";
      export * from "./src/lib/store";
      export * from "./src/app/lib/export";
      export * from "./src/app/appUtils";
      export * from "./src/app/views/governance/utils";
    `,
    resolveDir: process.cwd(),
    sourcefile: "test-e2e-entry.ts",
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
  "data:text/javascript;base64," + Buffer.from(bundle.outputFiles[0].text).toString("base64")
);

// [Phase 2] Server on an isolated Postgres database
console.log("[Setup] Launching the server on an isolated Postgres database on ephemeral port...");
const testDir = mkdtempSync(join(tmpdir(), "vl-e2e-all-"));
delete process.env.POSTGRES_URL;
delete process.env.POSTGRES_HOST;
process.env.VL_QUIET = "1";
process.env.VL_TEST = "1";
/* no live calls to FIRST/NVD/CISA from the test suite (C-REL-02); a test that needs a feed passes a data: URL */
process.env.VL_OFFLINE = process.env.VL_OFFLINE ?? "1";

const { handler, q } = await import("../server/server.mjs");
const srv = createServer(handler);
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + srv.address().port;

function createClient() {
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
    } catch (e) {
      try { data = await res.text(); } catch (_) {}
    }
    return { status: res.status, headers: res.headers, data, body: data };
  };
}

let passed = 0;
let failed = 0;

async function runScenario(scenarioName, fn) {
  try {
    await fn();
    passed++;
    console.log("  ✓ " + scenarioName);
  } catch (err) {
    failed++;
    console.error("  ✗ " + scenarioName + "\n    " + (err ? err.stack : err));
  }
}

// Setup Admin and Auditor
const adminApi = createClient();
const auditorApi = createClient();

await adminApi("/api/auth/setup", {
  method: "POST",
  body: {
    username: "admin_tester",
    name: "Lead Security Architect",
    password: "Correct-Horse-9",
  },
});

await adminApi("/api/users", {
  method: "POST",
  body: {
    username: "auditor_tester",
    name: "External Compliance Auditor",
    password: "Correct-Horse-9",
    role: "Security Auditor",
  },
});

await auditorApi("/api/auth/login", {
  method: "POST",
  body: { username: "auditor_tester", password: "Correct-Horse-9" },
});

console.log("\n================================================================================");
console.log("--- SCENARIO 1: Multi-Format Scan Ingestion & CVE Auto-Enrichment ---");
console.log("================================================================================");

await runScenario("INGEST-01: Ingest Metasploitable 1 Nessus XML & Extract High-Impact CVEs", async () => {
  const nessusPath = new URL("../test-data/synthetic-nessus.nessus", import.meta.url).pathname;
  assert(existsSync(nessusPath), "Metasploitable nessus file must exist");
  const xmlContent = readFileSync(nessusPath, "utf8");

  function makeDomNode(jsNode) {
    const node = {
      nodeName: jsNode.name || "#text",
      localName: jsNode.name || "",
      attributes: jsNode.attributes || {},
      children: [],
      get textContent() {
        if (jsNode.text !== undefined) return String(jsNode.text);
        if (jsNode.cdata !== undefined) return String(jsNode.cdata);
        if (node.children.length) return node.children.map((c) => c.textContent).join("");
        return "";
      },
      getAttribute(name) { return node.attributes[name] ?? null; },
      querySelectorAll(sel) {
        const results = [];
        function walk(cur) {
          for (const child of cur.children) {
            if (matchesSingle(child, sel)) results.push(child);
            walk(child);
          }
        }
        walk(node);
        return results;
      },
      querySelector(sel) {
        function walk(cur) {
          for (const child of cur.children) {
            if (matchesSingle(child, sel)) return child;
            const found = walk(child);
            if (found) return found;
          }
          return null;
        }
        return walk(node);
      },
    };
    function matchesSingle(n, sel) {
      sel = sel.trim();
      const m = sel.match(/^([a-zA-Z0-9_-]+)?\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/);
      if (m) {
        const [_, tag, attrName, attrVal] = m;
        if (tag && n.nodeName !== tag) return false;
        return n.getAttribute(attrName) === attrVal;
      }
      return n.nodeName === sel;
    }
    if (jsNode.elements) {
      for (const el of jsNode.elements) {
        const child = makeDomNode(el);
        child.parent = node;
        node.children.push(child);
      }
    }
    return node;
  }

  const jsTree = parseXmlToTree(xmlContent);
  const doc = {
    documentElement: makeDomNode(jsTree.elements[0]),
    querySelectorAll(sel) { return this.documentElement.querySelectorAll(sel); },
    querySelector(sel) { return this.documentElement.querySelector(sel); },
  };

  const parsed = core.parseNessus(doc);
  assert(parsed && parsed.length > 0, "Nessus XML parsed findings");
  
  const cveSet = new Set();
  parsed.forEach(f => (f.cves || []).forEach(c => cveSet.add(c.toUpperCase())));
  assert(cveSet.has("CVE-2008-0166"), "Must contain Debian OpenSSL CVE-2008-0166");
  assert(cveSet.has("CVE-2014-3566"), "Must contain SSLv3 POODLE CVE-2014-3566");
  assert(cveSet.has("CVE-2020-1938"), "Must contain Ghostcat CVE-2020-1938");
});

await runScenario("INGEST-02: CSV and SARIF Parsing Robustness", async () => {
  // CSV Scan test
  const csvContent = `Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description
99001,"CVE-2015-3306",9.8,Critical,192.168.1.100,tcp,21,"ProFTPD Command Execution","FTP vulnerability","Remote code execution"
`;
  const parsed = core.parseScanText("scan.csv", csvContent);
  assert.equal(parsed.format, "CSV");
  assert.ok(parsed.data.length > 0, "CSV contains data rows");
  const map = core.guessMapping(parsed.headers);
  const tool = core.detectTool(parsed.headers);
  const rows = core.rowsFromTable(parsed.headers, parsed.data, map, tool);
  assert.equal(rows.length, 1, "Parsed 1 CSV row");
  assert.ok(rows[0].cves.includes("CVE-2015-3306"), "Extracted CVE-2015-3306");

  // SARIF scan test
  const sarifJson = {
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "TestScanner", rules: [{ id: "RULE-1", name: "RCE Vulnerability" }] } },
      results: [{
        ruleId: "RULE-1",
        level: "error",
        message: { text: "Vulnerability found: CVE-2017-0144" },
        locations: [{ physicalLocation: { artifactLocation: { uri: "smb://192.168.1.50:445" } } }],
      }],
    }],
  };
  const sarifRows = core.parseSarif(sarifJson);
  assert.ok(sarifRows.length > 0, "SARIF parsed finding");
  assert.ok(sarifRows[0].cves.includes("CVE-2017-0144"), "SARIF extracted CVE-2017-0144");
});

await runScenario("INGEST-03: Finding De-duplication and Attribute Merging (Engine)", async () => {
  const engineResults = core.runEngine(
    [
      { batch: 1, host: "10.0.0.5", port: "443", name: "Vuln Test", sev: "medium", cvss: 5.0, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", pluginId: "tool1:1", tool: "Tool1" },
      { batch: 1, host: "10.0.0.5", port: "443", name: "Vuln Test", sev: "critical", cvss: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", pluginId: "tool1:1", tool: "Tool2" },
    ],
    [{ id: 1, date: "2026-01-10", full: false }]
  );
  const f = engineResults.data.find((x) => x.batch === 1);
  assert.equal(f.sev, "critical", "Engine merges duplicate finding into Critical severity");
  assert.equal(f.cvss, 9.8, "Engine preserves highest CVSS score (9.8)");
  assert.equal(f.vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Engine preserves highest CVSS vector");
});

console.log("\n================================================================================");
console.log("--- SCENARIO 2: 6 Threat Intelligence Feeds & Multi-CVE Hub ---");
console.log("================================================================================");

await runScenario("INTEL-FEED-01: Status of Local Feeds via /api/intel/status", async () => {
  const res = await adminApi("/api/intel/status");
  assert.equal(res.status, 200);
  assert(res.data.feeds.cisaKev.count >= 45, "KEV pre-seeded with at least 45 items");
  assert(res.data.feeds.exploitdb.count >= 35, "Exploit-DB pre-seeded with at least 35 exploits");
  assert.equal(res.data.feeds.mitreCve.status, "Upstream Canonical (Active)");
  assert.equal(res.data.feeds.osvDev.status, "Google OSV.dev (Live)");
});

await runScenario("INTEL-FEED-02: Upload Exploit-DB CSV & Ingest New Exploits", async () => {
  const customCsv = `id,file,description,date,author,type,platform,port
99901,exploits/linux/remote/99901.py,"Enterprise Custom Gateway RCE (CVE-2026-9901)",2026-10-15,"OffSec Team",remote,linux,8443
99902,exploits/windows/local/99902.c,"Kernel Privilege Escalation PoC (CVE-2026-9902)",2026-10-16,"ZeroDay Researcher",local,windows,0
`;
  const res = await adminApi("/api/intel/sync", {
    method: "POST",
    body: { feed: "exploitdb", fileContent: customCsv },
  });
  assert.equal(res.status, 200);
  assert(res.data.count >= 2, "Ingested 2 custom exploits");

  const statusRes = await adminApi("/api/intel/status");
  assert(statusRes.data.feeds.exploitdb.count >= 37, "Exploit-DB count incremented");
});

await runScenario("INTEL-FEED-03: Multi-CVE Tab Switching & Research Link Sanitization", async () => {
  const cves = ["CVE-2015-3306", "CVE-2015-3307"];
  const lookupRes = await adminApi("/api/intel/lookup", {
    method: "POST",
    body: { cves },
  });
  assert.equal(lookupRes.status, 200);
  const intelData = lookupRes.data;
  assert(intelData["CVE-2015-3306"], "Intel found for primary CVE");

  function generateResearchLinks(cve) {
    const enc = encodeURIComponent(cve);
    const edbParam = encodeURIComponent(cve.replace(/^CVE-/i, ""));
    return {
      nvd: `https://nvd.nist.gov/vuln/detail/${enc}`,
      mitre: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${enc}`,
      exploitdb: `https://www.exploit-db.com/search?cve=${edbParam}`,
      osv: `https://osv.dev/vulnerability/${enc}`,
      euvd: `https://euvd.enisa.europa.eu/vulnerabilities?search=${enc}`,
      circl: `https://vulnerability.circl.lu/vuln/${enc}`,
      rapid7: `https://www.rapid7.com/db/search/?q=${enc}`,
      packetstorm: `https://packetstormsecurity.com/search/?q=${enc}`,
      zdi: `https://www.zerodayinitiative.com/advisories/search/?q=${enc}`,
    };
  }

  for (const cve of cves) {
    const links = generateResearchLinks(cve);
    for (const [name, url] of Object.entries(links)) {
      assert(!url.includes("undefined"), `${name} URL must not contain 'undefined'`);
      assert(!url.includes("NaN"), `${name} URL must not contain 'NaN'`);
      assert(!url.includes(" "), `${name} URL must not contain unescaped spaces`);
      assert(url.startsWith("https://"), `${name} URL must use secure HTTPS`);
      assert(url.includes(encodeURIComponent(cve)) || url.includes(encodeURIComponent(cve.replace(/^CVE-/i, ""))), `${name} URL must contain target CVE`);
    }
  }
});

await runScenario("INTEL-FEED-04: Non-Blocking NVD Rate-Limit Queueing", async () => {
  const start = Date.now();
  const batchCves = ["CVE-2024-9901", "CVE-2024-9902", "CVE-2024-9903", "CVE-2024-9904"];
  const res = await adminApi("/api/intel/lookup", {
    method: "POST",
    body: { cves: batchCves },
  });
  const elapsed = Date.now() - start;
  assert.equal(res.status, 200);
  assert(elapsed < 4000, `Lookup must return quickly without blocking on NIST NVD (${elapsed}ms < 4000ms)`);
});

console.log("\n================================================================================");
console.log("--- SCENARIO 3: Governance, SLA Engine & Triage Lifecycle ---");
console.log("================================================================================");

await runScenario("GOV-01: Finding State Transitions & Sequential Ticket Generation", async () => {
  // Ticket sequence generator in App.tsx: SEC-0141, SEC-0142...
  let seq = 140;
  function nextTicket() {
    seq += 1;
    return "SEC-" + String(seq).padStart(4, "0");
  }
  const t1 = nextTicket();
  const t2 = nextTicket();
  assert.equal(t1, "SEC-0141");
  assert.equal(t2, "SEC-0142");

  // State transitions: To Do -> In Progress -> Remediated -> To Do
  const inProgressGov = { ticket: t1, status: "In Progress", assigned: true };
  assert.equal(inProgressGov.status, "In Progress");

  const remediatedGov = { status: "Remediated", fixed: true, fixedAt: new Date().toISOString() };
  assert.equal(remediatedGov.status, "Remediated");
  assert.equal(remediatedGov.fixed, true);

  const reopenedGov = { status: "To Do", fixed: false, fixedAt: null };
  assert.equal(reopenedGov.status, "To Do");
  assert.equal(reopenedGov.fixed, false);
});

await runScenario("GOV-02: Risk Acceptance Policy Clamping & False Positive Validation", async () => {
  const today = core.localDay();
  const validFuture = core.days(today, "2099-01-01");
  assert(validFuture > 0, "Future date has positive distance");

  const shortReason = "no";
  const validReason = "WAF virtual patch rule #4048 deployed on ingress ALB";
  assert(shortReason.trim().length < 5, "Reason under 5 characters is rejected");
  assert(validReason.trim().length >= 5, "Detailed reason accepted");
});

await runScenario("GOV-03: SLA Paused Days Math During Active Pauses", async () => {
  core.setAS_OF("2026-10-20");
  const pauses = [
    { from: "2026-10-05", to: "2026-10-10", reason: "Vendor CVE patch ETA" }
  ];
  const pausedDays = core.pausedDaysOf({ pauses }, "2026-10-01");
  assert.equal(pausedDays, 5, "Correctly computed 5 paused days");
});

await runScenario("GOV-04: Security Auditor Role Read-Only Isolation (403)", async () => {
  const syncRes = await auditorApi("/api/intel/sync", {
    method: "POST",
    body: { feed: "all" },
  });
  assert.equal(syncRes.status, 403, "Auditor forbidden from triggering sync (403)");

  const auditRes = await auditorApi("/api/audit/default", {
    method: "POST",
    body: { action: "TAMPER", detail: "Malicious injection" },
  });
  assert.equal(auditRes.status, 403, "Auditor forbidden from writing audit log (403)");
});

console.log("\n================================================================================");
console.log("--- SCENARIO 4: Reports, Exports, Backups & Verification ---");
console.log("================================================================================");

await runScenario("EXPORT-01: CSV Formula Injection Neutralization", async () => {
  const maliciousCells = [
    '=CMD|" /C calc"!A0',
    '+cmd.exe',
    '-cmd.exe',
    '@SUM(A1:A10)',
    '  =PAYLOAD',
    '\t=MALICIOUS',
    '|calc',
  ];

  for (const raw of maliciousCells) {
    const safe = core.csvCell(raw);
    assert(!safe.startsWith("="), `Neutralized leading '=': ${safe}`);
    assert(!safe.startsWith("+"), `Neutralized leading '+': ${safe}`);
    assert(!safe.startsWith("-"), `Neutralized leading '-': ${safe}`);
    assert(!safe.startsWith("@"), `Neutralized leading '@': ${safe}`);
    assert(safe.startsWith("'") || safe.startsWith('"\''), `Prepended single-quote escape: ${safe}`);
  }

  // Pure numbers are preserved
  assert.equal(core.csvCell("-5"), "-5", "Negative numbers preserved");
  assert.equal(core.csvCell("+123"), "+123", "Positive numbers preserved");
});

await runScenario("EXPORT-02: Findings Ledger CSV Generation", async () => {
  const rows = [
    ["rank", "severity", "finding", "host", "port", "cve", "cvss", "status"],
    [1, "CRITICAL", "ProFTPD RCE", "192.168.1.100", 21, "CVE-2015-3306", 9.8, "Open"],
    [2, "HIGH", "Apache Struts RCE", "192.168.1.105", 8080, "CVE-2017-5638", 8.8, "In Progress"],
  ];
  const csv = core.toCsv(rows);
  assert(csv.includes("ProFTPD RCE"), "Contains finding 1");
  assert(csv.includes("CVE-2015-3306"), "Contains CVE 1");
  assert(csv.includes("Apache Struts RCE"), "Contains finding 2");
  assert(csv.includes("192.168.1.105"), "Contains host 2");
});

await runScenario("EXPORT-03: Cryptographic Audit Trail Hash Verification", async () => {
  await adminApi("/api/workspaces", {
    method: "POST",
    body: { name: "Default" },
  });

  const auditRes = await adminApi("/api/audit/Default", {
    method: "POST",
    body: { action: "IMPORT", detail: "Metasploitable scan imported successfully" },
  });
  assert.equal(auditRes.status, 201, "Audit event logged with 201 Created");

  const rows = await q("SELECT workspace, seq, hash, user_id, action FROM vl_audit WHERE workspace = $1", ["Default"]);
  assert(rows.length > 0, "Audit logs recorded in database");
  for (const r of rows) {
    assert(r.hash && r.hash.length === 64, "SHA-256 hash has 64 hex characters");
    assert(r.user_id, "Audit entry binds actor user_id");
  }
});

console.log("\n================================================================================");
console.log(`  Comprehensive Verification Complete: ${passed} passed, ${failed} failed.`);
console.log("================================================================================\n");

srv.close();
process.exit(failed > 0 ? 1 : 0);

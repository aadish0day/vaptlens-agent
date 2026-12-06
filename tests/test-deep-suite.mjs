/**
 * tests/test-deep-suite.mjs
 *
 * Deep, deterministic, multi-layer verification suite for VAPTLens:
 *   [1] server/intel.mjs unit & invariant torture tests (CVSS 3.1/3.0, RFC 4180 CSV,
 *       offline env flags, chunked >200-row Exploit-DB CSV ingest & upserts)
 *   [2] Mocked-upstream threat intel pipeline (NVD v3.1/v4.0/v3.0/v2.0 metric priority,
 *       OSV CVSS calculation, background NVD upgrade osv -> nvd+osv, CISA KEV sync,
 *       FIRST EPSS 50-CVE batching across 120 CVEs, Exploit-DB remote sync)
 *   [3] All test-data/* scanner fixtures + SARIF ruleId/message CVE extraction +
 *       cross-scanner runEngine deduplication & risk/SLA/compliance invariants
 *   [4] HTTP API boundary, RBAC, concurrent appendAudit stress test (25 parallel writes
 *       verified with verifyAuditChain), and src/lib/store.ts INTEL client integration
 *   [5] React SSR rendering verification of Detail.tsx (Threat Intelligence Hub) and
 *       DataDrawer.tsx (Threat intel tab) in Admin & Read-Only modes
 */

import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { build } from "esbuild";

const tempDirs = [];
function makeTempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (err) {
    failed++;
    console.error(`  ✗ ${name}\n    ${err ? err.stack || err.message : err}`);
  }
}

function parseXmlToTree(raw) {
  const root = { elements: [] };
  const stack = [root];
  const tagRegex =
    /<!--[\s\S]*?-->|<\?xml[\s\S]*?\?>|<\/([a-zA-Z0-9_:-]+)>|<([a-zA-Z0-9_:-]+)([^>]*?)(\/?)>|([^<]+)/g;
  let m;
  while ((m = tagRegex.exec(raw)) !== null) {
    const [, closeTag, openTag, attrStr, selfClose, textContent] = m;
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
      if (!selfClose) stack.push(node);
      continue;
    }
    if (textContent && textContent.trim() && stack.length > 1) {
      stack[stack.length - 1].elements.push({ type: "text", text: textContent });
    }
  }
  return root;
}

function makeXmlDoc(raw) {
  const tree = parseXmlToTree(raw);
  function makeDomNode(jsNode) {
    const node = {
      nodeName: jsNode.name || "#text",
      localName: jsNode.name || "",
      attributes: jsNode.attributes || {},
      children: [],
      get textContent() {
        if (jsNode.text !== undefined) return String(jsNode.text);
        if (jsNode.cdata !== undefined) return String(jsNode.cdata);
        if (node.children.length)
          return node.children.map((c) => c.textContent).join("");
        return "";
      },
      getAttribute(name) {
        return node.attributes[name] ?? null;
      },
      querySelectorAll(sel) {
        const results = [];
        function walk(cur) {
          for (const child of cur.children) {
            if (matchesSel(child, sel)) results.push(child);
            walk(child);
          }
        }
        walk(node);
        return results;
      },
      querySelector(sel) {
        function walk(cur) {
          for (const child of cur.children) {
            if (matchesSel(child, sel)) return child;
            const found = walk(child);
            if (found) return found;
          }
          return null;
        }
        return walk(node);
      },
    };
    function matchesSel(n, sel) {
      sel = sel.trim();
      if (sel.includes(" ")) {
        const parts = sel.split(/\s+/);
        let cur = n;
        for (let i = parts.length - 1; i >= 0; i--) {
          if (i === parts.length - 1) {
            if (!matchesSel(cur, parts[i])) return false;
          } else {
            let p = cur.parent;
            let matched = false;
            while (p) {
              if (matchesSel(p, parts[i])) {
                cur = p;
                matched = true;
                break;
              }
              p = p.parent;
            }
            if (!matched) return false;
          }
        }
        return true;
      }
      const m = sel.match(/^([a-zA-Z0-9_-]+)?\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/);
      if (m) {
        const [, tag, attrName, attrVal] = m;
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
  return {
    documentElement: makeDomNode(tree.elements[0]),
    querySelectorAll(sel) {
      return this.documentElement.querySelectorAll(sel);
    },
    querySelector(sel) {
      return this.documentElement.querySelector(sel);
    },
  };
}

console.log("================================================================================");
console.log("  VAPTLens Deep Invariant, Mock-Upstream, Concurrency & UI Verification Suite   ");
console.log("================================================================================");

/* ============================================================================
 * SECTION 1 & 2: Isolated in-memory SQLite intel.mjs tests
 * ============================================================================ */
process.env.VL_QUIET = "1";
process.env.VL_TEST = "1";
process.env.VL_OFFLINE = "1";

const memDb = new DatabaseSync(":memory:");
memDb.exec("PRAGMA journal_mode = WAL;");
const convSql = (sql) => sql.replace(/\$(\d+)/g, "?");

async function memQ(sql, params = []) {
  const norm = convSql(sql);
  const st = memDb.prepare(norm);
  if (/^\s*(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)/i.test(norm)) {
    const info = st.run(...params);
    return [{ changes: info.changes, n: info.changes }];
  }
  return st.all(...params);
}

async function memTx(fn) {
  memDb.exec("BEGIN");
  try {
    const res = await fn(memQ);
    memDb.exec("COMMIT");
    return res;
  } catch (e) {
    try {
      memDb.exec("ROLLBACK");
    } catch (_) {}
    throw e;
  }
}

await memQ(`
  CREATE TABLE vl_cve_cache (
    cve TEXT PRIMARY KEY,
    description TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    cvss_version TEXT,
    severity TEXT,
    cwes TEXT,
    references_json TEXT,
    source TEXT,
    updated_at TEXT
  )
`);
await memQ(`
  CREATE TABLE vl_intel_feeds (
    feed TEXT PRIMARY KEY,
    version TEXT,
    count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
  )
`);
await memQ(`
  CREATE TABLE vl_exploitdb (
    edb_id TEXT NOT NULL,
    cve TEXT NOT NULL,
    title TEXT,
    type TEXT,
    platform TEXT,
    date TEXT,
    author TEXT,
    PRIMARY KEY (edb_id, cve)
  )
`);

const intel = await import("../server/intel.mjs");
await intel.initIntel({ q: memQ, tx: memTx });

console.log("\n--- Section 1: Deep Threat Intel Unit & Invariant Tests ---");

await check("UNIT-CVSS-01: Exhaustive CVSS 3.1 / 3.0 vector score & severity matrix", async () => {
  const cases = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N", 5.9, "MEDIUM"],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "MEDIUM"],
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "LOW"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "NONE"],
    ["cvss:3.0/av:n/ac:l/pr:n/ui:n/s:c/c:h/i:h/a:h", 10.0, "CRITICAL"],
    ["CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N", 7.4, "HIGH"],
  ];
  for (const [vec, expScore, expSev] of cases) {
    const out = intel.calculateCvss3BaseScore(vec);
    assert.ok(out, `Expected score for ${vec}`);
    assert.equal(out.score, expScore, `Score mismatch for ${vec}`);
    assert.equal(out.severity, expSev, `Severity mismatch for ${vec}`);
  }
  const invalid = [
    null,
    undefined,
    "",
    42,
    "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
    "CVSS:3.1/AV:N/AC:L/PR:N",
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  ];
  for (const bad of invalid) {
    assert.equal(intel.calculateCvss3BaseScore(bad), null, `Expected null for ${bad}`);
  }
});

await check("UNIT-CSV-01: RFC 4180 CSV parser handles CRLF, CR, LF, embedded newlines, escaped quotes & trailing blanks", async () => {
  const raw =
    'id,desc,notes\r\n' +
    '1,"Line1\nLine2","He said ""hi"""\r' +
    '2,plain,\n' +
    '3,"a,b,c",last';
  const rows = intel.parseCsv(raw);
  assert.equal(rows.length, 4);
  assert.deepEqual(rows[0], ["id", "desc", "notes"]);
  assert.deepEqual(rows[1], ["1", "Line1\nLine2", 'He said "hi"']);
  assert.deepEqual(rows[2], ["2", "plain", ""]);
  assert.deepEqual(rows[3], ["3", "a,b,c", "last"]);
});

await check("UNIT-OFFLINE-01: isOffline honors VL_OFFLINE, OFFLINE, and AIRGAPPED env flags", async () => {
  const prev = {
    VL_OFFLINE: process.env.VL_OFFLINE,
    OFFLINE: process.env.OFFLINE,
    AIRGAPPED: process.env.AIRGAPPED,
  };
  try {
    delete process.env.VL_OFFLINE;
    delete process.env.OFFLINE;
    delete process.env.AIRGAPPED;
    assert.equal(intel.isOffline(), false);

    process.env.VL_OFFLINE = "1";
    assert.equal(intel.isOffline(), true);
    delete process.env.VL_OFFLINE;

    process.env.OFFLINE = "1";
    assert.equal(intel.isOffline(), true);
    delete process.env.OFFLINE;

    process.env.AIRGAPPED = "1";
    assert.equal(intel.isOffline(), true);
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

await check("UNIT-EDB-01: Exploit-DB CSV ingest handles missing headers, multi-CVE deduplication, upserts & >200-row chunking", async () => {
  assert.equal(await intel.parseAndIngestExploitsCsv(""), 0);
  assert.equal(await intel.parseAndIngestExploitsCsv("foo,bar\n1,2\n"), 0);

  // Deduplication across codes + description, plus upsert test
  const dedupCsv = [
    "id,file,description,date,author,type,platform,port,codes",
    '70001,a.py,"Dual CVE exploit (CVE-2025-1111)",2025-01-02,"Alice",remote,linux,80,"cve-2025-1111;OSVDB-9;CVE-2025-2222"',
    ' ,b.py,"Blank id should be skipped (CVE-2025-3333)",2025-01-03,"Bob",local,linux,0,"CVE-2025-3333"',
  ].join("\n");
  const count1 = await intel.parseAndIngestExploitsCsv(dedupCsv);
  assert.equal(count1, 2, "Should deduplicate (70001, CVE-2025-1111) across codes & desc and yield 2 pairs");

  // Upsert updated title/author on conflict
  const upsertCsv = [
    "id,description,author,codes",
    '70001,"Updated Title (CVE-2025-1111)","Alice Updated","CVE-2025-1111"',
  ].join("\n");
  assert.equal(await intel.parseAndIngestExploitsCsv(upsertCsv), 1);
  const upserted = await memQ("SELECT title, author FROM vl_exploitdb WHERE edb_id = '70001' AND cve = 'CVE-2025-1111'");
  assert.equal(upserted[0].title, "Updated Title (CVE-2025-1111)");
  assert.equal(upserted[0].author, "Alice Updated");

  // Chunked ingestion (>200 rows: 450 rows -> 3 transaction chunks of 200, 200, 50)
  const lines = ["id,description,date,author,type,platform,codes"];
  for (let i = 1; i <= 450; i++) {
    const id = 80000 + i;
    const cve = `CVE-2026-${String(10000 + i)}`;
    lines.push(`${id},"Bulk exploit #${i}",2026-02-01,"BulkTester",remote,linux,"${cve}"`);
  }
  const bulkCount = await intel.parseAndIngestExploitsCsv(lines.join("\n"));
  assert.equal(bulkCount, 450, "All 450 chunked rows ingested");
  const st = await intel.getStatus();
  assert.ok(st.exploitdb.count >= 450 + 35, `Expected >=485 total exploits, got ${st.exploitdb.count}`);
});

console.log("\n--- Section 2: Mocked Upstream Pipeline & Background NVD Enrichment ---");

await check("MOCK-NVD-01: fetchNvd metric priority (v3.1 > v4.0 > v3.0 > v2.0), CWEs, lang selection & error handling", async () => {
  const realFetch = globalThis.fetch;
  const prevOffline = process.env.VL_OFFLINE;
  process.env.VL_OFFLINE = "0";
  try {
    // 1) v3.1 preferred over v4.0/v3.0/v2.0 + English description selected
    globalThis.fetch = async (url) => {
      assert.ok(String(url).includes("services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-10001"));
      return new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                descriptions: [
                  { lang: "es", value: "Descripción en español" },
                  { lang: "en", value: "Authoritative English NVD description" },
                ],
                metrics: {
                  cvssMetricV31: [
                    { cvssData: { version: "3.1", baseScore: 9.1, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", baseSeverity: "CRITICAL" } },
                  ],
                  cvssMetricV40: [
                    { cvssData: { version: "4.0", baseScore: 8.7, vectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", baseSeverity: "HIGH" } },
                  ],
                },
                weaknesses: [
                  { description: [{ value: "NVD-CWE-noinfo" }, { value: "cwe-89" }] },
                ],
                references: [{ url: "https://example.com/advisory" }],
              },
            },
          ],
        }),
        { status: 200 },
      );
    };
    const r31 = await intel.fetchNvd("cve-2024-10001");
    assert.equal(r31.cve, "CVE-2024-10001");
    assert.equal(r31.description, "Authoritative English NVD description");
    assert.equal(r31.cvss_score, 9.1);
    assert.equal(r31.cvss_version, "3.1");
    assert.equal(r31.severity, "CRITICAL");
    assert.deepEqual(JSON.parse(r31.cwes), ["CWE-89"]);
    assert.deepEqual(JSON.parse(r31.references_json), ["https://example.com/advisory"]);

    // 2) v4.0 fallback when v3.1 absent
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          vulnerabilities: [{
            cve: {
              descriptions: [{ lang: "en", value: "V4.0 test" }],
              metrics: { cvssMetricV40: [{ cvssData: { version: "4.0", baseScore: 8.4, vectorString: "CVSS:4.0/...", baseSeverity: "HIGH" } }] },
            },
          }],
        }),
        { status: 200 },
      );
    const r40 = await intel.fetchNvd("CVE-2024-10002");
    assert.equal(r40.cvss_version, "4.0");
    assert.equal(r40.cvss_score, 8.4);

    // 3) v3.0 fallback when v3.1 & v4.0 absent
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          vulnerabilities: [{
            cve: {
              descriptions: [{ lang: "en", value: "V3.0 test" }],
              metrics: { cvssMetricV30: [{ cvssData: { version: "3.0", baseScore: 7.5, vectorString: "CVSS:3.0/...", baseSeverity: "HIGH" } }] },
            },
          }],
        }),
        { status: 200 },
      );
    const r30 = await intel.fetchNvd("CVE-2024-10003");
    assert.equal(r30.cvss_version, "3.0");
    assert.equal(r30.cvss_score, 7.5);

    // 4) v2.0 fallback when v3.x & v4.0 absent
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          vulnerabilities: [{
            cve: {
              descriptions: [{ lang: "fr", value: "Fallback non-EN description" }],
              metrics: { cvssMetricV2: [{ baseSeverity: "MEDIUM", cvssData: { version: "2.0", baseScore: 5.0, vectorString: "AV:N/AC:L/Au:N/C:P/I:N/A:N" } }] },
            },
          }],
        }),
        { status: 200 },
      );
    const r20 = await intel.fetchNvd("CVE-2024-10004");
    assert.equal(r20.cvss_version, "2.0");
    assert.equal(r20.cvss_score, 5.0);
    assert.equal(r20.severity, "MEDIUM");
    assert.equal(r20.description, "Fallback non-EN description");

    // 5) Empty vulnerabilities -> null; HTTP 503 -> throws
    globalThis.fetch = async () => new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
    assert.equal(await intel.fetchNvd("CVE-2024-10005"), null);

    globalThis.fetch = async () => new Response("Rate limit", { status: 503 });
    await assert.rejects(() => intel.fetchNvd("CVE-2024-10006"), /NVD responded with 503/);
  } finally {
    globalThis.fetch = realFetch;
    process.env.VL_OFFLINE = prevOffline;
  }
});

await check("MOCK-OSV-01: fetchOsv computes CVSS score from vector, falls back to database_specific, and handles 404/500", async () => {
  const realFetch = globalThis.fetch;
  const prevOffline = process.env.VL_OFFLINE;
  process.env.VL_OFFLINE = "0";
  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          id: "CVE-2024-20001",
          summary: "OSV test package RCE",
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
          database_specific: { cwe_ids: ["CWE-94"] },
          references: [{ url: "https://github.com/advisories/GHSA-xxxx" }],
        }),
        { status: 200 },
      );
    const osv1 = await intel.fetchOsv("CVE-2024-20001");
    assert.equal(osv1.cvss_score, 9.8);
    assert.equal(osv1.severity, "CRITICAL");
    assert.equal(osv1.source, "osv");
    assert.deepEqual(JSON.parse(osv1.cwes), ["CWE-94"]);

    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          id: "CVE-2024-20002",
          details: "Fallback database_specific severity",
          database_specific: { severity: "moderate" },
        }),
        { status: 200 },
      );
    const osv2 = await intel.fetchOsv("CVE-2024-20002");
    assert.equal(osv2.cvss_score, null);
    assert.equal(osv2.severity, "MODERATE");

    globalThis.fetch = async () => new Response("Not found", { status: 404 });
    assert.equal(await intel.fetchOsv("CVE-2024-20003"), null);

    globalThis.fetch = async () => new Response("Bad gateway", { status: 502 });
    await assert.rejects(() => intel.fetchOsv("CVE-2024-20004"), /OSV responded with 502/);
  } finally {
    globalThis.fetch = realFetch;
    process.env.VL_OFFLINE = prevOffline;
  }
});

await check("MOCK-UPGRADE-01: getOrFetchCve returns fast OSV then background NVD upgrades source to nvd+osv", async () => {
  const realFetch = globalThis.fetch;
  const prevOffline = process.env.VL_OFFLINE;
  process.env.VL_OFFLINE = "0";
  const calls = [];
  try {
    globalThis.fetch = async (url) => {
      const s = String(url);
      calls.push(s);
      if (s.includes("api.osv.dev")) {
        return new Response(
          JSON.stringify({
            id: "CVE-2024-30001",
            summary: "Initial OSV summary",
            severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" }],
          }),
          { status: 200 },
        );
      }
      if (s.includes("services.nvd.nist.gov")) {
        return new Response(
          JSON.stringify({
            vulnerabilities: [{
              cve: {
                descriptions: [{ lang: "en", value: "Upgraded canonical NVD description" }],
                metrics: {
                  cvssMetricV31: [{ cvssData: { version: "3.1", baseScore: 9.8, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", baseSeverity: "CRITICAL" } }],
                },
                weaknesses: [{ description: [{ value: "CWE-78" }] }],
              },
            }],
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    };

    const initial = await intel.getOrFetchCve("CVE-2024-30001");
    assert.equal(initial.source, "osv");
    assert.equal(initial.cvss_score, 7.5);

    // Wait briefly for the background queueNvdBackgroundFetch worker (NVD_DELAY_MS is 20ms in VL_TEST=1)
    let upgraded = null;
    for (let i = 0; i < 40; i++) {
      const rows = await memQ("SELECT * FROM vl_cve_cache WHERE cve = 'CVE-2024-30001'");
      if (rows[0] && rows[0].source === "nvd+osv") {
        upgraded = rows[0];
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(upgraded, "Expected background NVD worker to upgrade row source to nvd+osv");
    assert.equal(upgraded.cvss_score, 9.8);
    assert.equal(upgraded.description, "Upgraded canonical NVD description");

    // Subsequent call must hit cache without triggering NVD or OSV fetch
    const callsBeforeHit = calls.length;
    const hit = await intel.getOrFetchCve("CVE-2024-30001");
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(hit.source, "nvd+osv");
    assert.equal(calls.length, callsBeforeHit, "Cached nvd+osv record must not re-fetch NVD or OSV");
  } finally {
    globalThis.fetch = realFetch;
    process.env.VL_OFFLINE = prevOffline;
  }
});

await check("MOCK-KEV-01: syncKev parses KEV catalog online, tracks ransomware flag, and skips fetch when offline", async () => {
  const realFetch = globalThis.fetch;
  const prevOffline = process.env.VL_OFFLINE;
  try {
    let fetchCalls = 0;
    globalThis.fetch = async () => {
      fetchCalls++;
      return new Response(
        JSON.stringify({
          catalogVersion: "2026.11.25",
          vulnerabilities: [
            { cveID: "CVE-2026-40001", dueDate: "2026-12-15", dateAdded: "2026-11-20", knownRansomwareCampaignUse: "Known" },
            { cveID: "CVE-2026-40002", dueDate: "2026-12-30", dateAdded: "2026-11-21", knownRansomwareCampaignUse: "Unknown" },
          ],
        }),
        { status: 200 },
      );
    };

    // Offline guard
    process.env.VL_OFFLINE = "1";
    await intel.syncKev();
    assert.equal(fetchCalls, 0, "Offline mode must never make network calls");

    // Online sync
    process.env.VL_OFFLINE = "0";
    const res = await intel.syncKev("https://mock.cisa.gov/kev.json");
    assert.equal(res.ok, true);
    assert.equal(res.version, "2026.11.25");
    assert.equal(fetchCalls, 1);

    // Check ransomware flags via lookupCves (offline for EPSS/OSV)
    process.env.VL_OFFLINE = "1";
    const lookup = await intel.lookupCves(["CVE-2026-40001", "CVE-2026-40002"]);
    assert.equal(lookup["CVE-2026-40001"].kev.listed, true);
    assert.equal(lookup["CVE-2026-40001"].kev.ransom, true);
    assert.equal(lookup["CVE-2026-40001"].kev.due, "2026-12-15");
    assert.equal(lookup["CVE-2026-40002"].kev.listed, true);
    assert.equal(lookup["CVE-2026-40002"].kev.ransom, false);
  } finally {
    globalThis.fetch = realFetch;
    process.env.VL_OFFLINE = prevOffline;
  }
});

await check("MOCK-EPSS-01: queryEpss batches >50 CVEs into chunks of 50, caches results, and supports forceRefresh", async () => {
  const realFetch = globalThis.fetch;
  const prevOffline = process.env.VL_OFFLINE;
  process.env.VL_OFFLINE = "0";
  const batchSizes = [];
  try {
    globalThis.fetch = async (url) => {
      const u = new URL(String(url));
      const cveList = (u.searchParams.get("cve") || "").split(",").filter(Boolean);
      batchSizes.push(cveList.length);
      return new Response(
        JSON.stringify({
          data: cveList.map((cve, idx) => ({
            cve,
            epss: String(((idx + 1) / 100).toFixed(4)),
            percentile: "0.8500",
            date: "2026-11-25",
          })),
        }),
        { status: 200 },
      );
    };

    const manyCves = Array.from({ length: 120 }, (_, i) => `CVE-2026-${50001 + i}`);
    const res1 = await intel.queryEpss(manyCves, false);
    assert.deepEqual(batchSizes, [50, 50, 20], "120 CVEs must batch into 50 + 50 + 20");
    assert.equal(Object.keys(res1).length, 120);
    assert.equal(res1["CVE-2026-50001"].score, 0.01);
    assert.equal(res1["CVE-2026-50001"].percentile, 0.85);

    // Cached repeat without forceRefresh -> 0 network calls
    batchSizes.length = 0;
    const res2 = await intel.queryEpss(manyCves, false);
    assert.deepEqual(batchSizes, [], "Cached CVEs must not re-query EPSS API");
    assert.equal(Object.keys(res2).length, 120);

    // forceRefresh = true -> re-fetches all 120 in [50, 50, 20]
    await intel.queryEpss(manyCves, true);
    assert.deepEqual(batchSizes, [50, 50, 20]);
  } finally {
    globalThis.fetch = realFetch;
    process.env.VL_OFFLINE = prevOffline;
  }
});

await check("MOCK-EDB-01: syncExploitDb downloads remote CSV when online and indexes new records", async () => {
  const realFetch = globalThis.fetch;
  const prevOffline = process.env.VL_OFFLINE;
  process.env.VL_OFFLINE = "0";
  try {
    globalThis.fetch = async () =>
      new Response(
        'id,file,description,date,author,type,platform,port,codes\n99111,x.py,"Remote Exploit Synced",2026-11-25,"Tester",remote,linux,80,"CVE-2026-60001"\n',
        { status: 200 },
      );
    const out = await intel.syncExploitDb({ url: "https://mock.exploit-db.local/files_exploits.csv" });
    assert.equal(out.ok, true);
    assert.equal(out.count, 1);
    const rows = await memQ("SELECT edb_id, title FROM vl_exploitdb WHERE cve = 'CVE-2026-60001'");
    assert.equal(rows[0].edb_id, "99111");
  } finally {
    globalThis.fetch = realFetch;
    process.env.VL_OFFLINE = prevOffline;
  }
});

/* ============================================================================
 * SECTION 3: All test-data/* fixtures + Parsers + Engine Invariants
 * ============================================================================ */
console.log("\n--- Section 3: Multi-Format Fixture Parsing & Engine Invariants ---");

const coreBundle = await build({
  stdin: {
    contents: `
      export * from "./src/lib/engine";
      export * from "./src/lib/parsers";
      export * from "./src/lib/data";
      export * from "./src/lib/store";
      export * from "./src/app/views/findings/Detail";
      export * from "./src/app/data/DataDrawer";
    `,
    resolveDir: process.cwd(),
    sourcefile: "deep-core-entry.ts",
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
    Buffer.from(coreBundle.outputFiles[0].text).toString("base64")
);

await check("FIXTURE-TRIVY-01: synthetic-trivy.json parses all 5 Metasploitable CVEs, vectors, and CWEs", async () => {
  const j = JSON.parse(readFileSync("test-data/synthetic-trivy.json", "utf8"));
  const rows = core.parseTrivy(j);
  assert.equal(rows.length, 5);
  const cves = new Set(rows.flatMap((r) => r.cves));
  for (const expected of ["CVE-2015-3306", "CVE-2007-2447", "CVE-2008-0166", "CVE-2014-3566", "CVE-2023-48795"]) {
    assert.ok(cves.has(expected), `Missing ${expected}`);
  }
  const proftpd = rows.find((r) => r.cves.includes("CVE-2015-3306"));
  assert.equal(proftpd.sev, "critical");
  assert.equal(proftpd.cvss, 9.8);
  assert.ok(proftpd.cwe.includes("CWE-284"));
});

await check("FIXTURE-CDX-01: synthetic-cyclonedx.json parses 4 active vulnerabilities + 1 VEX not_affected entry", async () => {
  const j = JSON.parse(readFileSync("test-data/synthetic-cyclonedx.json", "utf8"));
  const rows = core.parseCycloneDx(j);
  assert.equal(rows.length, 4, "not_affected Log4j entry is filtered from active findings");
  assert.ok(Array.isArray(rows.vex) && rows.vex.length === 1, "not_affected Log4j entry recorded in vex[]");
  assert.equal(rows.vex[0].cve, "CVE-2021-44228");
  assert.equal(rows.vex[0].status, "not_affected");
  const proftpd = rows.find((r) => r.cves.includes("CVE-2015-3306"));
  assert.ok(proftpd, "Must parse ProFTPD CVE-2015-3306");
  assert.equal(proftpd.sev, "critical");
  assert.equal(proftpd.cvss, 9.8);
});

await check("FIXTURE-NUCLEI-01: synthetic-nuclei.jsonl skips corrupted proxy line & extracts ports 21 and 445", async () => {
  const txt = readFileSync("test-data/synthetic-nuclei.jsonl", "utf8");
  const parsed = core.parseScanTextRaw("synthetic-nuclei.jsonl", txt);
  assert.equal(parsed.format, "Nuclei JSON");
  assert.equal(parsed.rows.length, 2);
  assert.equal(parsed.rows[0].host, "192.168.29.253");
  assert.equal(String(parsed.rows[0].port), "21");
  assert.ok(parsed.rows[0].cves.includes("CVE-2015-3306"));
  assert.equal(String(parsed.rows[1].port), "445");
  assert.ok(parsed.rows[1].cves.includes("CVE-2007-2447"));
});

await check("FIXTURE-SARIF-01: synthetic-sarif.sarif + ruleId/message CVE extraction (new parsers.ts behavior)", async () => {
  const j = JSON.parse(readFileSync("test-data/synthetic-sarif.sarif", "utf8"));
  const rows = core.parseSarif(j);
  assert.equal(rows.length, 2);
  assert.ok(rows[0].cves.includes("CVE-2015-3306"));
  assert.equal(rows[1].sev, "info", "0.0 security-severity must remain info");

  // Verify new parseSarif extraction from res.ruleId & res.message.text / markdown
  const customSarif = {
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Semgrep", rules: [{ id: "CVE-2024-55555", shortDescription: { text: "Rule check" } }] } },
      results: [{
        ruleId: "CVE-2024-55555",
        level: "error",
        message: { markdown: "Triggers **CVE-2024-66666** in auth handler" },
        locations: [{ physicalLocation: { artifactLocation: { uri: "src/auth.ts" } } }],
      }],
    }],
  };
  const extracted = core.parseSarif(customSarif);
  assert.ok(extracted[0].cves.includes("CVE-2024-55555"), "Should extract CVE from ruleId");
  assert.ok(extracted[0].cves.includes("CVE-2024-66666"), "Should extract CVE from message.markdown");
});

await check("FIXTURE-EDGE-CSV-01: synthetic-edge-cases.csv validates host:port, IPv6 zone, severity synonyms, 1-5 scale & multi-CVE", async () => {
  const csv = readFileSync("test-data/synthetic-edge-cases.csv", "utf8");
  const parsed = core.parseScanText("synthetic-edge-cases.csv", csv);
  assert.equal(parsed.format, "CSV");
  const map = core.guessMapping(parsed.headers);
  const tool = core.detectTool(parsed.headers);
  const rows = core.rowsFromTable(parsed.headers, parsed.data, map, typeof tool === "string" ? tool : tool.preset.tool);
  assert.equal(rows.length, 6);

  // Row 1001: 192.168.29.253:21
  assert.equal(rows[0].host, "192.168.29.253");
  assert.equal(String(rows[0].port), "21");
  // Row 1002: 1-5 scale "4" -> critical (sevFromNum5 >= 4), bare numeric CWE "89" -> "CWE-89"
  assert.equal(rows[1].sev, "critical");
  assert.ok(rows[1].cwe.includes("CWE-89"));
  // Row 1003: IPv6 zone ID preserved
  assert.equal(rows[2].host, "fe80::1%eth0");
  assert.equal(String(rows[2].port), "8443");
  // Row 1004: Fatal -> critical, multi-CVE split
  assert.equal(rows[3].sev, "critical");
  assert.deepEqual(rows[3].cves, ["CVE-2007-2447", "CVE-2011-2523"]);
  // Row 1005: Negligible -> info/low (not medium)
  assert.ok(rows[4].sev === "info" || rows[4].sev === "low", `Negligible mapped to ${rows[4].sev}`);
  // Row 1006: Blocker -> critical
  assert.equal(rows[5].sev, "critical");
});

await check("ENGINE-MULTI-01: Cross-scanner ingestion across Trivy + CycloneDX + Nuclei + Nessus XML + Edge CSV", async () => {
  const trivy = core.parseTrivy(JSON.parse(readFileSync("test-data/synthetic-trivy.json", "utf8")));
  const cdx = core.parseCycloneDx(JSON.parse(readFileSync("test-data/synthetic-cyclonedx.json", "utf8")));
  const nuclei = core.parseScanTextRaw("synthetic-nuclei.jsonl", readFileSync("test-data/synthetic-nuclei.jsonl", "utf8")).rows;
  const nessus = core.parseNessus(makeXmlDoc(readFileSync("test-data/synthetic-nessus.nessus", "utf8")));

  const combined = [
    ...trivy.map((r) => ({ ...r, batch: 1, tool: "Trivy" })),
    ...cdx.map((r) => ({ ...r, batch: 2, tool: "CycloneDX" })),
    ...nuclei.map((r) => ({ ...r, batch: 3, tool: "Nuclei" })),
    ...nessus.map((r) => ({ ...r, batch: 4, tool: "Nessus" })),
  ];
  const eng = core.runEngine(combined, [
    { id: 1, date: "2026-10-01", full: false },
    { id: 2, date: "2026-10-05", full: false },
    { id: 3, date: "2026-10-10", full: false },
    { id: 4, date: "2026-10-15", full: true },
  ]);

  assert.ok(eng.data.length > 0, "Engine produced deduplicated findings");
  for (const f of eng.data) {
    assert.ok(Number.isFinite(f.risk) && f.risk >= 0 && f.risk <= 100, `Invalid risk on ${f.key}: ${f.risk}`);
    assert.ok(Number.isFinite(f.cvss), `Invalid cvss on ${f.key}: ${f.cvss}`);
    assert.ok(f.ssvc && f.ssvc.decision, `Missing SSVC decision on ${f.key}`);
    const comp = f.compliance || core.complianceOf(f);
    assert.ok(Array.isArray(comp.iso) && Array.isArray(comp.nist), `Missing compliance on ${f.key}`);
  }
});

/* ============================================================================
 * SECTION 4: HTTP API Boundaries, RBAC, Concurrency & Store Client
 * ============================================================================ */
console.log("\n--- Section 4: HTTP API Boundaries, Concurrency & Store Client ---");

const srvDir = makeTempDir("vl-deep-srv-");
process.env.DB_PATH = join(srvDir, "deep.db");
delete process.env.DATABASE_URL;
delete process.env.POSTGRES_URL;
delete process.env.POSTGRES_HOST;
process.env.VL_OFFLINE = "1";

const { handler, verifyAuditChain, q: srvQ } = await import("../server/server.mjs");
const srv = createServer(handler);
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + srv.address().port;

function makeClient() {
  let cookie = "";
  const req = async function (path, o = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json" },
      cookie ? { Cookie: cookie } : {},
      o.headers || {},
    );
    const res = await fetch(base + path, {
      method: o.method || "GET",
      headers,
      body: o.body === undefined ? undefined : typeof o.body === "string" ? o.body : JSON.stringify(o.body),
    });
    const sc = res.headers.get("set-cookie");
    const m = sc && /vl_sid=([^;]*)/.exec(sc);
    if (m) cookie = m[1] ? "vl_sid=" + m[1] : "";
    let data = null;
    try {
      data = await res.json();
    } catch (_) {}
    return { status: res.status, data, cookie };
  };
  req.getCookie = () => cookie;
  return req;
}

const admin = makeClient();
const lead = makeClient();
const auditor = makeClient();
const PW = "Deep-Test-Pass-9!";
const PW2 = "Deep-Test-Pass-10!";

await admin("/api/auth/setup", {
  method: "POST",
  body: { username: "deep_admin", name: "Deep Admin", password: PW },
});
assert.equal(
  (await admin("/api/users", {
    method: "POST",
    body: { username: "deep_lead", name: "Deep Lead", password: PW, role: "Remediation Lead" },
  })).status,
  201,
);
assert.equal(
  (await admin("/api/users", {
    method: "POST",
    body: { username: "deep_auditor", name: "Deep Auditor", password: PW, role: "Security Auditor" },
  })).status,
  201,
);
assert.equal(
  (await lead("/api/auth/login", { method: "POST", body: { username: "deep_lead", password: PW } })).status,
  200,
);
assert.equal(
  (await lead("/api/auth/password", { method: "POST", body: { current: PW, next: PW2 } })).status,
  200,
);
assert.equal(
  (await auditor("/api/auth/login", { method: "POST", body: { username: "deep_auditor", password: PW } })).status,
  200,
);
assert.equal(
  (await auditor("/api/auth/password", { method: "POST", body: { current: PW, next: PW2 } })).status,
  200,
);

await check("API-CVE-01: GET /api/intel/cve/:cve enforces auth, format validation, case-folding & >7-digit CVEs", async () => {
  const anon = makeClient();
  assert.equal((await anon("/api/intel/cve/CVE-2020-1938")).status, 401);

  for (const bad of ["CVE-2024", "CVE-2024-123", "not-a-cve", "CVE-2024-1234;DROP"]) {
    const r = await admin("/api/intel/cve/" + encodeURIComponent(bad));
    assert.equal(r.status, 400, `Expected 400 for ${bad}, got ${r.status}`);
  }

  const lower = await auditor("/api/intel/cve/cve-2020-1938");
  assert.equal(lower.status, 200);
  assert.equal(lower.data.cve, "CVE-2020-1938");
  assert.ok(lower.data.exploits.some((e) => e.id === "48143"));

  const longId = await admin("/api/intel/cve/CVE-2025-12345678");
  assert.equal(longId.status, 200);
  assert.equal(longId.data.cve, "CVE-2025-12345678");
});

await check("API-LOOKUP-01: POST /api/intel/lookup enforces 200-CVE cap & handles malformed body gracefully", async () => {
  const cves200 = Array.from({ length: 200 }, (_, i) => `CVE-2025-${10000 + i}`);
  const ok200 = await admin("/api/intel/lookup", { method: "POST", body: { cves: cves200 } });
  assert.equal(ok200.status, 200);
  assert.equal(Object.keys(ok200.data).length, 200);

  const cves201 = Array.from({ length: 201 }, (_, i) => `CVE-2025-${10000 + i}`);
  const fail201 = await admin("/api/intel/lookup", { method: "POST", body: { cves: cves201 } });
  assert.equal(fail201.status, 400);
  assert.match(fail201.data.error, /Maximum 200 CVEs/);

  const nonArr = await admin("/api/intel/lookup", { method: "POST", body: { cves: "CVE-2020-1938" } });
  assert.equal(nonArr.status, 200);
  assert.deepEqual(nonArr.data, {});
});

await check("API-SYNC-RBAC-01: POST /api/intel/sync rejects Lead & Auditor (403), allows Admin & records INTEL_SYNC audit", async () => {
  assert.equal((await lead("/api/intel/sync", { method: "POST", body: { feed: "kev" } })).status, 403);
  assert.equal((await auditor("/api/intel/sync", { method: "POST", body: { feed: "kev" } })).status, 403);

  const syncRes = await admin("/api/intel/sync", {
    method: "POST",
    body: {
      feed: "exploitdb",
      fileContent: 'id,description,codes\n99888,"RBAC Audit Test","CVE-2026-88888"\n',
    },
  });
  assert.equal(syncRes.status, 200);
  assert.equal(syncRes.data.count, 1);

  const auditRows = await srvQ(
    "SELECT action, detail, ref FROM vl_audit WHERE workspace = '_system' AND action = 'INTEL_SYNC' ORDER BY seq DESC LIMIT 1",
  );
  assert.equal(auditRows.length, 1);
  assert.equal(auditRows[0].detail, "exploitdb");
  assert.deepEqual(JSON.parse(auditRows[0].ref), { customCsv: true });
});

await check("CONCURRENCY-AUDIT-01: 25 parallel appendAudit requests serialize cleanly with unbroken SHA-256 chain", async () => {
  const results = await Promise.all(
    Array.from({ length: 25 }, (_, i) =>
      admin("/api/audit/Default", {
        method: "POST",
        body: { action: "CONCURRENT_EVENT", detail: `Concurrent #${i}` },
      }),
    ),
  );
  for (const r of results) {
    assert.equal(r.status, 201, `Expected 201 Created, got ${r.status}`);
  }
  const rows = await srvQ("SELECT seq FROM vl_audit WHERE workspace = 'Default' ORDER BY seq ASC");
  assert.ok(rows.length >= 25);
  for (let i = 1; i < rows.length; i++) {
    assert.equal(+rows[i].seq, +rows[i - 1].seq + 1, "Audit sequence must have zero gaps or duplicates");
  }
  const chainCheck = await verifyAuditChain("Default");
  assert.equal(chainCheck.ok, true, "Cryptographic SHA-256 audit chain must verify intact");
});

await check("STORE-INTEL-01: Frontend INTEL client (src/lib/store.ts) integrates with live server endpoints", async () => {
  const realFetch = globalThis.fetch;
  // Re-login to capture fresh admin cookie for forwarding
  const loginRes = await admin("/api/auth/login", {
    method: "POST",
    body: { username: "deep_admin", password: PW },
  });
  assert.equal(loginRes.status, 200);
  const cookieHeader = admin.getCookie() || loginRes.cookie;

  globalThis.fetch = (path, init = {}) => {
    const url = String(path).startsWith("http") ? path : base + path;
    const headers = Object.assign({}, init.headers || {}, cookieHeader ? { Cookie: cookieHeader } : {});
    return realFetch(url, Object.assign({}, init, { headers }));
  };
  try {
    const st = await core.INTEL.status();
    assert.ok(st.kev.count >= 45);
    assert.ok(st.exploitdb.count >= 36);

    const cveData = await core.INTEL.cve("CVE-2015-3306");
    assert.equal(cveData.cve, "CVE-2015-3306");
    assert.ok(cveData.exploits.length >= 2);

    const batch = await core.INTEL.lookup(["CVE-2015-3306", "CVE-2017-0144"]);
    assert.ok(batch["CVE-2015-3306"]);
    assert.equal(batch["CVE-2017-0144"].kev.ransom, true);

    const sync = await core.INTEL.sync("kev");
    assert.equal(sync.ok, true);
  } finally {
    globalThis.fetch = realFetch;
  }
});

/* ============================================================================
 * SECTION 5: React SSR Component Rendering Verification (Detail & DataDrawer)
 * ============================================================================ */
console.log("\n--- Section 5: UI Component SSR Rendering (Detail.tsx & DataDrawer.tsx) ---");

// Bundle react + react-dom/server inside a CJS bundle on disk so Node resolves cleanly
const ssrDir = makeTempDir("vl-deep-ssr-");
const ssrOutPath = join(ssrDir, "ssr.cjs");
await build({
  stdin: {
    contents: `
      export * as React from "react";
      export { renderToStaticMarkup } from "react-dom/server";
      export { Detail } from "./src/app/views/findings/Detail";
      export { DataDrawer } from "./src/app/data/DataDrawer";
    `,
    resolveDir: process.cwd(),
    sourcefile: "ssr-entry.ts",
    loader: "ts",
  },
  bundle: true,
  format: "cjs",
  platform: "node",
  outfile: ssrOutPath,
  logLevel: "error",
  tsconfig: "tsconfig.json",
});

const requireFromHere = createRequire(import.meta.url);
const ssr = requireFromHere(ssrOutPath);

await check("UI-SSR-01: Detail.tsx renders multi-CVE Threat Intelligence Hub, KEV, EPSS, and research links", async () => {
  const prevLS = globalThis.localStorage;
  const store = new Map([["vaptlens.ws.current", "Default"]]);
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  try {
    const f = {
      key: "f-deep-1",
      name: "ProFTPD mod_copy RCE",
      tool: "Nessus + Trivy",
      firstSeen: "2026-11-20",
      host: "192.168.29.253",
      port: "21",
      sev: "critical",
      cvss: 9.8,
      scannerCvss: 9.8,
      cvssVer: "3.1",
      vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      desc: "Remote arbitrary file copy and command execution.",
      sol: "Upgrade ProFTPD and disable mod_copy.",
      cves: ["CVE-2015-3306", "CVE-2007-2447"],
      cwe: ["CWE-284"],
      kev: true,
      kevDue: "2022-05-03",
      ransomware: true,
      epss: 0.995,
      epssPct: 0.999,
      exploitable: true,
      risk: 99,
      riskParts: { likelihood: 0.99, bonus: 12 },
      tier: 1,
      exposure: "internet",
      slaDays: 14,
      daysLeft: 5,
      breached: false,
      atRisk: true,
      lifecycle: "Open",
      ssvc: {
        decision: "Act",
        exploitation: "active",
        automatable: "yes",
        impact: "total",
        mission: "high",
      },
      compliance: { pci: ["Req 6.3.3"], iso: ["A.8.8"], nist: ["SI-2", "RA-5"] },
    };
    const ctx = {
      readOnly: false,
      isAdmin: true,
      me: { username: "deep_admin" },
      gov: {},
      eng: { findings: { [f.key]: { history: [], lastSeen: "2026-11-25", firstSeen: "2026-11-20" } } },
      policy: { maxDays: { critical: 30 } },
      sla: { critical: 14 },
      batches: [],
      audit: [],
      library: [],
      evidence: {},
      g: () => ({ status: "To Do", fixed: false, tags: ["internet-facing"], ticket: "SEC-0141", validation: null, notes: [] }),
      log: () => {},
      patchGov: () => {},
      govUndoable: () => {},
      decideRequest: () => {},
      nextTicket: () => "SEC-0142",
      setLibrary: () => {},
      setFilters: () => {},
      showFindings: () => {},
      openAssistant: () => {},
      go: () => {},
      toast: () => {},
    };

    const html = ssr.renderToStaticMarkup(
      ssr.React.createElement(ssr.Detail, { row: { _f: f }, ctx }),
    );
    assert.ok(html.includes("Threat Intelligence Hub (CVE-2015-3306, CVE-2007-2447)"));
    assert.ok(html.includes("Select CVE:"));
    assert.ok(html.includes("1. NIST NVD"));
    assert.ok(html.includes("2. MITRE CVE"));
    assert.ok(html.includes("3. Exploit-DB"));
    assert.ok(html.includes("4. CISA KEV"));
    assert.ok(html.includes("5. FIRST EPSS"));
    assert.ok(html.includes("6. Google OSV.dev"));
    assert.ok(html.includes("EUVD (ENISA)"));
    assert.ok(html.includes("CIRCL Lookup"));
    assert.ok(html.includes("Rapid7 / Metasploit"));
    assert.ok(html.includes("Packet Storm"));
    assert.ok(html.includes("ZDI Zero Day"));
    assert.ok(html.includes("CISA KEV"));
    assert.ok(html.includes("2022-05-03"));
    assert.ok(html.includes("99.50%"));
  } finally {
    if (prevLS === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = prevLS;
  }
});

await check("UI-SSR-02: DataDrawer.tsx renders Threat intel tab cleanly for Admin and Read-Only Auditor", async () => {
  const prevLS = globalThis.localStorage;
  const store = new Map([["vaptlens.ws.current", "Default"]]);
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  try {
    const baseProps = {
      tab: "Threat intel",
      isAdmin: true,
      readOnly: false,
      me: { username: "deep_admin" },
      role: "Administrator",
      batches: [{ id: 1, date: "2026-11-25", name: "scan.nessus", label: "scan.nessus", tools: "Nessus" }],
      latest: 1,
      data: [],
      gov: {},
      eng: { scope: {} },
      vexList: [],
      intel: { kevCount: 45, kevVersion: "bundled", kevLoaded: "2026-11-25T00:00:00Z", epssCount: 0 },
      onClose: () => {},
      clearAll: () => {},
      clearVex: () => {},
      saveIntel: () => Promise.resolve(),
      toast: () => {},
      log: () => {},
    };
    const adminHtml = ssr.renderToStaticMarkup(ssr.React.createElement(ssr.DataDrawer, baseProps));
    assert.ok(adminHtml.includes("Sync All Feeds"));
    assert.ok(adminHtml.includes("CISA Known Exploited Vulnerabilities (KEV)"));
    assert.ok(adminHtml.includes("FIRST EPSS Scores"));
    assert.ok(adminHtml.includes("Exploit-DB Mapping"));
    assert.ok(adminHtml.includes("NIST NVD (National Vulnerability Database)"));
    assert.ok(adminHtml.includes("MITRE CVE (Canonical Vulnerability Records)"));
    assert.ok(adminHtml.includes("Google OSV.dev (Open Source Vulnerabilities)"));
    assert.ok(adminHtml.includes("Load Exploit-DB CSV"));

    const roHtml = ssr.renderToStaticMarkup(
      ssr.React.createElement(ssr.DataDrawer, { ...baseProps, isAdmin: false, readOnly: true }),
    );
    assert.ok(roHtml.includes("Sync All Feeds"));
    assert.ok(roHtml.includes("disabled"));
  } finally {
    if (prevLS === undefined) delete globalThis.localStorage;
    else globalThis.localStorage = prevLS;
  }
});

console.log("\n================================================================================");
console.log(`  Deep Suite Complete: ${passed} passed, ${failed} failed.`);
console.log("================================================================================\n");

srv.close();
for (const d of tempDirs) {
  try {
    rmSync(d, { recursive: true, force: true });
  } catch (_) {}
}
process.exit(failed > 0 ? 1 : 0);

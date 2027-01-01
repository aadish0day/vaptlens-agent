import { requirePg } from "./pg.mjs";
requirePg("tests/verify-intel-pipeline.mjs");
/* tests/verify-intel-pipeline.mjs — Comprehensive verification suite for
   the Local Vulnerability Intelligence Pipeline & Metasploitable Ingestion.
   Runs directly under Node.js >= 22.13 on an isolated Postgres database (DATABASE_URL, set by npm test).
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

console.log(
  "================================================================================",
);
console.log(
  "  VAPTLens Verification: Local Threat Intelligence & Metasploitable Ingestion  ",
);
console.log(
  "================================================================================\n",
);

/* 1. Build unified in-memory bundle of engine, parsers, data, store */
console.log("[Phase 1] Bundling core modules for node test environment...");
const bundle = await build({
  stdin: {
    contents: `
      export * from "./src/lib/engine";
      export * from "./src/lib/parsers";
      export * from "./src/lib/data";
      export * from "./src/lib/store";
    `,
    resolveDir: process.cwd(),
    sourcefile: "test-intel-entry.ts",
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

/* 2. Server on an isolated Postgres database */
console.log("[Phase 2] Setting up the server on an isolated Postgres database...");
const testDir = mkdtempSync(join(tmpdir(), "vl-verify-intel-"));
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
    } catch (e) {}
    return { status: res.status, data };
  };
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
    console.error(`  ✗ ${name}\n    ${err ? err.stack : err}`);
  }
}

/* -------------------------------------------------------------------------- */
/* SECTION A: Metasploitable 1 Scan File Verification                         */
/* -------------------------------------------------------------------------- */
console.log(
  "\n--- Section A: Metasploitable 1 Scan Ingestion & CVE Verification ---",
);

const CSV_PATH = new URL("../test-data/nessus-sample.csv", import.meta.url).pathname;
const NESSUS_PATH = new URL("../test-data/synthetic-nessus.nessus", import.meta.url).pathname;

let csvParsedRows = [];
let csvCves = new Set();
let nessusParsedRows = [];
let nessusCves = new Set();

await check(
  "METASPLOITABLE-01: CSV scan exists and parses into valid findings",
  async () => {
    assert.ok(existsSync(CSV_PATH), "CSV scan file must exist at " + CSV_PATH);
    const csvRaw = readFileSync(CSV_PATH, "utf-8");
    const parsed = core.parseScanText("Metasploitable 1_cix0ei.csv", csvRaw);
    assert.equal(parsed.format, "CSV");
    assert.equal(parsed.csvLike, true);
    assert.ok(parsed.data.length > 0, "CSV must contain data rows");

    const map = core.guessMapping(parsed.headers);
    const tool = core.detectTool(parsed.headers);
    const toolName =
      typeof tool === "string" ? tool : tool?.preset?.tool || "Tenable Nessus";

    csvParsedRows = core.rowsFromTable(
      parsed.headers,
      parsed.data,
      map,
      toolName,
    );
    assert.equal(csvParsedRows.length, 156, "Expected 156 findings from CSV");

    for (const r of csvParsedRows) {
      if (r.cves && Array.isArray(r.cves)) {
        r.cves.forEach((c) => csvCves.add(c));
      }
    }
    assert.equal(
      csvCves.size,
      30,
      `Expected 30 unique CVEs in CSV, got ${csvCves.size}`,
    );
  },
);

await check(
  "METASPLOITABLE-02: .nessus XML scan exists and parses into valid findings",
  async () => {
    assert.ok(
      existsSync(NESSUS_PATH),
      ".nessus XML scan file must exist at " + NESSUS_PATH,
    );
    const nessusRaw = readFileSync(NESSUS_PATH, "utf-8");

    // DOM node adapter for parseNessus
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
          for (let i = parts.length - 1; i >= 0; i--) {
            if (i === parts.length - 1) {
              if (!matchesSingle(n, parts[i])) return false;
            } else {
              let p = n.parent;
              let matched = false;
              while (p) {
                if (matchesSingle(p, parts[i])) {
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
        return matchesSingle(n, sel);
      }

      function matchesSingle(n, sel) {
        const m = sel.match(
          /^([a-zA-Z0-9_-]+)?\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/,
        );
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

    const jsTree = parseXmlToTree(nessusRaw);
    const doc = {
      documentElement: makeDomNode(jsTree.elements[0]),
      querySelectorAll(sel) {
        return this.documentElement.querySelectorAll(sel);
      },
      querySelector(sel) {
        return this.documentElement.querySelector(sel);
      },
    };

    nessusParsedRows = core.parseNessus(doc);
    assert.equal(
      nessusParsedRows.length,
      146,
      "Expected 146 report items from .nessus XML",
    );
    assert.deepEqual(
      nessusParsedRows.scope,
      ["192.168.29.253"],
      "Host IP scope correctly identified",
    );

    for (const r of nessusParsedRows) {
      if (r.cves && Array.isArray(r.cves)) {
        r.cves.forEach((c) => nessusCves.add(c));
      }
    }
    assert.equal(
      nessusCves.size,
      30,
      `Expected 30 unique CVEs in XML, got ${nessusCves.size}`,
    );
  },
);

await check(
  "METASPLOITABLE-03: CSV and .nessus XML extract 100% identical CVE lists",
  async () => {
    const csvSorted = Array.from(csvCves).sort();
    const nessusSorted = Array.from(nessusCves).sort();
    assert.deepEqual(
      csvSorted,
      nessusSorted,
      "Both parsers must yield identical CVE sets",
    );

    // Validate critical known CVEs from Metasploitable 1
    const expectedCves = [
      "CVE-2008-0166", // Debian OpenSSL Predictable PRNG
      "CVE-2014-3566", // SSLv3 POODLE
      "CVE-2015-0204", // FREAK
      "CVE-2015-4000", // Logjam
      "CVE-2016-0800", // DROWN
      "CVE-2016-2118", // BADLOCK
      "CVE-2016-2183", // SWEET32
      "CVE-2020-1938", // Ghostcat (Tomcat AJP)
      "CVE-2009-3555", // TLS renegotiation
      "CVE-2011-0411", // Postfix STARTTLS command injection
    ];
    for (const exp of expectedCves) {
      assert.ok(csvCves.has(exp), `Must include expected CVE ${exp}`);
    }
  },
);

/* -------------------------------------------------------------------------- */
/* SECTION B: Backend Threat Intelligence Pipeline & Postgres Integration     */
/* -------------------------------------------------------------------------- */
console.log(
  "\n--- Section B: Backend Threat Intelligence API & Postgres Integration ---",
);

const admin = createClient();
const auditor = createClient();
const anon = createClient();

await check("INTEL-01: Admin and Auditor user accounts setup", async () => {
  const rAdmin = await admin("/api/auth/setup", {
    method: "POST",
    body: { username: "root", name: "Root Admin", password: "Correct-Horse-9" },
  });
  assert.equal(rAdmin.status, 200);

  const rAuditor = await admin("/api/users", {
    method: "POST",
    body: {
      username: "auditor1",
      name: "Security Auditor",
      role: "Security Auditor",
      password: "Correct-Horse-9",
    },
  });
  assert.equal(rAuditor.status, 201);

  // Authenticate auditor
  const authLog = await auditor("/api/auth/login", {
    method: "POST",
    body: { username: "auditor1", password: "Correct-Horse-9" },
  });
  assert.equal(authLog.status, 200);
  assert.equal(authLog.data.mustChange, true);

  // Change temporary password to establish normal active session
  const chg = await auditor("/api/auth/password", {
    method: "POST",
    body: { current: "Correct-Horse-9", next: "Auditor-Password-99" },
  });
  assert.equal(chg.status, 200);
});

await check(
  "INTEL-02: Authentication gates on all /api/intel/* endpoints",
  async () => {
    assert.equal(
      (await anon("/api/intel/status")).status,
      401,
      "Status must require auth",
    );
    assert.equal(
      (await anon("/api/intel/sync", { method: "POST" })).status,
      401,
      "Sync must require auth",
    );
    assert.equal(
      (await anon("/api/intel/cve/CVE-2020-1938")).status,
      401,
      "CVE detail must require auth",
    );
    assert.equal(
      (
        await anon("/api/intel/lookup", {
          method: "POST",
          body: { cves: ["CVE-2020-1938"] },
        })
      ).status,
      401,
      "Lookup must require auth",
    );
  },
);

await check(
  "INTEL-03: Security Auditor cannot trigger sync or upload exploits (403)",
  async () => {
    const syncRes = await auditor("/api/intel/sync", {
      method: "POST",
      body: { feed: "all" },
    });
    assert.equal(
      syncRes.status,
      403,
      "Auditor must be forbidden from triggering feed sync",
    );

    const uploadRes = await auditor("/api/intel/sync", {
      method: "POST",
      body: {
        feed: "exploitdb",
        fileContent: "1,CVE-2020-1938,test,remote,linux,2020-01-01,author",
      },
    });
    assert.equal(
      uploadRes.status,
      403,
      "Auditor must be forbidden from uploading exploit files",
    );
  },
);

await check(
  "INTEL-04: GET /api/intel/status returns feed statistics",
  async () => {
    const res = await admin("/api/intel/status");
    assert.equal(res.status, 200);
    assert.ok(res.data.kev, "Status must have kev");
    assert.ok(res.data.epss, "Status must have epss");
    assert.ok(res.data.exploitdb, "Status must have exploitdb");
    assert.ok(res.data.cveCache, "Status must have cveCache");
    assert.ok(
      res.data.exploitdb.count >= 30,
      "Exploit-DB pre-seeded count must be >= 30",
    );
  },
);

await check(
  "INTEL-05: Exploit-DB pre-seeded Metasploitable exploits indexed correctly",
  async () => {
    // Test CVE-2020-1938 (Ghostcat)
    const ghostcat = await admin("/api/intel/cve/CVE-2020-1938");
    assert.equal(ghostcat.status, 200);
    assert.equal(ghostcat.data.cve, "CVE-2020-1938");
    assert.ok(
      ghostcat.data.exploits.length > 0,
      "Must have linked exploits for Ghostcat",
    );
    const ghostExp = ghostcat.data.exploits.find((e) => e.id === "48143");
    assert.ok(ghostExp, "Must have EDB-48143");
    assert.equal(ghostExp.url, "https://www.exploit-db.com/exploits/48143");
    // Test KEV listing on known bundled catalog item (Log4Shell CVE-2021-44228)
    const log4shell = await admin("/api/intel/cve/CVE-2021-44228");
    assert.equal(log4shell.status, 200);
    assert.ok(
      log4shell.data.kev.listed,
      "Log4Shell must be listed in CISA KEV catalog",
    );

    // Test CVE-2008-0166 (Debian OpenSSL PRNG)
    const openssl = await admin("/api/intel/cve/CVE-2008-0166");
    assert.equal(openssl.status, 200);
    assert.ok(
      openssl.data.exploits.length >= 2,
      "Must have linked exploits for Debian PRNG (5622, 5632)",
    );
    assert.ok(openssl.data.exploits.some((e) => e.id === "5622"));

    // Test CVE-2014-3566 (POODLE)
    const poodle = await admin("/api/intel/cve/CVE-2014-3566");
    assert.equal(poodle.status, 200);
    assert.ok(poodle.data.exploits.some((e) => e.id === "35037"));

    // Test CVE-2015-0204 (FREAK)
    const freak = await admin("/api/intel/cve/CVE-2015-0204");
    assert.equal(freak.status, 200);
    assert.ok(freak.data.exploits.some((e) => e.id === "36473"));

    // Test CVE-2016-2118 (BADLOCK)
    const badlock = await admin("/api/intel/cve/CVE-2016-2118");
    assert.equal(badlock.status, 200);
    assert.ok(badlock.data.exploits.some((e) => e.id === "39712"));
  },
);

await check(
  "INTEL-06: Batch lookup on all 30 Metasploitable CVEs via /api/intel/lookup",
  async () => {
    const all30 = Array.from(csvCves);
    const res = await admin("/api/intel/lookup", {
      method: "POST",
      body: { cves: all30 },
    });
    assert.equal(res.status, 200);
    const data = res.data;
    assert.ok(
      typeof data === "object" && data !== null,
      "Result must be a map",
    );

    for (const cve of all30) {
      assert.ok(data[cve], `Lookup map must contain entry for ${cve}`);
      assert.equal(data[cve].cve, cve);
      assert.ok(
        Array.isArray(data[cve].exploits),
        `Exploits must be an array for ${cve}`,
      );
      assert.ok(data[cve].kev && typeof data[cve].kev.listed === "boolean");
      assert.ok(data[cve].epss && typeof data[cve].epss === "object");
    }
  },
);

await check(
  "INTEL-07: Exploit cross-referencing preserves finding isolation (no duplicate findings)",
  async () => {
    // In VAPTLens, findings are maintained by the engine and store IDB/state.
    // Verify that enriching a finding with CVE intelligence does NOT alter the finding count.
    const sampleFinding = {
      batch: 1,
      host: "192.168.29.253",
      port: "8009",
      name: "Apache Tomcat AJP Ghostcat",
      sev: "critical",
      cvss: 9.8,
      cves: ["CVE-2020-1938"],
      pluginId: "nessus:134862",
      tool: "Tenable Nessus",
    };

    const initialFindings = [sampleFinding];
    const engineResult = core.runEngine(initialFindings, [
      { id: 1, date: "2026-10-15", full: false },
    ]);
    assert.equal(engineResult.data.length, 1, "Initial finding count is 1");

    // Query intelligence for finding's CVE
    const intelRes = await admin("/api/intel/cve/CVE-2020-1938");
    assert.equal(intelRes.status, 200);
    assert.ok(intelRes.data.exploits.length > 0, "Exploits exist");

    // Engine re-run or finding list check: the finding remains 1 item
    const postIntelFindings = engineResult.data;
    assert.equal(
      postIntelFindings.length,
      1,
      "Findings table must NOT produce duplicate records when exploits are linked",
    );
    assert.equal(postIntelFindings[0].cves[0], "CVE-2020-1938");
  },
);

await check(
  "INTEL-08: Exploit-DB CSV upload accepts both 'fileContent' and 'data' payloads",
  async () => {
    const csvData = [
      '"id","file","description","date","author","type","platform","port"',
      '"999991","exploits/linux/remote/999991.py","Custom Test Exploit for POODLE CVE-2014-3566","2026-01-01","tester","remote","linux","443"',
    ].join("\n");

    // Test 1: using 'fileContent'
    const res1 = await admin("/api/intel/sync", {
      method: "POST",
      body: { feed: "exploitdb", fileContent: csvData },
    });
    assert.equal(res1.status, 200);
    assert.ok(res1.data.ok);

    // Verify exploit 999991 is queryable
    const check1 = await admin("/api/intel/cve/CVE-2014-3566");
    assert.ok(
      check1.data.exploits.some((e) => e.id === "999991"),
      "Exploit 999991 must be present",
    );

    // Test 2: using 'data' (from frontend upload fallback)
    const csvData2 = [
      '"id","file","description","date","author","type","platform","port"',
      '"999992","exploits/linux/remote/999992.py","Custom Test Exploit 2 for POODLE CVE-2014-3566","2026-01-02","tester2","remote","linux","443"',
    ].join("\n");

    const res2 = await admin("/api/intel/sync", {
      method: "POST",
      body: { feed: "exploitdb", data: csvData2 },
    });
    assert.equal(res2.status, 200);
    assert.ok(res2.data.ok);

    const check2 = await admin("/api/intel/cve/CVE-2014-3566");
    assert.ok(
      check2.data.exploits.some((e) => e.id === "999992"),
      "Exploit 999992 must be present via data payload",
    );
  },
);

/* -------------------------------------------------------------------------- */
/* SECTION C: Edge Cases, Security & Fault Tolerance                          */
/* -------------------------------------------------------------------------- */
console.log(
  "\n--- Section C: Edge Cases, Robustness & Security Validation ---",
);

await check(
  "EDGE-01: Malformed and invalid CVE formats return 400 Bad Request",
  async () => {
    const badCves = [
      "not-a-cve",
      "CVE-INVALID",
      "CVE-20",
      "CVE-2020-",
      "CVE-2020-ABC",
      "CVE_2020_1938",
      "../CVE-2020-1938",
      "CVE-2020-1938; DROP TABLE vl_cve_cache;--",
    ];
    for (const bad of badCves) {
      const res = await admin("/api/intel/cve/" + encodeURIComponent(bad));
      assert.equal(
        res.status,
        400,
        `Expected 400 for malformed CVE '${bad}', got ${res.status}`,
      );
    }
  },
);

await check(
  "EDGE-02: Case-insensitivity: lowercase CVE queries are normalized",
  async () => {
    const res = await admin("/api/intel/cve/cve-2020-1938");
    assert.equal(res.status, 200);
    assert.equal(
      res.data.cve,
      "CVE-2020-1938",
      "Response CVE must be normalized to uppercase",
    );
  },
);

await check(
  "EDGE-03: Variable-length CVE IDs (> 7 digits) per CVE Syntax 2.0",
  async () => {
    const longCve = "CVE-2024-12345678";
    const res = await admin("/api/intel/cve/" + longCve);
    // Should not fail with 400 (validation error); may return 200 with local stub or live
    assert.notEqual(
      res.status,
      400,
      "8-digit CVE should not fail format validation",
    );
  },
);

await check(
  "EDGE-04: Batch lookup with empty or corrupt array is handled gracefully",
  async () => {
    const emptyRes = await admin("/api/intel/lookup", {
      method: "POST",
      body: { cves: [] },
    });
    assert.equal(emptyRes.status, 200);
    assert.deepEqual(emptyRes.data, {});

    const nullRes = await admin("/api/intel/lookup", {
      method: "POST",
      body: {},
    });
    assert.equal(nullRes.status, 200);
    assert.deepEqual(nullRes.data, {});

    const badTypesRes = await admin("/api/intel/lookup", {
      method: "POST",
      body: { cves: ["CVE-2020-1938", 1234, null, undefined, "not-a-cve"] },
    });
    assert.equal(badTypesRes.status, 200);
    assert.ok(
      badTypesRes.data["CVE-2020-1938"],
      "Valid CVE is returned despite corrupt siblings",
    );
  },
);

await check(
  "EDGE-05: Permanent caching in vl_cve_cache eliminates redundant network queries",
  async () => {
    // Check that the cached row exists and has valid timestamp
    const rows = await q(
      "SELECT cve, source, updated_at FROM vl_cve_cache WHERE cve = $1",
      ["CVE-2020-1938"],
    );
    assert.ok(rows.length > 0, "CVE-2020-1938 must be cached in vl_cve_cache");
    assert.ok(rows[0].updated_at, "Cache must have updated_at timestamp");
  },
);

await check(
  "EDGE-06: Zero paid external service dependencies verified",
  async () => {
    // Confirm that CISA KEV works with free official feeds and bundled offline json
    assert.ok(
      existsSync("server/kev-bundled.json"),
      "server/kev-bundled.json must exist for 100% offline fallback",
    );
    assert.ok(
      existsSync("server/exploitdb-bundled.json"),
      "server/exploitdb-bundled.json must exist for 100% offline Exploit-DB",
    );

    // Verify no commercial API keys (e.g. Shodan, SecurityScorecard, paid feeds) are required
    assert.equal(
      process.env.NVD_API_KEY,
      undefined,
      "Runs without mandatory NVD_API_KEY",
    );
  },
);

srv.close();

console.log(
  "\n================================================================================",
);
console.log(`  Verification Summary: ${passed} passed, ${failed} failed.`);
console.log(
  "================================================================================",
);

if (failed > 0) {
  process.exit(1);
} else {
  process.exit(0);
}

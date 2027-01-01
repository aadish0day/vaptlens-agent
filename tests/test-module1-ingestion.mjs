import { requirePg } from "./pg.mjs";
requirePg("tests/test-module1-ingestion.mjs");
/**
 * tests/test-module1-ingestion.mjs
 *
 * Deterministic verification suite for Module 1: Scan Ingestion & Normalization
 *   [1] Multi-format parsing & scanner auto-detection across all test-data/* fixtures
 *   [2] Validation & error reporting (malformed JSON/XML, XXE, empty, unsupported)
 *   [3] Duplicate detection (deduplicateFindings)
 *   [4] Redaction Engine zero-leak verification, deterministic pseudonyms, relationships, unmaskText
 *   [5] Upload UI SSR smoke test (ReactDOMServer.renderToStaticMarkup)
 */

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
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

/* Minimal deterministic XML DOMParser for Node.js */
function parseXmlToTree(raw) {
  const root = { elements: [] };
  const stack = [root];
  let malformed = false;
  const tagRegex =
    /<!--[\s\S]*?-->|<\?xml[\s\S]*?\?>|<\/([a-zA-Z0-9_:-]+)>|<([a-zA-Z0-9_:-]+)([^>]*?)(\/?)>|([^<]+)/g;
  let m;
  while ((m = tagRegex.exec(raw)) !== null) {
    const [, closeTag, openTag, attrStr, selfClose, textContent] = m;
    if (closeTag) {
      if (stack.length <= 1 || stack[stack.length - 1].name !== closeTag) {
        malformed = true;
        break;
      }
      stack.pop();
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
  if (stack.length !== 1 || root.elements.length === 0) {
    malformed = true;
  }
  return { root, malformed };
}

function makeXmlDoc(raw) {
  const { root: tree, malformed } = parseXmlToTree(raw);
  if (malformed) {
    const errNode = {
      nodeName: "parsererror",
      localName: "parsererror",
      namespaceURI: "http://www.mozilla.org/newlayout/xml/parsererror.xml",
      attributes: {},
      children: [],
      textContent: "XML Parsing Error",
      getAttribute: () => null,
      querySelectorAll: () => [],
      querySelector: () => null,
    };
    return {
      documentElement: errNode,
      querySelectorAll: (sel) => (sel === "parsererror" ? [errNode] : []),
      querySelector: (sel) => (sel === "parsererror" ? errNode : null),
    };
  }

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
      if (sel.includes(">")) {
        const parts = sel.split(/\s*>\s*/);
        let cur = n;
        for (let i = parts.length - 1; i >= 0; i--) {
          if (!cur || !matchesSel(cur, parts[i])) return false;
          cur = cur.parent;
        }
        return true;
      }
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

globalThis.DOMParser = class DOMParser {
  parseFromString(str) {
    return makeXmlDoc(str);
  }
};

console.log("================================================================================");
console.log("  VAPTLens Module 1 Verification Suite: Scan Ingestion, Normalization & Redaction ");
console.log("================================================================================");

const bundleDir = makeTempDir("vl-mod1-");
const coreOutPath = join(bundleDir, "mod1-core.cjs");
const ssrOutPath = join(bundleDir, "mod1-ssr.cjs");

await build({
  stdin: {
    contents: `
      export * from "./src/lib/parsers";
      export * from "./src/lib/redaction";
      export * from "./src/lib/engine";
      export * from "./src/lib/data";
      export { packScans, unpackScans, scansWire } from "./src/lib/store";
      export { scanGroups, undatedNote, textDigest } from "./src/app/upload/Upload";
    `,
    resolveDir: process.cwd(),
    sourcefile: "mod1-core-entry.ts",
    loader: "ts",
  },
  bundle: true,
  format: "cjs",
  platform: "node",
  outfile: coreOutPath,
  logLevel: "error",
  tsconfig: "tsconfig.json",
});

await build({
  stdin: {
    contents: `
      export * as React from "react";
      export { renderToStaticMarkup } from "react-dom/server";
      export { Upload, scanGroups, fileDate, importable } from "./src/app/upload/Upload";
      export { presetMap } from "./src/app/upload/utils";
      export { detectTool } from "./src/lib/data";
      export { Timeline } from "./src/app/components/Timeline";
      export { openVexDoc, jiraCsv } from "./src/app/views/findings/utils";
    `,
    resolveDir: process.cwd(),
    sourcefile: "mod1-ssr-entry.ts",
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
const core = requireFromHere(coreOutPath);
const ssr = requireFromHere(ssrOutPath);

function assertCommonSchema(rows, expectedTool) {
  assert.ok(Array.isArray(rows) && rows.length > 0, "Expected non-empty rows array");
  const validSevs = new Set(["critical", "high", "medium", "low", "info"]);
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    assert.equal(typeof r.name, "string", `row[${i}].name must be string`);
    assert.ok(r.name.length > 0, `row[${i}].name must be non-empty`);
    assert.ok(validSevs.has(r.sev), `row[${i}].sev "${r.sev}" must be valid severity`);
    assert.ok(r.cvss === null || typeof r.cvss === "number", `row[${i}].cvss must be number or null`);
    assert.ok(Array.isArray(r.cves), `row[${i}].cves must be array`);
    assert.ok(r.port === null || typeof r.port === "number", `row[${i}].port must be number or null`);
    assert.equal(typeof r.host, "string", `row[${i}].host must be string`);
    assert.ok(r.host.length > 0, `row[${i}].host must be non-empty`);
    assert.equal(typeof r.desc, "string", `row[${i}].desc must be string`);
    assert.equal(typeof r.tool, "string", `row[${i}].tool must be string`);
    if (expectedTool) {
      assert.equal(r.tool, expectedTool, `row[${i}].tool expected ${expectedTool}, got ${r.tool}`);
    }
  }
}

/* ============================================================================
 * SECTION 1: Multi-format parsing & scanner auto-detection
 * ============================================================================ */
console.log("\n--- Section 1: Multi-Format Parsing & Scanner Auto-Detection ---");

await check("D2: the KEV due date a scanner gives (Nessus cisa-known-exploited, Grype dueDate) is the finding's KEV due date", async () => {
  const xml = '<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.9"><HostProperties><tag name="HOST_START">Thu Oct 15 10:00:00 2026</tag></HostProperties><ReportItem port="8009" svc_name="ajp13" protocol="tcp" severity="3" pluginID="134862" pluginName="Apache Tomcat AJP Connector Request Injection (Ghostcat)" pluginFamily="Web Servers"><description>Ghostcat.</description><solution>Update.</solution><cve>CVE-2020-1938</cve><cvss3_base_score>9.8</cvss3_base_score><cisa-known-exploited>2022/03/17</cisa-known-exploited></ReportItem></ReportHost></Report></NessusClientData_v2>';
  const r = core.parseScanText("g.nessus", xml).rows[0];
  assert.equal(r.scanKev, true);
  assert.equal(r.scanKevDue, "2022-03-17");
  const B = [{ id: 1, date: "2026-10-15", label: "s", tool: "Tenable Nessus" }];
  const f = core.runEngine([Object.assign({}, r, { id: "a", batch: 1 })], B, { intel: {} }).data[0];
  assert.equal(f.kevDue, "2022-03-17", "KEV past due / KEV overdue read this");
  /* imported before the field existed: the date is still in the description */
  const old = Object.assign({}, r, { id: "b", batch: 1, scanKevDue: undefined });
  assert.equal(core.runEngine([old], B, { intel: {} }).data[0].kevDue, "2022-03-17");
  /* a CISA feed entry's own due date comes first */
  const fed = core.runEngine([Object.assign({}, r, { id: "c", batch: 1 })], B, { intel: { kev: { "CVE-2020-1938": { due: "2022-03-18" } }, kevCount: 1 } }).data[0];
  assert.equal(fed.kevDue, "2022-03-18");
  /* no KEV mark, no due date */
  const plain = core.parseScanText("p.nessus", xml.replace(/<cisa-known-exploited>[^<]*<\/cisa-known-exploited>/, "")).rows[0];
  assert.equal(plain.scanKevDue, undefined);
});

await check("PARSE-01: Nessus XML (test-data/synthetic-nessus.nessus) auto-detects & normalizes", async () => {
  const raw = readFileSync("test-data/synthetic-nessus.nessus", "utf8");
  const res = core.parseScanText("synthetic-nessus.nessus", raw);
  assert.equal(res.format, ".nessus XML");
  assert.equal(res.tool, "Tenable Nessus");
  assertCommonSchema(res.rows, "Tenable Nessus");
});

await check("PARSE-02: Nessus CSV (test-data/nessus-sample.csv) auto-detects & normalizes", async () => {
  const raw = readFileSync("test-data/nessus-sample.csv", "utf8");
  const res = core.parseScanText("nessus-sample.csv", raw);
  assert.equal(res.format, "CSV");
  assert.equal(res.csvLike, true);
  const det = core.detectTool(res.headers);
  assert.ok(det && det.preset, "Expected detectTool to match Nessus preset");
  assert.equal(det.preset.tool, "Tenable Nessus");
  const map = core.guessMapping(res.headers);
  const rows = core.rowsFromTable(res.headers, res.data, map, det.preset.tool, det.preset.scale);
  assertCommonSchema(rows, "Tenable Nessus");
});

await check("PARSE-03: Trivy JSON (test-data/synthetic-trivy.json) auto-detects & normalizes", async () => {
  const raw = readFileSync("test-data/synthetic-trivy.json", "utf8");
  const res = core.parseScanText("synthetic-trivy.json", raw);
  assert.equal(res.format, "Trivy JSON");
  assert.equal(res.tool, "Trivy");
  assert.equal(res.rows.length, 5);
  assertCommonSchema(res.rows, "Trivy");
});

await check("PARSE-04: CycloneDX (test-data/synthetic-cyclonedx.json) auto-detects & normalizes", async () => {
  const raw = readFileSync("test-data/synthetic-cyclonedx.json", "utf8");
  const res = core.parseScanText("synthetic-cyclonedx.json", raw);
  assert.equal(res.format, "CycloneDX SBOM/VEX");
  assert.equal(res.tool, "CycloneDX");
  assertCommonSchema(res.rows, "CycloneDX");
});

await check("PARSE-05: Nuclei JSONL (test-data/synthetic-nuclei.jsonl) auto-detects & normalizes", async () => {
  const raw = readFileSync("test-data/synthetic-nuclei.jsonl", "utf8");
  const res = core.parseScanText("synthetic-nuclei.jsonl", raw);
  assert.equal(res.format, "Nuclei JSON · 1 unreadable line skipped"); // B-12
  assert.equal(res.tool, "Nuclei");
  assertCommonSchema(res.rows, "Nuclei");
});

await check("PARSE-06: SARIF (test-data/synthetic-sarif.sarif) auto-detects & normalizes", async () => {
  const raw = readFileSync("test-data/synthetic-sarif.sarif", "utf8");
  const res = core.parseScanText("synthetic-sarif.sarif", raw);
  assert.equal(res.format, "SARIF");
  assert.ok(res.rows.length > 0);
  assertCommonSchema(res.rows);
});

await check("PARSE-07: Edge CSV (test-data/synthetic-edge-cases.csv) auto-detects & normalizes", async () => {
  const raw = readFileSync("test-data/synthetic-edge-cases.csv", "utf8");
  const res = core.parseScanText("synthetic-edge-cases.csv", raw);
  assert.equal(res.format, "CSV");
  assert.equal(res.csvLike, true);
  const det = core.detectTool(res.headers);
  const map = core.guessMapping(res.headers);
  const toolName = (det && det.preset && det.preset.tool) || "CSV Import";
  const scale = det && det.preset && det.preset.scale;
  const rows = core.rowsFromTable(res.headers, res.data, map, toolName, scale);
  assertCommonSchema(rows);
  // Multi-CVE split and IPv6 zone stripping check
  const multiCveRow = rows.find((r) => r.cves.includes("CVE-2007-2447"));
  assert.ok(multiCveRow && multiCveRow.cves.includes("CVE-2011-2523"), "Multi-CVE cell should split both CVEs");
});

/* ============================================================================
 * SECTION 2: Validation & error reporting
 * ============================================================================ */
console.log("\n--- Section 2: Validation & Error Reporting ---");

await check("VALID-01: Malformed JSON throws clear error", async () => {
  assert.throws(
    () => core.parseScanText("broken.json", '{"results": [unclosed'),
    /malformed/i,
  );
});

await check("VALID-02: Malformed XML throws clear error", async () => {
  assert.throws(
    () => core.parseScanText("broken.nessus", "<NessusClientData_v2><Report><unclosed></NessusClientData_v2>"),
    /malformed/i,
  );
});

await check("VALID-03: XXE entity expansion / external DTD is rejected", async () => {
  const xxePayload =
    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><NessusClientData_v2>&xxe;</NessusClientData_v2>';
  assert.throws(
    () => core.parseScanText("xxe.nessus", xxePayload),
    /entity declarations|forbidden/i,
  );
  /* an external DTD with an internal subset is still refused; one that only names a DTD is dropped unread (I7) */
  const extDtdPayload =
    '<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://evil.example/ext.dtd" [<!ELEMENT a ANY>]><NessusClientData_v2/>';
  assert.throws(
    () => core.parseScanText("ext-dtd.xml", extDtdPayload),
    /entity declarations|forbidden/i,
  );
});

await check("VALID-04: Empty or whitespace-only file throws clear error", async () => {
  assert.throws(() => core.parseScanText("empty.csv", ""), /no header row/i);
  assert.throws(() => core.parseScanText("blank.txt", "   \n\t  "), /no header row/i);
});

await check("VALID-05: Unrecognized XML / JSON / binary extension throws clear error", async () => {
  assert.throws(
    () => core.parseScanText("unknown.xml", "<CustomScanner><Vuln/></CustomScanner>"),
    /isn't recognised/i,
  );
  assert.throws(
    () => core.parseScanText("unknown.json", "[1, 2, 3]"),
    /isn't recognised/i,
  );
  // Upload UI extension whitelist check via SCAN_ACCEPT
  assert.ok(!core.SCAN_ACCEPT.includes(".exe") && !core.SCAN_ACCEPT.includes(".pdf"));
  assert.throws(
    () => core.parseScanText("report.pdf", "%PDF-1.4\n"),
    /no header row/i,
  );
});

/* ============================================================================
 * SECTION 3: Duplicate detection (deduplicateFindings)
 * ============================================================================ */
console.log("\n--- Section 3: Duplicate Detection (deduplicateFindings) ---");

await check("DEDUP-01: Cross-scan duplicates collapsed by canonical host + port + CVE, distinct ports/CVEs preserved", async () => {
  const aliases = { "web01.corp.local": "web01" };
  const input = [
    { host: "web01.corp.local", port: 443, cves: ["CVE-2023-48795"], name: "Terrapin SSH", tool: "Nessus" },
    { host: "web01", port: 443, cves: ["CVE-2023-48795"], name: "Terrapin SSH (Trivy)", tool: "Trivy" }, // cross-scan dup
    { host: "web01", port: 8443, cves: ["CVE-2023-48795"], name: "Terrapin SSH alt port", tool: "Nuclei" }, // distinct port
    { host: "web01.corp.local", port: 443, cves: ["CVE-2014-3566"], name: "POODLE SSLv3", tool: "Nessus" }, // distinct CVE
    { host: "web01", port: 443, cves: ["CVE-2014-3566", "CVE-2014-3566"].slice(0, 1), name: "POODLE duplicate", tool: "Qualys" }, // cross-scan dup
  ];

  const res = core.deduplicateFindings(input, aliases);
  assert.equal(res.total, 5);
  assert.equal(res.unique.length, 3);
  assert.equal(res.duplicates.length, 2);
  assert.deepEqual(
    res.unique.map((f) => `${f.port}:${f.cves.join(",")}`),
    ["443:CVE-2023-48795", "8443:CVE-2023-48795", "443:CVE-2014-3566"],
  );
});

/* ============================================================================
 * SECTION 4: Redaction Engine (createRedactor, redactFindings, unmaskText)
 * ============================================================================ */
console.log("\n--- Section 4: Redaction Engine Zero-Leak & Determinism ---");

await check("REDACT-01: Zero-leak across IPv4, CIDR, IPv6, FQDNs, shortnames, emails & usernames", async () => {
  const aliases = { "web01.corp.local": "web01" };
  const rawFindings = [
    {
      host: "web01.corp.local",
      port: 8443,
      sev: "critical",
      cvss: 9.8,
      cves: ["CVE-2021-44228"],
      cwes: ["CWE-502"],
      tool: "Tenable Nessus",
      name: "RCE on web01.corp.local (10.20.30.40) via 192.168.1.50:8443",
      desc: "Contact alice.smith@corp.local or secops@example.com. Observed on 172.16.0.0/16 and fe80::1ff:fe23:4567:890a and [2001:db8::1]:443.",
      evidence: "Domain user CORP\\jdoe accessed /home/bob and C:\\Users\\charlie with username=diana on db-prod.internal (prod)",
      email: "alice.smith@corp.local",
      username: "diana",
    },
    {
      host: "web01",
      port: 8443,
      sev: "high",
      cvss: 7.5,
      cves: ["CVE-2023-48795"],
      cwes: ["CWE-354"],
      tool: "Trivy",
      name: "Secondary finding on web01",
      desc: "Alias check for web01 and 10.20.30.40",
    },
  ];

  const redacted = core.redactFindings(rawFindings, { salt: "test-salt-m1", aliases });
  const serialized = JSON.stringify(redacted.findings);

  // Zero-leak assertions
  const sensitiveLiterals = [
    "10.20.30.40",
    "192.168.1.50",
    "172.16.0.0/16",
    "fe80::1ff:fe23:4567:890a",
    "2001:db8::1",
    "web01.corp.local",
    "web01",
    "db-prod.internal",
    "alice.smith@corp.local",
    "secops@example.com",
    "CORP\\jdoe",
    "jdoe",
    "/home/bob",
    "C:\\Users\\charlie",
    "username=diana",
    "diana",
  ];
  for (const rawVal of sensitiveLiterals) {
    assert.ok(!serialized.includes(rawVal), `LEAK DETECTED: "${rawVal}" found in redacted output`);
  }

  // Deterministic pseudonym format assertions
  const f0 = redacted.findings[0];
  const f1 = redacted.findings[1];
  assert.match(f0.host, /^HOST-[0-9A-F]{4}$/);
  assert.match(f1.host, /^HOST-[0-9A-F]{4}$/);
  assert.equal(f0.host, f1.host, "web01.corp.local and web01 must map to the exact same HOST-XXXX");

  assert.match(f0.email, /^EMAIL-[0-9A-F]{4}$/);
  assert.match(f0.username, /^USER-[0-9A-F]{4}$/);
  assert.ok(/IP-[0-9A-F]{4}:8443/.test(f0.name), "Port :8443 must be preserved on redacted IP");
  assert.ok(/IP-[0-9A-F]{4}:443/.test(f0.desc), "Port :443 must be preserved on redacted IPv6");

  // Vulnerability metadata & canonical Module 1 common schema preserved intact
  assert.deepEqual(f0.cves, ["CVE-2021-44228"]);
  assert.deepEqual(f0.cveIds, ["CVE-2021-44228"]);
  assert.deepEqual(f0.cwes, ["CWE-502"]);
  assert.equal(f0.cvss, 9.8);
  assert.equal(f0.sev, "critical");
  assert.equal(f0.severity, "critical");
  assert.equal(f0.port, 8443);
  assert.equal(f0.tool, "Tenable Nessus");
  assert.equal(f0.scanner, "Tenable Nessus");
  assert.equal(typeof f0.title, "string");
  assert.equal(typeof f0.description, "string");
  assert.equal(typeof f0.solution, "string");
  assert.ok("service" in f0 && "timestamp" in f0);

  // Deterministic across separate invocations with same salt
  const redacted2 = core.redactFindings(rawFindings, { salt: "test-salt-m1", aliases });
  assert.equal(redacted2.findings[0].host, f0.host);
  assert.equal(redacted2.findings[0].email, f0.email);

  // unmaskText restores pseudonyms on client side
  const restoredDesc = core.unmaskText(f0.desc, redacted.reverseMap);
  assert.ok(restoredDesc.includes("alice.smith@corp.local"));
  assert.ok(restoredDesc.includes("secops@example.com"));
  assert.ok(restoredDesc.includes("172.16.0.0/16"));
  assert.ok(restoredDesc.includes("fe80::1ff:fe23:4567:890a"));
  assert.ok(restoredDesc.includes("2001:db8::1:443") || restoredDesc.includes("2001:db8::1"));
});

/* ============================================================================
 * SECTION 5: Upload UI SSR Smoke Test
 * ============================================================================ */
console.log("\n--- Section 5: Upload UI SSR Smoke Test ---");

await check("UI-UPLOAD-01: Upload.tsx imports cleanly and renders via renderToStaticMarkup", async () => {
  const prevLS = globalThis.localStorage;
  globalThis.localStorage = {
    getItem: () => null,
    setItem: () => {},
    removeItem: () => {},
  };
  try {
    assert.equal(typeof ssr.Upload, "function");
    const html = ssr.renderToStaticMarkup(
      ssr.React.createElement(ssr.Upload, {
        latestLabel: "Batch #1",
        onImport: () => {},
        onClose: () => {},
      }),
    );
    assert.ok(typeof html === "string" && html.length > 0, "Upload SSR HTML must be non-empty");
    assert.ok(html.includes("Drop scans") || html.includes("Upload") || html.includes("file"), "Expected upload UI markup");
  } finally {
    globalThis.localStorage = prevLS;
  }
});

/* ============================================================================
 * SECTION 6: Server API (/api/scans, /api/findings) & OWASP Security Checks
 * ============================================================================ */
console.log("\n--- Section 6: Server Redacted Scan Upload & Query API ---");

{
  const srvDir = makeTempDir("vl-m1-srv-");
  delete process.env.POSTGRES_URL;
  delete process.env.POSTGRES_HOST;
  process.env.VL_QUIET = "1";
  process.env.VL_TEST = "1";

  const { handler, verifyAuditChain } = await import("../server/server.mjs");
  const srv = createServer(handler);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + srv.address().port;

  function makeClient() {
    const jar = new Map();
    return async (path, opts = {}) => {
      const headers = Object.assign({}, opts.headers || {});
      if (opts.body !== undefined) {
        headers["content-type"] = "application/json";
        if (opts.method && opts.method !== "GET") {
          headers.origin = base;
        }
      }
      if (jar.size) {
        headers.cookie = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
      }
      const res = await fetch(base + path, {
        method: opts.method || (opts.body !== undefined ? "POST" : "GET"),
        headers,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      });
      const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
      for (const sc of setCookies) {
        const kv = sc.split(";")[0];
        const eq = kv.indexOf("=");
        if (eq > 0) jar.set(kv.slice(0, eq), kv.slice(eq + 1));
      }
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch (_) {}
      return { status: res.status, data };
    };
  }

  const admin = makeClient();
  const auditor = makeClient();
  const anon = makeClient();
  const PW = "VaptLens!M1Test#2026";

  await admin("/api/auth/setup", {
    method: "POST",
    body: { username: "m1admin", name: "M1 Admin", password: PW },
  });
  await admin("/api/users", {
    method: "POST",
    body: { username: "m1auditor", name: "M1 Auditor", role: "Security Auditor", password: PW },
  });
  await auditor("/api/auth/login", {
    method: "POST",
    body: { username: "m1auditor", password: PW },
  });

  await check("API-SCANS-01: Auth gate rejects unauthenticated requests (401)", async () => {
    assert.equal((await anon("/api/scans")).status, 401);
    assert.equal((await anon("/api/findings")).status, 401);
    assert.equal(
      (await anon("/api/scans", { method: "POST", body: { findings: [] } })).status,
      401,
    );
  });

  await check("API-SCANS-02: Read-only Auditor cannot upload scans (403)", async () => {
    const r = await auditor("/api/scans", {
      method: "POST",
      body: {
        scanner: "Nessus",
        findings: [{ title: "Test", host: "HOST-A1B2", severity: "high", cvss: 7.5 }],
      },
    });
    assert.equal(r.status, 403);
  });

  await check("API-SCANS-03: Rejects unredacted raw IPv4 or email in asset_ref (400)", async () => {
    const rIp = await admin("/api/scans", {
      method: "POST",
      body: {
        scanner: "Nessus",
        findings: [{ title: "Leak IP", host: "10.0.0.5", severity: "high", cvss: 7.5 }],
      },
    });
    assert.equal(rIp.status, 400);

    const rEmail = await admin("/api/scans", {
      method: "POST",
      body: {
        scanner: "Nessus",
        findings: [{ title: "Leak Email", host: "bob@corp.local", severity: "low", cvss: 2.0 }],
      },
    });
    assert.equal(rEmail.status, 400);
  });

  await check("API-SCANS-04: Uploads redacted findings, lists scans, filters findings & logs audit", async () => {
    const sample = [
      {
        host: "web01.corp.local",
        port: 443,
        sev: "critical",
        cvss: 9.8,
        cves: ["CVE-2021-44228"],
        tool: "Nessus",
        name: "Log4j RCE on web01.corp.local (10.10.10.5)",
        desc: "Contact admin@corp.local",
      },
      {
        host: "db01.corp.local",
        port: 5432,
        sev: "medium",
        cvss: 5.3,
        cves: ["CVE-2023-1234"],
        tool: "Trivy",
        name: "PostgreSQL TLS issue on db01.corp.local",
        desc: "Weak cipher",
      },
    ];
    const redacted = core.redactFindings(sample, { salt: "api-m1" });
    const up = await admin("/api/scans", {
      method: "POST",
      body: {
        scanner: "Nessus + Trivy",
        label: "M1 Test Batch",
        scanDate: "2026-12-05",
        duplicateCount: 1,
        redactionStats: redacted.stats,
        findings: redacted.findings,
      },
    });
    assert.equal(up.status, 201);
    assert.equal(up.data.ok, true);
    assert.equal(up.data.findingCount, 2);
    assert.equal(up.data.duplicateCount, 1);

    const scans = await admin("/api/scans");
    assert.equal(scans.status, 200);
    assert.equal(scans.data.length, 1);
    assert.equal(scans.data[0].id, up.data.scanId);

    const crit = await admin("/api/findings?severity=critical");
    assert.equal(crit.status, 200);
    assert.equal(crit.data.length, 1);
    assert.ok(/^HOST-[0-9A-F]{4}$/.test(crit.data[0].asset_ref));
    assert.ok(!crit.data[0].title.includes("10.10.10.5"));
    assert.ok(!crit.data[0].description.includes("admin@corp.local"));

    const auditOk = await verifyAuditChain("Default");
    assert.equal(auditOk.ok, true);
  });

  await new Promise((r) => srv.close(r));
}

/* ============================================================================
 * Cleanup & Summary
 * ============================================================================ */
for (const dir of tempDirs) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch (_) {}
}

await check("D4: a stopped OpenVAS task and a failed Nmap run are flagged as partial scans", async () => {
  const ov = core.parseScanText("ov.xml", '<report id="r"><report><scan_run_status>Stopped</scan_run_status><results><result id="1"><name>Weak SSH</name><host>10.0.0.5</host><port>22/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>Weak SSH</name></nvt><threat>Medium</threat><severity>5.0</severity><description>d</description></result></results></report></report>');
  assert.match(ov.partial || "", /Stopped/);
  const nm = core.parseScanText("nm.xml", '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sV 10.0.0.5" start="1766700000"><host><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host><runstats><finished time="1766700100" exit="error" errormsg="interrupted"/></runstats></nmaprun>');
  assert.match(nm.partial || "", /error.*interrupted/);
  const ok = core.parseScanText("nm2.xml", '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap 10.0.0.5" start="1766700000"><host><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host><runstats><finished time="1766700100" exit="success"/></runstats></nmaprun>');
  assert.equal(ok.partial, null);
});

await check("T2: an OpenVAS host is its address; the hostname beside it is an alias, not part of the host", async () => {
  /* the real layout, compact: <host>IP<asset/><hostname>name</hostname></host> */
  const ov = core.parseScanText("ov2.xml", '<report id="r"><report><scan_run_status>Done</scan_run_status><ports><port><host>172.31.1.88</host>80/tcp</port></ports><results><result id="1"><name>Weak SSH</name><host>172.31.1.88<asset asset_id="a1" /><hostname>pma46.lab_net</hostname></host><port>22/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>Weak SSH</name></nvt><threat>Medium</threat><severity>5.0</severity><description>d</description></result></results></report></report>');
  assert.equal(ov.rows.length, 1);
  assert.equal(ov.rows[0].host, "172.31.1.88", "not 172.31.1.88pma46.lab_net");
  assert.deepEqual(ov.aliases, [["pma46.lab_net", "172.31.1.88"], ["172.31.1.88pma46.lab_net", "172.31.1.88"]], "the hostname, and the glued host older versions saved");
  /* same machine from Nmap: one asset key */
  const nm = core.parseScanText("nm3.xml", '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap 172.31.1.88" start="1766700000"><host><address addr="172.31.1.88" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host><runstats><finished time="1766700100" exit="success"/></runstats></nmaprun>');
  assert.equal(nm.rows[0].host, ov.rows[0].host);
});

await check("T2b: one IP seen under two virtual hosts in one OpenVAS file: one finding that keeps both hostnames and each one's text", async () => {
  const res = (id, hn, sev, th, d) => '<result id="' + id + '"><name>Cleartext Transmission</name><host>10.0.0.7<asset asset_id="a" /><hostname>' + hn + '</hostname></host><port>8088/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.108440"><name>Cleartext Transmission</name><solution>Use HTTPS</solution></nvt><threat>' + th + '</threat><severity>' + sev + '</severity><description>' + d + '</description></result>';
  const ov = core.parseScanText("vh.xml", '<report id="r"><report><scan_run_status>Done</scan_run_status><results>'
    + res("1", "webapp", "4.8", "Medium", "Forms over HTTP: http://webapp:8088/login")
    + res("2", "banco-webapp.soc-net", "4.8", "Medium", "Forms over HTTP: http://banco-webapp.soc-net:8088/login and /transfer")
    + '<result id="3"><name>Services</name><host>10.0.0.7<asset asset_id="a" /><hostname>webapp</hostname></host><port>8088/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.10330"><name>Services</name></nvt><threat>Log</threat><severity>0.0</severity><description>A web server is running</description></result>'
    + '<result id="4"><name>Services</name><host>10.0.0.7<asset asset_id="a" /><hostname>banco-webapp.soc-net</hostname></host><port>8088/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.10330"><name>Services</name></nvt><threat>Log</threat><severity>0.0</severity><description>A web server is running</description></result>'
    + '</results></report></report>');
  assert.equal(ov.rows.length, 2, "one finding per IP, port and NVT");
  const ct = ov.rows.find((r) => /Cleartext/.test(r.name));
  assert.equal(ct.sev, "medium");
  assert.match(ct.desc, /webapp/);
  assert.match(ct.desc, /banco-webapp\.soc-net/);
  assert.ok(ct.desc.includes("http://webapp:8088/login") && ct.desc.includes("/transfer"), "both virtual hosts' pages are kept");
  const sv = ov.rows.find((r) => /Services/.test(r.name));
  assert.equal(sv.desc.split("A web server is running").length - 1, 1, "the same text once");
  assert.match(sv.desc, /banco-webapp\.soc-net/, "and both hostnames");
  assert.deepEqual(ov.aliases.map((a) => a[0]).sort(), ["10.0.0.7banco-webapp.soc-net", "10.0.0.7webapp", "banco-webapp.soc-net", "webapp"]);
  /* one hostname, the same NVT at two paths: both texts kept */
  const two = core.parseScanText("vh2.xml", '<report id="r"><report><results>' + res("5", "webapp", "6.1", "Medium", "jQuery 2.1.4 at /js/") + res("6", "webapp", "6.1", "Medium", "jQuery 1.11.3 at /doc/") + '</results></report></report>');
  assert.equal(two.rows.length, 1);
  assert.ok(two.rows[0].desc.includes("[1] jQuery 2.1.4 at /js/") && two.rows[0].desc.includes("[2] jQuery 1.11.3 at /doc/"));
});

await check("AX1-AX9: Acunetix XML, JSON and Vulnerabilities CSV give the same findings; the Locations CSV is refused", async () => {
  /* two findings of one lab target, written the way each Acunetix export writes them */
  const xml = '<?xml version="1.0"?><ScanGroup ExportedOn="2026-12-26"><Scan><Name>t</Name><StartURL>10.1.2.3</StartURL><StartTime>2026-12-25T20:50:57+00:00</StartTime><Aborted>False</Aborted><ReportItems>'
    + '<ReportItem id="1" color="red"><Name>Bootstrap XSS Vulnerability</Name><ModuleName>/Scripts/PerFile/Javascript_Libraries_Audit.script</ModuleName><Details>bootstrap.js v4.0.0</Details><Affects>/js/app</Affects><Parameter></Parameter><IsFalsePositive></IsFalsePositive><Severity>high</Severity><Impact>Script runs in the page</Impact><Description>XSS in data-parent.</Description><DetailedInformation></DetailedInformation><Recommendation>Upgrade Bootstrap to 4.1.2</Recommendation><TechnicalDetails><Request>GET /js/app HTTP/1.1</Request></TechnicalDetails><CWEList><CWE id="79">CWE-79</CWE></CWEList><CVEList><CVE id="14040" year="2018">CVE-2018-14040</CVE></CVEList><CVSS3><Descriptor>CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N</Descriptor><Score>6.1</Score></CVSS3><References><Reference><Database>CWE-79</Database><URL>https://cwe.mitre.org/data/definitions/79.html</URL></Reference></References></ReportItem>'
    + '<ReportItem id="2" color="blue"><Name>Directory listings (verified)</Name><ModuleName>/Scripts/PerFolder/Directory_Listing.script</ModuleName><Details>Folder /icons/</Details><Affects>/icons/</Affects><Parameter></Parameter><IsFalsePositive></IsFalsePositive><Severity>low</Severity><Impact>Reveals files</Impact><Description>Directory listing is on.</Description><DetailedInformation></DetailedInformation><Recommendation>Turn off listing</Recommendation><TechnicalDetails><Request></Request></TechnicalDetails><CWEList><CWE id="548">CWE-548</CWE></CWEList><CVEList></CVEList></ReportItem>'
    + '<ReportItem id="3" color="blue"><Name>Marked false positive</Name><Affects>/x</Affects><IsFalsePositive>True</IsFalsePositive><Severity>medium</Severity></ReportItem>'
    + '</ReportItems></Scan></ScanGroup>';
  const json = JSON.stringify({ export: { lang: "en", scans: [{ info: { host: "10.1.2.3", start_date: "2026-12-25T20:50:57+00:00", start_url: "http://10.1.2.3/", progress: 100 },
    vulnerability_types: [
      { vt_id: "a", name: "Bootstrap XSS Vulnerability", severity: 3, impact: "Script runs in the page", description: "XSS in data-parent.", recommendation: "Upgrade Bootstrap to 4.1.2", long_description: "", tags: ["CWE-79", "CVE-2018-14040"], cvss2: "", cvss3: "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", cvss_score: 6.1 },
      { vt_id: "b", name: "Directory listings", severity: 1, impact: "Reveals files", description: "Directory listing is on.", recommendation: "Turn off listing", long_description: "", tags: ["CWE-548"], cvss2: "", cvss3: "", cvss_score: 0 },
    ],
    locations: [], vulnerabilities: [
      { info: { vt_id: "a", name: "Bootstrap XSS Vulnerability", url: "http://10.1.2.3/js/app", host: "http://10.1.2.3/", details: "bootstrap.js v4.0.0", request: "GET /js/app HTTP/1.1", status: "open", tags: [] }, response: "" },
      { info: { vt_id: "b", name: "Directory listings", url: "http://10.1.2.3/icons/", host: "http://10.1.2.3/", details: "Folder /icons/", request: "", status: "open", tags: [] }, response: "" },
      { info: { vt_id: "b", name: "Directory listings", url: "http://10.1.2.3/x/", host: "http://10.1.2.3/", details: "Folder /x/", request: "", status: "false_positive", tags: [] }, response: "" },
    ] }] } });
  const H = ["Target", "Name", "ModuleName", "Details", "Raw text Details", "Affects", "Parameter", "AOP_SourceFile", "AOP_SourceLine", "AOP_Additional", "IsFalsePositive", "Severity", "Type", "Impact", "Description", "Detailed Information", "Recommendation", "Request", "CWEList", "CVEList", "CVSS Descriptor", "CVSS Score", "CVSS3 Descriptor", "CVSS3 Score"];
  const q = (v) => '"' + String(v).replace(/"/g, '""') + '"';
  const csv = [H.join(","),
    ["http://10.1.2.3/", "Bootstrap XSS Vulnerability", "/Scripts/x.script", "bootstrap.js v4.0.0", "bootstrap.js v4.0.0", "/js/app", "", "", "", "", "", "3", "", "Script runs in the page", "XSS in data-parent.", "", "Upgrade Bootstrap to 4.1.2", "GET /js/app HTTP/1.1", '"79:CWE-79"', '"14040:2018:CVE-2018-14040"', "", "", "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "6.1"].map(q).join(","),
    ["http://10.1.2.3/", "Directory listings", "/Scripts/d.script", "Folder /icons/", "Folder /icons/", "/icons/", "", "", "", "", "", "1", "", "Reveals files", "Directory listing is on.", "", "Turn off listing", "", '"548:CWE-548"', '""', "", "", "", ""].map(q).join(",")].join("\n");
  const out = ["acx.xml", "acx.json", "acx.csv"].map((n, i) => core.parseScanText(n, [xml, json, csv][i]));
  /* the XML's and the JSON's third item is marked false positive: imported, flagged, and left out of the comparison */
  for (const r of out.slice(0, 2)) {
    const fpRow = r.rows.find((x) => x.scanFp);
    assert.match((fpRow && fpRow.scanFp) || "", /Acunetix: marked false positive/, r.format + ": the Acunetix false positive was dropped");
    r.rows = r.rows.filter((x) => !x.scanFp);
  }
  const view = (r) => r.rows.map((x) => [core.fingerprint(x), x.host, x.port, x.url, x.name, x.sev, x.cvss, (x.cves || []).join(), (x.cwe || []).join(), x.sol]).sort();
  for (const r of out) assert.equal(r.rows.length, 2, r.format + ": two live findings");
  assert.deepEqual(view(out[1]), view(out[0]), "JSON = XML");
  assert.deepEqual(view(out[2]), view(out[0]), "CSV = XML");
  const bs = out[0].rows.find((x) => /Bootstrap/.test(x.name));
  assert.equal(bs.sev, "high", "AX1: 3 / high is High");
  assert.equal(out[2].rows.find((x) => /Bootstrap/.test(x.name)).sev, "high", "AX1 in the CSV");
  assert.equal(out[2].rows.find((x) => /Directory/.test(x.name)).sev, "low");
  assert.equal(bs.host, "10.1.2.3");
  assert.equal(bs.url, "/js/app", "AX7: the affected page, not a reference link");
  assert.equal(bs.sol, "Upgrade Bootstrap to 4.1.2", "AX5");
  assert.equal(bs.cvss, 6.1, "AX6: the CVSS 3 score");
  assert.match(bs.vector || "", /^CVSS:3\.0\//);
  assert.deepEqual(bs.cves, ["CVE-2018-14040"]);
  for (const r of out) {
    const b = r.rows.find((x) => /Bootstrap/.test(x.name));
    assert.ok(b.desc.includes("bootstrap.js v4.0.0") && b.desc.includes("Script runs in the page") && b.desc.includes("GET /js/app"), r.format + ": AX8 details, impact and request kept");
  }
  assert.equal(out[0].rows.find((x) => /Directory/.test(x.name)).name, "Directory listings", "the (verified) mark isn't part of the name");
  assert.equal(out[0].tool, "Acunetix");
  /* AX9: a cut-down Acunetix CSV (no ModuleName) goes to column mapping, where the preset now matches and 3 is High */
  const cut = core.parseScanText("cut.csv", "Target,Name,Affects,Severity,CVEList,Recommendation\nhttp://10.1.2.3/,Weak TLS,/,3,,Use TLS 1.2\n");
  assert.ok(cut.csvLike);
  const det = core.detectTool(cut.headers);
  assert.equal(det && det.preset.tool, "Acunetix");
  const mapped = core.rowsFromTable(cut.headers, cut.data, det.preset.map, "Acunetix");
  assert.equal(mapped[0].sev, "high");
  assert.equal(mapped[0].sol, "Use TLS 1.2");
  /* AX4: the site map is not a list of findings */
  assert.throws(() => core.parseScanText("loc.csv", 'Name,URL,FullURL,Inputs (Name:Type)\n"http://10.1.2.3/","/","http://10.1.2.3/",""\n'), /site map|Locations/i);
  /* D4: an aborted scan is partial */
  assert.match(core.parseScanText("ab.xml", xml.replace("<Aborted>False</Aborted>", "<Aborted>True</Aborted>")).partial || "", /abort/i);
});

await check("AG1-AG5: Acunetix imports are partial unless the user says otherwise; unresponsive targets, CVSS 4.0 and first_seen", async () => {
  const item = '<ReportItem id="1"><Name>SQL injection</Name><Affects>/login</Affects><Parameter>user</Parameter><IsFalsePositive></IsFalsePositive><Severity>high</Severity><Description>SQLi.</Description><CVSS3><Descriptor>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</Descriptor><Score>9.8</Score></CVSS3><CVSS4><Descriptor>CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N</Descriptor><Score>9.3</Score></CVSS4></ReportItem>';
  const xml = (extra) => '<?xml version="1.0"?><ScanGroup ExportedOn="2026-12-26"><Scan><Name>t</Name><StartURL>http://10.1.2.3/</StartURL><StartTime>2026-12-25T20:50:57+00:00</StartTime><Aborted>False</Aborted>' + (extra || "") + "<ReportItems>" + item + "</ReportItems></Scan></ScanGroup>";
  const json = (info, vinfo) => JSON.stringify({ export: { scans: [{ info: Object.assign({ host: "10.1.2.3", start_date: "2026-12-25T20:50:57+00:00", start_url: "http://10.1.2.3/", progress: 100, responsive: true }, info || {}),
    vulnerability_types: [{ vt_id: "a", name: "SQL injection", severity: 3, description: "SQLi.", tags: [], cvss3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_score: 9.8, cvss4: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", cvss4_score: 9.3 }],
    vulnerabilities: [{ info: Object.assign({ vt_id: "a", name: "SQL injection", url: "http://10.1.2.3/login", host: "http://10.1.2.3/", status: "open", tags: [], first_seen: "2026-11-02T08:00:00+00:00" }, vinfo || {}) }] }] } });
  const csv = "Target,Name,ModuleName,Affects,Parameter,IsFalsePositive,Severity,Description,Recommendation,CVSS3 Descriptor,CVSS3 Score,CVSS4 Descriptor,CVSS4 Score\n" +
    'http://10.1.2.3/,SQL injection,/x.script,/login,user,,3,SQLi.,Use bound parameters,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,9.8,CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N,9.3\n';
  /* AG1/AG2/AG6: a "complete" export can't prove the scan finished or that what's missing was fixed */
  for (const [n, t] of [["a.xml", xml()], ["a.json", json()], ["a.csv", csv]]) {
    const r = core.parseScanText(n, t);
    assert.equal(r.tool, "Acunetix", n);
    assert.match(r.partial || "", /can't show whether the scan finished.*Fixed or Ignored/, n + ": Acunetix import not partial by default");
    const x = r.rows[0];
    /* AG3: the CVSS 4.0 rating is kept beside the v3 one */
    assert.equal(x.vector4, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", n + ": CVSS 4.0 vector dropped");
    assert.equal(x.cvss4, 9.3, n + ": CVSS 4.0 score dropped");
    assert.equal(x.cvss, 9.8, n + ": v3 stays the scored one");
  }
  /* AG4: an unresponsive target is a partial scan, said as such (an abort still wins) */
  assert.match(core.parseScanText("u.xml", xml("<Responsive>False</Responsive>")).partial || "", /wasn't responsive/);
  assert.match(core.parseScanText("u.json", json({ responsive: false })).partial || "", /wasn't responsive/);
  assert.match(core.parseScanText("ab.json", json({ progress: 40, responsive: false })).partial || "", /stopped at 40%/);
  /* AG5: first_seen is read, and the finding's age and SLA count from it */
  const r = core.parseScanText("a.json", json()).rows[0];
  assert.equal(r.seenSince, "2026-11-02", "first_seen not read");
  assert.equal(core.parseScanText("b.json", json({}, { first_seen: "not a date" })).rows[0].seenSince, undefined);
  const k = core.fingerprint(r);
  const e = core.runEngine([Object.assign({}, r, { id: "1", key: k, batch: 1 })], [{ id: 1, date: "2026-12-25", label: "S" }], {});
  assert.equal(e.findings[k].firstSeen, "2026-11-02", "first seen from the scanner");
  assert.equal(e.data[0].slaStart, "2026-11-02", "SLA from the scanner's first-seen day");
  /* a first-seen after the scan date (clock skew) is ignored */
  const late = core.runEngine([Object.assign({}, r, { id: "1", key: k, batch: 1, seenSince: "2026-12-30" })], [{ id: 1, date: "2026-12-25", label: "S" }], {});
  assert.equal(late.findings[k].firstSeen, "2026-12-25");
});

await check("NS3: results snoozed or re-rated in Nessus are imported with a mark", async () => {
  const item = (id, sev, rf, extra) => `<ReportItem port="21" svc_name="ftp" protocol="tcp" severity="${sev}" pluginID="${id}" pluginName="P${id}" pluginFamily="FTP"><synopsis>S${id}.</synopsis><description>D${id}.</description><solution>n/a</solution><risk_factor>${rf}</risk_factor>${extra || ""}</ReportItem>`;
  const xml = `<?xml version="1.0"?><NessusClientData_v2><Report name="t"><ReportHost name="10.0.0.5"><HostProperties><tag name="HOST_START_TIMESTAMP">1798200000</tag><tag name="host-ip">10.0.0.5</tag></HostProperties>` +
    item("52703", "4", "None") + item("10114", "1", "Low", "<snoozed>1798635169</snoozed>") + item("11111", "2", "Medium") +
    /* severity follows Nessus's v3/v4 basis while risk_factor stays on v2: not a rule */
    item("22222", "3", "Medium", "<cvss_base_score>5.0</cvss_base_score><cvss3_base_score>7.5</cvss3_base_score>") +
    item("33333", "4", "High", "<cvss_base_score>7.5</cvss_base_score><cvss4_base_score>9.3</cvss4_base_score><cvss4_vector>CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N</cvss4_vector>") +
    `</ReportHost></Report></NessusClientData_v2>`;
  const r = core.parseScanText("n.nessus", xml);
  const by = (id) => r.rows.find((x) => x.pluginId && x.pluginId.endsWith(":" + id));
  assert.equal(by("52703").sev, "critical", "the re-rated severity still counts");
  assert.match(by("52703").desc, /^Re-rated in Nessus: the plugin rates it None, a severity rule made it Critical\./);
  assert.match(by("10114").desc, /^Snoozed in Nessus until 2026-12-30\./);
  assert.doesNotMatch(by("11111").desc, /Snoozed|Re-rated/);
  assert.doesNotMatch(by("22222").desc, /Re-rated/, "v3 basis is not a rule");
  assert.doesNotMatch(by("33333").desc, /Re-rated|Cvss4/, "v4 basis is not a rule; v4 fields not repeated as lines");
  assert.equal(by("33333").cvss4, 9.3, "v4 score read");
  assert.equal(by("33333").vector4, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "v4 vector read");
  assert.equal(by("33333").cvss, 7.5, "v2 stays the scored one");
  assert.match(r.notes || "", /1 result snoozed in Nessus/);
  assert.match(r.notes || "", /1 result re-rated by a Nessus rule/);
});

await check("N1: Burp extension-generated issues (type 134217728) on one page stay separate findings", async () => {
  const iss = (name, sev, type, det) => '<issue><serialNumber>1</serialNumber><type>' + type + '</type><name>' + name + '</name><host ip="10.0.0.4">http://10.0.0.4</host><path>/app/</path><location>/app/</location><severity>' + sev + '</severity><confidence>Certain</confidence><issueBackground>bg ' + name + '</issueBackground><issueDetail>' + det + '</issueDetail></issue>';
  const b = core.parseScanText("burp.xml", '<?xml version="1.0"?><issues burpVersion="2023.1">'
    + iss("Private IP addresses disclosed", "Information", "134217728", "10.1.1.1 seen")
    + iss("Reflected XSS (extension)", "High", "134217728", "payload reflected")
    + iss("Outdated jQuery (extension)", "Medium", "134217728", "jQuery 1.8")
    + iss("Cleartext submission of password", "High", "3145984", "form over http")
    + '</issues>');
  const keys = new Set(b.rows.map((r) => core.fingerprint(r)));
  assert.equal(keys.size, 4, "four different issues, four findings");
  const xss = b.rows.find((r) => /XSS/.test(r.name));
  assert.equal(xss.sev, "high");
  assert.equal(xss.prevPluginId, "burp:134217728", "says which shared ID older imports used, so saved notes move");
  assert.equal(b.rows.find((r) => /Cleartext/.test(r.name)).pluginId, "burp:3145984", "built-in issue types keep their ID");
  /* one issue type on two inputs of a page: two findings */
  const p2 = core.parseScanText("burp2.xml", '<?xml version="1.0"?><issues burpVersion="2023.1">'
    + iss("Cross-site scripting (reflected)", "High", "2097920", "The value of the txtName request parameter is copied into the HTML document")
    + iss("Cross-site scripting (reflected)", "Medium", "2097920", "The value of the security cookie is copied into an attribute")
    + '</issues>');
  assert.equal(new Set(p2.rows.map((r) => core.fingerprint(r))).size, 2);
  assert.deepEqual(p2.rows.map((r) => r.sev).sort(), ["high", "medium"]);
  assert.equal(p2.rows[0].prevPluginId, "burp:2097920");
});

await check("N2: ZAP alerts sharing a plugin ID stay apart when the export has no alertRef (older ZAP)", async () => {
  const alert = (pid, name, extra) => Object.assign({ pluginid: pid, alert: name, name, riskcode: "1", confidence: "2", desc: name, instances: [{ uri: "http://shop.local:8080/a" }] }, extra || {});
  const z = (alerts) => JSON.stringify({ "@version": "2.10.0", site: [{ "@name": "http://shop.local:8080", "@host": "shop.local", "@port": "8080", alerts }] });
  const old = core.parseScanText("zap.json", z([alert("10049", "Storable and Cacheable Content"), alert("10049", "Non-Storable Content"), alert("100000", "A Client Error response code was returned by the server"), alert("100000", "A Server Error response code was returned by the server")]));
  assert.equal(new Set(old.rows.map((r) => core.fingerprint(r))).size, 4, "four different alerts");
  assert.equal(old.rows[0].prevPluginId, "zap:10049");
  const nu = core.parseScanText("zap2.json", z([alert("10049", "Storable and Cacheable Content", { alertRef: "10049-3" })]));
  assert.equal(nu.rows[0].pluginId, "zap:10049-3", "with alertRef nothing changes");
  const same = core.parseScanText("zap3.json", z([alert("10049", "Storable and Cacheable Content", { alertRef: "10049" }), alert("10049", "Non-Storable Content", { alertRef: "10049" })]));
  assert.equal(new Set(same.rows.map((r) => core.fingerprint(r))).size, 2, "an alertRef that only repeats the plugin ID doesn't merge them");
});

await check("N3: one advisory in several installed versions of a package names every version (Grype, Trivy, OSV, Snyk)", async () => {
  const m = (ver, fix, sev) => ({ vulnerability: { id: "GHSA-2g68-c3qc-8985", severity: sev, description: "Werkzeug debugger RCE", fix: { versions: [fix], state: "fixed" }, cvss: [] }, relatedVulnerabilities: [], artifact: { name: "Werkzeug", version: ver, type: "python", locations: [] } });
  const g = core.parseScanText("grype.json", JSON.stringify({ matches: [m("2.0.1", "2.2.3", "Medium"), m("2.1.2", "2.2.3", "High"), m("2.2.2", "2.2.3", "Medium")], source: { type: "directory", target: "/app" }, descriptor: { name: "grype" } }));
  assert.equal(new Set(g.rows.map((r) => core.fingerprint(r))).size, 1, "still one finding per package and advisory");
  const r = g.rows.find((x) => /Werkzeug/.test(x.name));
  for (const v of ["2.0.1", "2.1.2", "2.2.2"]) assert.match(r.name + " " + r.desc, new RegExp(v.replace(/\./g, "\\.")), "version " + v + " kept");
  assert.equal(r.sev, "high", "the worst severity of the group");
  const t = core.parseScanText("trivy.json", JSON.stringify({ SchemaVersion: 2, ArtifactName: "app", Results: [{ Target: "requirements.txt", Vulnerabilities: [
    { VulnerabilityID: "CVE-2023-25577", PkgName: "werkzeug", InstalledVersion: "2.0.1", FixedVersion: "2.2.3", Severity: "HIGH" },
    { VulnerabilityID: "CVE-2023-25577", PkgName: "werkzeug", InstalledVersion: "2.0.3", FixedVersion: "2.2.3, 3.0.1", Severity: "HIGH" }] }] }));
  const tr = t.rows.filter((x) => /werkzeug/.test(x.name));
  assert.equal(tr.length, 1);
  assert.match(tr[0].name, /2\.0\.1, 2\.0\.3/);
  assert.match(tr[0].sol, /2\.2\.3, 3\.0\.1/, "every fix named");
});

await check("N16: Nuclei results from one template with different matchers are separate findings named after the matcher", async () => {
  const r = (mn) => JSON.stringify({ "template-id": "http-missing-security-headers", info: { name: "HTTP Missing Security Headers", severity: "info" }, type: "http", host: "https://shop.local", "matched-at": "https://shop.local/", "matcher-name": mn, timestamp: "2026-02-01T10:00:00Z" });
  const p = core.parseScanText("nuclei.jsonl", [r("x-frame-options"), r("content-security-policy"), r("strict-transport-security")].join("\n"));
  assert.equal(new Set(p.rows.map((x) => core.fingerprint(x))).size, 3, "three checks, three findings");
  assert.ok(p.rows.some((x) => /x-frame-options/.test(x.name)), "matcher shown in the name");
  /* saved under the old identity (template only): notes move to the first matcher's finding */
  const old = { ...core.row({ tool: "Nuclei", pluginId: "nuclei:http-missing-security-headers", host: "shop.local", port: 443, url: "/", name: "HTTP Missing Security Headers", sev: "info" }), batch: 1 };
  old.key = core.fingerprint(old);
  const mig = core.migrateKeys([old], [{ id: 1, file: "nuclei.jsonl" }], p.rows);
  assert.equal(mig.map[old.key], core.fingerprint(p.rows[0]));
});

await check("T7: Wapiti injection points on one page with different parameters are separate findings", async () => {
  const v = (param, lvl) => ({ method: "GET", path: "/hpp/params.php", info: "HPP via " + param, level: lvl, parameter: param, referer: "", module: "hpp", http_request: "GET /hpp/params.php?" + param + "=x HTTP/1.1", curl_command: "", wstg: [] });
  const j = { infos: { target: "http://lab.local/" }, vulnerabilities: { "HTTP Parameter Pollution": [v("p", 2), v("pp", 3)], "Content Security Policy Configuration": [{ ...v("", 1), parameter: "", path: "/hpp/params.php" }] } };
  const p = core.parseScanText("wapiti.json", JSON.stringify(j));
  assert.equal(new Set(p.rows.map((x) => core.fingerprint(x))).size, 3, "two parameters + one page-wide finding");
  assert.ok(p.rows.some((x) => / · pp$/.test(x.name)), "parameter in the name");
  assert.match(p.rows[0].evidence, /GET \/hpp\/params\.php\?p=x/, "the request is kept");
  /* repeats of one check on one page with different text (cookies, CVEs, CSP directives) keep every text */
  const sw = (info, lvl) => ({ method: "GET", path: "/", info, level: lvl, parameter: "", referer: "", module: "wapp", http_request: "", curl_command: "", wstg: [] });
  const q = core.parseScanText("wapiti2.json", JSON.stringify({ infos: { target: "http://lab.local/" }, vulnerabilities: { "Vulnerable software": [sw("jquery CVE-2020-11022: XSS", 2), sw("jquery CVE-2015-9251: XSS", 3), sw("jquery CVE-2020-11022: XSS", 2)] } }));
  assert.equal(q.rows.length, 1);
  assert.match(q.rows[0].desc, /CVE-2020-11022/);
  assert.match(q.rows[0].desc, /CVE-2015-9251/);
  assert.deepEqual(q.rows[0].cves.slice().sort(), ["CVE-2015-9251", "CVE-2020-11022"]);
  assert.equal(q.rows[0].sev, "high", "the worst level");
  /* saved before (no rule ID, key = name + page): notes go to the first parameter's finding; the page-wide one keeps its own */
  const mk = (name) => { const o = { ...core.row({ tool: "Wapiti", host: "lab.local", port: 80, url: "/hpp/params.php", name, sev: "medium" }), batch: 1 }; o.key = core.fingerprint(o); return o; };
  const a = mk("HTTP Parameter Pollution"), b = mk("Content Security Policy Configuration");
  const mig = core.migrateKeys([a, b], [{ id: 1, file: "wapiti.json" }], p.rows);
  assert.equal(mig.map[a.key], core.fingerprint(p.rows[0]));
  assert.equal(mig.map[b.key], core.fingerprint(p.rows[2]));
});

await check("N4: SARIF fixes come from ZAP's properties.solution and from help markdown (Snyk Code, Dependency-Check)", async () => {
  const run = (name, rule, uri) => ({ tool: { driver: { name, rules: [{ id: "r1", shortDescription: { text: "Rule one" }, ...rule }] } }, results: [{ ruleId: "r1", level: "warning", message: { text: "found" }, locations: [{ physicalLocation: { artifactLocation: { uri: uri || "src/a.js" }, region: { startLine: 3 } } }] }] });
  const sarif = (r) => JSON.stringify({ version: "2.1.0", $schema: "https://json.schemastore.org/sarif-2.1.0.json", runs: [r] });
  const zap = core.parseScanText("zap.sarif", sarif(run("ZAP", { properties: { solution: { text: "Set the X-Frame-Options header." }, confidence: "medium" } }, "https://shop.local/")));
  assert.equal(zap.rows[0].sol, "Set the X-Frame-Options header.");
  const zap2 = core.parseScanText("zap2.sarif", sarif(run("ZAP", { properties: { solution: "Use HTTPS." } })));
  assert.equal(zap2.rows[0].sol, "Use HTTPS.");
  const snyk = core.parseScanText("snyk.sarif", sarif(run("SnykCode", { help: { text: "", markdown: "## Details\n\nEscape output before writing it to the page." } })));
  assert.match(snyk.rows[0].sol, /Escape output before writing it to the page/);
  assert.doesNotMatch(snyk.rows[0].sol, /##/, "markdown headings dropped");
  const dc = core.parseScanText("dc.sarif", sarif(run("dependency-check", { help: { text: "", markdown: "For more information see [CVE-2022-23539](https://nvd.example/CVE-2022-23539)." } })));
  assert.match(dc.rows[0].sol, /CVE-2022-23539 \(https:\/\/nvd\.example\/CVE-2022-23539\)/, "link text and address kept");
  const semgrep = core.parseScanText("semgrep.sarif", sarif(run("Semgrep", { help: { text: "Use parameterized queries.", markdown: "**Use** parameterized queries." } })));
  assert.equal(semgrep.rows[0].sol, "Use parameterized queries.", "plain help text still wins");
});

await check("N5: Nexpose keeps every affected page (test key) and its proof", async () => {
  const t = (key, proof) => '<test id="http-basic-auth" key="' + key + '" status="vulnerable-exploited" scan-id="1" vulnerable-since="20260101T100000000"><Paragraph><Paragraph>' + proof + '</Paragraph></Paragraph></test>';
  const xml = '<?xml version="1.0"?><NexposeReport version="2.0"><scans><scan id="1" name="lab" startTime="20260101T100000000" endTime="20260101T110000000" status="finished"/></scans><nodes><node address="10.0.0.5" status="alive"><names><name>web.lab</name></names><tests/><endpoints><endpoint protocol="tcp" port="80" status="open"><services><service name="HTTP"><tests>'
    + t("/admin/", "HTTP GET http://10.0.0.5/admin/ asked for Basic credentials") + t("/manager/html", "HTTP GET http://10.0.0.5/manager/html asked for Basic credentials") + t("/status", "Realm: status")
    + '</tests></service></services></endpoint></endpoints></node></nodes><VulnerabilityDefinitions><vulnerability id="http-basic-auth" title="HTTP Basic Authentication Enabled" severity="4" cvssScore="5.0" cvssVector="(AV:N/AC:L/Au:N/C:P/I:N/A:N)"><description><ContainerBlockElement><Paragraph>Basic auth sends credentials in clear text.</Paragraph></ContainerBlockElement></description><solution><ContainerBlockElement><Paragraph>Use TLS and a stronger scheme.</Paragraph></ContainerBlockElement></solution><references/></vulnerability></VulnerabilityDefinitions></NexposeReport>';
  const p = core.parseScanText("nexpose.xml", xml);
  assert.equal(p.rows.length, 1, "one finding per host, port and check (same rule as ZAP, D2)");
  const r = p.rows[0];
  assert.equal(r.url, "/admin/", "first page");
  for (const pg of ["/admin/", "/manager/html", "/status"]) assert.ok(r.desc.includes(pg), "page " + pg + " kept");
  assert.match(r.desc, /asked for Basic credentials/, "proof kept");
  assert.match(r.desc, /Basic auth sends credentials/);
});

await check("N6: an Nmap port script that says VULNERABLE without a CVE is a finding, not an Info open port", async () => {
  const rmi = "&#xa;  VULNERABLE:&#xa;  RMI registry default configuration remote code execution vulnerability&#xa;    State: VULNERABLE&#xa;      Default configuration of RMI registry allows loading classes from remote URLs which can lead to remote code execution.&#xa;";
  const xml = '<?xml version="1.0"?><nmaprun scanner="nmap" start="1767261600"><host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/><ports>'
    + '<port protocol="tcp" portid="1099"><state state="open"/><service name="java-rmi" product="GNU Classpath grmiregistry"/><script id="rmi-vuln-classloader" output="' + rmi + '"/></port>'
    + '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/><script id="ssh-hostkey" output="2048 aa:bb (RSA)"/></port>'
    + '<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/><script id="ftp-vsftpd-backdoor" output="&#xa;  State: NOT VULNERABLE&#xa;"/></port>'
    + '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>';
  const p = core.parseScanText("nmap.xml", xml);
  const v = p.rows.find((r) => /RMI registry default configuration/.test(r.name));
  assert.ok(v, "the RMI flaw is a finding");
  assert.equal(v.port, 1099);
  assert.equal(v.sev, "high", "remote code execution");
  assert.ok(p.rows.some((r) => /^Open port 1099/.test(r.name)), "the open port row stays (same identity as before)");
  assert.ok(!p.rows.some((r) => /vsftpd/i.test(r.name) && r.sev !== "info"), "NOT VULNERABLE is not a finding");
  assert.equal(p.rows.length, 4);
});

await check("N7: SARIF results on one line at different columns keep every column and message", async () => {
  const res = (col, msg, lvl) => ({ ruleId: "js/hex", level: lvl, message: { text: msg }, partialFingerprints: { primaryLocationLineHash: "abc:1" }, locations: [{ physicalLocation: { artifactLocation: { uri: "dist/app.min.js" }, region: { startLine: 1, startColumn: col } } }] });
  const j = { version: "2.1.0", runs: [{ tool: { driver: { name: "CodeQL", rules: [{ id: "js/hex", shortDescription: { text: "Hex string" } }] } }, results: [res(73, "Found string A", "warning"), res(170, "Found string B", "error"), res(900, "Found string A", "warning")] }] };
  const p = core.parseScanText("codeql.sarif", JSON.stringify(j));
  assert.equal(p.rows.length, 1, "still one finding for the line");
  const r = p.rows[0];
  assert.match(r.desc, /Found string A/);
  assert.match(r.desc, /Found string B/);
  for (const c of ["73", "170", "900"]) assert.match(r.desc, new RegExp(":1:" + c), "column " + c + " kept");
  assert.equal(r.sev, "high", "the worst level");
});

await check("N10: a Qualys CSV row marked Fixed is not imported as an open finding; its host still counts as scanned", async () => {
  const csv = 'IP,DNS,QID,Title,Vuln Status,Type,Severity,Port,CVSS_Base,Solution\n'
    + '10.0.0.8,web,38173,SSL Certificate - Signature Verification Failed,Active,Vuln,2,443,5.0,Renew\n'
    + '10.0.0.8,web,86565,Web Server Uses Plain-Text Form Based Authentication,Fixed,Vuln,3,80,6.4,Use TLS\n'
    + '10.0.0.9,db,105489,Weak SSH ciphers,Fixed,Vuln,2,22,4.3,Disable them\n'
    + '10.0.0.8,web,11827,HTTP Security Header Not Detected,Re-Opened,Vuln,2,80,0,Add it\n';
  const p = core.parseScanText("qualys.csv", csv);
  const det = core.detectTool(p.headers);
  assert.equal(det && det.preset.tool, "Qualys VM");
  assert.equal(det.preset.map.status, "Vuln Status");
  const rows = core.rowsFromTable(p.headers, p.data, det.preset.map, "Qualys VM");
  assert.deepEqual(rows.map((r) => r.pluginId).sort(), ["qid:11827", "qid:38173"], "Fixed rows aren't open findings");
  assert.equal(rows.fixed, 2, "counted for the upload card");
  assert.deepEqual(rows.scope.slice().sort(), ["10.0.0.8", "10.0.0.9"], "their hosts were scanned");
});

await check("N11: the Nessus scan name is kept", async () => {
  const x = '<?xml version="1.0"?><NessusClientData_v2><Report name="Toppo internal weekly"><ReportHost name="10.0.0.3"><HostProperties><tag name="host-ip">10.0.0.3</tag><tag name="HOST_END">Mon Mar  2 10:00:00 2026</tag></HostProperties><ReportItem port="22" svc_name="ssh" protocol="tcp" severity="2" pluginID="70658" pluginName="SSH Server CBC Mode Ciphers Enabled"><description>CBC</description><solution>Disable CBC</solution></ReportItem></ReportHost></Report></NessusClientData_v2>';
  const r = core.parseScanText("toppo.nessus", x);
  assert.equal(r.rows.length, 1);
  assert.equal(r.scanName, "Toppo internal weekly");
});

await check("N12: findings Nessus marks potential are labelled so, apart from confirmed ones", async () => {
  const item = (id, name, pot) => '<ReportItem port="80" svc_name="www" protocol="tcp" severity="2" pluginID="' + id + '" pluginName="' + name + '"><description>d</description><solution>s</solution>' + (pot ? '<potential_vulnerability>true</potential_vulnerability>' : '') + '</ReportItem>';
  const x = '<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.3"><HostProperties><tag name="host-ip">10.0.0.3</tag></HostProperties>' + item("1001", "Apache Multiple Vulns", true) + item("1002", "PHP Outdated", false) + '</ReportHost></Report></NessusClientData_v2>';
  const r = core.parseScanText("p.nessus", x);
  const pot = r.rows.find((f) => f.pluginId.endsWith("1001")), conf = r.rows.find((f) => f.pluginId.endsWith("1002"));
  assert.match(pot.name, /\(potential\)$/);
  assert.match(pot.desc, /not confirmed/i);
  assert.doesNotMatch(conf.name, /potential/);
  const plain = { ...pot, name: "Apache Multiple Vulns" };
  assert.equal(core.fingerprint(pot), core.fingerprint(plain), "the label doesn't change its identity");
});

await check("N13: Wapiti anomalies (server errors, resource consumption) are imported", async () => {
  const e = (path, param, lvl) => ({ method: "POST", path, info: "The server responded with a 500 HTTP error code while attempting to inject a payload in the parameter " + param, level: lvl, parameter: param, referer: "", module: "exec", http_request: "POST " + path, curl_command: "", wstg: ["WSTG-ERRH-01"] });
  const j = { infos: { target: "http://lab.local/" }, vulnerabilities: { "SQL Injection": [e("/login", "user", 4)] }, anomalies: { "Internal Server Error": [e("/api/run", "cmd", 3), e("/api/run", "arg", 3)], "Resource consumption": [] } };
  const p = core.parseScanText("wapiti.json", JSON.stringify(j));
  const an = p.rows.filter((r) => /^Internal Server Error/.test(r.name));
  assert.equal(an.length, 2, "both anomalies, one per parameter");
  assert.equal(an[0].sev, "high");
  assert.equal(p.rows.length, 3);
});

await check("N14: a bulk action on a finding's Activity doesn't list the other findings or their tickets", async () => {
  const keys = Array.from({ length: 12 }, (_, i) => "h" + i + "|22|nessus:1");
  const f = { key: keys[3], name: "Debian 9 EOL" };
  const ctx = {
    gov: { [keys[3]]: { ticket: "VL-4" } },
    batches: [],
    audit: [
      { at: "2026-03-02T10:00:00Z", action: "TICKET", user: "dana", ref: keys, detail: "Bulk tickets " + keys.map((_, i) => "VL-" + (i + 1)).join(", ") + " · 12 findings: Other one @ h0; Other two @ h1 …" },
      { at: "2026-03-02T11:00:00Z", action: "STATUS", user: "dana", ref: keys, detail: "Bulk status In Progress · 12 findings: Other one @ h0; Other two @ h1 …" },
      { at: "2026-03-02T12:00:00Z", action: "ASSIGN", user: "dana", ref: keys[3], detail: "Debian 9 EOL — assigned to SecOps" },
    ],
  };
  const html = ssr.renderToStaticMarkup(ssr.React.createElement(ssr.Timeline, { f, ctx, fi: { history: [] }, notes: [] }));
  assert.match(html, /VL-4/, "its own ticket");
  for (const t of ["VL-1,", "VL-12", "Other one", "Other two"]) assert.ok(!html.includes(t), "no " + t + " from other findings");
  assert.match(html, /Bulk status In Progress/);
  assert.match(html, /with 12 findings/);
  assert.match(html, /assigned to SecOps/, "single-finding entries unchanged");
});

await check("I9: ZAP keeps every URL: all instances of an alert and the URLs of alert items merged into one finding", async () => {
  const item = (uri, inst) => `<alertitem><pluginid>10021</pluginid><alertRef>10021</alertRef><alert>X-Content-Type-Options Header Missing</alert><riskcode>1</riskcode><confidence>2</confidence><desc>Header missing.</desc><solution>Set it.</solution><uri>${uri}</uri><param>x-content-type-options</param>${inst || ""}</alertitem>`;
  const xml = `<OWASPZAPReport><site name="http://t.example" host="t.example" port="80"><alerts>${item("http://t.example/a")}${item("http://t.example/b")}${item("http://t.example/c", "<instances><instance><uri>http://t.example/c</uri><method>GET</method></instance><instance><uri>http://t.example/d</uri><method>GET</method><evidence>nosniff absent</evidence></instance></instances>")}</alerts></site></OWASPZAPReport>`;
  const rows = core.parseScanText("zap.xml", xml).rows;
  assert.equal(rows.length, 1);
  for (const p of ["/a", "/b", "/c", "/d"]) assert.ok(rows[0].desc.includes("http://t.example" + p), p + " kept");
  assert.match(rows[0].desc, /Affected \(4\)/);
  assert.match(rows[0].desc, /evidence: nosniff absent/);
  const oi = core.parseScanText("zap.xml", xml.replace("<param>x-content-type-options</param>", "<param/><otherinfo>Seen on the login page</otherinfo>")).rows[0];
  assert.match(oi.desc, /Other info: Seen on the login page/, "other info kept");
  const js = { site: [{ "@name": "http://t.example", "@host": "t.example", "@port": "80", alerts: [{ pluginid: "10038", alertRef: "10038-1", alert: "CSP Header Not Set", riskcode: "2", desc: "d", solution: "s",
    instances: [{ uri: "http://t.example/1", method: "GET" }, { uri: "http://t.example/2", method: "POST", param: "q" }, { uri: "http://t.example/3", method: "GET" }] }] }] };
  const j = core.parseScanText("zap.json", JSON.stringify(js)).rows[0];
  assert.ok(["/1", "/2 (parameter q)", "/3"].every((p) => j.desc.includes("http://t.example" + p)), "every instance (was the first only)");
});

await check("I17: CycloneDX, Wapiti and Dependency-Check XML import the same findings as their JSON", async () => {
  const same = (xn, x, jn, j) => {
    const a = core.parseScanText(xn, x), b = core.parseScanText(jn, JSON.stringify(j));
    assert.ok(a.rows.length > 0, xn + " was refused");
    assert.deepEqual(a.rows, b.rows, xn);
    assert.equal(a.tool, b.tool);
    assert.equal(a.docDate, b.docDate);
    return a;
  };
  const cdx = same("bom.xml", `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"><metadata><timestamp>2026-03-04T10:00:00Z</timestamp><component type="application"><name>shop</name><version>2.0</version></component></metadata>
<components><component type="library" bom-ref="pkg:maven/log4j@2.14.1"><name>log4j-core</name><version>2.14.1</version></component><component type="library" bom-ref="pkg:npm/qs@6.0.0"><name>qs</name><version>6.0.0</version></component></components>
<vulnerabilities><vulnerability><id>CVE-2021-44228</id><ratings><rating><score>10.0</score><severity>critical</severity><vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H</vector></rating></ratings><cwes><cwe>502</cwe></cwes><description>Log4Shell RCE.</description><recommendation>Upgrade to 2.17.1.</recommendation><affects><target><ref>pkg:maven/log4j@2.14.1</ref></target></affects></vulnerability>
<vulnerability><id>CVE-2022-24999</id><ratings><rating><severity>high</severity></rating></ratings><description>qs prototype pollution.</description><analysis><state>not_affected</state><justification>code_not_reachable</justification></analysis><affects><target><ref>pkg:npm/qs@6.0.0</ref></target></affects></vulnerability></vulnerabilities></bom>`,
    "bom.json", { bomFormat: "CycloneDX", metadata: { timestamp: "2026-03-04T10:00:00Z", component: { name: "shop", version: "2.0" } },
      components: [{ "bom-ref": "pkg:maven/log4j@2.14.1", name: "log4j-core", version: "2.14.1" }, { "bom-ref": "pkg:npm/qs@6.0.0", name: "qs", version: "6.0.0" }],
      vulnerabilities: [{ id: "CVE-2021-44228", ratings: [{ score: 10, severity: "critical", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }], cwes: [502], description: "Log4Shell RCE.", recommendation: "Upgrade to 2.17.1.", affects: [{ ref: "pkg:maven/log4j@2.14.1" }] },
        { id: "CVE-2022-24999", ratings: [{ severity: "high" }], description: "qs prototype pollution.", analysis: { state: "not_affected", justification: "code_not_reachable" }, affects: [{ ref: "pkg:npm/qs@6.0.0" }] }] });
  assert.equal(cdx.rows.length, 1);
  assert.equal(cdx.rows.vex.length, 1, "VEX statement kept");
  same("wapiti.xml", `<?xml version="1.0"?><report type="security"><generatedBy id="Wapiti 3.1.8"/><reportInfos><info name="target">http://t.example/</info><info name="dateOfScan">Wed, 04 Mar 2026 10:00:00 +0000</info></reportInfos>
<vulnerabilities><vulnerability name="Cross Site Scripting"><description>XSS.</description><solution>Encode output.</solution><references><reference><title>OWASP: XSS</title><url>https://owasp.org/xss</url></reference></references><entries><entry><method>GET</method><path>/search.php?q=x</path><level>3</level><parameter>q</parameter><info>XSS via q</info><http_request>GET /search.php?q=%3Cscript%3E HTTP/1.1</http_request></entry></entries></vulnerability></vulnerabilities>
<anomalies><anomaly name="Internal Server Error"><description>500.</description><solution>Fix it.</solution><references/><entries><entry><method>GET</method><path>/err</path><level>2</level><parameter>id</parameter><info>500 on id</info></entry></entries></anomaly></anomalies></report>`,
    "wapiti.json", { infos: { target: "http://t.example/", date: "Wed, 04 Mar 2026 10:00:00 +0000" },
      classifications: { "Cross Site Scripting": { desc: "XSS.", sol: "Encode output.", ref: { "OWASP: XSS": "https://owasp.org/xss" } }, "Internal Server Error": { desc: "500.", sol: "Fix it.", ref: {} } },
      vulnerabilities: { "Cross Site Scripting": [{ method: "GET", path: "/search.php?q=x", level: 3, parameter: "q", info: "XSS via q", http_request: "GET /search.php?q=%3Cscript%3E HTTP/1.1" }] },
      anomalies: { "Internal Server Error": [{ method: "GET", path: "/err", level: 2, parameter: "id", info: "500 on id", http_request: "" }] } });
  const dc = same("dc.xml", `<?xml version="1.0"?><analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd"><scanInfo/><projectInfo><name>shop</name><reportDate>2026-03-04T10:00:00Z</reportDate></projectInfo>
<dependencies><dependency><fileName>log4j-core-2.14.1.jar</fileName><filePath>/app/lib/log4j-core-2.14.1.jar</filePath><vulnerabilities><vulnerability source="NVD"><name>CVE-2021-44228</name><severity>CRITICAL</severity><cvssV3><baseScore>10.0</baseScore><attackVector>NETWORK</attackVector><attackComplexity>LOW</attackComplexity><privilegesRequired>NONE</privilegesRequired><userInteraction>NONE</userInteraction><scope>CHANGED</scope><confidentialityImpact>HIGH</confidentialityImpact><integrityImpact>HIGH</integrityImpact><availabilityImpact>HIGH</availabilityImpact><version>3.1</version></cvssV3><cwes><cwe>CWE-502</cwe></cwes><description>Log4Shell.</description></vulnerability></vulnerabilities></dependency></dependencies></analysis>`,
    "dc.json", { reportSchema: "1.1", scanInfo: {}, projectInfo: { name: "shop", reportDate: "2026-03-04T10:00:00Z" }, dependencies: [{ fileName: "log4j-core-2.14.1.jar", filePath: "/app/lib/log4j-core-2.14.1.jar", vulnerabilities: [{ name: "CVE-2021-44228", severity: "CRITICAL",
      cvssv3: { baseScore: 10, attackVector: "NETWORK", attackComplexity: "LOW", privilegesRequired: "NONE", userInteraction: "NONE", scope: "CHANGED", confidentialityImpact: "HIGH", integrityImpact: "HIGH", availabilityImpact: "HIGH", version: "3.1" }, cwes: ["CWE-502"], description: "Log4Shell." }] }] });
  assert.equal(dc.rows[0].vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "vector rebuilt from the metrics");
  assert.equal(dc.docDate, "2026-03-04");
});

await check("I18: proof, links, service, host details and the scanner's exploit/KEV flags are kept", async () => {
  const nes = `<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.5"><HostProperties><tag name="host-ip">10.0.0.5</tag><tag name="operating-system">Linux Kernel 2.6 on Ubuntu 8.04</tag><tag name="mac-address">00:0c:29:aa:bb:cc</tag></HostProperties>
<ReportItem port="8009" svc_name="ajp13" protocol="tcp" severity="3" pluginID="134862" pluginName="Apache Tomcat AJP Connector Request Injection (Ghostcat)"><synopsis>There is a vulnerable AJP connector listening on the remote host.</synopsis><description>A file read/inclusion vulnerability was found in AJP connector.</description><solution>Update the AJP configuration.</solution><plugin_output>Nessus was able to exploit the issue using the following request : AJP13 GET /WEB-INF/web.xml</plugin_output><see_also>https://tomcat.apache.org/x
https://www.cnvd.org.cn/y</see_also><xref>CISA-KNOWN-EXPLOITED:2022/03/17</xref><exploit_available>true</exploit_available><exploited_by_malware>true</exploited_by_malware><cisa-known-exploited>2022/03/17</cisa-known-exploited><cvss_base_score>7.5</cvss_base_score><cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P</cvss_vector><cve>CVE-2020-1938</cve></ReportItem></ReportHost></Report></NessusClientData_v2>`;
  const g = core.parseScanText("m.nessus", nes).rows[0];
  assert.match(g.evidence, /AJP13 GET \/WEB-INF\/web\.xml/, "plugin output was dropped");
  assert.deepEqual(g.refs, ["https://tomcat.apache.org/x", "https://www.cnvd.org.cn/y"]);
  assert.match(g.desc, /file read\/inclusion/, "full description was dropped");
  assert.match(g.desc, /Service: ajp13 \(tcp\/8009\)\./);
  assert.match(g.desc, /Host OS: Linux Kernel 2\.6/);
  assert.equal(g.vector, "CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P", "v2 vector kept when there is no v3");
  assert.ok(g.scanKev && g.scanExploit);
  const eng = core.runEngine([Object.assign({ batch: 1 }, g, { cves: [] })], [{ id: 1, date: "2026-01-10" }]).data[0];
  assert.ok(eng.kev, "the scanner's CISA flag makes it KEV");
  assert.ok(eng.exploitable);
  /* Nessus CSV: v2-only score, every other column kept */
  const csv = "Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also,Plugin Output,CVSS v3.0 Base Score,VPR Score,Metasploit\n11111,,6.8,Medium,10.0.0.5,tcp,80,Old Thing,Short synopsis.,Long description.,Fix it.,https://ex.example/a,Proof text here,,5.9,true\n";
  const r = core.parseScanText("n.csv", csv);
  const det = ssr.detectTool(r.headers);
  const cr = core.rowsFromTable(r.headers, r.data, ssr.presetMap(det.preset.map, r.headers), det.preset.tool)[0];
  assert.equal(cr.cvss, 6.8, "was 0 with only a v2 score");
  assert.match(cr.desc, /Synopsis: Short synopsis\.[\s\S]*VPR Score: 5\.9/);
  /* NS2: Plugin Output is the proof, not one more line of the description */
  assert.equal(cr.evidence, "Proof text here");
  assert.doesNotMatch(cr.desc, /Plugin Output/);
  assert.deepEqual(cr.refs, ["https://ex.example/a"]);
  assert.ok(cr.scanExploit);
  /* NS1: the scan date and scan health from plugin 19506, as a .nessus of the same scan gives them */
  const q = (v) => '"' + String(v).replace(/"/g, '""') + '"';
  const info = "Information about this scan : \n\nNessus version : 10.9.3\nPlugin feed version : 202508200628\nCredentialed checks : no\nScan Start Date : 2026/12/25 19:53 UTC \nScan duration : 414 sec\n";
  const csv2 = "Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also,Plugin Output\n" +
    ["19506", "", "", "None", "10.0.0.5", "tcp", "0", "Nessus Scan Information", "Info.", "Info.", "n/a", "", info].map(q).join(",") + "\n" +
    ["10092", "", "", "None", "10.0.0.5", "tcp", "21", "FTP Server Detection", "FTP.", "FTP.", "n/a", "", "\nThe remote FTP banner is :\n\n220 (vsFTPd 3.0.3)\r\n"].map(q).join(",") + "\n";
  const r2 = core.parseScanText("n2.csv", csv2);
  const rows2 = core.rowsFromTable(r2.headers, r2.data, ssr.presetMap(ssr.detectTool(r2.headers).preset.map, r2.headers), "Tenable Nessus");
  assert.equal(rows2.scanDate, "2026-12-25", "the scan date from plugin 19506");
  assert.match(rows2.notes || "", /not a credentialed scan on 1 host/);
  assert.match(rows2.notes || "", /plugins were 492 days old at scan time \(feed 2025-08-20\)/);
  assert.equal(rows2.find((x) => /FTP/.test(x.name)).evidence, "The remote FTP banner is :\n\n220 (vsFTPd 3.0.3)", "line breaks kept");
  /* Burp: request and response decoded; Snyk: every dependency path */
  const b64 = (t) => Buffer.from(t).toString("base64");
  const burp = `<issues><issue><type>2097920</type><name>XSS</name><host ip="10.0.0.7">http://t.example</host><path>/a</path><severity>High</severity><confidence>Certain</confidence><issueBackground>Background.</issueBackground><issueDetail>Detail.</issueDetail><requestresponse><request base64="true">${b64("GET /a?q=<script> HTTP/1.1")}</request><response base64="true">${b64("HTTP/1.1 200 OK\n\n<script>")}</response></requestresponse></issue></issues>`;
  const br = core.parseScanText("b.xml", burp).rows[0];
  assert.match(br.evidence, /Request:\nGET \/a\?q=<script> HTTP\/1\.1[\s\S]*Response:\nHTTP\/1\.1 200 OK/);
  assert.match(br.desc, /Detail\.\s+Background\.\s+Confidence: Certain\.\s+IP address: 10\.0\.0\.7\./);
  const sv = (from) => ({ id: "SNYK-JS-QS-1", packageName: "qs", version: "6.0.0", title: "Proto", severity: "high", from, exploit: "Proof of Concept", references: [{ url: "https://snyk.io/x" }] });
  const sn = core.parseScanText("s.json", JSON.stringify({ ok: false, packageManager: "npm", projectName: "shop", vulnerabilities: [sv(["shop", "a", "qs"]), sv(["shop", "b", "qs"])] })).rows;
  assert.equal(sn.length, 1);
  assert.match(sn[0].evidence, /shop › a › qs[\s\S]*shop › b › qs/, "second path was dropped");
  assert.ok(sn[0].scanExploit);
  /* the engine merging two rows of one finding keeps both proofs */
  const m = core.runEngine([{ batch: 1, host: "h", port: 1, pluginId: "x:1", tool: "T", sev: "low", cves: [], evidence: "one" }, { batch: 1, host: "h", port: 1, pluginId: "x:1", tool: "T", sev: "low", cves: [], evidence: "two" }], [{ id: 1, date: "2026-01-10" }]).data[0];
  assert.equal(m.evidence, "one\n\ntwo");
});

await check("A6/A7/A9-A15/A20/B1/B2: every Nessus item field is kept, backdoors count as exploited, scan health is reported", async () => {
  const nes = `<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.9"><HostProperties><tag name="host-ip">10.0.0.9</tag><tag name="Credentialed_Scan">false</tag><tag name="HOST_START_TIMESTAMP">1766700000</tag></HostProperties>
<ReportItem port="1524" svc_name="wild_shell" protocol="tcp" severity="4" pluginID="51988" pluginName="Bind Shell Backdoor Detection" pluginFamily="Backdoors"><synopsis>The remote host may have been compromised.</synopsis><description>A shell is listening on the remote port without any authentication being required.</description><solution>Verify if the remote host has been compromised.</solution><plugin_output>Nessus was able to execute the command "id" : uid=0(root)</plugin_output><plugin_publication_date>2011/02/15</plugin_publication_date><cvss_temporal_score>9.3</cvss_temporal_score><vpr_score>7.4</vpr_score><cpe>cpe:/o:linux:linux_kernel</cpe><attachment name="shot.png" type="image/png">abc123</attachment><cvss_base_score>10.0</cvss_base_score></ReportItem>
<ReportItem port="0" severity="0" pluginID="19506" pluginName="Nessus Scan Information" pluginFamily="Settings"><plugin_output>Plugin feed version : 202508200628
Credentialed checks : no</plugin_output></ReportItem>
<ReportItem port="0" severity="0" pluginID="104410" pluginName="Target Credential Status by Authentication Protocol - Failure for Provided Credentials" pluginFamily="Settings"><plugin_output>SSH login failed</plugin_output></ReportItem></ReportHost></Report></NessusClientData_v2>`;
  const r = core.parseScanText("b.nessus", nes);
  const bs = r.rows.find((x) => /Bind Shell/.test(x.name));
  assert.ok(bs.scanExploit, "a backdoor showed no exploit signal");
  for (const re of [/Plugin family: Backdoors/, /Plugin publication date: 2011\/02\/15/, /Cvss temporal score: 9\.3/, /Vpr score: 7\.4/, /Cpe: cpe:\/o:linux:linux_kernel/, /Attachment: shot\.png \(image\/png, abc123\)/, /Credentialed scan: no/])
    assert.match(bs.desc, re);
  assert.match(r.notes, /login failed on 1 host/);
  assert.match(r.notes, /not a credentialed scan on 1 host/);
  assert.match(r.notes, /plugins were \d+ days old at scan time \(feed 2025-08-20\)/);
});

await check("X3/E10: decisions export as OpenVEX that imports back; Jira tickets carry the links and the proof", async () => {
  const rows = [
    { key: "k1", host: "10.0.0.1", port: 443, name: "Old TLS", cves: ["CVE-2016-2183"], lifecycle: "Open" },
    { key: "k2", host: "10.0.0.2", port: 80, name: "Apache", cves: ["CVE-2021-41773"], lifecycle: "Open" },
    { key: "k3", host: "10.0.0.3", name: "Untouched", cves: ["CVE-2020-1"], lifecycle: "Open" },
  ];
  const ctx = { gov: { k1: { state: "fp", reason: "TLS terminates at the LB" }, k2: { state: "accepted", until: "2027-03-01", reason: "WAF rule" } }, stateOf: (k) => (k === "k1" ? "fp" : k === "k2" ? "accepted" : null), me: { username: "lead" } };
  const doc = ssr.openVexDoc(rows, ctx);
  const back = core.parseScanText("d.openvex.json", doc).vex;
  assert.equal(back.length, 2, "only decided findings");
  assert.deepEqual(back.map((v) => [v.cve, v.status, v.product]), [["CVE-2016-2183", "not_affected", "10.0.0.1:443"], ["CVE-2021-41773", "affected", "10.0.0.2:80"]]);
  assert.match(back[0].justification, /TLS terminates at the LB/);
  const j = ssr.jiraCsv([{ key: "k", sev: "high", name: "X", host: "h", cves: [], cwe: [], desc: "D", sol: "S", risk: 50, ssvc: { decision: "Act" }, tool: "Nessus", firstSeen: "2026-01-01", pluginId: "nessus:1", refs: ["https://a.example/x"], evidence: "uid=0(root)" }],
    { g: () => ({ tags: [], team: "Ops" }) });
  assert.match(j, /rule nessus:1/);
  assert.match(j, /Links: https:\/\/a\.example\/x/);
  assert.match(j, /Evidence:\nuid=0\(root\)/);
});

await check("B6/U2: Info results never breach an SLA; a jQuery title's version range isn't End of life", async () => {
  const base = { batch: 1, host: "h", port: 80, tool: "Nessus", cves: [], firstSeen: "2020-01-01" };
  const eng = core.runEngine([Object.assign({}, base, { pluginId: "n:1", name: "Web server banner", sev: "info" }), Object.assign({}, base, { pluginId: "n:2", name: "Old flaw", sev: "medium" })], [{ id: 1, date: "2020-01-01" }]).data;
  const info = eng.find((x) => x.sev === "info"), med = eng.find((x) => x.sev === "medium");
  assert.equal(info.breached, false, "an Info row was breached");
  assert.equal(info.atRisk, false);
  assert.equal(med.breached, true, "a real flaw still breaches");
  assert.equal(core.isEol({ name: "JQuery 1.2 < 3.5.0 Multiple XSS", desc: "" }), false);
  assert.equal(core.isEol({ name: "jQuery 1.12.4 detected", desc: "" }), true, "jQuery 1.x is still end of life");
  assert.equal(core.isEol({ name: "jQuery 3.4.1 detected", desc: "" }), false, "3.x is a supported line");
});

await check("D7: reference links are pseudonymized before AI triage, like the rest of the finding", async () => {
  const r = core.redactFindings([{ host: "10.1.2.3", name: "X", desc: "on 10.1.2.3", evidence: "GET http://10.1.2.3/a", refs: ["http://10.1.2.3/admin", "https://nvd.nist.gov/x"] }]).findings[0];
  assert.ok(!JSON.stringify(r).includes("10.1.2.3"), "the internal address reached the AI payload");
  assert.equal(r.refs[1], "https://nvd.nist.gov/x");
});

await check("SARIF: a result suppressed in the source is kept and marked not affected, not dropped", async () => {
  const res = (line, sup) => Object.assign({ ruleId: "py.xml", level: "warning", message: { text: "XML parsed at " + line }, locations: [{ physicalLocation: { artifactLocation: { uri: "app/x.py" }, region: { startLine: line } } }] }, sup ? { suppressions: [sup] } : {});
  const doc = { version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep OSS", rules: [{ id: "py.xml", shortDescription: { text: "Use defusedxml" } }] } }, results: [res(8, { kind: "inSource", justification: "input is trusted" }), res(20), res(30, { kind: "external", status: "rejected" })] }] };
  const r = core.parseScanText("semgrep.sarif", JSON.stringify(doc));
  assert.equal(r.rows.length, 3, "the suppressed result was dropped");
  const keyed = r.rows.map((x) => Object.assign({ batch: 1, key: core.fingerprint(x) }, x));
  const st = core.scanFpStatements(keyed, []);
  assert.equal(st.length, 1, "one statement, for the accepted suppression only");
  assert.equal(st[0].justification, "Suppressed in the source (inSource): input is trusted");
  const eng = core.runEngine(keyed, [{ id: 1, date: "2026-01-01" }]).data;
  const patch = core.applyVex(st, eng, {});
  const hit = Object.keys(patch);
  assert.equal(hit.length, 1, "only the suppressed result is dismissed");
  assert.match(hit[0], /:8$/);
  assert.equal(patch[hit[0]].state, "fp");
  /* a suppressed and an active result merged into one finding (same line): the finding stays open */
  const col = (c, sup) => { const x = res(40, sup); x.locations[0].physicalLocation.region.startColumn = c; return x; };
  doc.runs[0].results = [col(1, { kind: "inSource" }), col(9)];
  const m = core.parseScanText("semgrep.sarif", JSON.stringify(doc));
  assert.equal(m.rows.length, 1);
  assert.equal(m.rows[0].scanFp, undefined, "an active result was hidden by its neighbour's suppression");
});

await check("Snyk: licence policy issues are imported, labelled as licence issues, at the policy's severity", async () => {
  const doc = { projectName: "app", ok: false, packageManager: "npm", vulnerabilities: [
    { id: "snyk:lic:npm:gentle-fs:Artistic-2.0", type: "license", license: "Artistic-2.0", title: "Artistic-2.0 license", packageName: "gentle-fs", version: "2.0.1", severity: "medium", from: ["app@1", "npm@6", "gentle-fs@2.0.1"] },
    { id: "snyk:lic:npm:gentle-fs:Artistic-2.0", type: "license", license: "Artistic-2.0", title: "Artistic-2.0 license", packageName: "gentle-fs", version: "2.0.1", severity: "medium", from: ["app@1", "other@1", "gentle-fs@2.0.1"] },
    { id: "SNYK-JS-LODASH-450202", title: "Prototype Pollution", packageName: "lodash", version: "4.17.11", severity: "high", fixedIn: ["4.17.12"], from: ["app@1", "lodash@4.17.11"] } ] };
  const r = core.parseScanText("snyk.json", JSON.stringify(doc));
  assert.equal(r.rows.length, 2, "the licence issue was dropped");
  const l = r.rows.find((x) => /gentle-fs/.test(x.name));
  assert.equal(l.sev, "medium");
  assert.match(l.desc, /licence policy \(Artistic-2\.0\), not a vulnerability/);
  assert.match(l.sol, /licence against your policy/);
  assert.match(l.evidence, /other@1/, "the second path is kept");
});

await check("Scanner false positives (ZAP, Burp, OpenVAS) are kept and dismissed, not dropped; OpenVAS checks that timed out are reported", async () => {
  const alert = (pid, conf) => ({ pluginid: pid, alertRef: pid, alert: "A" + pid, name: "A" + pid, riskcode: "2", confidence: conf, desc: "d", instances: [{ uri: "http://shop.local:8080/a" }] });
  const zap = core.parseScanText("zap.json", JSON.stringify({ "@version": "2.14.0", site: [{ "@name": "http://shop.local:8080", "@host": "shop.local", "@port": "8080", alerts: [alert("1", "0"), alert("2", "2")] }] })).rows;
  assert.equal(zap.length, 2, "the ZAP false positive was dropped");
  const zfp = zap.find((r) => r.scanFp);
  assert.match(zfp.pluginId, /^zap:1:/);
  assert.equal(zfp.sev, "medium", "ZAP's risk stays");
  const burp = core.parseScanText("b.xml", `<issues burpVersion="2023"><issue><serialNumber>1</serialNumber><type>2097920</type><name>XSS</name><host ip="10.0.0.2">http://shop.local</host><path>/q</path><location>/q</location><severity>False Positive</severity><confidence>Certain</confidence></issue></issues>`).rows;
  assert.equal(burp.length, 1, "the Burp false positive was dropped");
  assert.match(burp[0].scanFp, /Burp/);
  const res = (oid, th, sev) => `<result id="r${oid}"><host>10.0.0.5</host><port>80/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.${oid}"><name>Flaw ${oid}</name><cvss_base>7.5</cvss_base></nvt><threat>${th}</threat><severity>${sev}</severity><description>d</description></result>`;
  const err = (oid) => `<error><host>10.0.0.5</host><port>general/tcp</port><description>NVT timed out after 600 seconds.</description><nvt oid="1.3.6.1.4.1.25623.1.0.${oid}"><name>Check ${oid}</name></nvt><severity>-3</severity></error>`;
  const ov = core.parseScanText("ov.xml", `<report><results>${res(1, "False Positive", "-1")}${res(2, "High", "7.5")}</results><errors>${err(9)}${err(8)}</errors></report>`);
  assert.equal(ov.rows.length, 2, "the OpenVAS override was dropped");
  const ofp = ov.rows.find((r) => r.scanFp);
  assert.equal(ofp.sev, "high", "an override keeps the NVT's own score");
  /* T2: one NVT on two virtual hosts of one IP is one finding; it stays open when any part is live */
  const vres = (hn, th, sev) => `<result><host>10.0.0.6<hostname>${hn}</hostname></host><port>80/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.7"><name>Flaw 7</name><cvss_base>7.5</cvss_base></nvt><threat>${th}</threat><severity>${sev}</severity><description>on ${hn}</description></result>`;
  const vh = core.parseScanText("ov2.xml", `<report><results>${vres("a.local", "False Positive", "-1")}${vres("b.local", "High", "7.5")}</results></report>`).rows;
  assert.equal(vh.length, 1, "two virtual hosts, one finding");
  assert.equal(vh[0].scanFp, undefined, "a live part was hidden by the other part's false positive");
  const vh2 = core.parseScanText("ov3.xml", `<report><results>${vres("a.local", "False Positive", "-1")}${vres("b.local", "False Positive", "-1")}</results></report>`).rows;
  assert.equal(vh2.length, 1);
  assert.match(vh2[0].scanFp || "", /OpenVAS/, "every part is marked: the finding is a false positive");
  assert.match(ov.notes || "", /2 checks did not finish \(NVT timed out after 600 seconds\): Check 9 on 10\.0\.0\.5, Check 8 on 10\.0\.0\.5/);
  /* the import makes one statement per finding key: it dismisses only that finding */
  const eng = core.runEngine(zap.map((x) => Object.assign({ batch: 1 }, x)), [{ id: 1, date: "2026-01-01" }]).data;
  const k = core.fingerprint(zfp);
  const patch = core.applyVex([{ cve: k, key: k, status: "not_affected", justification: zfp.scanFp, product: "" }], eng, {});
  assert.deepEqual(Object.keys(patch), [k]);
  assert.match(patch[k].reason, /confidence False Positive/);
  /* the next scan reports it live: the dismissal is lifted (it stayed hidden for good) */
  const keyedZ = (rows) => rows.map((x) => Object.assign({ batch: 1, key: core.fingerprint(x) }, x));
  const s1 = core.scanFpStatements(keyedZ(zap), []).map((v) => Object.assign({ at: "2026-01-01T00:00:00Z" }, v));
  assert.equal(s1.length, 1);
  const gov = { [k]: Object.assign({}, patch[k]) };
  const zap2 = core.parseScanText("zap.json", JSON.stringify({ "@version": "2.14.0", site: [{ "@name": "http://shop.local:8080", "@host": "shop.local", "@port": "8080", alerts: [alert("1", "2"), alert("2", "2")] }] })).rows;
  const s2 = core.scanFpStatements(keyedZ(zap2), s1);
  assert.deepEqual(s2.map((v) => [v.key, v.status]), [[k, "affected"]], "no statement lifts the old dismissal");
  const all = core.mergeVex(s1, s2, "2026-02-01T00:00:00Z");
  assert.equal(core.applyVex(all, eng, gov)[k], null, "the live result stays dismissed");
  /* and marked again later: dismissed again */
  const s3 = core.scanFpStatements(keyedZ(zap), all);
  const all3 = core.mergeVex(all, s3, "2026-03-01T00:00:00Z");
  assert.equal(core.applyVex(all3, eng, {})[k].state, "fp");
});

await check("Lab re-check: Wapiti additionals and suppressed counts, Grype ignored matches, CycloneDX file paths, ZAP scan health", async () => {
  const w = { infos: { target: "http://t.example/" }, classifications: {}, vulnerabilities: { "Backup file": [{ method: "GET", path: "/a.bak", info: "backup", level: 2 }] }, anomalies: {},
    additionals: { "Fingerprint web technology": [{ method: "GET", path: "/", info: "Apache 2.4.7", level: 0 }] }, suppressed_findings: { "Clickjacking Protection": 8, "MIME Type Confusion": 2 } };
  const wr = core.parseScanText("w.json", JSON.stringify(w));
  assert.equal(wr.rows.length, 2, "Wapiti additionals were dropped");
  assert.equal(wr.rows.find((r) => /Fingerprint/.test(r.name)).sev, "info");
  assert.match(wr.notes || "", /Wapiti left out 10 repeated results \(Clickjacking Protection 8, MIME Type Confusion 2\)/);
  const m = (id, name) => ({ vulnerability: { id, severity: "High", fix: { state: "not-fixed" } }, artifact: { name, version: "1", type: "deb", locations: [] } });
  const g = core.parseScanText("grype.json", JSON.stringify({ matches: [m("CVE-2024-1", "openssl")], ignoredMatches: [m("CVE-2024-2", "linux-libc-dev"), m("CVE-2024-3", "linux-libc-dev")], source: { type: "image", target: { userInput: "app:1" } }, descriptor: { name: "grype" } }));
  assert.equal(g.rows.length, 1);
  assert.match(g.notes || "", /Grype's ignore rules left out 2 matches \(linux-libc-dev 2\)/);
  const comp = (ref, path) => ({ "bom-ref": ref, type: "library", name: "spring-web", version: "5.1", purl: "pkg:maven/spring-web@5.1", properties: [{ name: "aquasecurity:trivy:FilePath", value: path }] });
  const cdx = { bomFormat: "CycloneDX", specVersion: "1.6", metadata: { component: { name: "img" } }, components: [comp("a", "opt/x/a.jar"), comp("b", "opt/y/b.jar")],
    vulnerabilities: [{ id: "CVE-2016-1000027", ratings: [{ severity: "critical", score: 9.8 }], description: "Spring.", affects: [{ ref: "a" }, { ref: "b" }] }] };
  const c = core.parseScanText("t.cdx.json", JSON.stringify(cdx)).rows;
  assert.equal(c.length, 1, "two identical rows, one per copy");
  assert.match(c[0].evidence || "", /opt\/x\/a\.jar[\s\S]*opt\/y\/b\.jar/, "the file paths were lost");
  const z = core.parseScanText("zap.json", JSON.stringify({ "@version": "2.17.1", insights: [
    { level: "Low", reason: "Exceeded High", site: "http://t:8080", key: "insight.code.5xx", description: "Percentage of responses with status code 5xx", statistic: "92" },
    { level: "Info", reason: "Informational", site: "", key: "insight.endpoint.total", description: "Count", statistic: "40" },
    { level: "Low", reason: "Warning", site: "", key: "insight.log.error", description: "ZAP errors logged - see the zap.log file for details", statistic: "5" }],
    site: [{ "@name": "http://t:8080", "@host": "t", "@port": "8080", alerts: [] }] }));
  assert.equal(z.notes, "ZAP scan health: Percentage of responses with status code 5xx: 92% on http://t:8080 (exceeded high threshold); ZAP errors logged: 5");
});

await check("Saved scans keep each reference link once (a 24,388-finding Trivy scan was over the 64 MB limit) and load as before", async () => {
  const doc = { v: 2, keyV: 2, seq: 1, batches: [{ id: 1 }], data: [
    { id: "a", key: "k1", refs: ["https://nvd.nist.gov/x", "https://git.kernel.org/c/1"] },
    { id: "b", key: "k2", refs: ["https://git.kernel.org/c/1", "https://nvd.nist.gov/x", "https://other/y"] },
    { id: "c", key: "k3" }, { id: "d", key: "k4", refs: [] }] };
  const before = JSON.stringify(doc);
  const packed = core.packScans(doc);
  assert.equal(JSON.stringify(doc), before, "the app's document was changed");
  assert.deepEqual(packed.links, ["https://nvd.nist.gov/x", "https://git.kernel.org/c/1", "https://other/y"]);
  assert.deepEqual(packed.data[1].refs, [1, 0, 2]);
  assert.deepEqual(core.unpackScans(JSON.parse(JSON.stringify(packed))), doc, "round trip");
  /* a document saved before (no links) loads unchanged; one without links isn't given an empty table */
  assert.deepEqual(core.unpackScans(JSON.parse(before)), doc);
  const plain = { v: 2, batches: [], data: [{ id: "x" }] };
  assert.equal(core.packScans(plain), plain);
  /* many findings sharing long link lists shrink to about one copy of each link */
  const many = { v: 2, batches: [], data: Array.from({ length: 2000 }, (_, i) => ({ id: "r" + i, refs: Array.from({ length: 40 }, (_, j) => "https://git.kernel.org/stable/c/" + "f".repeat(40) + (j + (i % 50))) })) };
  assert.ok(JSON.stringify(core.packScans(many)).length * 5 < JSON.stringify(many).length);
});

await check("R-1/N9: a scans save sends only the scans that changed, and the parts form loads back to the same document", async () => {
  const r = (id, batch, refs) => (refs ? { id, batch, key: "k" + id, refs } : { id, batch, key: "k" + id });
  const doc = { v: 2, keyV: 2, seq: 3, batches: [{ id: 1 }, { id: 2 }, { id: 3 }],
    data: [r("a", 1, ["https://x", "https://y"]), r("b", 1), r("c", 2, ["https://y"]), r("d", 3, []), r("e", 2, ["https://x"]), { id: "f", key: "kf" }] };
  const before = JSON.stringify(doc);
  const first = core.scansWire(doc);
  assert.equal(JSON.stringify(doc), before, "the app's document was changed");
  assert.deepEqual(first.wire.runs, [["1", 2], ["2", 1], ["3", 1], ["2", 1], ["", 1]], "the rows' order, scan by scan");
  assert.deepEqual(Object.keys(first.wire.parts).sort(), ["", "1", "2", "3"], "no stored copy: every scan");
  assert.deepEqual(first.wire.parts["2"], { data: [r("c", 2, [0]), r("e", 2, [1])], links: ["https://y", "https://x"] }, "links once per scan");
  assert.ok(!("data" in first.wire) && !("links" in first.wire));
  /* what the server sends back (the head as sent, with every part) loads as the same document, keys in order */
  assert.equal(JSON.stringify(core.unpackScans(JSON.parse(JSON.stringify(first.wire)))), before, "round trip");
  /* a new scan, a renamed one, a deleted one: only the new scan's rows are sent */
  const next = Object.assign({}, doc, { seq: 4, batches: [{ id: 1, label: "renamed" }, { id: 2 }, { id: 4 }], data: doc.data.filter((x) => x.batch !== 3).concat([r("g", 4, ["https://z"])]) });
  const d2 = core.scansWire(next, first.parts);
  assert.deepEqual(Object.keys(d2.wire.parts), ["4"]);
  assert.deepEqual(d2.wire.runs, [["1", 2], ["2", 2], ["", 1], ["4", 1]]);
  assert.deepEqual(d2.wire.batches, next.batches);
  /* one finding changed in scan 2: scan 2 alone */
  const third = Object.assign({}, next, { data: next.data.map((x) => (x.id === "e" ? Object.assign({}, x, { status: "x" }) : x)) });
  assert.deepEqual(Object.keys(core.scansWire(third, d2.parts).wire.parts), ["2"]);
  assert.deepEqual(Object.keys(core.scansWire(third, false).wire.parts), [], "cache only: nothing packed");
  /* null and an old-style document pass through */
  assert.equal(core.scansWire(null).wire, null);
  assert.deepEqual(core.unpackScans(core.packScans(doc)), doc);
});

await check("L1: a Nuclei JSON Lines file cut short is a partial scan (it must not prove the missing results fixed)", async () => {
  const line = (i) => JSON.stringify({ "template-id": "t" + i, info: { name: "Finding " + i, severity: "medium" }, host: "https://app.example", "matched-at": "https://app.example/p" + i });
  const whole = [1, 2, 3, 4].map(line).join("\n");
  const cut = whole.slice(0, whole.length - 25);
  const w = core.parseScanText("n.jsonl", whole), c = core.parseScanText("n.jsonl", cut);
  assert.equal(w.rows.length, 4);
  assert.equal(w.partial, null, "a complete file is not partial");
  assert.equal(c.rows.length, 3);
  assert.match(String(c.partial), /1 of 4 lines couldn't be read/);
  /* the next file parsed starts clean */
  assert.equal(core.parseScanText("n.jsonl", whole).partial, null);
});

await check("L2: files with no scan date are named on the scan with the date they were given, never silently", async () => {
  const files = [{ name: "a.nessus", scanDate: "2026-11-02" }, { name: "semgrep.json", scanDate: null }, { name: "snyk.json" }, { name: "b.nessus", scanDate: "2026-11-09" }];
  const g = core.scanGroups(files, null, "2026-12-30");
  /* LB9: the undated files are a scan of their own, dated like the newest file and placed before it */
  assert.deepEqual(g.map((x) => x.date), ["2026-11-02", "2026-11-09", "2026-11-09"]);
  assert.deepEqual(g.map((x) => x.files.map((f) => f.name)), [["a.nessus"], ["semgrep.json", "snyk.json"], ["b.nessus"]]);
  assert.deepEqual(g[1].undated, ["semgrep.json", "snyk.json"], "listed");
  assert.deepEqual(g[0].undated, []);
  assert.deepEqual(core.scanGroups([{ name: "only.json" }], null, "2026-12-30").map((x) => [x.date, x.undated.length]), [["2026-12-30", 1]], "all undated: one scan, today");
  assert.deepEqual(core.scanGroups(files, "2026-10-01", "2026-12-30").map((x) => x.files.length), [4], "a picked date keeps one scan");
  assert.equal(core.undatedNote(g[1].files, "2026-11-09", null), "2 files have no scan date and are dated 2026-11-09: semgrep.json, snyk.json");
  assert.equal(core.undatedNote(g[1].files, "2026-11-09", "2026-11-01"), "", "a date the user picked is theirs");
  assert.equal(core.undatedNote([{ name: "x.json", scanDate: "2099-01-01" }], "2026-12-30", null), "1 file has no scan date and is dated 2026-12-30: x.json", "a future date counts as none");
});

await check("R1: a file is known again by its content (same text, same digest; any change, another)", async () => {
  const a = JSON.stringify({ x: 1, findings: ["a", "b"] });
  assert.equal(core.textDigest(a), core.textDigest(a.slice()));
  assert.notEqual(core.textDigest(a), core.textDigest(a.replace("a", "c")));
  assert.notEqual(core.textDigest(a), core.textDigest(a + " "), "length is part of it");
  assert.match(core.textDigest(""), /^[0-9a-f]+:0$/);
});

await check("I7: a Nikto XML whose DOCTYPE only names an external DTD imports; entities are still refused", async () => {
  const nik = (dt) => `<?xml version="1.0" ?>\n${dt}\n<niktoscan><scandetails targetip="10.0.0.1" targethostname="t.example" targetport="80"><item id="999" method="GET"><description>Server leaks version</description><uri>/</uri></item></scandetails></niktoscan>`;
  const r = core.parseScanText("n.xml", nik('<!DOCTYPE niktoscan SYSTEM "/usr/share/doc/nikto/nikto.dtd">'));
  assert.equal(r.rows.length, 1, "was refused");
  assert.equal(core.parseScanText("n2.xml", nik('<!DOCTYPE niktoscans PUBLIC "SYSTEM" "/var/lib/nikto/templates/nikto.dtd">')).rows.length, 1);
  assert.throws(() => core.parseScanText("n3.xml", nik('<!DOCTYPE niktoscan [<!ENTITY x SYSTEM "file:///etc/passwd">]>')), /forbidden/i);
});

await check("I5: Wapiti's fix and references (classifications) are kept", async () => {
  const w = { infos: { target: "http://t.example/" }, classifications: { "SQL Injection": { desc: "d", sol: "Use prepared statements.", ref: { "OWASP: SQLi": "https://owasp.org/x" } } },
    vulnerabilities: { "SQL Injection": [{ method: "GET", path: "/a", info: "x", level: 3, parameter: "id" }] }, anomalies: {} };
  const r = core.parseScanText("w.json", JSON.stringify(w)).rows[0];
  assert.match(r.sol, /^Use prepared statements\. References: OWASP: SQLi: https:\/\/owasp\.org\/x$/, "was 'See vendor guidance.'");
});

await check("I8: Trivy secrets and failed configuration checks are imported, one per rule and file, every line kept", async () => {
  const t = { SchemaVersion: 2, ArtifactName: "repo", Results: [
    { Target: "src/a.ts", Class: "secret", Secrets: [{ RuleID: "jwt-token", Category: "JWT", Severity: "MEDIUM", Title: "JWT token", StartLine: 46, Match: "token = ****" }, { RuleID: "jwt-token", Category: "JWT", Severity: "HIGH", Title: "JWT token", StartLine: 90, Match: "t2 = ****" }] },
    { Target: "Dockerfile", Class: "config", Misconfigurations: [{ ID: "DS002", AVDID: "AVD-DS-0002", Title: "Image user should not be 'root'", Description: "Run as non-root.", Message: "Specify a USER", Resolution: "Add USER", Severity: "HIGH", Status: "FAIL", CauseMetadata: { StartLine: 1 } }, { ID: "DS001", Title: "ok", Severity: "LOW", Status: "PASS" }] } ] };
  const rows = core.parseScanText("trivy.json", JSON.stringify(t)).rows;
  assert.equal(rows.length, 2, "was 0; passing checks aren't findings");
  const sec = rows.find((r) => /secret/.test(r.pluginId));
  assert.equal(sec.sev, "high");
  assert.match(sec.desc, /line 46: token = \*\*\*\*[\s\S]*line 90: t2 = \*\*\*\*/);
  const cf = rows.find((r) => /config/.test(r.pluginId));
  assert.equal(cf.sol, "Add USER");
  assert.match(cf.desc, /Run as non-root\. Specify a USER \(Dockerfile line 1\)/);
});

await check("I14: Trivy's old array layout and Kubernetes report import as Trivy, one asset per resource", async () => {
  const old = [{ Target: "alpine:3.10 (alpine 3.10.2)", Type: "alpine", Vulnerabilities: [{ VulnerabilityID: "CVE-2019-14697", PkgName: "musl", InstalledVersion: "1.1.22-r2", FixedVersion: "1.1.22-r3", Severity: "CRITICAL" }] }];
  const r1 = core.parseScanText("old.json", JSON.stringify(old));
  assert.equal(r1.tool, "Trivy", "was generic JSON");
  assert.equal(r1.rows[0].sev, "critical");
  const k8s = { ClusterName: "prod", Resources: [{ Namespace: "web", Kind: "Deployment", Name: "api", Results: [{ Target: "nginx:1.19", Vulnerabilities: [{ VulnerabilityID: "CVE-2021-23017", PkgName: "nginx", InstalledVersion: "1.19.0", Severity: "HIGH" }] }] },
    { Namespace: "db", Kind: "StatefulSet", Name: "pg", Results: [{ Target: "postgres:13", Vulnerabilities: [{ VulnerabilityID: "CVE-2021-3393", PkgName: "postgresql", InstalledVersion: "13.1", Severity: "MEDIUM" }] }] }] };
  const r2 = core.parseScanText("k8s.json", JSON.stringify(k8s));
  assert.equal(r2.rows.length, 2);
  assert.deepEqual(r2.rows.map((x) => x.host).sort(), ["prod/db/statefulset/pg", "prod/web/deployment/api"]);
});

await check("I13/I15: a file skipped for missing columns imports nothing; a clean scan can still be imported", async () => {
  const junk = { name: "x.json", rows: [{ name: "[object Object]", host: "unknown-host" }], tool: "Custom JSON", map: { name: "a" } };
  const clean = { name: "c.nessus", rows: [], tool: "Tenable Nessus", clean: true };
  assert.deepEqual(ssr.importable([junk, clean]).map((f) => f.name), ["c.nessus"], "the skipped file was imported");
});

await check("I3: a CSV's scan date isn't read from a count column (Qualys Times Detected); Last Detected is used", async () => {
  assert.equal(core.isoDay("1"), null, "a bare count isn't a date (was 2001-01-01)");
  assert.equal(core.isoDay("12"), null);
  const h = ["IP", "QID", "Title", "First Detected", "Last Detected", "Times Detected"];
  const d = [{ IP: "10.0.0.1", QID: "1", Title: "t", "First Detected": "01/10/2014 10:00", "Last Detected": "02/03/2014 10:00", "Times Detected": "3" }];
  assert.equal(ssr.fileDate(h, d), "2014-02-03");
});

await check("I4: Qualys CSV Threat, Impact and Results become the description", async () => {
  const h = ["IP", "QID", "Title", "Severity", "Solution", "Threat", "Impact", "Results", "CVE ID"];
  const det = ssr.detectTool(h);
  const map = ssr.presetMap(det.preset.map, h);
  const r = core.rowsFromTable(h, [{ IP: "10.0.0.1", QID: "38173", Title: "SSL Certificate - Signature Verification Failed", Severity: "2", Solution: "Renew it", Threat: "The certificate isn't trusted.", Impact: "MITM possible.", Results: "Certificate #0 CN=x", "CVE ID": "CVE-2020-0001" }], map, det.preset.tool)[0];
  assert.match(r.desc, /^The certificate isn't trusted\. Impact: MITM possible\. Evidence: Certificate #0 CN=x$/, "was 'No description in the export.'");
  assert.deepEqual(r.cves, ["CVE-2020-0001"]);
});

await check("I11: a CSV with title lines before the header row (Qualys VMDR) imports", async () => {
  const csv = '"Scan Results"\n"Acme Corp","2026-02-03"\n\n"IP","DNS","QID","Title","Severity","Solution"\n"10.0.0.1","a","38173","SSL issue","2","Renew"\n"10.0.0.2","b","38174","Other","3","Fix"\n';
  const r = core.parseScanText("vmdr.csv", csv);
  assert.deepEqual(r.headers, ["IP", "DNS", "QID", "Title", "Severity", "Solution"], "header row found (was the title line)");
  assert.equal(r.data.length, 2);
});

await check("I16: a Tenable VM CSV (; separated, dotted headers) reads definition.severity and the plugin ID", async () => {
  const csv = "asset.name;asset.ipv4;definition.id;definition.name;severity;definition.severity;definition.solution;definition.description;port;protocol\nweb1;10.0.0.9;19506;Nessus Scan Information;Low;Info;n/a;Info about the scan;0;tcp\nweb1;10.0.0.9;97833;MS17-010;Low;Critical;Patch;SMB flaw;445;tcp\n";
  const r = core.parseScanText("tvm.csv", csv);
  const det = ssr.detectTool(r.headers);
  assert.ok(det, "recognised");
  const rows = core.rowsFromTable(r.headers, r.data, ssr.presetMap(det.preset.map, r.headers), det.preset.tool);
  const ms = rows.find((x) => /MS17/.test(x.name));
  assert.equal(ms.sev, "critical", "was Low from the severity column");
  assert.equal(ms.pluginId, "nessus:97833", "same rule ID as a .nessus import");
  assert.equal(ms.host, "10.0.0.9");
});

await check("T12: CVE IDs in ZAP references are recorded", async () => {
  const z = { site: [{ "@name": "http://t.example", "@host": "t.example", "@port": "80", alerts: [{ pluginid: "10003", alertRef: "10003", alert: "Vulnerable JS Library", riskcode: "2", desc: "jquery 3.3.1", solution: "Upgrade", reference: "<p>https://nvd.nist.gov/vuln/detail/CVE-2019-11358</p><p>https://nvd.nist.gov/vuln/detail/CVE-2020-11022</p>", instances: [{ uri: "http://t.example/js/jquery.js" }] }] }] };
  const r = core.parseScanText("zap.json", JSON.stringify(z)).rows[0];
  assert.deepEqual(r.cves.slice().sort(), ["CVE-2019-11358", "CVE-2020-11022"], "was none");
});

await check("T13: an OSV advisory with no severity is Medium like Trivy and Grype, unless it's informational (unmaintained)", async () => {
  const o = { results: [{ source: { path: "/app/Cargo.lock", type: "lockfile" }, packages: [{ package: { name: "foo", version: "1.0.0", ecosystem: "crates.io" },
    vulnerabilities: [{ id: "RUSTSEC-2024-0001", summary: "Memory corruption", affected: [] }, { id: "RUSTSEC-2024-0002", summary: "foo is unmaintained", database_specific: { informational: "unmaintained" }, affected: [] }],
    groups: [{ ids: ["RUSTSEC-2024-0001"] }, { ids: ["RUSTSEC-2024-0002"] }] }] }] };
  const rows = core.parseScanText("osv.json", JSON.stringify(o)).rows;
  const flaw = rows.find((r) => /RUSTSEC-2024-0001/.test(r.pluginId)), info = rows.find((r) => /RUSTSEC-2024-0002/.test(r.pluginId));
  assert.equal(flaw.sev, "medium", "was info");
  assert.match(flaw.desc, /No severity in the file/);
  assert.equal(info.sev, "info");
  const o2 = JSON.parse(JSON.stringify(o)); o2.results[0].packages[0].vulnerabilities[1] = { id: "RUSTSEC-2024-0002", summary: "`foo` is unmaintained", affected: [] };
  assert.equal(core.parseScanText("osv.json", JSON.stringify(o2)).rows.find((r) => /0002/.test(r.pluginId)).sev, "info", "an unmaintained notice without the flag");
});

await check("T14: OpenVAS results below Greenbone's 70% detection quality are labelled, with the QoD kept", async () => {
  const res = (oid, q, ty) => `<result id="r${oid}"><name>N${oid}</name><host>10.0.0.5</host><port>80/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.${oid}"><name>Flaw ${oid}</name><cvss_base>7.5</cvss_base></nvt><threat>High</threat><severity>7.5</severity><qod><value>${q}</value><type>${ty}</type></qod><description>d</description></result>`;
  const rows = core.parseScanText("ov.xml", `<report><results>${res(1, 30, "remote_banner_unreliable")}${res(2, 80, "remote_banner")}</results></report>`).rows;
  const low = rows.find((r) => /\.1$/.test(r.pluginId)), ok = rows.find((r) => /\.2$/.test(r.pluginId));
  assert.match(low.name, /low detection quality/i, "was shown like a confirmed result");
  assert.match(low.desc, /Detection quality \(QoD\) 30% \(remote_banner_unreliable\)/);
  assert.equal(ok.name, "Flaw 2");
  assert.equal(low.sev, "high", "severity kept: nothing hidden");
});

await check("T15: Nessus TCP and UDP results of one plugin and port stay separate", async () => {
  const it = (proto, out) => `<ReportItem port="53" svc_name="dns" protocol="${proto}" severity="2" pluginID="12217" pluginName="DNS Server Cache Snooping"><description>d</description><plugin_output>${out}</plugin_output></ReportItem>`;
  const doc = (items) => `<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.1">${items}</ReportHost></Report></NessusClientData_v2>`;
  const both = core.parseScanText("a.nessus", doc(it("tcp", "over tcp") + it("udp", "over udp"))).rows;
  assert.equal(new Set(both.map((r) => core.fingerprint ? core.fingerprint(r) : r.pluginId)).size, 2, "were merged into one");
  const udp = both.find((r) => /udp/.test(r.pluginId));
  assert.equal(udp.prevPluginId, undefined, "with a TCP twin, saved notes stay on the TCP finding");
  const alone = core.parseScanText("b.nessus", doc(it("udp", "over udp"))).rows[0];
  assert.equal(alone.prevPluginId, "nessus:12217", "a UDP-only finding brings its saved notes along");
});

await check("T10: words inside < > that aren't HTML formatting are kept", async () => {
  assert.equal(core.strip("Use the <code>--workspace <value></code> option, then pick an <option> from <select>."), "Use the --workspace <value> option, then pick an <option> from <select>.");
  assert.equal(core.strip("<p>Payload <b>x</b></p><br/>end"), "Payload x end", "formatting tags still removed");
});

await check("T11: a Snyk description isn't cut at 1,200 characters", async () => {
  const long = "Overview. " + "x".repeat(3000) + " The end.";
  const j = { vulnerabilities: [{ id: "SNYK-JS-A-1", title: "Bad", packageName: "a", version: "1.0.0", severity: "high", description: long, from: ["app@1", "a@1.0.0"], identifiers: { CVE: [] } }], projectName: "app", packageManager: "npm", ok: false, path: "/p" };
  const r = core.parseScanText("snyk.json", JSON.stringify(j)).rows[0];
  assert.match(r.desc, /The end\.$/, "was cut mid-text");
});

await check("T16: HTML entities in scanner text are decoded after tags are removed", async () => {
  assert.equal(core.strip("<p>The payload <b>&lt;script&gt;alert(1)&lt;/script&gt;</b> was &quot;reflected&quot; &amp; ran&#39;s &#x41;</p>"), 'The payload <script>alert(1)</script> was "reflected" & ran\'s A');
});

await check("T9: Grype weakness codes (vulnerability.cwes and related vulnerabilities' cwes) are read", async () => {
  const g = { descriptor: { name: "grype" }, source: { type: "image", target: { userInput: "app:1" } }, matches: [
    { vulnerability: { id: "GHSA-qppj-fm5r-hxr3", severity: "High", cvss: [], description: "HTTP/2 rapid reset", cwes: [{ cve: "CVE-2023-44487", cwe: "CWE-400", type: "Secondary" }] },
      relatedVulnerabilities: [{ id: "CVE-2023-44487", cwes: [{ cwe: "CWE-770" }] }], artifact: { name: "golang.org/x/net", version: "0.8.0" } } ] };
  const r = core.parseScanText("grype.json", JSON.stringify(g)).rows[0];
  assert.deepEqual(r.cwe.slice().sort(), ["CWE-400", "CWE-770"], "was empty");
});

await check("T8/I1: OpenVAS summary, insight, impact, affected and detection method are read from nvt tags, and a fix given only there", async () => {
  const res = (host, hn, desc) => `<result id="r"><name>SSL/TLS: Report Vulnerable Cipher Suites for HTTPS</name><host>${host}<hostname>${hn}</hostname></host><port>443/tcp</port>
    <nvt oid="1.3.6.1.4.1.25623.1.0.108031"><name>SSL/TLS: Report Vulnerable Cipher Suites for HTTPS</name><cvss_base>5.0</cvss_base>
    <tags>cvss_base_vector=AV:N/AC:L/Au:N/C:P/I:N/A:N|summary=This routine reports all SSL/TLS cipher suites accepted by a service.|solution=Change the configuration so that it does not accept the listed cipher suites.|insight=64-bit block cipher 3DES vulnerable to the SWEET32 attack (CVE-2016-2183).|affected=Services accepting vulnerable SSL/TLS cipher suites via HTTPS.|impact=An attacker may decrypt traffic.|vuldetect=Checks previously collected cipher suites.|solution_type=Mitigation|qod_type=remote_app</tags></nvt>
    <threat>Medium</threat><severity>5.0</severity><description>${desc}</description></result>`;
  const one = core.parseScanText("ov.xml", `<report><results>${res("10.0.0.5", "", "'Vulnerable' cipher suites accepted by this service: TLS_RSA_WITH_3DES_EDE_CBC_SHA")}</results></report>`).rows[0];
  assert.match(one.desc, /^This routine reports all SSL\/TLS cipher suites/, "summary first (was only the test output)");
  assert.match(one.desc, /Detection result: 'Vulnerable' cipher suites accepted by this service: TLS_RSA_WITH_3DES_EDE_CBC_SHA/);
  assert.match(one.desc, /Insight: 64-bit block cipher 3DES/);
  assert.match(one.desc, /Impact: An attacker may decrypt traffic/);
  assert.match(one.desc, /Affected: Services accepting/);
  assert.match(one.desc, /Detection method: Checks previously collected/);
  assert.match(one.sol, /^Change the configuration/, "fix from the tags (was 'See vendor guidance.')");
  assert.match(one.sol, /Solution type: Mitigation/);
  const empty = core.parseScanText("ov.xml", `<report><results>${res("10.0.0.6", "", "")}</results></report>`).rows[0];
  assert.ok(!/No description in the export/.test(empty.desc), "summary stands in when the test output is empty");
  /* virtual hosts: the advisory text once, each hostname's own result kept */
  const vh = core.parseScanText("ov.xml", `<report><results>${res("10.0.0.7", "a.example", "cipher A")}${res("10.0.0.7", "b.example", "cipher B")}</results></report>`).rows;
  assert.equal(vh.length, 1);
  assert.equal((vh[0].desc.match(/This routine reports/g) || []).length, 1, "summary not repeated per host");
  assert.match(vh[0].desc, /a\.example\] cipher A/);
  assert.match(vh[0].desc, /b\.example\] cipher B/);
});

await check("T6: Nmap vulners scores set the port's CVSS and severity, and its *EXPLOIT* marks are kept", async () => {
  const vout = (lines) => "&#xa;  cpe:/a:x:y:1: &#xa;" + lines.map((l) => "    &#x9;" + l.join("&#x9;")).join("&#xa;");
  const xml = `<nmaprun><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="4.7p1"/><script id="vulners" output="${vout([
      ["95499236-C9FE-56A6-9D7D-E943A24B633A", "10.0", "https://vulners.com/githubexploit/95499236", "*EXPLOIT*"],
      ["CVE-2023-38408", "9.8", "https://vulners.com/cve/CVE-2023-38408"],
      ["CVE-2016-1908", "7.5", "https://vulners.com/cve/CVE-2016-1908", "*EXPLOIT*"]])}"/></port>
    <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18"/><script id="vulners" output="${vout([
      ["CVE-2021-3618", "5.8", "https://vulners.com/cve/CVE-2021-3618"],
      ["CVE-2009-4487", "4.3", "https://vulners.com/cve/CVE-2009-4487"]])}"/></port>
  </ports></host></nmaprun>`;
  const rows = core.parseScanText("n.xml", xml).rows;
  const ssh = rows.find((r) => r.port === 22), web = rows.find((r) => r.port === 80);
  assert.equal(ssh.cvss, 9.8, "top CVE score (was none)");
  assert.equal(ssh.sev, "critical", "was high");
  assert.match(ssh.desc, /2 public exploits/i);
  assert.match(ssh.desc, /CVE-2023-38408/);
  assert.equal(web.cvss, 5.8);
  assert.equal(web.sev, "medium", "was high");
  assert.deepEqual(web.cves.sort(), ["CVE-2009-4487", "CVE-2021-3618"], "every CVE kept");
  assert.equal(ssh.pluginId, "nmap:22/tcp:ssh:CVE-2016-1908,CVE-2023-38408", "identity unchanged");
});

await check("T5: scan dates are read from Wapiti infos.date, CycloneDX metadata.timestamp, Nikto JSON start_time and OpenVAS with an empty outer creation_time", async () => {
  const wap = { infos: { target: "http://t.example/", date: "Tue, 01 Dec 2026 11:13:48 +0000" }, vulnerabilities: { "SQL Injection": [{ method: "GET", path: "/a", info: "x", level: 3, parameter: "id" }] }, anomalies: {} };
  assert.equal(core.parseScanText("w.json", JSON.stringify(wap)).scanDate, "2026-12-01", "Wapiti");
  const cdx = { bomFormat: "CycloneDX", specVersion: "1.5", metadata: { timestamp: "2023-06-01T09:00:00Z", component: { name: "app" } },
    components: [{ "bom-ref": "pkg:npm/lodash@4.17.20", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" }],
    vulnerabilities: [{ id: "CVE-2021-23337", ratings: [{ severity: "high" }], affects: [{ ref: "pkg:npm/lodash@4.17.20" }] }] };
  assert.equal(core.parseScanText("bom.json", JSON.stringify(cdx)).scanDate, "2023-06-01", "CycloneDX");
  const nik = [{ host: "t.example", ip: "10.0.0.1", port: "80", start_time: "2026-11-06 01:42:25 -0500", vulnerabilities: [{ id: "999", method: "GET", url: "/x", msg: "Server banner leaks version" }] }];
  assert.equal(core.parseScanText("n.json", JSON.stringify(nik)).scanDate, "2026-11-06", "Nikto JSON");
  const ov = `<get_reports_response status="200"><report id="a"><creation_time/><modification_time/><report id="a"><scan_start>2020-05-13T06:33:04Z</scan_start><creation_time>2020-05-13T06:51:57Z</creation_time><results><result id="r"><name>Test</name><host>10.0.0.5</host><port>80/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>Test</name><cvss_base>5.0</cvss_base></nvt><threat>Medium</threat><severity>5.0</severity><description>d</description></result></results></report></report></get_reports_response>`;
  assert.equal(core.parseScanText("ov.xml", ov).scanDate, "2020-05-13", "OpenVAS: first non-empty date");
});

await check("T4/LB9: files uploaded together become one scan per day they're dated, oldest first; undated files are a scan of their own on the newest day", async () => {
  const f = (name, scanDate) => ({ name, scanDate, rows: [] });
  const files = [f("feb.nessus", "2026-02-10"), f("jan.xml", "2025-01-05"), f("nodate.csv", null), f("feb2.json", "2026-02-10"), f("future.xml", "2099-01-01")];
  const g = ssr.scanGroups(files, null, "2026-03-01");
  assert.deepEqual(g.map((x) => x.date), ["2025-01-05", "2026-02-10", "2026-02-10"], "was one scan dated 2026-02-10 for all");
  assert.deepEqual(g[0].files.map((x) => x.name), ["jan.xml"]);
  /* LB9: undated and future-dated files don't join a real scan (that mixed every undated report into "latest scan") */
  assert.deepEqual(g[1].files.map((x) => x.name), ["nodate.csv", "future.xml"], "undated files: their own scan, before the newest dated one");
  assert.deepEqual(g[2].files.map((x) => x.name), ["feb.nessus", "feb2.json"], "the newest dated scan stays the latest");
  assert.equal(g.reduce((n, x) => n + x.files.length, 0), files.length, "no file left out");
  const one = ssr.scanGroups(files, "2026-01-01", "2026-03-01");
  assert.equal(one.length, 1, "a date picked by hand keeps one scan");
  assert.equal(one[0].date, "2026-01-01");
  assert.deepEqual(ssr.scanGroups([f("a", null)], null, "2026-03-01").map((x) => x.date), ["2026-03-01"], "no dates: today");
});

await check("N17: OpenVEX statements naming a flaw by GHSA, GO or RUSTSEC ID (and their CVE aliases) are read and applied", async () => {
  const vex = { "@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", author: "a", timestamp: "2026-03-01T00:00:00Z", version: 1, statements: [
    { vulnerability: { name: "GHSA-c7hr-j4mj-j2w6" }, products: [{ "@id": "pkg:npm/jsonwebtoken@0.4.0" }], status: "not_affected", justification: "vulnerable_code_not_in_execute_path" },
    { vulnerability: { name: "GO-2022-0969", aliases: ["CVE-2022-27664", "GHSA-69cg-p879-7622"] }, products: [{ "@id": "pkg:golang/golang.org/x/net@0.0.1" }], status: "not_affected", justification: "vulnerable_code_not_present" },
    { vulnerability: { name: "RUSTSEC-2023-0071" }, products: [{ "@id": "pkg:cargo/rsa@0.9.6" }], status: "affected" },
    { vulnerability: { name: "CVE-2021-44228" }, products: [{ "@id": "pkg:maven/log4j-core@2.14.1" }], status: "not_affected", justification: "component_not_present" } ] };
  const st = core.parseOpenVex(vex);
  assert.equal(st.length, 4, "every statement read (was 1)");
  const g = st.find((v) => v.cve === "GHSA-C7HR-J4MJ-J2W6");
  const grypeRow = { tool: "Grype", host: "app", name: "jsonwebtoken 0.4.0 · GHSA-c7hr-j4mj-j2w6", pluginId: "grype:GHSA-c7hr-j4mj-j2w6:jsonwebtoken", cves: [], desc: "" };
  assert.ok(core.vexMatches(g, grypeRow), "GHSA statement applies to the Grype finding that names it");
  const go = st.find((v) => v.cve === "GO-2022-0969");
  const trivyRow = { tool: "Trivy", host: "img", name: "golang.org/x/net 0.0.1 · net/http: handle server errors", pluginId: "trivy:CVE-2022-27664:golang.org/x/net", cves: ["CVE-2022-27664"], desc: "" };
  assert.ok(core.vexMatches(go, trivyRow), "matched through its CVE alias");
  assert.ok(!core.vexMatches(g, { ...grypeRow, pluginId: "grype:GHSA-c7hr-j4mj-j2w7:jsonwebtoken", name: "jsonwebtoken 0.4.0 · GHSA-c7hr-j4mj-j2w7" }), "another advisory doesn't match");
  /* a finding naming several installed versions (N3) is closed only by a statement covering all of them */
  const multi = { ...grypeRow, name: "jsonwebtoken 0.1.0, 0.4.0 · GHSA-c7hr-j4mj-j2w6" };
  assert.ok(!core.vexMatches(g, multi), "0.4.0 not affected leaves 0.1.0 open");
  assert.ok(!core.vexMatches({ ...g, product: "pkg:npm/jsonwebtoken@0.1.0" }, multi), "nor does 0.1.0 alone");
  assert.ok(core.vexMatches({ ...g, product: "pkg:npm/jsonwebtoken" }, multi), "an unversioned statement covers every version");
  const cv = st.find((v) => v.cve === "CVE-2021-44228");
  assert.ok(core.vexMatches(cv, { tool: "Trivy", host: "img", name: "log4j-core 2.14.1 · Log4Shell", pluginId: "trivy:CVE-2021-44228:log4j-core", cves: ["CVE-2021-44228"], desc: "" }), "CVE statements as before");
});

await check("T3: Nmap host scripts that say VULNERABLE (MS17-010, MS08-067) become findings; false, errors and NOT VULNERABLE don't", async () => {
  const x = (s) => s.replace(/\n/g, "&#xa;");
  const nm = core.parseScanText("nm4.xml", '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap --script vuln 10.0.0.9" start="1766700000"><host><address addr="10.0.0.9" addrtype="ipv4"/><ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports><hostscript>'
    + '<script id="smb-vuln-ms17-010" output="' + x("\n  VULNERABLE:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n    State: VULNERABLE\n    IDs:  CVE:CVE-2017-0143\n    Risk factor: HIGH\n      A critical remote code execution vulnerability exists.") + '"/>'
    + '<script id="smb-vuln-ms08-067" output="' + x("\n  VULNERABLE:\n  Microsoft Windows system vulnerable to remote code execution (MS08-067)\n    State: VULNERABLE\n    IDs:  CVE:CVE-2008-4250\n          The Server service allows remote code execution.") + '"/>'
    + '<script id="smb-vuln-regsvc-dos" output="' + x("\n  VULNERABLE:\n  Service regsvc in Microsoft Windows systems vulnerable to denial of service\n    State: VULNERABLE\n      Null pointer dereference.") + '"/>'
    + '<script id="smb-vuln-ms10-054" output="false"/><script id="smb-vuln-ms10-061" output="ERROR: Script execution failed (use -d to debug)"/>'
    + '<script id="smb-vuln-cve2009-3103" output="' + x("\n  NOT VULNERABLE:\n  SMBv2 negotiation\n    State: NOT VULNERABLE\n    IDs:  CVE:CVE-2009-3103") + '"/>'
    + '</hostscript></host><runstats><finished time="1766700100" exit="success"/></runstats></nmaprun>');
  const by = (c) => nm.rows.find((r) => (r.cves || []).includes(c));
  const ms17 = by("CVE-2017-0143"), ms08 = by("CVE-2008-4250");
  assert.ok(ms17 && ms08, "both CVEs are findings");
  assert.equal(ms17.host, "10.0.0.9");
  assert.match(ms17.name, /ms17-010/i);
  assert.equal(ms17.sev, "high");
  assert.equal(ms08.sev, "high");
  assert.notEqual(core.fingerprint(ms17), core.fingerprint(ms08), "two findings, not one");
  const dos = nm.rows.find((r) => /regsvc/i.test(r.name));
  assert.ok(dos, "a VULNERABLE script without a CVE is a finding too");
  assert.ok(!nm.rows.some((r) => (r.cves || []).includes("CVE-2009-3103")), "NOT VULNERABLE is not a finding");
  assert.equal(nm.rows.length, 4, "the open port plus three vulnerabilities");
});

console.log(`\nModule 1 suite complete: ${passed} passed, ${failed} failed.`);
if (failed > 0) process.exit(1);

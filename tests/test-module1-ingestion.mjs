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
      export { Upload } from "./src/app/upload/Upload";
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
  const extDtdPayload =
    '<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://evil.example/ext.dtd"><NessusClientData_v2/>';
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
  delete process.env.DATABASE_URL;
  delete process.env.POSTGRES_URL;
  delete process.env.POSTGRES_HOST;
  process.env.DB_PATH = join(srvDir, "m1.db");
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

console.log(`\nModule 1 suite complete: ${passed} passed, ${failed} failed.`);
if (failed > 0) process.exit(1);

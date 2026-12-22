/**
 * tests/test-redaction-leak.mjs
 *
 * Regression check: raw IPv4/IPv6/email from a finding must never reach a provider prompt,
 * the remediation output or the stored traces. The original leak: the client sent the engine
 * `key` (host|port|pluginId) unredacted, the server used it as the finding id, and the
 * remediation/evaluator prompts and ticket markdown carried it to the cloud.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { build } from "esbuild";

import { clearAdapterCache } from "../server/agents/providers/adapter.mjs";
import { triageFinding } from "../server/agents/orchestrator.mjs";

const RAW_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|fe80::1/;

const INTEL = {
  cves: {
    "CVE-2021-44228": {
      cveId: "CVE-2021-44228",
      cvss: 10,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      cwes: ["CWE-502"],
      description: "Log4j JNDI RCE",
    },
  },
  epss: { "CVE-2021-44228": { epss: 0.97, percentile: 0.99 } },
  kev: { "CVE-2021-44228": { cveId: "CVE-2021-44228", knownRansomwareCampaignUse: "Known" } },
  exploits: { "CVE-2021-44228": [{ source: "exploit-db", id: "50592" }] },
};

function leakyFinding() {
  return {
    id: "10.20.30.40|8009|10028",
    key: "10.20.30.40|8009|10028",
    title: "Apache Log4j2 RCE on 10.20.30.40",
    severity: "critical",
    cvss: 10,
    cves: ["CVE-2021-44228"],
    host: "10.20.30.40",
    asset_ref: "10.20.30.40",
    port: 8009,
    service: "ajp13",
    description: "Reachable at 10.20.30.40 and fe80::1; owner admin@corp.example.com.",
    solution: "Upgrade Log4j2 to 2.17.1. Contact admin@corp.example.com.",
  };
}

let failed = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`  ✓ ${name}`);
  } catch (err) {
    failed++;
    console.error(`  ✗ ${name}\n    ${err ? err.stack || err.message : err}`);
  }
}

function assertClean(label, value) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  const m = text.match(RAW_RE);
  assert.equal(m, null, `${label} leaked ${m && m[0]}`);
}

console.log("Redaction leak checks");

await check("local-fallback remediation + cloud evaluator: no raw IP/email in prompts, output or traces", async () => {
  clearAdapterCache();
  const prompts = [];
  const res = await triageFinding(leakyFinding(), {
    mockIntel: INTEL,
    force: true,
    maxRetries: 1,
    assetContext: { exposure: "internet", sensitivity: "critical" },
    remediationMockHandler: async (req) => {
      prompts.push(req.system + "\n" + req.prompt);
      throw new Error("provider down");
    },
    evaluatorMockHandler: async (req) => {
      prompts.push(req.system + "\n" + req.prompt);
      return JSON.stringify({ passed: false, reasons: ["force a retry"], hallucinatedCves: [] });
    },
  });
  assert.ok(prompts.length >= 2, "provider mocks were called");
  prompts.forEach((p, i) => assertClean(`prompt ${i}`, p));
  assertClean("remediation", res.remediation);
  assertClean("traces", res.traces);
  assertClean("findingId", res.findingId);
});

await check("cloud remediation: no raw IP/email in the generator prompt or its output", async () => {
  clearAdapterCache();
  const prompts = [];
  const res = await triageFinding(leakyFinding(), {
    mockIntel: INTEL,
    force: true,
    maxRetries: 0,
    assetContext: { exposure: "internet", sensitivity: "critical" },
    mockHandler: async (req) => {
      prompts.push(req.system + "\n" + req.prompt);
      if (/Adversarial Security Verification Critic/.test(req.system)) {
        return JSON.stringify({ passed: true, reasons: [], hallucinatedCves: [] });
      }
      return JSON.stringify({
        status: "ok",
        summary: "Upgrade Apache Log4j2 to 2.17.1 to fix CVE-2021-44228.",
        steps: ["Upgrade log4j-core to 2.17.1."],
        verification: "Re-scan.",
        ticketMarkdown: "### Fix",
        citedCves: ["CVE-2021-44228"],
        confidence: 0.9,
      });
    },
  });
  assert.ok(prompts.length >= 1);
  prompts.forEach((p, i) => assertClean(`prompt ${i}`, p));
  assertClean("remediation", res.remediation);
  assertClean("traces", res.traces);
});

await check("client redactFindings pseudonymises key/id (host|port|plugin)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vl-leak-"));
  try {
    const out = join(dir, "redaction.cjs");
    await build({
      entryPoints: ["src/lib/redaction.ts"],
      bundle: true,
      format: "cjs",
      platform: "node",
      outfile: out,
      logLevel: "error",
      tsconfig: "tsconfig.json",
    });
    const { redactFindings } = createRequire(import.meta.url)(out);
    const r = redactFindings([
      { key: "192.168.29.253|8009|10028", id: "192.168.29.253|8009|10028", host: "192.168.29.253", name: "x", desc: "y" },
      { key: "web01.corp.example.com|443|1", host: "web01.corp.example.com", name: "x", desc: "y" },
    ]);
    assertClean("key", r.findings[0].key);
    assertClean("id", r.findings[0].id);
    assert.match(r.findings[0].key, /^IP-[0-9A-F]{4}\|8009\|10028$/);
    assert.match(r.findings[1].key, /^HOST-[0-9A-F]{4}\|443\|1$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

if (failed) {
  console.error(`${failed} redaction leak check(s) failed`);
  process.exit(1);
}
console.log("All redaction leak checks passed");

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
import { scrubPii } from "../server/agents/providers/adapter.mjs";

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
    // BUG-P06-04 / -04b / -04c: secrets, the client's other names and the subnet never leave unmasked
    const s = redactFindings([
      {
        host: "app.client-corp.com",
        subnet: "10.9.8.0/24",
        name: "Default credentials",
        desc:
          "password: Hunter2Pass api_key=abcd1234efgh AKIAIOSFODNN7EXAMPLE Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlc2ln " +
          "Cookie: sid=abc -----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY----- see vpn.client-corp.com",
      },
    ]).findings[0];
    for (const leak of ["Hunter2Pass", "abcd1234efgh", "AKIAIOSFODNN7EXAMPLE", "eyJhbGci", "sid=abc", "MIIE", "vpn.client-corp.com"])
      assert.ok(!s.desc.includes(leak), leak + " leaked: " + s.desc);
    assertClean("subnet", s.subnet);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("server scrub: secrets go, versions and package names stay (BUG-P06-04, BUG-P06-02)", () => {
  const out = scrubPii(
    "password: hunter22 api_key=\"abcd1234efgh\" AKIAIOSFODNN7EXAMPLE Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlc2ln " +
      "Cookie: sid=abc; x=y\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n" +
      "postgres://app:s3cr3t@db/x ghp_abcdefghijklmnopqrstuvwxyz0123 Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MGFiY2RlZkdISUpLTE1OT1A 10.1.2.3",
  );
  for (const leak of ["hunter22", "abcd1234efgh", "AKIAIOSFODNN7EXAMPLE", "eyJhbGci", "sid=abc", "MIIE", "s3cr3t", "ghp_", "Zm9vYmFy", "10.1.2.3"])
    assert.ok(!out.includes(leak), leak + " leaked: " + out);
  const keep =
    "OpenJDK 1.8.0.292 on /usr/lib/x86_64-linux-gnu/libssl.so.1.1, Net::SSLeay, CVE-2021-44228, Apache Tomcat 9.0.41, author: Jane";
  assert.equal(scrubPii(keep), keep);
});

await check("AI1: password hashes, SNMP community strings, password 'x' and user / password are masked", () => {
  const cases = [
    ["root:$6$Ab1cD2eF$Xy9.z/abcdefghijklmnopqrstuvwxyz0123456789ABCDEF:19000:0:99999:7:::", "Xy9.z/abcdef"],
    ["msfadmin:$1$XN10Zj2c$Rt/zzCW3mLtUWA.ihZjA5/:14684:0:99999:7:::", "Rt/zzCW3"],
    ["svc:$2b$12$KIXQJbN0pYxqL8b7xQ1yUeWq5yZ8nOHq3o7mWkY9hJm1Yc2kVZ8Ka", "KIXQJbN0"],
    ["Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::", "31d6cfe0"],
    ["SNMP community : public", "public"],
    ["The remote SNMP server replies to the following default community strings :\n\n  - private\n  - s3cretcomm\n\nDisable it.", "s3cretcomm"],
    ['snmpwalk -c with community "s3cr3t"', "s3cr3t"],
    ["It accepts password 'Tr0ub4dor' for root", "Tr0ub4dor"],
    ["Credentials: admin / Passw0rd!", "Passw0rd"],
    ["login tomcat/s3cretpw worked", "s3cretpw"],
  ];
  for (const [text, secret] of cases) {
    assert.ok(!scrubPii(text).includes(secret), secret + " leaked: " + scrubPii(text));
  }
  const keep = "Upgrade to 2.17.1 / 2.12.4. Community edition is fine. The account was locked / disabled. See /etc/passwd.";
  assert.equal(scrubPii(keep), keep);
});

await check("N-29: redacting 5,000 distinct hosts is linear (was 35 s, froze the upload tab)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vl-n29-"));
  const outFile = join(dir, "redaction.cjs");
  await build({ entryPoints: ["src/lib/redaction.ts"], bundle: true, format: "cjs", platform: "node", outfile: outFile, logLevel: "error", tsconfig: "tsconfig.json" });
  const { redactFindings } = createRequire(import.meta.url)(outFile);
  rmSync(dir, { recursive: true, force: true });
  const rows = [];
  for (let i = 0; i < 5000; i++)
    rows.push({ host: "10." + (i >> 16) + "." + ((i >> 8) & 255) + "." + (i & 255), port: i, name: "Finding " + i, desc: "seen on web" + i + ".corp.local", sev: "high" });
  const t = Date.now();
  const out = redactFindings(rows).findings;
  assert.ok(Date.now() - t < 5000, "took " + (Date.now() - t) + " ms");
  assert.ok(!/10\.0\.\d+\.\d+|corp\.local/.test(JSON.stringify(out)), "a host leaked");
  /* BUG-P06-22: past the 65,536 four-digit pseudonyms it still finishes (was > 10 min), each host unique */
  const big = [];
  for (let i = 0; i < 70000; i++)
    big.push({ host: "10." + (i >> 16) + "." + ((i >> 8) & 255) + "." + (i & 255), port: 1, name: "F", sev: "low" });
  const t2 = Date.now();
  const outBig = redactFindings(big).findings;
  assert.ok(Date.now() - t2 < 20000, "70k hosts took " + (Date.now() - t2) + " ms");
  assert.equal(new Set(outBig.map((f) => f.host)).size, 70000, "every host got its own pseudonym");
  assert.ok(outBig.every((f) => /^IP-[0-9A-F]{4}([0-9A-F]{2})?$/.test(f.host)), "pseudonym format");
});

if (failed) {
  console.error(`${failed} redaction leak check(s) failed`);
  process.exit(1);
}
console.log("All redaction leak checks passed");

import { requirePg } from "./pg.mjs";
requirePg("tests/test-module3-workflows.mjs");
/**
 * tests/test-module3-workflows.mjs
 *
 * Deterministic verification suite for Module 3: Automated Remediation & Approval Workflows
 *   [1] Cryptographic Token, HMAC & Retest Correlation Unit Tests (server/workflows/approval.mjs)
 *   [2] n8n Workflow JSON Validation (docker/n8n/workflows/*.json)
 *   [3] Live Server Workflow A, B, C E2E & RBAC Tests (server/server.mjs over an isolated Postgres database)
 *   [4] UI SSR Check (Priority.tsx & Retest.tsx via esbuild + ReactDOMServer.renderToStaticMarkup)
 */

import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { build } from "esbuild";

import {
  buildTicketPayload,
  correlateRetestFindings,
  evaluateSlaEscalation,
  mintDecisionToken,
  sha256Hex,
  signWebhookPayload,
  verifyDecisionToken,
  verifyWebhookSignature,
  isReplayedSignature,
} from "../server/workflows/approval.mjs";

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

console.log("================================================================================");
console.log("  VAPTLens Module 3 Verification Suite: Automated Workflows & n8n Approvals     ");
console.log("================================================================================");

const bundleDir = makeTempDir("vl-mod3-");
const coreOutPath = join(bundleDir, "mod3-core.cjs");
const ssrOutPath = join(bundleDir, "mod3-ssr.cjs");

await build({
  stdin: {
    contents: `
      export { redactFindings } from "./src/lib/redaction";
    `,
    resolveDir: process.cwd(),
    sourcefile: "mod3-core-entry.ts",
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
      export { Priority, approvalReasoning } from "./src/app/views/priority/Priority";
      export { Retest } from "./src/app/views/retest/Retest";
      export { approvalHistoryRows, remediationPlanRows } from "./src/app/views/report/utils";
      export { approvalNotices } from "./src/app/components/Inbox";
      export { splitFacts } from "./src/app/views/findings/Detail";
    `,
    resolveDir: process.cwd(),
    sourcefile: "mod3-ssr-entry.ts",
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

/* ============================================================================
 * SECTION 1: Cryptographic Token & HMAC Unit Tests
 * ============================================================================ */
console.log("\n--- Section 1: Cryptographic Token, HMAC & Correlation Unit Tests ---");

await check("TOKEN-01: mintDecisionToken + verifyDecisionToken handles valid, tampered, and expired tokens", async () => {
  const unitSecret = "unit-test-decision-secret";

  const appTok = mintDecisionToken({
    approvalId: "appr-unit-1",
    decision: "approved",
    ttlMs: 60_000,
    secret: unitSecret,
  });
  assert.ok(appTok.token && appTok.token.includes("."));
  assert.equal(appTok.tokenHash, sha256Hex(appTok.token));
  assert.ok(Date.parse(appTok.expiresAt) > Date.now());

  const okApp = verifyDecisionToken(appTok.token, unitSecret);
  assert.equal(okApp.ok, true);
  assert.equal(okApp.approvalId, "appr-unit-1");
  assert.equal(okApp.decision, "approved");
  assert.equal(okApp.tokenHash, appTok.tokenHash);

  const rejTok = mintDecisionToken({
    approvalId: "appr-unit-2",
    decision: "rejected",
    ttlMs: 60_000,
    secret: unitSecret,
  });
  const okRej = verifyDecisionToken(rejTok.token, unitSecret);
  assert.equal(okRej.ok, true);
  assert.equal(okRej.approvalId, "appr-unit-2");
  assert.equal(okRej.decision, "rejected");

  // Tampered signature must fail with reason "invalid"
  const [payloadB64, sigHex] = appTok.token.split(".");
  const flippedChar = sigHex[0] === "0" ? "1" : "0";
  const tamperedToken = `${payloadB64}.${flippedChar}${sigHex.slice(1)}`;
  assert.deepEqual(verifyDecisionToken(tamperedToken, unitSecret), {
    ok: false,
    reason: "invalid",
  });

  // Wrong secret must fail with reason "invalid"
  assert.deepEqual(verifyDecisionToken(appTok.token, "wrong-secret"), {
    ok: false,
    reason: "invalid",
  });

  // Malformed tokens must fail with reason "invalid"
  assert.deepEqual(verifyDecisionToken("malformed-token", unitSecret), {
    ok: false,
    reason: "invalid",
  });
  assert.deepEqual(verifyDecisionToken("", unitSecret), {
    ok: false,
    reason: "invalid",
  });

  // Expired token (ttlMs: -1000) must fail with reason "expired"
  const expTok = mintDecisionToken({
    approvalId: "appr-unit-exp",
    decision: "approved",
    ttlMs: -1000,
    secret: unitSecret,
  });
  assert.deepEqual(verifyDecisionToken(expTok.token, unitSecret), {
    ok: false,
    reason: "expired",
  });
});

await check("HMAC-01: signWebhookPayload + verifyWebhookSignature enforces secret, body integrity, and timestamp freshness", async () => {
  const whSecret = "unit-test-webhook-secret";
  const payload = { approvalId: "appr-hmac-1", decision: "approved", ts: 1765000000 };
  const signed = signWebhookPayload(payload, whSecret);

  assert.equal(typeof signed.rawBody, "string");
  assert.ok(signed.headers["X-VAPTLens-Signature"].startsWith("sha256="));
  assert.ok(/^\d+$/.test(signed.headers["X-VAPTLens-Timestamp"]));

  // Valid signature + fresh timestamp passes
  assert.equal(
    verifyWebhookSignature(
      signed.rawBody,
      signed.headers["X-VAPTLens-Signature"],
      signed.headers["X-VAPTLens-Timestamp"],
      whSecret,
    ),
    true,
  );

  // Wrong secret rejected
  assert.equal(
    verifyWebhookSignature(
      signed.rawBody,
      signed.headers["X-VAPTLens-Signature"],
      signed.headers["X-VAPTLens-Timestamp"],
      "wrong-webhook-secret",
    ),
    false,
  );

  // Modified body rejected
  assert.equal(
    verifyWebhookSignature(
      signed.rawBody.replace("approved", "rejected"),
      signed.headers["X-VAPTLens-Signature"],
      signed.headers["X-VAPTLens-Timestamp"],
      whSecret,
    ),
    false,
  );

  // Stale timestamp (> 300s skew) rejected even with valid HMAC over stale timestamp
  const staleTs = String(Math.floor(Date.now() / 1000) - 601);
  const staleSig =
    "sha256=" +
    createHmac("sha256", whSecret).update(`${staleTs}.${signed.rawBody}`, "utf8").digest("hex");
  assert.equal(
    verifyWebhookSignature(signed.rawBody, staleSig, staleTs, whSecret),
    false,
  );

  // BUG-P07-12: a signature without a timestamp is never accepted, and a replayed signature is spotted
  const noTsSig = "sha256=" + createHmac("sha256", whSecret).update(signed.rawBody, "utf8").digest("hex");
  assert.equal(verifyWebhookSignature(signed.rawBody, noTsSig, undefined, whSecret), false);
  assert.equal(isReplayedSignature(signed.headers["X-VAPTLens-Signature"]), false);
  assert.equal(isReplayedSignature(signed.headers["X-VAPTLens-Signature"]), true);

  // Missing or malformed signature header rejected
  assert.equal(verifyWebhookSignature(signed.rawBody, "", signed.headers["X-VAPTLens-Timestamp"], whSecret), false);
  assert.equal(verifyWebhookSignature(signed.rawBody, "sha256=not-hex", signed.headers["X-VAPTLens-Timestamp"], whSecret), false);
});

await check("CORRELATE-01: correlateRetestFindings detects still_open via (asset_ref, cve) or (asset_ref, title) and fixed when absent", async () => {
  const retestTarget = {
    asset_ref: "HOST-A1B2",
    cve_ids: ["CVE-2021-44228"],
    title: "Apache Log4j2 JNDI RCE",
  };

  // Match by (asset_ref, cve) even if title differs
  assert.equal(
    correlateRetestFindings(retestTarget, [
      { asset_ref: "HOST-A1B2", cves: ["CVE-2021-44228"], title: "Log4j Core Vulnerability" },
    ]),
    "still_open",
  );

  // Match by (asset_ref, normalized title) even if CVEs absent
  assert.equal(
    correlateRetestFindings(
      { asset_ref: "HOST-A1B2", cve_ids: [], title: "Apache Log4j2 JNDI RCE" },
      [{ asset_ref: "host-a1b2", cves: [], title: "  apache   log4j2  jndi rce " }],
    ),
    "still_open",
  );

  // Different asset_ref does not match -> fixed
  assert.equal(
    correlateRetestFindings(retestTarget, [
      { asset_ref: "HOST-Z999", cves: ["CVE-2021-44228"], title: "Apache Log4j2 JNDI RCE" },
    ]),
    "fixed",
  );

  // Empty scan or unrelated finding -> fixed
  assert.equal(correlateRetestFindings(retestTarget, []), "fixed");
  assert.equal(
    correlateRetestFindings(retestTarget, [
      { asset_ref: "HOST-A1B2", cves: ["CVE-2023-48795"], title: "OpenSSH Terrapin" },
    ]),
    "fixed",
  );

  // Ticket builder & SLA escalation helper sanity
  const tkt = buildTicketPayload({
    approval: { id: "abcdef123456", severity: "critical", title: "Log4j2 RCE", asset_ref: "HOST-A1B2" },
    finding: { cves: ["CVE-2021-44228"], cvss: 10.0 },
    remediation: { summary: "Upgrade Log4j2 to 2.17.1." },
  });
  assert.equal(tkt.externalRef, "VAPT-ABCDEF");
  assert.ok(tkt.bodyMarkdown.includes("CVE-2021-44228"));

  const nowMs = Date.parse("2026-12-05T12:00:00Z");
  const escalations = evaluateSlaEscalation(
    [
      { id: "sla-1", status: "open", severity: "critical", sla_due_at: "2026-12-03T00:00:00Z" },
      { id: "sla-2", status: "open", severity: "high", sla_due_at: "2026-12-06T00:00:00Z" },
      { id: "sla-3", status: "fixed", severity: "critical", sla_due_at: "2026-12-01T00:00:00Z" },
    ],
    nowMs,
    24,
  );
  assert.equal(escalations.length, 2);
  assert.equal(escalations[0].tier, "critical_breach");
  assert.equal(escalations[1].tier, "warning");
});

/* ============================================================================
 * SECTION 2: n8n Workflow JSON Validation
 * ============================================================================ */
console.log("\n--- Section 2: n8n Workflow JSON Validation ---");

await check("N8N-JSON-01: All 4 n8n workflow JSONs are valid, secret-free, documented, and have retry/error branches", async () => {
  const workflowFiles = [
    "critical-approval.json",
    "escalation.json",
    "retest-scheduler.json",
    "approval-outcome.json",
  ];
  const secretPatterns = [
    /\bsk-[A-Za-z0-9_-]{16,}\b/,
    /\bsk_live_[A-Za-z0-9]{12,}\b/,
    /\bghp_[A-Za-z0-9]{20,}\b/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
    /Bearer\s+[A-Za-z0-9._-]{16,}/i,
    /["'](?:api[_-]?key|password|secret)["']\s*:\s*["'][^"']{6,}["']/i,
  ];

  for (const file of workflowFiles) {
    const fullPath = join(process.cwd(), "docker", "n8n", "workflows", file);
    const raw = readFileSync(fullPath, "utf8");
    const wf = JSON.parse(raw);

    assert.ok(
      typeof wf.name === "string" && wf.name.includes("VAPTLens") && wf.name.length >= 12,
      `${file}: expected descriptive workflow name`,
    );
    assert.ok(
      typeof wf.description === "string" && wf.description.trim().length >= 20,
      `${file}: expected descriptive workflow description`,
    );
    assert.ok(Array.isArray(wf.nodes) && wf.nodes.length >= 5, `${file}: expected workflow nodes`);

    // Must contain stickyNote nodes with meaningful content
    const stickies = wf.nodes.filter((n) => n.type === "n8n-nodes-base.stickyNote");
    assert.ok(stickies.length >= 2, `${file}: expected >= 2 stickyNote nodes`);
    for (const st of stickies) {
      assert.ok(
        typeof st.name === "string" && st.name.trim().length > 0 &&
          typeof st.parameters?.content === "string" && st.parameters.content.trim().length > 10,
        `${file}: stickyNote "${st.name}" must have descriptive content`,
      );
    }

    // Zero hardcoded secrets / API keys
    for (const pat of secretPatterns) {
      assert.equal(
        pat.test(raw),
        false,
        `${file}: matched forbidden hardcoded secret pattern ${pat}`,
      );
    }

    // Node lookup & credential placeholder validation
    const nodeNames = new Set(wf.nodes.map((n) => n.name));
    assert.equal(nodeNames.size, wf.nodes.length, `${file}: duplicate node names found`);

    for (const node of wf.nodes) {
      if (node.credentials) {
        for (const [credType, credObj] of Object.entries(node.credentials)) {
          assert.ok(
            typeof credObj?.id === "string" && credObj.id.startsWith("REPLACE_WITH_"),
            `${file}: credential ${credType} on node "${node.name}" must use REPLACE_WITH_ placeholder`,
          );
        }
      }

      // External HTTP / SMTP nodes must have retryOnFail + onError: "continueErrorOutput" + error branch
      if (node.type === "n8n-nodes-base.emailSend" || node.type === "n8n-nodes-base.httpRequest") {
        assert.equal(
          node.retryOnFail,
          true,
          `${file}: node "${node.name}" must set retryOnFail: true`,
        );
        assert.ok(
          Number(node.maxTries) >= 2,
          `${file}: node "${node.name}" must set maxTries >= 2`,
        );
        assert.equal(
          node.onError,
          "continueErrorOutput",
          `${file}: node "${node.name}" must set onError: "continueErrorOutput"`,
        );
        const connMain = wf.connections?.[node.name]?.main;
        assert.ok(
          Array.isArray(connMain) && connMain.length >= 2 && Array.isArray(connMain[1]) && connMain[1].length > 0,
          `${file}: node "${node.name}" must wire its error output branch (main[1])`,
        );
      }
    }

    // All connection sources and targets must reference valid node names
    assert.ok(wf.connections && typeof wf.connections === "object", `${file}: missing connections object`);
    for (const [sourceName, outputs] of Object.entries(wf.connections)) {
      assert.ok(nodeNames.has(sourceName), `${file}: connection source "${sourceName}" does not exist in nodes`);
      for (const branchList of Object.values(outputs)) {
        assert.ok(Array.isArray(branchList));
        for (const edges of branchList) {
          assert.ok(Array.isArray(edges));
          for (const edge of edges) {
            assert.ok(
              nodeNames.has(edge.node),
              `${file}: connection target "${edge.node}" from "${sourceName}" does not exist in nodes`,
            );
          }
        }
      }
    }
  }
});

/* scripts/n8n-setup.sh against a fake `docker` on PATH: a failed step, a workflow left inactive or a webhook not
   registered ends it with a non-zero exit and no "n8n ready"; only a clean run says ready */
await check("WF-SETUP: n8n-setup.sh fails loudly on a failed step and checks the workflows are active", async () => {
  const { spawnSync } = await import("node:child_process");
  const { writeFileSync, chmodSync, readdirSync } = await import("node:fs");
  const bin = makeTempDir("vl-fakedocker-");
  const wfDir = new URL("../docker/n8n/workflows/", import.meta.url).pathname;
  const ids = readdirSync(wfDir).map((f) => JSON.parse(readFileSync(join(wfDir, f), "utf8")).id);
  /* FAIL_AT: a word of the step to fail; INACTIVE: an id list:workflow leaves out; BADHOOK: the probe fails */
  writeFileSync(
    join(bin, "docker"),
    `#!/bin/sh
args="$*"
case "$args" in *"ps --status"*) echo n8n; exit 0;; esac
if [ -n "$FAIL_AT" ]; then case "$args" in *"$FAIL_AT"*) echo "boom: $FAIL_AT" >&2; exit 3;; esac; fi
case "$args" in *"list:workflow"*) for i in $IDS; do [ "$i" = "$INACTIVE" ] || echo "$i"; done; exit 0;; esac
case "$args" in *"webhook/"*) [ -z "$BADHOOK" ] || { echo "webhook not registered: x" >&2; exit 1; }; exit 0;; esac
exit 0
`,
  );
  chmodSync(join(bin, "docker"), 0o755);
  const run = (env) =>
    spawnSync("sh", [new URL("../scripts/n8n-setup.sh", import.meta.url).pathname], {
      env: Object.assign({}, process.env, { PATH: bin + ":" + process.env.PATH, N8N_WEBHOOK_SECRET: "test-secret", IDS: ids.join(" "), FAIL_AT: "", INACTIVE: "", BADHOOK: "" }, env),
      encoding: "utf8",
      timeout: 30000,
    });
  for (const [why, env] of [
    ["import fails", { FAIL_AT: "import:credentials" }],
    ["copy fails", { FAIL_AT: " cp " }],
    ["restart fails", { FAIL_AT: "restart" }],
    ["a workflow is not active", { INACTIVE: ids.find((i) => i !== "vlErrorAlerts001") }],
    ["a webhook is not registered", { BADHOOK: "1" }],
  ]) {
    const r = run(env);
    assert.notEqual(r.status, 0, why + ": exit code");
    assert.ok(!/n8n ready/.test(r.stdout), why + ": must not say ready\n" + r.stdout);
    assert.match(r.stderr, /n8n setup FAILED/, why);
  }
  const ok = run({});
  assert.equal(ok.status, 0, "clean run: " + ok.stderr);
  assert.match(ok.stdout, /n8n ready/);
  /* the error-alerts workflow only has an Error Trigger: it is not required to be active */
  assert.equal(run({ INACTIVE: "vlErrorAlerts001" }).status, 0);
});

/* ============================================================================
 * SECTION 3: Live Server Workflow A, B, C E2E & RBAC Tests
 * ============================================================================ */
console.log("\n--- Section 3: Live Server Workflow A, B, C E2E & RBAC ---");

{
  const srvDir = makeTempDir("vl-m3-srv-");
  delete process.env.POSTGRES_URL;
  delete process.env.POSTGRES_HOST;
  process.env.VL_QUIET = "1";
  process.env.VL_TEST = "1";
  process.env.VL_OFFLINE = "1";
  process.env.N8N_WEBHOOK_SECRET = "vl-test-webhook-secret";

  /* stub n8n: the signed links only travel in the webhook payload (the approver's mail), never in the API reply */
  const n8nLinks = new Map();
  const n8nOutcomes = new Map();
  const n8nStub = createServer((rq, rs) => {
    let raw = "";
    rq.on("data", (c) => (raw += c));
    rq.on("end", () => {
      try {
        const p = JSON.parse(raw);
        if (p.approvalId && p.approveUrl) n8nLinks.set(p.approvalId, p);
        if (p.event === "approval_decided") n8nOutcomes.set(p.approvalId, p);
      } catch (_) {}
      rs.writeHead(200, { "content-type": "application/json" });
      rs.end('{"ok":true}');
    });
  });
  await new Promise((r) => n8nStub.listen(0, "127.0.0.1", r));
  n8nStub.unref();
  process.env.N8N_WEBHOOK_URL = "http://127.0.0.1:" + n8nStub.address().port + "/webhook/critical";
  process.env.N8N_OUTCOME_WEBHOOK_URL = "http://127.0.0.1:" + n8nStub.address().port + "/webhook/outcome";
  process.env.APPROVAL_NOTIFY_EMAIL = "secops-team@corp.example";

  const { handler, verifyAuditChain, q: dbq } = await import("../server/server.mjs");
  const srv = createServer(handler);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + srv.address().port;

  function makeClient() {
    const jar = new Map();
    return async (path, opts = {}) => {
      const headers = Object.assign({}, opts.headers || {});
      let body;
      if (opts.rawBody !== undefined) {
        body = opts.rawBody;
        if (!headers["content-type"]) headers["content-type"] = "application/json";
      } else if (opts.body !== undefined) {
        headers["content-type"] = "application/json";
        body = JSON.stringify(opts.body);
      }
      if (opts.method && opts.method !== "GET" && !headers.origin && !opts.omitOrigin) {
        headers.origin = base;
      }
      if (jar.size) {
        headers.cookie = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
      }
      const res = await fetch(base + path, {
        method: opts.method || (body !== undefined ? "POST" : "GET"),
        headers,
        body,
        redirect: opts.redirect || "follow",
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
      return { status: res.status, data, text };
    };
  }

  const admin = makeClient();
  const auditor = makeClient();
  const anon = makeClient();
  const PW = "VaptLens!M3Test#2026";

  await admin("/api/auth/setup", {
    method: "POST",
    body: { username: "m3admin", name: "M3 Admin", password: PW },
  });
  await admin("/api/users", {
    method: "POST",
    body: {
      username: "m3auditor",
      name: "M3 Auditor",
      role: "Security Auditor",
      password: PW,
      mustChange: false,
    },
  });
  await auditor("/api/auth/login", {
    method: "POST",
    body: { username: "m3auditor", password: PW },
  });

  // Seed redacted findings via POST /api/scans so retest CVE + title correlation works end-to-end
  const seedRaw = [
    {
      host: "web01.corp.local",
      port: 8080,
      sev: "critical",
      cvss: 10.0,
      cves: ["CVE-2021-44228"],
      tool: "Tenable Nessus",
      name: "Apache Log4j2 RCE",
      desc: "JNDI remote code execution in Log4j2.",
      fix: "Upgrade Apache Log4j2 to 2.17.1.",
    },
    {
      host: "ssh01.corp.local",
      port: 22,
      sev: "high",
      cvss: 7.5,
      cves: ["CVE-2023-48795"],
      tool: "Qualys",
      name: "OpenSSH Terrapin Prefix Truncation",
      desc: "Prefix truncation in SSH handshake.",
      fix: "Upgrade OpenSSH to 9.6p1.",
    },
    {
      host: "api01.corp.local",
      port: 443,
      sev: "critical",
      cvss: 9.1,
      cves: ["CVE-2024-0001"],
      tool: "Burp Suite",
      name: "SSRF in Metadata Proxy",
      desc: "Server-side request forgery.",
      fix: "Restrict egress to metadata endpoint.",
    },
  ];
  const seedRedacted = core.redactFindings(seedRaw, { salt: "wf-m3" });
  const seedScanRes = await admin("/api/scans", {
    method: "POST",
    body: {
      scanner: "Nessus + Qualys",
      label: "M3 Baseline Scan",
      scanDate: "2026-12-05",
      redactionStats: seedRedacted.stats,
      findings: seedRedacted.findings,
    },
  });
  assert.equal(seedScanRes.status, 201);
  const seededFindingsRes = await admin(`/api/findings?scanId=${seedScanRes.data.scanId}`);
  assert.equal(seededFindingsRes.status, 200);
  const finding1 = seededFindingsRes.data.find((f) => f.title.includes("Log4j2"));
  const finding2 = seededFindingsRes.data.find((f) => f.title.includes("Terrapin"));
  const finding3 = seededFindingsRes.data.find((f) => f.title.includes("SSRF"));
  assert.ok(finding1 && finding2 && finding3, "Expected all 3 seeded findings in DB");

  let approvalId1 = null;
  let retestId1 = null;

  await check("API-WF-AUTH-01: Unauthenticated (401) & Read-only Auditor RBAC (403) gates on workflow endpoints", async () => {
    assert.equal((await anon("/api/approvals")).status, 401);
    assert.equal(
      (await anon("/api/approvals/request", {
        method: "POST",
        body: { title: "Unauth", approverEmail: "mgr@example.com" },
      })).status,
      401,
    );
    assert.equal(
      (await anon("/api/approvals/webhook", {
        method: "POST",
        body: { approvalId: "missing", decision: "approved" },
      })).status,
      401,
    );
    assert.equal(
      (await anon("/api/approvals/webhook", {
        method: "POST",
        headers: {
          "x-vaptlens-signature": "sha256=" + "0".repeat(64),
          "x-vaptlens-timestamp": String(Math.floor(Date.now() / 1000)),
        },
        body: { approvalId: "missing", decision: "approved" },
      })).status,
      401,
    );
    assert.equal((await anon("/api/approvals/escalate", { method: "POST", body: {} })).status, 401);
    assert.equal((await anon("/api/retests/check", { method: "POST", body: {} })).status, 401);

    // Auditor can read GET /api/approvals (200) but gets 403 on mutating workflow routes
    assert.equal((await auditor("/api/approvals")).status, 200);
    assert.equal(
      (await auditor("/api/approvals/request", {
        method: "POST",
        body: { title: "Blocked", approverEmail: "mgr@example.com" },
      })).status,
      403,
    );
    assert.equal((await auditor("/api/approvals/escalate", { method: "POST", body: {} })).status, 403);
    assert.equal((await auditor("/api/retests/check", { method: "POST", body: {} })).status, 403);
  });

  await check("WF-A-APPROVE-01: Signed approval creates ticket + scheduled retest, logs audit/execution, and rejects replay (409)", async () => {
    const reqRes = await admin("/api/approvals/request", {
      method: "POST",
      body: {
        findingId: finding1.id,
        title: finding1.title,
        severity: "critical",
        riskScore: 96,
        ssvcDecision: "Act",
        assetRef: finding1.asset_ref,
        aiReasoning: "Internet-facing Log4j2 RCE with active CISA KEV exploitation.",
        approverEmail: "manager@corp.example",
        secondaryApproverEmail: "director@corp.example",
      },
    });
    assert.equal(reqRes.status, 201);
    assert.equal(reqRes.data.ok, true);
    assert.equal(reqRes.data.status, "pending");
    assert.ok(reqRes.data.approvalId);
    // BUG-P07-01: the requester never gets the signed links
    assert.equal(reqRes.data.approveUrl, undefined);
    assert.equal(reqRes.data.rejectUrl, undefined);
    const mail1 = n8nLinks.get(reqRes.data.approvalId);
    assert.ok(mail1.approveUrl.includes("/approve.html?token="));
    assert.ok(mail1.rejectUrl.includes("/approve.html?token="));
    approvalId1 = reqRes.data.approvalId;

    // Verify outbound workflow execution was recorded
    const preState = await admin("/api/approvals");
    assert.equal(preState.status, 200);
    const outExec = preState.data.executions.find(
      (e) =>
        e.approval_id === approvalId1 &&
        e.workflow_name === "critical_approval" &&
        e.direction === "outbound",
    );
    assert.ok(outExec, "Expected outbound critical_approval execution record");

    // BUG-P07-08 / P07-03: opening the link (even cross-site, from a mail client) decides nothing
    const tok1 = new URL(mail1.approveUrl).searchParams.get("token");
    const rejTok1 = new URL(mail1.rejectUrl).searchParams.get("token");
    const decideUrl = (t) => `/api/approvals/decide?token=${encodeURIComponent(t)}`;
    const decide = (t, extra = {}) =>
      anon("/api/approvals/decide", { method: "POST", body: { token: t, ...extra } });
    const opened = await anon(decideUrl(tok1), {
      headers: { accept: "text/html", "sec-fetch-site": "cross-site" },
      redirect: "manual",
    });
    assert.equal(opened.status, 303, "a mail-client click is redirected to the confirm page, not refused");
    const info = await anon(decideUrl(tok1), { headers: { accept: "application/json" } });
    assert.equal(info.status, 200);
    assert.equal(info.data.status, "pending", "GET never decides");
    assert.equal(info.data.decision, "approved");

    // Approve: the confirm page's same-origin POST
    const decideRes = await decide(tok1);
    assert.equal(decideRes.status, 200);
    assert.equal(decideRes.data.ok, true);
    assert.equal(decideRes.data.status, "approved");
    assert.ok(decideRes.data.ticket && /^VAPT-[A-F0-9]{6}$/.test(decideRes.data.ticket.external_ref));
    assert.equal(decideRes.data.ticket.status, "open");
    assert.ok(decideRes.data.retest && decideRes.data.retest.status === "scheduled");
    retestId1 = decideRes.data.retest.id;

    // Confirm persisted approval, ticket, retest, and inbound execution
    const postState = await admin("/api/approvals");
    assert.equal(postState.status, 200);
    const savedApp = postState.data.approvals.find((a) => a.id === approvalId1);
    assert.equal(savedApp.status, "approved");
    const savedTicket = postState.data.tickets.find((t) => t.approval_id === approvalId1);
    assert.ok(savedTicket && savedTicket.external_ref.startsWith("VAPT-"));
    const savedRetest = postState.data.retests.find((r) => r.id === retestId1);
    assert.ok(savedRetest && savedRetest.status === "scheduled");
    assert.ok(savedRetest.cve_ids.includes("CVE-2021-44228"));
    const inExec = postState.data.executions.find(
      (e) =>
        e.approval_id === approvalId1 &&
        e.workflow_name === "critical_approval" &&
        e.direction === "inbound",
    );
    assert.ok(inExec, "Expected inbound critical_approval execution record");

    // Audit entry APPROVAL_DECIDED must exist
    const auditRes = await admin("/api/audit/Default");
    assert.equal(auditRes.status, 200);
    assert.ok(
      auditRes.data.entries.some(
        (e) => e.action === "APPROVAL_DECIDED" && e.detail === approvalId1,
      ),
      "Expected APPROVAL_DECIDED audit entry",
    );

    // Replay of the same approveUrl must fail with 409 (single-use)
    const replayRes = await decide(tok1);
    assert.equal(replayRes.status, 409);

    // Using the paired rejectUrl after approval must also fail with 409
    const crossReplayRes = await decide(rejTok1);
    assert.equal(crossReplayRes.status, 409);

    // Tampered token returns 400; expired token returns 410
    const badTokRes = await decide(tok1 + "tamper");
    assert.equal(badTokRes.status, 400);

    const expTok = mintDecisionToken({
      approvalId: approvalId1,
      decision: "approved",
      ttlMs: -1000,
    });
    const expRes = await decide(expTok.token);
    assert.equal(expRes.status, 410);
  });

  await check("WF-A-REJECT-01: Rejection via signed link & HMAC webhook records disposition/reason with no ticket or retest", async () => {
    // Path 1: Rejection via signed rejectUrl with reason + false_positive disposition
    const req2 = await admin("/api/approvals/request", {
      method: "POST",
      body: {
        findingId: finding2.id,
        title: finding2.title,
        severity: "high",
        riskScore: 72,
        ssvcDecision: "Attend",
        assetRef: finding2.asset_ref,
        aiReasoning: "Exposed SSH cipher weakness.",
        approverEmail: "manager@corp.example",
      },
    });
    assert.equal(req2.status, 201);
    const approvalId2 = req2.data.approvalId;

    const rejTok = new URL(n8nLinks.get(req2.data.approvalId).rejectUrl).searchParams.get("token");
    // BUG-P07-10: an absurd retest window is a 400, not a 500
    assert.equal(
      (await anon("/api/approvals/decide", { method: "POST", body: { token: rejTok, retestDays: 1e9 } })).status,
      400,
    );
    const rejRes = await anon("/api/approvals/decide", {
      method: "POST",
      body: { token: rejTok, reason: "WAF mitigates", disposition: "false_positive" },
    });
    assert.equal(rejRes.status, 200);
    assert.equal(rejRes.data.ok, true);
    assert.equal(rejRes.data.status, "rejected");
    assert.equal(rejRes.data.disposition, "false_positive");
    assert.equal(rejRes.data.reason, "WAF mitigates");
    assert.equal(rejRes.data.ticket, null);
    assert.equal(rejRes.data.retest, null);

    // Path 2: Rejection via POST /api/approvals/webhook with valid HMAC signature
    const reqWh = await admin("/api/approvals/request", {
      method: "POST",
      body: {
        findingId: "finding-wh-reject",
        title: "Legacy TLS 1.0 Support",
        severity: "high",
        riskScore: 68,
        ssvcDecision: "Track*",
        assetRef: "HOST-WH-01",
        aiReasoning: "Legacy endpoint scheduled for decommission.",
        approverEmail: "manager@corp.example",
      },
    });
    assert.equal(reqWh.status, 201);
    const approvalIdWh = reqWh.data.approvalId;

    const whBody = {
      approvalId: approvalIdWh,
      decision: "rejected",
      reason: "Decommissioning host next sprint",
      disposition: "accepted_risk",
      decidedBy: "ciso@corp.example",
      executionId: "n8n-exec-wh-1",
    };
    /* the secret proves n8n sent it, not who decided: a name other than the approval's approver is refused */
    const forged = signWebhookPayload(whBody, process.env.N8N_WEBHOOK_SECRET);
    const forgedRes = await anon("/api/approvals/webhook", {
      method: "POST",
      omitOrigin: true,
      headers: forged.headers,
      rawBody: forged.rawBody,
    });
    assert.equal(forgedRes.status, 400);
    whBody.decidedBy = "Manager@corp.example";
    const signedWh = signWebhookPayload(whBody, process.env.N8N_WEBHOOK_SECRET);
    const whRes = await anon("/api/approvals/webhook", {
      method: "POST",
      omitOrigin: true,
      headers: signedWh.headers,
      rawBody: signedWh.rawBody,
    });
    assert.equal(whRes.status, 200);
    assert.equal(whRes.data.status, "rejected");
    assert.equal(whRes.data.disposition, "accepted_risk");
    assert.equal(whRes.data.ticket, null);
    assert.equal(whRes.data.retest, null);

    // Replay over HMAC webhook must also fail with 409
    const signedReplay = signWebhookPayload(whBody, process.env.N8N_WEBHOOK_SECRET);
    const whReplayRes = await anon("/api/approvals/webhook", {
      method: "POST",
      omitOrigin: true,
      headers: signedReplay.headers,
      rawBody: signedReplay.rawBody,
    });
    assert.equal(whReplayRes.status, 409);

    /* BUG-P07-16: cancel (the asker or an admin) and expiry (links ran out; resend reopens it) */
    for (const u of ["m3leada", "m3leadb"])
      await admin("/api/users", { method: "POST", body: { username: u, name: u, role: "Remediation Lead", password: PW, mustChange: false } });
    const leadA = makeClient(), leadB = makeClient();
    await leadA("/api/auth/login", { method: "POST", body: { username: "m3leada", password: PW } });
    await leadB("/api/auth/login", { method: "POST", body: { username: "m3leadb", password: PW } });
    await admin("/api/workspaces", { method: "POST", body: { name: "M3Cancel" } });
    const mkReq = (c, id) => c("/api/approvals/request", { method: "POST", body: { workspace: "M3Cancel", findingId: id, title: "Cancel test " + id, severity: "high", riskScore: 60, assetRef: "HOST-CX-01", approverEmail: "manager@corp.example" } });
    const cx = (await mkReq(leadA, "finding-cancel-1")).data.approvalId;
    assert.equal((await leadB("/api/approvals/" + cx + "/cancel", { method: "POST", body: {} })).status, 403, "another lead can't cancel");
    assert.equal((await leadA("/api/approvals/" + cx + "/cancel", { method: "POST", body: { reason: "fixed already" } })).status, 200);
    assert.equal((await leadA("/api/approvals/" + cx + "/cancel", { method: "POST", body: {} })).status, 409, "twice is a conflict");
    const cxLinks = n8nLinks.get(cx);
    if (cxLinks) assert.notEqual((await anon(new URL(cxLinks.approveUrl).pathname + new URL(cxLinks.approveUrl).search)).status, 200, "a cancelled request's link doesn't decide");
    const ex = (await mkReq(admin, "finding-expire-1")).data.approvalId;
    await dbq("UPDATE vl_approvals SET token_expires_at = $1 WHERE id = $2", ["2000-01-01T00:00:00.000Z", ex]);
    const listed = (await admin("/api/approvals?workspace=M3Cancel")).data.approvals.find((a) => a.id === ex);
    assert.equal(listed.status, "expired", "links that ran out show as expired");
    assert.equal((await admin("/api/approvals/" + ex + "/resend", { method: "POST", body: {} })).status, 200);
    assert.equal((await admin("/api/approvals?workspace=M3Cancel")).data.approvals.find((a) => a.id === ex).status, "pending", "resend reopens it");
    const chain = await verifyAuditChain("M3Cancel");
    assert.ok(chain === true || chain?.ok, "audit chain holds after cancel/expire: " + JSON.stringify(chain));

    /* restricting a workspace and opening it to everyone again */
    assert.equal((await admin("/api/workspaces/M3Cancel/members", { method: "POST", body: { username: "m3leadb" } })).status, 201);
    assert.equal((await admin("/api/workspaces/M3Cancel/open", { method: "POST", body: {} })).status, 409, "not while it has members");
    assert.equal((await leadA("/api/approvals?workspace=M3Cancel")).status, 403, "non-member is refused");
    await admin("/api/workspaces/M3Cancel/members/m3leadb", { method: "DELETE" });
    assert.equal((await leadA("/api/approvals?workspace=M3Cancel")).status, 403, "last member removed: admins only");
    assert.equal((await leadA("/api/workspaces/M3Cancel/open", { method: "POST", body: {} })).status, 403, "only an admin opens it");
    assert.equal((await admin("/api/workspaces/M3Cancel/open", { method: "POST", body: {} })).status, 200);
    assert.equal((await leadA("/api/approvals?workspace=M3Cancel")).status, 200, "open to everyone again");

    const state = await admin("/api/approvals");
    const saved2 = state.data.approvals.find((a) => a.id === approvalId2);
    assert.equal(saved2.status, "rejected");
    assert.equal(saved2.rejection_disposition, "false_positive");
    assert.equal(saved2.decision_reason, "WAF mitigates");

    assert.equal(
      state.data.tickets.some((t) => t.approval_id === approvalId2 || t.approval_id === approvalIdWh),
      false,
      "Rejected approvals must not create tickets",
    );
    assert.equal(
      state.data.retests.some((r) => r.approval_id === approvalId2 || r.approval_id === approvalIdWh),
      false,
      "Rejected approvals must not schedule retests",
    );
  });

  await check("WF-B-ESCALATE-01: Reminder then SLA escalation updates status and routes to secondary_approver_email", async () => {
    const req3 = await admin("/api/approvals/request", {
      method: "POST",
      body: {
        findingId: finding3.id,
        title: finding3.title,
        severity: "critical",
        riskScore: 91,
        ssvcDecision: "Act",
        assetRef: finding3.asset_ref,
        aiReasoning: "Critical SSRF exposing cloud metadata.",
        approverEmail: "primary-mgr@corp.example",
        secondaryApproverEmail: "vp-security@corp.example",
      },
    });
    assert.equal(req3.status, 201);
    const approvalId3 = req3.data.approvalId;

    const wh = { "x-vaptlens-webhook-secret": process.env.N8N_WEBHOOK_SECRET };
    const findSaved = async () => (await admin("/api/approvals")).data.approvals.find((a) => a.id === approvalId3);
    const due = (body) =>
      anon("/api/approvals/escalate", { method: "POST", headers: wh, body: Object.assign({ workspace: "Default" }, body) });
    const hook = (body) =>
      anon("/api/approvals/webhook", { method: "POST", headers: wh, body: Object.assign({ approvalId: approvalId3 }, body) });

    // A signed-in user's check (the Priority page button) lists what is due and changes nothing
    const preview = await admin("/api/approvals/escalate", {
      method: "POST",
      body: { reminderHours: 0, slaHours: 999 },
    });
    assert.equal(preview.status, 200);
    assert.equal(preview.data.remindedCount, 1);
    assert.equal(preview.data.reminded[0].approvalId, approvalId3);
    assert.ok(!(await findSaved()).reminder_sent_at, "listing must not mark the reminder sent");

    // Step 1: Reminder only (reminderHours: 0, slaHours: 999), as n8n calls it; marked only once the email is out
    const remRes = await due({ reminderHours: 0, slaHours: 999 });
    assert.equal(remRes.status, 200);
    assert.equal(remRes.data.remindedCount, 1);
    assert.equal(remRes.data.escalatedCount, 0);
    assert.equal(remRes.data.reminded[0].approvalId, approvalId3);
    const remFail = await hook({ event: "reminder_email_failed", failedStep: "Send Reminder Email to Approver", error: "SMTP 421" });
    assert.equal(remFail.status, 200);
    assert.ok(!(await findSaved()).reminder_sent_at, "a failed reminder email leaves the approval unmarked");
    assert.equal((await due({ reminderHours: 0, slaHours: 999 })).data.remindedCount, 1, "the reminder is tried again");
    assert.equal((await hook({ event: "reminder_email_sent" })).status, 200);
    assert.ok((await findSaved()).reminder_sent_at, "marked once the email is out");
    assert.equal((await due({ reminderHours: 0, slaHours: 999 })).data.remindedCount, 0, "and not sent twice");

    // Step 2: Force SLA escalation to secondary_approver_email
    const escRes = await due({ force: true });
    assert.equal(escRes.status, 200);
    assert.equal(escRes.data.escalatedCount, 1);
    assert.equal(escRes.data.escalated[0].approvalId, approvalId3);
    assert.equal(escRes.data.escalated[0].secondaryApproverEmail, "vp-security@corp.example");
    assert.equal((await findSaved()).status, "pending", "not escalated until the email is out");
    assert.equal((await hook({ event: "escalation_email_sent" })).status, 200);

    const state = await admin("/api/approvals");
    const saved3 = state.data.approvals.find((a) => a.id === approvalId3);
    assert.equal(saved3.status, "escalated");
    assert.equal(saved3.escalation_count, 1);
    assert.ok(saved3.reminder_sent_at);
    assert.ok(saved3.escalated_at);
  });

  await check("WF-B-ESCALATE-02: n8n's scheduled run (no workspace) covers every workspace; email failure is recorded", async () => {
    const wh = { "x-vaptlens-webhook-secret": process.env.N8N_WEBHOOK_SECRET };
    assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Second WS" } })).status < 300, true);
    const reqB = await admin("/api/approvals/request", {
      method: "POST",
      body: {
        workspace: "Second WS",
        title: "Second workspace finding",
        severity: "critical",
        riskScore: 88,
        aiReasoning: "Needs a decision.",
        approverEmail: "mgr-b@corp.example",
      },
    });
    assert.equal(reqB.status, 201);
    const idB = reqB.data.approvalId;

    // As n8n calls it: webhook header, no workspace in the body
    const rem = await anon("/api/approvals/escalate", {
      method: "POST",
      headers: wh,
      body: { checkedAt: new Date().toISOString(), reminderHours: 0, slaHours: 999 },
    });
    assert.equal(rem.status, 200);
    const item = rem.data.reminded.find((r) => r.approvalId === idB);
    assert.ok(item, "approval in a non-Default workspace is reminded");
    assert.equal(item.workspace, "Second WS");
    assert.equal(item.approverEmail, "mgr-b@corp.example");

    // n8n reports that the approval email could not be sent
    const failRes = await anon("/api/approvals/webhook", {
      method: "POST",
      headers: wh,
      body: { event: "approval_email_failed", approvalId: idB, failedStep: "Send Approval Email to Manager", error: "SMTP 554" },
    });
    assert.equal(failRes.status, 200);
    const stateB = await admin("/api/approvals?workspace=" + encodeURIComponent("Second WS"));
    const failed = stateB.data.executions.find(
      (e) => e.approval_id === idB && e.direction === "inbound" && e.status === "failed",
    ) || stateB.data.executions.find((e) => (e.approvalId || e.approval_id) === idB && e.status === "failed");
    assert.ok(failed, "failure shows in the workflow trail");
    assert.ok(JSON.stringify(failed).includes("SMTP 554"), "the error reason is kept");
  });

  /* the second approver decides from the escalation mail: links of their own (only in n8n's call), the decision is
     recorded as them, the approver's links stop once it is settled, and the outcome mail goes to both and the team */
  await check("WF-B-SECOND-01: the second approver gets their own links, and the decision records who decided", async () => {
    const wh = { "x-vaptlens-webhook-secret": process.env.N8N_WEBHOOK_SECRET };
    /* a workspace of its own: the later checks count Default's approvals and retests */
    const WSN = "Second Approver";
    assert.ok((await admin("/api/workspaces", { method: "POST", body: { name: WSN } })).status < 300);
    const list = async () => (await admin("/api/approvals?workspace=" + encodeURIComponent(WSN))).data.approvals;
    const t = (u) => new URL(u).searchParams.get("token");
    /* the outcome mail goes out after the reply: wait for it */
    const until = async (fn, ms = 3000) => {
      for (let i = 0; i < ms / 50; i++) {
        const v = await fn();
        if (v) return v;
        await new Promise((r) => setTimeout(r, 50));
      }
      return fn();
    };
    const mk = async (title) => {
      const r = await admin("/api/approvals/request", {
        method: "POST",
        body: { workspace: WSN, findingId: "f-" + title, title, severity: "critical", riskScore: 93, assetRef: "HOST-SA-01", aiReasoning: "Reachable from the internet; KEV listed.", approverEmail: "primary-mgr@corp.example", secondaryApproverEmail: "vp-security@corp.example" },
      });
      assert.equal(r.status, 201);
      return r.data.approvalId;
    };
    const id = await mk("Second approver");
    const primary = n8nLinks.get(id);
    /* a signed-in check never sees links (the requester must not get them) and mints nothing */
    const preview = await admin("/api/approvals/escalate", { method: "POST", body: { workspace: WSN, force: true } });
    const pv = preview.data.escalated.find((x) => x.approvalId === id);
    assert.ok(pv && !pv.approveUrl && !pv.rejectUrl, "no links for a session caller");
    const esc = await anon("/api/approvals/escalate", { method: "POST", headers: wh, body: { workspace: WSN, force: true } });
    const item = esc.data.escalated.find((x) => x.approvalId === id);
    assert.equal(item.secondaryApproverEmail, "vp-security@corp.example");
    assert.ok(item.approveUrl.startsWith(base + "/approve.html?token="), "links point at the app the request came from: " + item.approveUrl);
    assert.ok(item.rejectUrl && item.expiresAt);
    assert.equal(item.aiReasoning, "Reachable from the internet; KEV listed.");
    assert.equal((await anon("/api/approvals/webhook", { method: "POST", headers: wh, body: { approvalId: id, event: "escalation_email_sent" } })).status, 200);
    /* the page shows the reasoning and who the link decides as */
    const g2 = await anon("/api/approvals/decide?format=json&token=" + encodeURIComponent(t(item.approveUrl)), { headers: { accept: "application/json" } });
    assert.equal(g2.status, 200);
    assert.equal(g2.data.role, "secondary");
    assert.equal(g2.data.decidingAs, "vp-security@corp.example");
    assert.equal(g2.data.aiReasoning, "Reachable from the internet; KEV listed.");
    const g1 = await anon("/api/approvals/decide?format=json&token=" + encodeURIComponent(t(primary.approveUrl)), { headers: { accept: "application/json" } });
    assert.equal(g1.data.role, "primary", "the approver's own links keep working after the escalation");
    assert.equal(g1.data.decidingAs, "primary-mgr@corp.example");
    const d = await anon("/api/approvals/decide", { method: "POST", body: { token: t(item.approveUrl), reason: "VP sign-off" } });
    assert.equal(d.status, 200);
    assert.equal(d.data.decidedBy, "vp-security@corp.example");
    const saved = (await list()).find((a) => a.id === id);
    assert.equal(saved.decided_by, "vp-security@corp.example");
    assert.equal(saved.status, "approved");
    assert.equal((await anon("/api/approvals/decide", { method: "POST", body: { token: t(primary.rejectUrl) } })).status, 409, "settled: the approver's link can't decide again");
    const after = await anon("/api/approvals/decide?format=json&token=" + encodeURIComponent(t(primary.rejectUrl)), { headers: { accept: "application/json" } });
    assert.equal(after.data.status, "approved");
    assert.equal(after.data.decidedBy, "vp-security@corp.example");
    /* the outcome mail: both approvers and the team address, after the decision */
    const out = await until(() => n8nOutcomes.get(id));
    assert.ok(out, "outcome mail dispatched");
    assert.equal(out.decision, "approved");
    assert.equal(out.decidedBy, "vp-security@corp.example");
    assert.equal(out.notifyEmails, "primary-mgr@corp.example, vp-security@corp.example, secops-team@corp.example");
    assert.ok(out.ticketRef);

    /* the approver decides first: recorded as the approver; the second approver's links then refuse */
    const id2 = await mk("Primary first");
    const esc2 = await anon("/api/approvals/escalate", { method: "POST", headers: wh, body: { workspace: WSN, force: true } });
    const item2 = esc2.data.escalated.find((x) => x.approvalId === id2);
    const r2 = await anon("/api/approvals/decide", { method: "POST", body: { token: t(n8nLinks.get(id2).rejectUrl), disposition: "false_positive" } });
    assert.equal(r2.status, 200);
    assert.equal(r2.data.decidedBy, "primary-mgr@corp.example");
    assert.equal((await anon("/api/approvals/decide", { method: "POST", body: { token: t(item2.approveUrl) } })).status, 409);
    /* not escalated (no escalation mail went out): the second approver isn't mailed the outcome */
    assert.equal((await until(() => n8nOutcomes.get(id2))).notifyEmails, "primary-mgr@corp.example, secops-team@corp.example");

    /* escalated before this change (no link_base, no second pair): a Resend keeps the address, n8n's next run mints the
       second approver's links once, and not again after that */
    const id5 = await mk("Escalated earlier");
    await dbq("UPDATE vl_approvals SET status = 'escalated', escalated_at = $1, link_base = NULL, secondary_approve_token_hash = NULL, secondary_reject_token_hash = NULL WHERE id = $2", [new Date().toISOString(), id5]);
    const before5 = (await anon("/api/approvals/escalate", { method: "POST", headers: wh, body: { workspace: WSN } })).data.escalated.find((x) => x.approvalId === id5);
    assert.equal(before5, undefined, "no address to build links from yet");
    assert.equal((await admin("/api/approvals/" + id5 + "/resend", { method: "POST", body: {} })).status, 200);
    const item5 = (await anon("/api/approvals/escalate", { method: "POST", headers: wh, body: { workspace: WSN } })).data.escalated.find((x) => x.approvalId === id5);
    assert.ok(item5 && item5.approveUrl, "links minted for the earlier escalation");
    assert.equal((await anon("/api/approvals/escalate", { method: "POST", headers: wh, body: { workspace: WSN } })).data.escalated.find((x) => x.approvalId === id5), undefined, "only once");
    assert.equal((await anon("/api/approvals/decide", { method: "POST", body: { token: t(item5.rejectUrl) } })).data.decidedBy, "vp-security@corp.example");

    /* a cancelled request: the second approver's links stop too */
    const id3 = await mk("Cancelled");
    const item3 = (await anon("/api/approvals/escalate", { method: "POST", headers: wh, body: { workspace: WSN, force: true } })).data.escalated.find((x) => x.approvalId === id3);
    assert.equal((await admin("/api/approvals/" + id3 + "/cancel", { method: "POST", body: {} })).status, 200);
    assert.equal((await anon("/api/approvals/decide", { method: "POST", body: { token: t(item3.approveUrl) } })).status, 400);

    /* the outcome mail fails (n8n down): the decision stands, the failure is in the audit trail */
    const keep = process.env.N8N_OUTCOME_WEBHOOK_URL;
    process.env.N8N_OUTCOME_WEBHOOK_URL = "http://127.0.0.1:1/webhook/outcome";
    try {
      const id4 = await mk("Outcome down");
      const r4 = await anon("/api/approvals/decide", { method: "POST", body: { token: t(n8nLinks.get(id4).approveUrl) } });
      assert.equal(r4.status, 200);
      assert.equal((await list()).find((a) => a.id === id4).status, "approved");
      const au = await until(async () => {
        const j = JSON.stringify((await admin("/api/audit/" + encodeURIComponent(WSN))).data);
        return /approval_outcome_failed/.test(j) ? j : null;
      }, 5000);
      assert.ok(au &&/APPROVAL_DISPATCH_FAILED[\s\S]*approval_outcome_failed|approval_outcome_failed[\s\S]*APPROVAL_DISPATCH_FAILED/.test(au), "the failed outcome mail is logged");
    } finally {
      process.env.N8N_OUTCOME_WEBHOOK_URL = keep;
    }
  });

  await check("WF-C-RETEST-01: POST /api/retests/check marks due; follow-up scans correlate still_open and fixed", async () => {
    // Transition scheduled retest -> due
    const dueRes = await admin("/api/retests/check", {
      method: "POST",
      body: { forceDue: true },
    });
    assert.equal(dueRes.status, 200);
    assert.equal(dueRes.data.dueCount, 1);
    assert.equal(dueRes.data.dueRetests[0].id, retestId1);
    assert.equal(dueRes.data.dueRetests[0].status, "due");
    // BUG-P07-07: the n8n retest workflow mails dueFindings[].analystEmail; it must be there
    assert.equal(dueRes.data.dueFindings.length, 1);
    assert.equal(dueRes.data.dueFindings[0].retestId, retestId1);
    assert.match(String(dueRes.data.dueFindings[0].analystEmail), /@/);

    // Upload a re-test scan that STILL CONTAINS finding1 -> marks retest "still_open"
    const stillOpenRedacted = core.redactFindings(
      [
        {
          host: "web01.corp.local",
          port: 8080,
          sev: "critical",
          cvss: 10.0,
          cves: ["CVE-2021-44228"],
          tool: "Tenable Nessus",
          name: "Apache Log4j2 RCE",
          desc: "Still vulnerable on web01.",
          fix: "Upgrade Apache Log4j2 to 2.17.1.",
        },
      ],
      { salt: "wf-m3" },
    );
    const openScanRes = await admin("/api/scans", {
      method: "POST",
      body: {
        scanner: "Tenable Nessus",
        label: "M3 Retest Scan - Still Open",
        scanDate: "2026-12-06",
        redactionStats: stillOpenRedacted.stats,
        findings: stillOpenRedacted.findings,
      },
    });
    assert.equal(openScanRes.status, 201);
    assert.deepEqual(openScanRes.data.retestCorrelated, {
      checked: 1,
      fixed: 0,
      stillOpen: 1,
    });

    const midState = await admin("/api/approvals");
    const midRetest = midState.data.retests.find((r) => r.id === retestId1);
    assert.equal(midRetest.status, "still_open");
    assert.equal(midRetest.result_scan_id, openScanRes.data.scanId);

    // Upload a clean re-test scan that OMITS finding1 -> marks retest "fixed"
    const cleanRedacted = core.redactFindings(
      [
        {
          host: "other01.corp.local",
          port: 80,
          sev: "info",
          cvss: 0.0,
          cves: [],
          tool: "Tenable Nessus",
          name: "HTTP Server Type Banner",
          desc: "Informational banner.",
          fix: "None.",
        },
      ],
      { salt: "wf-m3" },
    );
    const fixedScanRes = await admin("/api/scans", {
      method: "POST",
      body: {
        scanner: "Tenable Nessus",
        label: "M3 Retest Scan - Clean",
        scanDate: "2026-12-07",
        redactionStats: cleanRedacted.stats,
        findings: cleanRedacted.findings,
      },
    });
    assert.equal(fixedScanRes.status, 201);
    assert.deepEqual(fixedScanRes.data.retestCorrelated, {
      checked: 1,
      fixed: 1,
      stillOpen: 0,
    });

    const endState = await admin("/api/approvals");
    const endRetest = endState.data.retests.find((r) => r.id === retestId1);
    assert.equal(endRetest.status, "fixed");
    assert.equal(endRetest.result_scan_id, fixedScanRes.data.scanId);
  });

  await check("AUDIT-WF-01: GET /api/approvals returns full history and verifyAuditChain('Default') passes", async () => {
    const res = await admin("/api/approvals");
    assert.equal(res.status, 200);
    assert.equal(res.data.approvals.length, 4);
    assert.equal(res.data.tickets.length, 1);
    assert.equal(res.data.retests.length, 1);
    assert.ok(
      res.data.executions.length >= 9,
      `Expected >= 9 workflow executions across A/B/C, got ${res.data.executions.length}`,
    );

    const wfNames = new Set(res.data.executions.map((e) => e.workflow_name));
    assert.ok(wfNames.has("critical_approval"));
    assert.ok(wfNames.has("escalation"));
    assert.ok(wfNames.has("retest_scheduler"));

    const chain = await verifyAuditChain("Default");
    assert.equal(chain.ok, true);
  });

  await check("WF-A-RACE-01: racing decisions: exactly one wins (BUG-P07-02); one person can't be both approvers (BUG-P07-09)", async () => {
    const body = {
      findingId: "finding-race",
      title: "Race",
      severity: "critical",
      assetRef: "HOST-RACE-01",
      approverEmail: "manager@corp.example",
    };
    assert.equal(
      (await admin("/api/approvals/request", { method: "POST", body: { ...body, secondaryApproverEmail: "Manager@corp.example" } })).status,
      400,
    );
    const r = await admin("/api/approvals/request", { method: "POST", body });
    assert.equal(r.status, 201);
    const mail = n8nLinks.get(r.data.approvalId);
    const t = (u) => new URL(u).searchParams.get("token");
    const results = await Promise.all(
      [t(mail.approveUrl), t(mail.rejectUrl), t(mail.approveUrl)].map((token) =>
        anon("/api/approvals/decide", { method: "POST", body: { token } }),
      ),
    );
    assert.deepEqual(results.map((x) => x.status).sort(), [200, 409, 409]);
    const tickets = (await admin("/api/approvals")).data.tickets.filter((x) => x.approval_id === r.data.approvalId);
    assert.ok(tickets.length <= 1, "at most one ticket");
  });

  await check("WF-A-RESEND-01: Resend mails fresh links, the old ones stop working, decided requests refuse (BUG-P07-06)", async () => {
    const r = await admin("/api/approvals/request", {
      method: "POST",
      body: { findingId: "finding-resend", title: "Resend", severity: "critical", assetRef: "HOST-RS-01", approverEmail: "manager@corp.example" },
    });
    assert.equal(r.status, 201);
    const t = (u) => new URL(u).searchParams.get("token");
    const old = n8nLinks.get(r.data.approvalId);
    assert.equal((await auditor("/api/approvals/" + r.data.approvalId + "/resend", { method: "POST", body: {} })).status, 403);
    const rs = await admin("/api/approvals/" + r.data.approvalId + "/resend", { method: "POST", body: {} });
    assert.equal(rs.status, 200);
    const fresh = n8nLinks.get(r.data.approvalId);
    assert.notEqual(t(fresh.approveUrl), t(old.approveUrl));
    assert.equal((await anon("/api/approvals/decide", { method: "POST", body: { token: t(old.approveUrl) } })).status, 400);
    assert.equal((await anon("/api/approvals/decide", { method: "POST", body: { token: t(fresh.rejectUrl) } })).status, 200);
    assert.equal((await admin("/api/approvals/" + r.data.approvalId + "/resend", { method: "POST", body: {} })).status, 409);
    // BUG-P07-13: an escalation event for a decided request is refused and leaves no trail entry
    const wh = { "x-vaptlens-webhook-secret": process.env.N8N_WEBHOOK_SECRET };
    const before = (await admin("/api/audit/Default")).data;
    const ev = await anon("/api/approvals/webhook", { method: "POST", headers: wh, body: { approvalId: r.data.approvalId, event: "escalation_email_sent" } });
    assert.equal(ev.status, 409);
    const after = (await admin("/api/audit/Default")).data;
    assert.equal(JSON.stringify(after).split("APPROVAL_ESCALATED").length, JSON.stringify(before).split("APPROVAL_ESCALATED").length);
  });

  await check("WF-A-INPUT-01: bad approver emails and real host names in assetRef are refused (BUG-P07-14, BUG-P07-15)", async () => {
    const base = { findingId: "finding-input", title: "Input", severity: "critical", assetRef: "HOST-IN-01", approverEmail: "manager@corp.example" };
    for (const approverEmail of ["@", "a@b", "manager@corp.example\r\nBcc: x@y.z"])
      assert.equal((await admin("/api/approvals/request", { method: "POST", body: { ...base, approverEmail } })).status, 400, approverEmail);
    for (const assetRef of ["fe80::1", "[2001:db8::5]:443", "db01.client-corp.com"])
      assert.equal((await admin("/api/approvals/request", { method: "POST", body: { ...base, assetRef } })).status, 400, assetRef);
  });

  await new Promise((r) => srv.close(r));
}

/* the report's approval history and remediation plan (Word, PDF and HTML are built from these rows), and the
   Inbox's notifications: pending and escalated approvals, outcomes, retests due */
await check("UI-REPORT-01: approval history, remediation plan and notifications rows", async () => {
  const gov = {
    k1: { state: "accepted", until: "2027-03-01", requestedBy: "lead1", approvedBy: "admin2", approvedAt: "2026-12-20T10:00:00Z", reason: "WAF in front" },
    k2: { state: null, requestedBy: "lead1", rejectedBy: "admin2", rejectedAt: "2026-12-21T09:00:00Z", rejectReason: "fix it" },
    k3: { state: "requested", requestedState: "fp", requestedBy: "lead2", at: "2026-12-22T08:00:00Z" },
    k4: { team: "Web team", ticket: "SEC-7" },
  };
  const approvals = [
    { id: "a1", title: "Log4Shell", severity: "critical", status: "approved", requested_by: "lead1", approver_email: "m@x.io", secondary_approver_email: "s@x.io", decided_by: "s@x.io", decided_at: "2026-12-23T12:00:00Z", created_at: "2026-12-19T12:00:00Z" },
    { id: "a2", title: "SSRF", severity: "high", status: "escalated", requested_by: "lead1", approver_email: "m@x.io", secondary_approver_email: "s@x.io", escalated_at: "2026-12-24T12:00:00Z", created_at: "2026-12-22T12:00:00Z" },
    { id: "a3", title: "XSS", severity: "medium", status: "rejected", rejection_disposition: "false_positive", requested_by: "lead2", approver_email: "m@x.io", decided_by: "m@x.io", decided_at: "2026-12-25T12:00:00Z", created_at: "2026-12-24T12:00:00Z" },
  ];
  const h = ssr.approvalHistoryRows(gov, approvals, (k) => (k === "k1" ? "Weak TLS · web1" : null));
  assert.equal(h.length, 6, JSON.stringify(h));
  assert.equal(h[0].finding, "XSS");
  assert.equal(h[0].decision, "Rejected (false positive)");
  const sec = h.find((r) => r.finding === "Log4Shell");
  assert.equal(sec.decidedBy, "s@x.io", "who really decided");
  assert.match(h.find((r) => r.finding === "SSRF").decision, /Waiting \(escalated to s@x.io\)/);
  const k1 = h.find((r) => r.finding === "Weak TLS · web1");
  assert.equal(k1.decision, "Approved");
  assert.equal(k1.decidedBy, "admin2");
  assert.equal(h.find((r) => r.finding === "k2").decision, "Rejected");
  assert.equal(h.find((r) => r.finding === "k3").decision, "Waiting");

  const findings = [
    { key: "k5", name: "Low thing", sev: "low", risk: 10, daysLeft: 60, host: "h1", sol: "patch" },
    { key: "k4", name: "Log4Shell", sev: "critical", risk: 95, daysLeft: -3, host: "h2", sol: "Upgrade log4j", team: "Infra" },
    { key: "k6", name: "Fixed one", sev: "high", risk: 80, daysLeft: 1, lifecycle: "Fixed", host: "h3" },
    { key: "k7", name: "Info", sev: "info", risk: 0, daysLeft: 0, host: "h3" },
  ];
  const plan = ssr.remediationPlanRows(findings, gov, [{ title: "Log4Shell", status: "scheduled", due_at: "2027-01-07T00:00:00Z" }], "2026-12-31");
  assert.deepEqual(plan.map((p) => p.finding), ["Log4Shell", "Low thing"], "open findings, riskiest first, no fixed or info");
  assert.equal(plan[0].n, 1);
  assert.equal(plan[0].owner, "Web team", "the owner set on the finding wins over the asset's");
  assert.equal(plan[0].due, "2026-12-28 (overdue)");
  assert.equal(plan[0].ticket, "SEC-7");
  assert.equal(plan[0].retest, "scheduled · 2027-01-07");
  assert.equal(plan[1].due, "2027-03-01");

  const now = Date.parse("2026-12-31T00:00:00Z");
  const notes = ssr.approvalNotices(
    { approvals, retests: [{ id: "r1", title: "Log4Shell", status: "due", due_at: "2026-12-30T00:00:00Z", asset_ref: "HOST-1" }, { id: "r2", title: "Far", status: "scheduled", due_at: "2027-02-01T00:00:00Z" }] },
    "2026-12-24T00:00:00Z",
    now,
  );
  assert.deepEqual(notes.map((n) => n.title).sort(), ["Approved: Log4Shell", "Escalated, waiting: SSRF", "Rejected: XSS", "Retest due: Log4Shell"].sort());
  assert.equal(notes.find((n) => n.title === "Approved: Log4Shell").read, true, "seen before the tab was last opened");
  assert.equal(notes.find((n) => n.title === "Rejected: XSS").read, false);
  assert.match(notes.find((n) => n.title === "Approved: Log4Shell").body, /by s@x.io/);

  // a retest due in two days can be marked read: it became news a day ago, though its date is still ahead
  const soon = [{ id: "r3", title: "Soon", status: "scheduled", due_at: "2027-01-02T00:00:00Z" }];
  assert.equal(ssr.approvalNotices({ retests: soon }, "2026-12-29T00:00:00Z", now)[0].read, false);
  assert.equal(ssr.approvalNotices({ retests: soon }, "2026-12-31T00:00:00Z", now)[0].read, true);

  // a Nessus description keeps its text as text: neither the re-rating note nor "note the following :" is a field
  const sp = ssr.splitFacts("Re-rated in Nessus: the plugin rates it High, a severity rule made it Critical. A file can be read. Please note the following : it needs AJP. Service: ajp13 (tcp/8009). Exploit available: yes.");
  assert.equal(sp.prose, "Re-rated in Nessus: the plugin rates it High, a severity rule made it Critical.\n\nA file can be read. Please note the following : it needs AJP.");
  assert.deepEqual(sp.facts.map((f) => f.label), ["Service", "Exploit available"]);
  const long = ssr.splitFacts("Weak ciphers. The script is currently checking the following: three things. Detection result: one two three.");
  assert.deepEqual(long.facts.map((f) => f.label), ["Detection result"], "a sentence before a colon is not a field name");
  assert.match(long.prose, /checking the following: three things\.$/);
  const inner = ssr.splitFacts("Read this. Permalink: a/b.js. CVSS V2: AV:N. More text. CVSS V2: AV:L. Service: http (tcp/80).");
  assert.deepEqual(inner.facts.map((f) => f.label), ["Service"], "only the app's own labels are fields, and a repeated one is a listing");
  assert.match(inner.prose, /Permalink: a\/b\.js\..*CVSS V2: AV:L\.$/);
  const kept = ssr.splitFacts("Forms found.\nPath: /a\nForm id:\nPath: /b\nNOTE: the tool's own note\nPlugin family: Misc\nCea id: CEA-1\nMAC address: 00:11");
  assert.deepEqual(kept.facts.map((f) => f.label), ["Plugin family", "Cea id", "MAC address"]);
  assert.equal(kept.prose, "Forms found.\nPath: /a\nForm id:\nPath: /b\nNOTE: the tool's own note", "a tool's listing stays in its text");

  // the approval mail carries the fix summary, and says whether an AI wrote it
  const why = (rem) => ssr.approvalReasoning({ justification: "Reachable.", remediation: rem });
  assert.equal(why(null), "Reachable.");
  assert.equal(why({ summary: "Patch it.", _engine: { answered: "groq/m" } }), "Reachable.\n\nAI summary of the suggested fix (groq/m): Patch it.");
  assert.equal(why({ summary: "Patch it.", status: "insufficient_data", _engine: { template: true } }), "Reachable.\n\nSuggested fix (local template, not AI) [needs review]: Patch it.");
});

/* ============================================================================
 * SECTION 4: UI SSR Check (Priority.tsx & Retest.tsx)
 * ============================================================================ */
console.log("\n--- Section 4: UI SSR Check ---");

await check("UI-SSR-01: Priority.tsx and Retest.tsx render cleanly via renderToStaticMarkup with Workflow A/C sections", async () => {
  assert.equal(typeof ssr.Priority, "function");
  assert.equal(typeof ssr.Retest, "function");

  const priorityHtml = ssr.renderToStaticMarkup(
    ssr.React.createElement(ssr.Priority, {
      active: [
        {
          id: "f-ui-1",
          key: "HOST-A1B2|8080|Log4j",
          host: "HOST-A1B2",
          port: 8080,
          sev: "critical",
          name: "Apache Log4j2 RCE",
          risk: 96,
          effort: 3,
          epss: 0.975,
          ssvc: { decision: "Act" },
        },
      ],
      aliases: {},
      openFinding: () => {},
    }),
  );
  assert.ok(priorityHtml.includes("Prioritization Matrix"));
  assert.ok(priorityHtml.includes("Multi-Agent AI Triage"));
  assert.ok(priorityHtml.includes("n8n Approval"));

  const retestHtml = ssr.renderToStaticMarkup(
    ssr.React.createElement(ssr.Retest, {
      batches: [
        { id: "b1", label: "Baseline Scan" },
        { id: "b2", label: "Retest Scan" },
      ],
      eng: {
        scope: { b1: { "HOST-A1B2": true }, b2: { "HOST-A1B2": true } },
        covers: () => true,
      },
      data: [
        {
          id: "f-rt-1",
          batch: "b1",
          key: "HOST-A1B2|8080|Log4j",
          lifecycle: "Open",
          unverified: false,
          sev: "critical",
          host: "HOST-A1B2",
          port: 8080,
          name: "Apache Log4j2 RCE",
          cvss: 10.0,
          cves: ["CVE-2021-44228"],
          firstSeen: "2026-12-01",
        },
        {
          id: "f-rt-2",
          batch: "b2",
          key: "HOST-C3D4|443|TLS",
          lifecycle: "Open",
          unverified: false,
          sev: "medium",
          host: "HOST-C3D4",
          port: 443,
          name: "TLS Banner Disclosure",
          cvss: 5.0,
          cves: [],
          firstSeen: "2026-12-05",
        },
      ],
      aliases: {},
      openFinding: () => {},
      toast: () => {},
      openUpload: () => {},
      readOnly: false,
    }),
  );
  assert.ok(retestHtml.includes("Re-Test Verification"));
  assert.ok(retestHtml.includes("Scheduled re-tests"));
  assert.ok(retestHtml.includes("Check due retests"));
});

/* ============================================================================
 * Cleanup & Summary
 * ============================================================================ */
for (const dir of tempDirs) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch (_) {}
}

console.log(`\nModule 3 suite complete: ${passed} passed, ${failed} failed.`);
if (failed > 0) process.exit(1);

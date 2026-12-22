/**
 * tests/test-module3-workflows.mjs
 *
 * Deterministic verification suite for Module 3: Automated Remediation & Approval Workflows
 *   [1] Cryptographic Token, HMAC & Retest Correlation Unit Tests (server/workflows/approval.mjs)
 *   [2] n8n Workflow JSON Validation (docker/n8n/workflows/*.json)
 *   [3] Live Server Workflow A, B, C E2E & RBAC Tests (server/server.mjs over isolated SQLite)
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
      export { Priority } from "./src/app/views/priority/Priority";
      export { Retest } from "./src/app/views/retest/Retest";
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

await check("N8N-JSON-01: All 3 n8n workflow JSONs are valid, secret-free, documented, and have retry/error branches", async () => {
  const workflowFiles = [
    "critical-approval.json",
    "escalation.json",
    "retest-scheduler.json",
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

/* ============================================================================
 * SECTION 3: Live Server Workflow A, B, C E2E & RBAC Tests
 * ============================================================================ */
console.log("\n--- Section 3: Live Server Workflow A, B, C E2E & RBAC ---");

{
  const srvDir = makeTempDir("vl-m3-srv-");
  delete process.env.DATABASE_URL;
  delete process.env.POSTGRES_URL;
  delete process.env.POSTGRES_HOST;
  process.env.DB_PATH = join(srvDir, "m3.db");
  process.env.VL_QUIET = "1";
  process.env.VL_TEST = "1";
  process.env.VL_OFFLINE = "1";
  process.env.N8N_WEBHOOK_SECRET = "vl-test-webhook-secret";

  const { handler, verifyAuditChain } = await import("../server/server.mjs");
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
    assert.ok(reqRes.data.approveUrl.includes("/api/approvals/decide?token="));
    assert.ok(reqRes.data.rejectUrl.includes("/api/approvals/decide?token="));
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

    // Approve via signed approveUrl
    const appPath = new URL(reqRes.data.approveUrl);
    const decideRes = await anon(`${appPath.pathname}${appPath.search}`, {
      headers: { accept: "application/json" },
    });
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
    const replayRes = await anon(`${appPath.pathname}${appPath.search}`, {
      headers: { accept: "application/json" },
    });
    assert.equal(replayRes.status, 409);

    // Using the paired rejectUrl after approval must also fail with 409
    const rejPath = new URL(reqRes.data.rejectUrl);
    const crossReplayRes = await anon(`${rejPath.pathname}${rejPath.search}`, {
      headers: { accept: "application/json" },
    });
    assert.equal(crossReplayRes.status, 409);

    // Tampered token returns 400; expired token returns 410
    const badTokRes = await anon(`${appPath.pathname}${appPath.search}tamper`, {
      headers: { accept: "application/json" },
    });
    assert.equal(badTokRes.status, 400);

    const expTok = mintDecisionToken({
      approvalId: approvalId1,
      decision: "approved",
      ttlMs: -1000,
    });
    const expRes = await anon(`/api/approvals/decide?token=${encodeURIComponent(expTok.token)}`, {
      headers: { accept: "application/json" },
    });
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

    const rejPath = new URL(req2.data.rejectUrl);
    const rejRes = await anon(
      `${rejPath.pathname}${rejPath.search}&reason=${encodeURIComponent("WAF mitigates")}&disposition=false_positive`,
      { headers: { accept: "application/json" } },
    );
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

    // Step 1: Reminder only (reminderHours: 0, slaHours: 999)
    const remRes = await admin("/api/approvals/escalate", {
      method: "POST",
      body: { reminderHours: 0, slaHours: 999 },
    });
    assert.equal(remRes.status, 200);
    assert.equal(remRes.data.remindedCount, 1);
    assert.equal(remRes.data.escalatedCount, 0);
    assert.equal(remRes.data.reminded[0].approvalId, approvalId3);

    // Step 2: Force SLA escalation to secondary_approver_email
    const escRes = await admin("/api/approvals/escalate", {
      method: "POST",
      body: { force: true },
    });
    assert.equal(escRes.status, 200);
    assert.equal(escRes.data.escalatedCount, 1);
    assert.equal(escRes.data.escalated[0].approvalId, approvalId3);
    assert.equal(escRes.data.escalated[0].secondaryApproverEmail, "vp-security@corp.example");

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

  await new Promise((r) => srv.close(r));
}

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
  assert.ok(retestHtml.includes("Scheduled Retests"));
  assert.ok(retestHtml.includes("Check Due Retests"));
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

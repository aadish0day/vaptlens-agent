/**
 * server/workflows/approval.mjs
 *
 * Module 3: Automated Remediation & Approval Workflows.
 * Provides zero-dependency cryptographic decision token minting/verification,
 * HMAC-SHA256 n8n webhook payload signing/verification and resilient dispatch,
 * ticket payload generation, SLA escalation evaluation, ticket/retest lifecycle
 * state transitions, and retest scan finding correlation.
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/* any of the documented offline switches keeps AI and webhook traffic on the local network (same rule as intel.mjs) */
const offlineMode = () =>
  ["VL_OFFLINE", "OFFLINE", "AIRGAPPED"].some((k) => process.env[k] === "1");

/** Process-wide fallback secret generated once at module load when env is unset. */
const PROCESS_DEFAULT_SECRET = randomBytes(32).toString("hex");

const CVE_RE = /CVE-\d{4}-\d{4,}/gi;
const WEBHOOK_TIMEOUT_MS = 8000;
const WEBHOOK_MAX_RETRIES = 2; // 1 initial attempt + up to 2 retries = 3 attempts max
const WEBHOOK_MAX_CLOCK_SKEW_SEC = 300;
const DEFAULT_DECISION_TTL_MS = 72 * 3600 * 1000;

export const DEFAULT_SLA_DAYS = Object.freeze({
  critical: 14,
  high: 30,
  medium: 90,
  low: 180,
  info: 360,
});

/* "escalated": still waiting for a decision, after the SLA escalation re-sent it (BUG-P07-16) */
export const APPROVAL_STATUSES = Object.freeze([
  "pending",
  "escalated",
  "approved",
  "rejected",
  "expired",
  "cancelled",
]);

export const TICKET_STATUSES = Object.freeze([
  "pending_dispatch",
  "open",
  "in_progress",
  "resolved",
  "reopened",
  "closed",
  "dispatch_failed",
]);

export const RETEST_STATUSES = Object.freeze([
  "requested",
  "due",
  "scheduled",
  "running",
  "fixed",
  "still_open",
  "failed",
  "cancelled",
]);

const APPROVAL_TRANSITIONS = Object.freeze({
  pending: new Set(["escalated", "approved", "rejected", "expired", "cancelled"]),
  escalated: new Set(["approved", "rejected", "expired", "cancelled"]),
  approved: new Set(["cancelled"]),
  rejected: new Set(["pending"]),
  expired: new Set(["pending", "cancelled"]),
  cancelled: new Set([]),
});

const TICKET_TRANSITIONS = Object.freeze({
  pending_dispatch: new Set(["open", "dispatch_failed", "closed"]),
  dispatch_failed: new Set(["pending_dispatch", "open", "closed"]),
  open: new Set(["in_progress", "resolved", "closed"]),
  in_progress: new Set(["resolved", "open", "closed"]),
  resolved: new Set(["closed", "reopened"]),
  reopened: new Set(["in_progress", "resolved", "closed"]),
  closed: new Set(["reopened"]),
});

const RETEST_TRANSITIONS = Object.freeze({
  requested: new Set(["due", "scheduled", "running", "fixed", "still_open", "failed", "cancelled"]),
  due: new Set(["scheduled", "running", "fixed", "still_open", "failed", "cancelled"]),
  scheduled: new Set(["running", "fixed", "still_open", "failed", "cancelled"]),
  running: new Set(["fixed", "still_open", "failed", "cancelled"]),
  still_open: new Set(["requested", "scheduled", "running", "fixed", "cancelled"]),
  failed: new Set(["requested", "scheduled", "running", "cancelled"]),
  fixed: new Set(["requested"]),
  cancelled: new Set([]),
});

/**
 * Resolves the active HMAC secret for decision tokens and n8n webhooks.
 * Reads `process.env.N8N_WEBHOOK_SECRET`, or falls back to
 * `"vl-test-webhook-secret"` when `VL_TEST === "1"`, or a deterministic
 * process-wide random secret generated once at module load.
 */
export function getWebhookSecret() {
  const envSecret = process.env.N8N_WEBHOOK_SECRET;
  if (typeof envSecret === "string" && envSecret.trim().length > 0) {
    return envSecret;
  }
  if (process.env.VL_TEST === "1") {
    return "vl-test-webhook-secret";
  }
  return PROCESS_DEFAULT_SECRET;
}

/**
 * Returns the lowercase hex SHA-256 digest of the input string.
 */
export function sha256Hex(str) {
  return createHash("sha256")
    .update(typeof str === "string" ? str : String(str ?? ""), "utf8")
    .digest("hex");
}

/**
 * Mints a signed, single-use, expiring decision token for one-click
 * approval/rejection links delivered via n8n notifications.
 */
export function mintDecisionToken({
  approvalId,
  decision,
  ttlMs = DEFAULT_DECISION_TTL_MS,
  secret,
} = {}) {
  if (!approvalId || typeof approvalId !== "string") {
    throw new TypeError("mintDecisionToken requires a non-empty string approvalId");
  }
  if (decision !== "approved" && decision !== "rejected") {
    throw new TypeError('mintDecisionToken decision must be "approved" or "rejected"');
  }
  const resolvedTtl = ttlMs === undefined ? DEFAULT_DECISION_TTL_MS : Number(ttlMs);
  if (!Number.isFinite(resolvedTtl)) {
    throw new TypeError("mintDecisionToken ttlMs must be a finite number");
  }

  const payload = {
    approvalId,
    decision,
    jti: randomBytes(8).toString("hex"),
    exp: Date.now() + resolvedTtl,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signingKey = secret || getWebhookSecret();
  const sig = createHmac("sha256", signingKey).update(payloadB64).digest("hex");
  const token = `${payloadB64}.${sig}`;

  return {
    token,
    tokenHash: sha256Hex(token),
    expiresAt: new Date(payload.exp).toISOString(),
  };
}

/**
 * Verifies a decision token's HMAC-SHA256 signature using constant-time
 * comparison and validates payload integrity and expiration.
 */
export function verifyDecisionToken(token, secret) {
  if (typeof token !== "string" || token.length === 0) {
    return { ok: false, reason: "invalid" };
  }

  const parts = token.split(".");
  if (parts.length !== 2 || parts[0].length === 0 || parts[1].length === 0) {
    return { ok: false, reason: "invalid" };
  }

  const [payloadB64, sig] = parts;
  const signingKey = secret || getWebhookSecret();
  const expectedSig = createHmac("sha256", signingKey).update(payloadB64).digest("hex");

  const sigBuf = Buffer.from(sig, "utf8");
  const expectedBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) {
    return { ok: false, reason: "invalid" };
  }

  let payload;
  try {
    const decoded = Buffer.from(payloadB64, "base64url").toString("utf8");
    payload = JSON.parse(decoded);
  } catch {
    return { ok: false, reason: "invalid" };
  }

  if (
    !payload ||
    typeof payload !== "object" ||
    typeof payload.approvalId !== "string" ||
    payload.approvalId.length === 0 ||
    (payload.decision !== "approved" && payload.decision !== "rejected") ||
    typeof payload.exp !== "number" ||
    !Number.isFinite(payload.exp)
  ) {
    return { ok: false, reason: "invalid" };
  }

  if (Date.now() > payload.exp) {
    return { ok: false, reason: "expired" };
  }

  return {
    ok: true,
    approvalId: payload.approvalId,
    decision: payload.decision,
    tokenHash: sha256Hex(token),
    exp: payload.exp,
  };
}

/**
 * Serializes and HMAC-signs an outbound webhook payload for n8n.
 */
export function signWebhookPayload(bodyObj, secret) {
  const rawBody =
    typeof bodyObj === "string"
      ? bodyObj
      : JSON.stringify(bodyObj === undefined ? {} : bodyObj);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signingKey = secret || getWebhookSecret();
  const sig =
    "sha256=" +
    createHmac("sha256", signingKey).update(`${timestamp}.${rawBody}`, "utf8").digest("hex");

  return {
    rawBody,
    headers: {
      "Content-Type": "application/json",
      "X-VAPTLens-Timestamp": timestamp,
      "X-VAPTLens-Signature": sig,
    },
  };
}

/**
 * Verifies an inbound n8n webhook signature using constant-time comparison.
 * When `timestampHeader` is present, validates freshness (<= 300s skew) and
 * checks HMAC over `${timestampHeader}.${rawBody}`. When `timestampHeader` is
 * omitted/empty, checks HMAC directly over `rawBody` for simple integrations.
 */
export function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secret) {
  if (rawBody === undefined || rawBody === null) {
    return false;
  }
  if (typeof signatureHeader !== "string" || !signatureHeader.startsWith("sha256=")) {
    return false;
  }

  const providedHex = signatureHeader.slice(7).trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex)) {
    return false;
  }

  const bodyStr = Buffer.isBuffer(rawBody)
    ? rawBody.toString("utf8")
    : typeof rawBody === "string"
      ? rawBody
      : JSON.stringify(rawBody);

  const hasTimestamp =
    timestampHeader !== undefined &&
    timestampHeader !== null &&
    String(timestampHeader).trim() !== "";

  /* a signature always covers a timestamp: without one, a captured request could be replayed forever (BUG-P07-12) */
  if (!hasTimestamp) return false;
  let signedMessage = bodyStr;
  if (hasTimestamp) {
    const tsStr = String(timestampHeader).trim();
    if (!/^\d+(?:\.\d+)?$/.test(tsStr)) {
      return false;
    }
    const ts = Number(tsStr);
    if (!Number.isFinite(ts) || ts <= 0) {
      return false;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - ts) > WEBHOOK_MAX_CLOCK_SKEW_SEC) {
      return false;
    }
    signedMessage = `${tsStr}.${bodyStr}`;
  }

  const signingKey = secret || getWebhookSecret();
  const expectedBuf = createHmac("sha256", signingKey).update(signedMessage, "utf8").digest();
  const providedBuf = Buffer.from(providedHex, "hex");
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }

  return timingSafeEqual(providedBuf, expectedBuf);
}

/* Signatures already accepted, until their timestamp leaves the freshness window: a replay inside the window is
   refused too (BUG-P07-12). In memory; a restart forgets them, and the window bounds what that allows. */
const seenSignatures = new Map();
export function isReplayedSignature(signatureHeader) {
  const nowMs = Date.now();
  for (const [k, exp] of seenSignatures) if (exp <= nowMs) seenSignatures.delete(k);
  const key = String(signatureHeader || "");
  if (seenSignatures.has(key)) return true;
  seenSignatures.set(key, nowMs + 2 * WEBHOOK_MAX_CLOCK_SKEW_SEC * 1000);
  return false;
}

/**
 * Verifies a static shared webhook secret header (`X-VAPTLens-Webhook-Secret`)
 * using constant-time comparison for n8n `httpHeaderAuth` credentials.
 */
export function verifyWebhookSecretHeader(headerVal, secret) {
  if (typeof headerVal !== "string" || headerVal.length === 0) return false;
  const expected = secret || getWebhookSecret();
  const a = Buffer.from(headerVal, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function isLocalWebhookUrl(parsedUrl) {
  const h = (parsedUrl.hostname || "").toLowerCase();
  return (
    h === "localhost" ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h === "n8n" ||
    h.endsWith(".local") ||
    h.endsWith(".internal")
  );
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function readResponseBody(res) {
  if (!res) return null;
  if (typeof res.text === "function") {
    const text = await res.text();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch {
      return { raw: text };
    }
  }
  if (typeof res.json === "function") {
    try {
      return await res.json();
    } catch {
      return {};
    }
  }
  if (res.body !== undefined) return res.body;
  if (res.data !== undefined) return res.data;
  return {};
}

/**
 * Signs and dispatches an event payload to an n8n webhook URL with an 8000ms
 * per-attempt timeout and up to 2 retries on 5xx or network/timeout errors.
 * Falls back to `dry_run` mode when `webhookUrl` is unset or `VL_OFFLINE === "1"`
 * (unless `mockFetch` is provided).
 */
export async function dispatchToN8n({
  workflowName,
  webhookUrl,
  payload,
  mockFetch,
} = {}) {
  if (!webhookUrl) {
    return {
      status: "dry_run",
      executionId: "dry-" + randomBytes(6).toString("hex"),
      response: { mode: "dry_run" },
    };
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(webhookUrl);
  } catch {
    return {
      status: "failed",
      executionId: null,
      response: { error: "Invalid webhookUrl" },
    };
  }

  if (offlineMode() && !mockFetch && !isLocalWebhookUrl(parsedUrl)) {
    return {
      status: "dry_run",
      executionId: "dry-" + randomBytes(6).toString("hex"),
      response: { mode: "dry_run" },
    };
  }

  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    return {
      status: "failed",
      executionId: null,
      response: { error: `Unsupported webhook protocol: ${parsedUrl.protocol}` },
    };
  }

  const fetchImpl = mockFetch || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    return {
      status: "failed",
      executionId: null,
      response: { error: "Fetch API unavailable" },
    };
  }

  const { rawBody, headers } = signWebhookPayload(payload);
  const requestHeaders = {
    ...headers,
    "X-VAPTLens-Webhook-Secret": getWebhookSecret(),
    ...(workflowName ? { "X-VAPTLens-Workflow": String(workflowName) } : {}),
  };

  const retryDelayMs = mockFetch || process.env.VL_TEST === "1" ? 15 : 250;
  let lastResponse = null;
  let lastError = null;

  for (let attempt = 0; attempt <= WEBHOOK_MAX_RETRIES; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(new Error(`Webhook request timed out after ${WEBHOOK_TIMEOUT_MS}ms`));
    }, WEBHOOK_TIMEOUT_MS);

    try {
      const res = await fetchImpl(webhookUrl, {
        method: "POST",
        headers: requestHeaders,
        body: rawBody,
        signal: controller.signal,
      });

      const statusCode =
        typeof res?.status === "number" ? res.status : res?.ok ? 200 : 500;
      const ok = typeof res?.ok === "boolean" ? res.ok : statusCode >= 200 && statusCode < 300;
      const parsedBody = await readResponseBody(res);

      if (ok) {
        const headerExecId =
          typeof res?.headers?.get === "function"
            ? res.headers.get("x-n8n-execution-id")
            : null;
        const bodyExecId =
          parsedBody && typeof parsedBody === "object"
            ? parsedBody.executionId ?? parsedBody.execution_id ?? parsedBody.id ?? null
            : null;
        const executionId =
          bodyExecId || headerExecId || "n8n-" + randomBytes(6).toString("hex");

        return {
          status: "dispatched",
          executionId: String(executionId),
          response: parsedBody,
        };
      }

      lastResponse = { statusCode, body: parsedBody };
      // Do not retry deterministic 4xx client errors.
      if (statusCode >= 400 && statusCode < 500) {
        break;
      }
    } catch (err) {
      lastError = err?.message || String(err);
    } finally {
      clearTimeout(timer);
    }

    if (attempt < WEBHOOK_MAX_RETRIES) {
      await sleep(retryDelayMs * (attempt + 1));
    }
  }

  return {
    status: "failed",
    executionId: null,
    response: lastResponse || { error: lastError || "n8n webhook dispatch failed" },
  };
}

function safeParseJson(val, fallback) {
  if (typeof val !== "string") return val ?? fallback;
  try {
    return JSON.parse(val);
  } catch {
    return fallback;
  }
}

function parseCveList(val) {
  const cves = new Set();
  if (!val) return cves;

  if (Array.isArray(val)) {
    for (const item of val) {
      for (const c of parseCveList(item)) cves.add(c);
    }
    return cves;
  }

  if (typeof val === "string") {
    const trimmed = val.trim();
    if (trimmed.startsWith("[")) {
      const parsed = safeParseJson(trimmed, null);
      if (Array.isArray(parsed)) {
        return parseCveList(parsed);
      }
    }
    const matches = trimmed.match(CVE_RE) || [];
    for (const m of matches) {
      cves.add(m.toUpperCase());
    }
    return cves;
  }

  return cves;
}

/**
 * Builds a standardized Jira/Linear/GitHub ticket payload from an approval
 * request, underlying finding, and Module 2 remediation output.
 */
export function buildTicketPayload({ approval = {}, finding = {}, remediation = {} } = {}) {
  const a = approval && typeof approval === "object" ? approval : {};
  const f = finding && typeof finding === "object" ? finding : {};
  const remRaw =
    typeof remediation === "string"
      ? safeParseJson(remediation, { summary: remediation })
      : remediation;
  const rem = remRaw && typeof remRaw === "object" ? remRaw : {};

  const idSource = String(a.id || f.id || "000000");
  const externalRef = "VAPT-" + idSource.slice(0, 6).toUpperCase();
  const severity = String(a.severity || f.severity || "medium").trim().toUpperCase();
  const findingTitle = String(a.title || f.title || "Security Finding").trim();
  const assetRef = String(a.asset_ref || f.asset_ref || f.asset || "unknown-asset").trim();

  const title = `[${severity}] ${findingTitle} (${assetRef})`;

  const cveSet = new Set([
    ...parseCveList(a.cve_ids),
    ...parseCveList(f.cve_ids ?? f.cves),
    ...parseCveList(rem.citedCves),
  ]);
  const cvesText = cveSet.size > 0 ? Array.from(cveSet).join(", ") : "None";

  const lines = [
    `## ${externalRef}: ${findingTitle}`,
    "",
    "| Field | Value |",
    "| --- | --- |",
    `| **Severity** | ${severity} |`,
    `| **Asset** | \`${assetRef}\` |`,
    `| **CVEs** | ${cvesText} |`,
  ];

  if (f.port || f.service) {
    lines.push(`| **Service / Port** | ${f.service || "unknown"} / ${f.port ?? "-"} |`);
  }
  if (f.cvss !== undefined && f.cvss !== null) {
    lines.push(`| **CVSS** | ${f.cvss} |`);
  }
  if (a.priority_tier || a.ssvc_decision || a.risk_score !== undefined) {
    lines.push(
      `| **Triage** | Tier: ${a.priority_tier || "-"} / SSVC: ${a.ssvc_decision || "-"} / Risk: ${a.risk_score ?? "-"} |`,
    );
  }
  if (a.sla_due_at) {
    lines.push(`| **SLA Due** | ${a.sla_due_at} |`);
  }
  if (a.approved_by || a.requested_by) {
    lines.push(
      `| **Workflow** | Requested by ${a.requested_by || "-"} · Approved by ${a.approved_by || "-"} |`,
    );
  }

  if (f.description) {
    lines.push("", "### Finding Description", String(f.description).trim());
  }

  if (rem.summary) {
    lines.push("", "### Remediation Summary", String(rem.summary).trim());
  }

  if (Array.isArray(rem.steps) && rem.steps.length > 0) {
    lines.push("", "### Remediation Steps");
    rem.steps.forEach((step, idx) => {
      lines.push(`${idx + 1}. ${String(step).trim()}`);
    });
  } else if (f.solution) {
    lines.push("", "### Scanner Solution", String(f.solution).trim());
  }

  if (rem.verification) {
    lines.push("", "### Verification", String(rem.verification).trim());
  }

  if (rem.ticketMarkdown) {
    lines.push("", "### AI Remediation Notes", String(rem.ticketMarkdown).trim());
  }

  return {
    externalRef,
    title,
    bodyMarkdown: lines.join("\n"),
  };
}

function normalizeText(value) {
  return String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");
}

/**
 * Correlates a retest target against newly ingested scan findings.
 * Matches if any finding targets the same `asset_ref` AND either shares
 * at least one CVE in `cve_ids` or matches the normalized finding `title`.
 * Returns `"still_open"` if matched, or `"fixed"` if absent.
 */
export function correlateRetestFindings(retest, scanFindings) {
  if (!retest || !Array.isArray(scanFindings) || scanFindings.length === 0) {
    return "fixed";
  }

  const retestAsset = normalizeText(retest.asset_ref ?? retest.asset ?? retest.host);
  if (!retestAsset) {
    return "fixed";
  }

  const retestCves = parseCveList(retest.cve_ids ?? retest.cves);
  const retestTitle = normalizeText(retest.title);

  for (const finding of scanFindings) {
    if (!finding || typeof finding !== "object") continue;

    const findingAsset = normalizeText(
      finding.asset_ref ?? finding.assetRef ?? finding.asset ?? finding.host,
    );
    if (!findingAsset || findingAsset !== retestAsset) {
      continue;
    }

    const findingCves = parseCveList(
      finding.cve_ids ?? finding.cveIds ?? finding.cves ?? finding.cve,
    );
    let sharesCve = false;
    if (retestCves.size > 0 && findingCves.size > 0) {
      for (const cve of retestCves) {
        if (findingCves.has(cve)) {
          sharesCve = true;
          break;
        }
      }
    }

    const findingTitle = normalizeText(finding.title);
    const titleMatches = retestTitle.length > 0 && findingTitle === retestTitle;

    if (sharesCve || titleMatches) {
      return "still_open";
    }
  }

  return "fixed";
}

/**
 * Validates lifecycle status transitions for approvals, tickets, and retests.
 */
export function canTransitionApprovalStatus(fromStatus, toStatus) {
  return Boolean(APPROVAL_TRANSITIONS[fromStatus]?.has(toStatus));
}

export function canTransitionTicketStatus(fromStatus, toStatus) {
  return Boolean(TICKET_TRANSITIONS[fromStatus]?.has(toStatus));
}

export function canTransitionRetestStatus(fromStatus, toStatus) {
  return Boolean(RETEST_TRANSITIONS[fromStatus]?.has(toStatus));
}

/**
 * Computes an ISO-8601 SLA due timestamp from severity and creation time.
 */
export function computeSlaDueAt({
  severity = "medium",
  createdAt = Date.now(),
  slaDaysMap = DEFAULT_SLA_DAYS,
} = {}) {
  const sev = String(severity || "medium").trim().toLowerCase();
  const days =
    Number.isFinite(Number(slaDaysMap?.[sev])) && Number(slaDaysMap[sev]) > 0
      ? Number(slaDaysMap[sev])
      : DEFAULT_SLA_DAYS.medium;
  const startMs =
    typeof createdAt === "number" ? createdAt : Date.parse(String(createdAt));
  const baseMs = Number.isFinite(startMs) ? startMs : Date.now();
  return new Date(baseMs + days * 24 * 3600 * 1000).toISOString();
}

/**
 * Evaluates open items for SLA breach / near-breach escalation.
 * Returns items requiring notification with escalation tier and overdue hours.
 */
export function evaluateSlaEscalation(items = [], nowMs = Date.now(), warningWindowHours = 24) {
  if (!Array.isArray(items) || items.length === 0) return [];
  const escalations = [];

  for (const item of items) {
    if (!item || typeof item !== "object" || !item.sla_due_at) continue;
    const status = String(item.status || "").toLowerCase();
    if (status === "closed" || status === "resolved" || status === "fixed" || status === "cancelled") {
      continue;
    }

    const dueMs = Date.parse(String(item.sla_due_at));
    if (!Number.isFinite(dueMs)) continue;

    const hoursRemaining = (dueMs - nowMs) / 3600000;
    if (hoursRemaining <= 0) {
      const hoursOverdue = Math.abs(hoursRemaining);
      escalations.push({
        id: item.id,
        severity: item.severity || "medium",
        asset_ref: item.asset_ref || null,
        sla_due_at: item.sla_due_at,
        tier: hoursOverdue >= 48 ? "critical_breach" : "breached",
        hoursOverdue: Number(hoursOverdue.toFixed(2)),
      });
    } else if (hoursRemaining <= warningWindowHours) {
      escalations.push({
        id: item.id,
        severity: item.severity || "medium",
        asset_ref: item.asset_ref || null,
        sla_due_at: item.sla_due_at,
        tier: "warning",
        hoursRemaining: Number(hoursRemaining.toFixed(2)),
      });
    }
  }

  return escalations;
}

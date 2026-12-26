/* VAPTLens API server — accounts, sessions, roles, workspaces, stores, evidence and an append-only audit log.
   PostgreSQL when DATABASE_URL / POSTGRES_HOST is set, otherwise SQLite (node:sqlite, Node ≥ 22.13).
   The server is the source of truth: every request is authenticated with a session cookie and authorised by role.

   Admin recovery:  node server/server.mjs reset-password <username>   (prints a temporary password)
*/
import { createServer } from "node:http";
import {
  createHash,
  randomBytes,
  randomUUID,
  scrypt as scryptCb,
  timingSafeEqual,
} from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { isIP } from "node:net";
import { promisify } from "node:util";
import * as intel from "./intel.mjs";
import {
  evaluatePromptStrategies,
  runTriageBatch,
} from "./agents/orchestrator.mjs";
import { PROMPT_STRATEGIES } from "./agents/remediation.mjs";
import {
  generateText,
  getAssistantStatus,
  scrubPii,
} from "./agents/providers/adapter.mjs";
import {
  buildTicketPayload,
  correlateRetestFindings,
  dispatchToN8n,
  getWebhookSecret,
  mintDecisionToken,
  verifyDecisionToken,
  isReplayedSignature,
  verifyWebhookSecretHeader,
  verifyWebhookSignature,
} from "./workflows/approval.mjs";

const scrypt = promisify(scryptCb);
const now = () => new Date().toISOString();

const PORT = +(process.env.PORT || 8787);
/* startup problems get one readable line, not a stack trace (BUG-P12-07) */
function startupFail(msg) {
  console.error("VAPTLens: " + msg);
  process.exit(1);
}
if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535)
  startupFail("PORT must be a whole number from 0 to 65535 (got " + JSON.stringify(process.env.PORT) + ").");
const HOST = process.env.HOST || "127.0.0.1";
const MAX_BYTES =
  64 *
  1024 *
  1024; /* keep in step with client_max_body_size in docker/nginx.conf */
const MAX_AUTH_BYTES = 16 * 1024;
const TRUST_PROXY = process.env.TRUST_PROXY === "1";
const COOKIE_SECURE = process.env.COOKIE_SECURE === "1";
/* Host allowlist (stops DNS rebinding). Comma-separated hostnames; default is loopback only. */
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS || "localhost,127.0.0.1,::1")
  .split(",")
  .map((h) => h.trim().toLowerCase())
  .filter(Boolean);

export const ROLES = ["Administrator", "Remediation Lead", "Security Auditor"];
const ADMIN = "Administrator";
const LEAD = "Remediation Lead";
const AUDITOR = "Security Auditor";

/* the only stores a client may write; anything else is rejected */
export const STORE_NAMES = [
  "scans",
  "remediation",
  "engagement",
  "assets",
  "library",
  "report",
  "campaigns",
  "rules",
  "goals",
  "vex",
  "aliases",
  "prefs",
  "policy",
];
const ADMIN_ONLY_STORES = new Set(["policy"]);
const SYSTEM_WS = "_system";

const LOCK_AFTER = 5;
const LOCK_MINUTES = 5;
const ghostFails = new Map(); /* failed sign-ins per unknown username (B-08) */
const SESSION_MAX_HOURS = 12;
const SCRYPT = { N: 1 << 15, r: 8, p: 1, keylen: 32 };

const rawDbUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL || "";
export const isPostgres = !!(
  /^postgres(ql)?:\/\//.test(rawDbUrl) || process.env.POSTGRES_HOST
);
/* Postgres is the only supported deployment. SQLite only on explicit opt-in (dev/tests): VL_DEV_SQLITE=1, --dev-sqlite, or DB_PATH. */
const sqliteOptIn =
  process.env.VL_DEV_SQLITE === "1" ||
  process.argv.includes("--dev-sqlite") ||
  !!process.env.DB_PATH;
if (!isPostgres && !sqliteOptIn) {
  console.error(
    "VAPTLens: PostgreSQL is required and no database is configured. Set DATABASE_URL=postgres://user:password@host:5432/dbname " +
      "(or POSTGRES_HOST with POSTGRES_USER/POSTGRES_PASSWORD/POSTGRES_DB) and start again; docker compose sets it for you. " +
      "SQLite is for local development and tests only: opt in with VL_DEV_SQLITE=1, `npm run server:sqlite` (--dev-sqlite) or an explicit DB_PATH.",
  );
  process.exit(1);
}

/* ---------- database adapter: one SQL dialect ($1 params, TEXT/INTEGER columns) for both engines ---------- */
let pool = null;
let sqlite = null;
let q; /* (sql, params) -> rows */
let tx; /* (async (q) => …) -> result, run inside one transaction */

if (isPostgres) {
  const pg = (await import("pg")).default;
  pool = new pg.Pool(
    Object.assign(
      rawDbUrl
        ? { connectionString: rawDbUrl }
        : {
            host: process.env.POSTGRES_HOST,
            port: process.env.POSTGRES_PORT
              ? Number(process.env.POSTGRES_PORT)
              : 5432,
            user: process.env.POSTGRES_USER || process.env.PGUSER,
            password: process.env.POSTGRES_PASSWORD || process.env.PGPASSWORD,
            database: process.env.POSTGRES_DB || process.env.PGDATABASE,
          },
      {
        connectionTimeoutMillis: 5000,
        idleTimeoutMillis: 30000,
        statement_timeout: 30000,
        /* a transaction left open (a stuck request) can't hold a pooled connection forever (BUG-P01-01) */
        idle_in_transaction_session_timeout: 60000,
      },
    ),
  );
  pool.on("error", (e) =>
    log({ level: "error", msg: "postgres pool error", err: e.message }),
  );
  const run = async (client, sql, params = []) =>
    (await client.query(sql, params)).rows;
  q = (sql, params) => run(pool, sql, params);
  tx = async (fn) => {
    const c = await pool.connect();
    let broken = null;
    try {
      await c.query("BEGIN");
      const out = await fn((sql, params) => run(c, sql, params));
      await c.query("COMMIT");
      return out;
    } catch (e) {
      /* a connection that can't even roll back is broken: destroy it instead of handing it to the next request (BUG-P01-01) */
      broken = await c.query("ROLLBACK").then(
        () => null,
        (re) => re,
      );
      throw e;
    } finally {
      c.release(broken || undefined);
    }
  };
} else {
  const { DatabaseSync } = await import("node:sqlite");
  const dbPath = process.env.DB_PATH || "./vaptlens.db";
  console.error(
    "WARNING: using SQLite at " +
      dbPath +
      " - development/testing only, not a supported deployment. Set DATABASE_URL for Postgres.",
  );
  try {
    const dir = dirname(dbPath);
    if (dir && !existsSync(dir)) mkdirSync(dir, { recursive: true });
    sqlite = new DatabaseSync(dbPath);
  } catch (e) {
    startupFail("can't open the SQLite database " + dbPath + ": " + e.message);
  }
  sqlite.exec(
    "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
  );
  const conv = (sql) => sql.replace(/\$(\d+)/g, "?$1");
  const exec = (sql, params = []) => {
    const st = sqlite.prepare(conv(sql));
    return /^\s*(select|with)\b|\breturning\b/i.test(sql)
      ? st.all(...params)
      : (st.run(...params), []);
  };
  /* node:sqlite is synchronous on one connection: serialise transactions so awaits inside one can't interleave with another */
  let lock = Promise.resolve();
  const serial = (fn) => {
    const next = lock.then(fn, fn);
    lock = next.catch(() => {});
    return next;
  };
  q = (sql, params) => serial(() => exec(sql, params));
  tx = (fn) =>
    serial(async () => {
      exec("BEGIN");
      try {
        const out = await fn(async (sql, params) => exec(sql, params));
        exec("COMMIT");
        return out;
      } catch (e) {
        exec("ROLLBACK");
        throw e;
      }
    });
}

/* ---------- schema + migrations (tables are vl_-prefixed so they never collide with the pre-2026-10 schema) ---------- */
const MIGRATIONS = [
  [
    `CREATE TABLE IF NOT EXISTS vl_users (
      id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL,
      pw_hash TEXT NOT NULL, must_change INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
      failed INTEGER NOT NULL DEFAULT 0, locked_until TEXT, last_failed_at TEXT,
      created_at TEXT NOT NULL, created_by TEXT, last_login TEXT, prev_login TEXT, pw_changed_at TEXT)`,
    `CREATE TABLE IF NOT EXISTS vl_sessions (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES vl_users(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL, last_seen TEXT NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS vl_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS vl_workspaces (name TEXT PRIMARY KEY, created_at TEXT NOT NULL, created_by TEXT)`,
    `CREATE TABLE IF NOT EXISTS vl_stores (
      workspace TEXT NOT NULL REFERENCES vl_workspaces(name) ON DELETE CASCADE, name TEXT NOT NULL,
      value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT,
      PRIMARY KEY (workspace, name))`,
    `CREATE TABLE IF NOT EXISTS vl_evidence (
      workspace TEXT NOT NULL REFERENCES vl_workspaces(name) ON DELETE CASCADE, key TEXT NOT NULL,
      value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT,
      PRIMARY KEY (workspace, key))`,
    /* append-only; deliberately no FK so deleting a workspace keeps its history */
    `CREATE TABLE IF NOT EXISTS vl_audit (
      workspace TEXT NOT NULL, seq INTEGER NOT NULL, at TEXT NOT NULL, user_id TEXT, username TEXT, role TEXT,
      action TEXT NOT NULL, detail TEXT, ref TEXT, prev TEXT, hash TEXT NOT NULL, PRIMARY KEY (workspace, seq))`,
  ],
  [
    `CREATE INDEX IF NOT EXISTS idx_vl_sessions_user ON vl_sessions (user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_audit_ws_seq ON vl_audit (workspace, seq)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_stores_ws ON vl_stores (workspace)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_evidence_ws ON vl_evidence (workspace)`,
  ],
  [
    `CREATE TABLE IF NOT EXISTS vl_workspace_members (
      workspace TEXT NOT NULL REFERENCES vl_workspaces(name) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES vl_users(id) ON DELETE CASCADE,
      added_at TEXT NOT NULL,
      added_by TEXT,
      PRIMARY KEY (workspace, user_id))`,
    `CREATE INDEX IF NOT EXISTS idx_vl_ws_members_user ON vl_workspace_members (user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_ws_members_ws ON vl_workspace_members (workspace)`,
  ],
  [
    `ALTER TABLE vl_workspaces ADD COLUMN is_restricted INTEGER NOT NULL DEFAULT 0`,
  ],
  [
    `CREATE TABLE IF NOT EXISTS vl_cve_cache (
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
    )`,
    `CREATE TABLE IF NOT EXISTS vl_intel_feeds (
      feed TEXT PRIMARY KEY,
      version TEXT,
      count INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL,
      data TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS vl_exploitdb (
      edb_id TEXT NOT NULL,
      cve TEXT NOT NULL,
      title TEXT,
      type TEXT,
      platform TEXT,
      date TEXT,
      author TEXT,
      PRIMARY KEY (edb_id, cve)
    )`,
    `CREATE INDEX IF NOT EXISTS idx_vl_exploitdb_cve ON vl_exploitdb (cve)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_cve_cache_updated ON vl_cve_cache (updated_at)`,
  ],
  [
    `CREATE TABLE IF NOT EXISTS vl_scans (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL,
      user_id TEXT NOT NULL,
      scanner TEXT NOT NULL,
      label TEXT,
      scan_date TEXT,
      finding_count INTEGER NOT NULL DEFAULT 0,
      duplicate_count INTEGER NOT NULL DEFAULT 0,
      redaction_stats TEXT NOT NULL DEFAULT '{}',
      uploaded_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS vl_redacted_findings (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL REFERENCES vl_scans(id) ON DELETE CASCADE,
      workspace TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      cvss REAL NOT NULL DEFAULT 0,
      cve_ids TEXT NOT NULL DEFAULT '[]',
      asset_ref TEXT NOT NULL,
      port INTEGER,
      service TEXT,
      description TEXT,
      solution TEXT,
      scanner TEXT NOT NULL,
      timestamp TEXT,
      status TEXT NOT NULL DEFAULT 'new',
      created_at TEXT NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_vl_scans_ws ON vl_scans (workspace, uploaded_at)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_rf_scan ON vl_redacted_findings (scan_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_rf_ws_sev ON vl_redacted_findings (workspace, severity)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_rf_ws_asset ON vl_redacted_findings (workspace, asset_ref)`,
  ],
  [
    `CREATE TABLE IF NOT EXISTS vl_triage_runs (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL,
      scan_id TEXT,
      user_id TEXT NOT NULL,
      status TEXT NOT NULL,
      strategy TEXT NOT NULL DEFAULT 'full',
      finding_count INTEGER NOT NULL DEFAULT 0,
      completed_count INTEGER NOT NULL DEFAULT 0,
      needs_review_count INTEGER NOT NULL DEFAULT 0,
      started_at TEXT NOT NULL,
      completed_at TEXT,
      error TEXT
    )`,
    `CREATE TABLE IF NOT EXISTS vl_triage_results (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL REFERENCES vl_triage_runs(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL,
      workspace TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      priority_tier TEXT NOT NULL,
      ssvc_decision TEXT NOT NULL,
      justification TEXT NOT NULL,
      enrichment_json TEXT NOT NULL,
      remediation_json TEXT NOT NULL,
      verified INTEGER NOT NULL DEFAULT 0,
      needs_review INTEGER NOT NULL DEFAULT 0,
      retries INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS vl_agent_runs (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL REFERENCES vl_triage_runs(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL,
      workspace TEXT NOT NULL,
      agent TEXT NOT NULL,
      provider TEXT NOT NULL,
      model TEXT NOT NULL,
      input_hash TEXT NOT NULL,
      output_json TEXT NOT NULL,
      passed INTEGER NOT NULL DEFAULT 1,
      attempt INTEGER NOT NULL DEFAULT 1,
      latency_ms INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_vl_triage_runs_ws ON vl_triage_runs (workspace, started_at)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_triage_results_run ON vl_triage_results (run_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_triage_results_finding ON vl_triage_results (finding_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_agent_runs_run ON vl_agent_runs (run_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_agent_runs_finding ON vl_agent_runs (finding_id)`,
  ],
  [
    `CREATE TABLE IF NOT EXISTS vl_approvals (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL,
      finding_id TEXT NOT NULL,
      triage_run_id TEXT,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      risk_score INTEGER NOT NULL DEFAULT 0,
      ssvc_decision TEXT NOT NULL DEFAULT 'Act',
      asset_ref TEXT NOT NULL,
      ai_reasoning TEXT NOT NULL,
      approver_email TEXT NOT NULL,
      secondary_approver_email TEXT,
      requested_by TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      decision_reason TEXT,
      rejection_disposition TEXT,
      decided_by TEXT,
      decided_at TEXT,
      approve_token_hash TEXT NOT NULL,
      reject_token_hash TEXT NOT NULL,
      token_expires_at TEXT NOT NULL,
      reminder_sent_at TEXT,
      escalated_at TEXT,
      escalation_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS vl_tickets (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL,
      approval_id TEXT NOT NULL REFERENCES vl_approvals(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL,
      external_ref TEXT NOT NULL,
      title TEXT NOT NULL,
      body_markdown TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      created_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS vl_retests (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL,
      approval_id TEXT NOT NULL REFERENCES vl_approvals(id) ON DELETE CASCADE,
      finding_id TEXT NOT NULL,
      asset_ref TEXT NOT NULL,
      cve_ids TEXT NOT NULL DEFAULT '[]',
      title TEXT NOT NULL,
      due_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'scheduled',
      result_scan_id TEXT,
      checked_at TEXT,
      created_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS vl_workflow_executions (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL,
      workflow_name TEXT NOT NULL,
      approval_id TEXT,
      execution_id TEXT,
      direction TEXT NOT NULL,
      status TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      response_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_vl_approvals_ws_status ON vl_approvals (workspace, status)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_approvals_finding ON vl_approvals (finding_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_tickets_ws ON vl_tickets (workspace, status)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_retests_ws_due ON vl_retests (workspace, status, due_at)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_wf_exec_ws ON vl_workflow_executions (workspace, created_at)`,
  ],
  // the scanner's CVSS vector, so AI triage sees the same attack vector as the finding page
  [`ALTER TABLE vl_redacted_findings ADD COLUMN cvss_vector TEXT`],
];

async function migrate() {
  await q(
    "CREATE TABLE IF NOT EXISTS vl_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
  );
  const row = (
    await q("SELECT value FROM vl_meta WHERE key = 'schema_version'")
  )[0];
  let v = row ? +row.value : 0;
  for (; v < MIGRATIONS.length; v++) {
    const steps = MIGRATIONS[v];
    await tx(async (t) => {
      for (const s of steps) await t(s);
      await t(
        "INSERT INTO vl_meta (key, value) VALUES ('schema_version', $1) ON CONFLICT (key) DO UPDATE SET value = $1",
        [String(v + 1)],
      );
    });
  }
}
try {
  await migrate();
  /* the API only needs to own its vl_* tables: say so when it runs as a superuser (BUG-P12-04, docker/postgres/app-role.sh).
     SQLite has no pg_roles, so the query fails there and nothing is said */
  try {
    const su = await q("SELECT rolsuper FROM pg_roles WHERE rolname = current_user");
    if (su[0] && su[0].rolsuper)
      log({
        level: "warn",
        msg: "the API is connected to Postgres as a superuser; set VL_DB_USER and VL_DB_PASSWORD and run docker/postgres/app-role.sh for a least-privilege role",
      });
  } catch (e) {}
} catch (e) {
  startupFail(
    "can't set up the database (" +
      (e && (e.code || e.message)) +
      "). Check that " +
      (isPostgres ? "PostgreSQL is running and DATABASE_URL / POSTGRES_* are right" : "DB_PATH is writable") +
      ".",
  );
}
await intel.initIntel({ q, tx });
// Refresh KEV / EPSS / Exploit-DB once a day (CISA adds KEV entries most weeks). Skipped offline and in tests.
if (!intel.isOffline() && process.env.VL_TEST !== "1" && process.env.VL_INTEL_AUTOSYNC !== "0") {
  setInterval(() => intel.triggerSync("all").catch(() => {}), 24 * 3600 * 1000).unref();
  // and once shortly after start, so a fresh or long-stopped server doesn't wait a day for current feeds
  setTimeout(() => intel.triggerSync("all").catch(() => {}), 60 * 1000).unref();
}

/* ---------- helpers ---------- */
const sha256 = (s) => createHash("sha256").update(s).digest("hex");

export function log(o) {
  if (process.env.VL_QUIET === "1" && o.level !== "error") return;
  process.stdout.write(JSON.stringify(Object.assign({ t: now() }, o)) + "\n");
}

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}
const fail = (status, message, extra) => {
  throw new HttpError(status, message, extra);
};

function send(res, code, obj, headers) {
  res.writeHead(
    code,
    Object.assign(
      {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
      headers || {},
    ),
  );
  res.end(obj === undefined ? "" : JSON.stringify(obj));
}

function readBody(req, limit = MAX_BYTES) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    const tooBig = () => {
      /* answer 413 and discard the rest instead of resetting the socket: a reset reaches the user as nginx's 502 */
      req.removeAllListeners("data");
      req.resume();
      parts.length = 0;
      reject(
        new HttpError(
          413,
          "Too large to send: the server accepts up to " + Math.round(limit / 1024) + " KB here.",
        ),
      );
    };
    if (+req.headers["content-length"] > limit) return tooBig();
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) tooBig();
      else parts.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(parts).toString("utf8")));
    req.on("error", reject);
  });
}

async function readJson(req, limit) {
  const text = await readBody(req, limit);
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch (e) {
    fail(400, "Body isn't valid JSON");
  }
}

export function isValidName(name) {
  return (
    typeof name === "string" &&
    name.length > 0 &&
    name.length <= 128 &&
    name !== "." &&
    name !== ".." &&
    name.trim().length > 0 &&
    !/^\.+$/.test(name.trim()) &&
    /^[\w .@#-]+$/.test(name) &&
    !name.includes("..")
  );
}

function isValidKey(key) {
  return (
    typeof key === "string" &&
    key.length > 0 &&
    key.length <= 512 &&
    key !== ".." &&
    key !== "." &&
    key !== "__proto__" &&
    key !== "constructor" &&
    key !== "prototype" &&
    /* finding keys carry "/" and "\\" (Nmap 22/tcp, SARIF paths); keys are only DB values, never paths */
    !/\x00/.test(key)
  );
}

export function extractHostname(h) {
  if (!h) return "";
  const s = String(h).split(",")[0].trim().toLowerCase();
  if (s.includes("@")) return "";
  try {
    const parsed = new URL(s.includes("://") ? s : "http://" + s);
    if (parsed.username || parsed.password) return "";
    return parsed.hostname;
  } catch (e) {
    return "";
  }
}

export function extractHostAndPort(h) {
  if (!h) return "";
  const s = String(h).split(",")[0].trim().toLowerCase();
  if (s.includes("@")) return "";
  try {
    const parsed = new URL(s.includes("://") ? s : "http://" + s);
    if (parsed.username || parsed.password) return "";
    return parsed.host;
  } catch (e) {
    return "";
  }
}

export function crossSiteBlocked(req) {
  /* modern browsers always send Sec-Fetch-Site: trust it; fall back to Origin vs Host for older clients */
  const site = req.headers["sec-fetch-site"];
  if (site) return site !== "same-origin" && site !== "none";
  const origin = req.headers.origin;
  const rawHost =
    (TRUST_PROXY && req.headers["x-forwarded-host"]) || req.headers.host || "";
  if (origin) {
    try {
      const origHost = extractHostAndPort(origin);
      const srvHost = extractHostAndPort(rawHost);
      if (!origHost || !srvHost || origHost !== srvHost) return true;
    } catch (e) {
      return true;
    }
  } else {
    const referer = req.headers.referer;
    if (referer) {
      try {
        const refHost = extractHostAndPort(referer);
        const srvHost = extractHostAndPort(rawHost);
        if (!refHost || !srvHost || refHost !== srvHost) return true;
      } catch (e) {
        return true;
      }
    }
  }
  return false;
}

export function hostAllowed(req) {
  const raw = String(req.headers.host || "");
  const hostname = extractHostname(raw);
  if (!hostname) return false;
  const unbracketed =
    hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname;
  return (
    ALLOWED_HOSTS.includes("*") ||
    ALLOWED_HOSTS.includes(hostname) ||
    ALLOWED_HOSTS.includes(unbracketed)
  );
}

function clientIp(req) {
  if (TRUST_PROXY && req.headers["x-real-ip"])
    return String(req.headers["x-real-ip"]);
  return req.socket.remoteAddress || "?";
}

/* ---------- passwords ---------- */
/* display names: no control characters (BEL, NUL), no bidi overrides (U+202E spoofs "gnp.exe"), at most 80 (BUG-P03-04) */
export function cleanDisplayName(v, fallback) {
  return (
    String(v ?? "")
      .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
      .trim()
      .slice(0, 80) || fallback
  );
}

export function passwordIssues(pw, username) {
  const out = [];
  if (typeof pw !== "string" || pw.length < 12)
    out.push("at least 12 characters");
  else {
    if (pw.length > 256) out.push("at most 256 characters");
    /* any script (B-19): cased letters need both cases; caseless scripts (CJK, Arabic…) count as mixed */
    if (!(/\p{Ll}/u.test(pw) && /\p{Lu}/u.test(pw)) && !/\p{Lo}/u.test(pw))
      out.push("upper and lower case");
    if (!/\p{N}/u.test(pw) && !/[^\p{L}\p{N}]/u.test(pw))
      out.push("a number or symbol");
    if (username && pw.toLowerCase().includes(String(username).toLowerCase()))
      out.push("to leave out the username");
    if (/^(password|passw0rd|letmein|qwerty|12345)/i.test(pw))
      out.push("to be less common (it starts like a well-known password)");
  }
  return out;
}

async function hashPassword(pw) {
  const salt = randomBytes(16);
  const key = await scrypt(pw, salt, SCRYPT.keylen, {
    N: SCRYPT.N,
    r: SCRYPT.r,
    p: SCRYPT.p,
    maxmem: 128 * SCRYPT.N * SCRYPT.r * 2,
  });
  return [
    "scrypt",
    SCRYPT.N,
    SCRYPT.r,
    SCRYPT.p,
    salt.toString("base64"),
    key.toString("base64"),
  ].join("$");
}

export async function verifyPassword(pw, stored) {
  const parts = String(stored).split("$");
  if (parts.length !== 6) return false;
  const [kind, NStr, rStr, pStr, saltB64, hashB64] = parts;
  if (kind !== "scrypt") return false;
  const N = Number(NStr);
  const r = Number(rStr);
  const p = Number(pStr);
  if (!Number.isSafeInteger(N) || N < 2 || (N & (N - 1)) !== 0) return false;
  if (!Number.isSafeInteger(r) || r < 1 || !Number.isSafeInteger(p) || p < 1)
    return false;
  const salt = Buffer.from(saltB64, "base64");
  if (salt.length < 16) return false;
  const want = Buffer.from(hashB64, "base64");
  if (want.length !== SCRYPT.keylen) return false;
  const got = await scrypt(String(pw), salt, want.length, {
    N,
    r,
    p,
    maxmem: 128 * N * r * 2,
  });
  return got.length === want.length && timingSafeEqual(got, want);
}
/* unknown usernames still pay for one scrypt so timing doesn't reveal which accounts exist */
const DUMMY_HASH = await hashPassword(randomBytes(12).toString("hex"));

function tempPassword() {
  /* 16 chars, always satisfies passwordIssues: mixed case + digit + symbol */
  return "Vl-" + randomBytes(9).toString("base64url") + "7a";
}

/* ---------- login rate limit (per client IP, in memory) ---------- */
const attempts = new Map();
function rateLimited(ip) {
  const t = Date.now();
  const a = (attempts.get(ip) || []).filter((x) => t - x < 5 * 60000);
  if (a.length === 0) {
    attempts.delete(ip);
  } else {
    attempts.set(ip, a);
  }
  if (attempts.size > 5000) {
    for (const [k, v] of attempts) {
      if (v.every((x) => t - x >= 5 * 60000)) attempts.delete(k);
    }
  }
  return a.length >= 20;
}
/* per-user budget for routes that call paid AI providers or remote intel (BUG-P12-06): a sliding window in memory.
   ponytail: per process; several API replicas would each allow the budget */
const budgets = new Map();
function spendBudget(user, route, max, windowMs) {
  const k = route + "|" + user.id;
  const t = Date.now();
  const a = (budgets.get(k) || []).filter((x) => t - x < windowMs);
  if (a.length >= max) {
    budgets.set(k, a);
    fail(429, "Too many requests. Wait " + Math.ceil((windowMs - (t - a[0])) / 1000) + " s and try again.", {
      code: "rate_limited",
    });
  }
  a.push(t);
  budgets.set(k, a);
  if (budgets.size > 5000)
    for (const [bk, v] of budgets) if (v.every((x) => t - x >= 10 * 60000)) budgets.delete(bk);
}
function noteAttempt(ip) {
  attempts.set(ip, (attempts.get(ip) || []).concat([Date.now()]));
}

/* ---------- settings ---------- */
async function getSetting(key, dflt) {
  const r = (await q("SELECT value FROM vl_settings WHERE key = $1", [key]))[0];
  return r ? JSON.parse(r.value) : dflt;
}
async function putSetting(key, value) {
  await q(
    "INSERT INTO vl_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2",
    [key, JSON.stringify(value)],
  );
}
const idleMinutes = () => getSetting("idleMinutes", 15);

/* ---------- users & sessions ---------- */
export function publicUser(u) {
  return { id: u.id, username: u.username, name: u.name, role: u.role };
}
function adminView(u) {
  return Object.assign(publicUser(u), {
    disabled: !!u.disabled,
    mustChange: !!u.must_change,
    locked: !!(u.locked_until && u.locked_until > now()),
    createdAt: u.created_at,
    createdBy: u.created_by,
    lastLogin: u.last_login,
  });
}

const SID = "vl_sid";
function sessionCookie(req, token, maxAge) {
  const secure =
    COOKIE_SECURE ||
    (TRUST_PROXY && req.headers["x-forwarded-proto"] === "https");
  return [
    SID + "=" + token,
    "Path=/api",
    "HttpOnly",
    "SameSite=Strict",
    "Max-Age=" + maxAge,
  ]
    .concat(secure ? ["Secure"] : [])
    .join("; ");
}
function readSid(req) {
  const m = new RegExp("(?:^|;\\s*)" + SID + "=([A-Za-z0-9_-]{20,})").exec(
    req.headers.cookie || "",
  );
  return m ? m[1] : null;
}

async function createSession(req, userId) {
  const token = randomBytes(32).toString("base64url");
  const t = now();
  await q(
    "INSERT INTO vl_sessions (id, user_id, created_at, last_seen) VALUES ($1, $2, $3, $3)",
    [sha256(token), userId, t],
  );
  return sessionCookie(req, token, SESSION_MAX_HOURS * 3600);
}

/* returns { user, sid } for a live session, or throws 401 */
async function requireSession(req) {
  const token = readSid(req);
  if (!token) fail(401, "Sign in to continue.", { code: "signed_out" });
  const sid = sha256(token);
  const row = (
    await q(
      `SELECT s.id AS sid, s.created_at AS s_created, s.last_seen, u.* FROM vl_sessions s JOIN vl_users u ON u.id = s.user_id WHERE s.id = $1`,
      [sid],
    )
  )[0];
  if (!row || row.disabled)
    fail(401, "Sign in to continue.", { code: "signed_out" });
  const t = Date.now();
  const idle = (await idleMinutes()) * 60000;
  if (
    t - Date.parse(row.last_seen) > idle ||
    t - Date.parse(row.s_created) > SESSION_MAX_HOURS * 3600000
  ) {
    await q("DELETE FROM vl_sessions WHERE id = $1", [sid]);
    fail(401, "Signed out after " + (await idleMinutes()) + " minutes idle.", {
      code: "idle",
    });
  }
  if (t - Date.parse(row.last_seen) > 60000)
    await q("UPDATE vl_sessions SET last_seen = $1 WHERE id = $2", [
      now(),
      sid,
    ]);
  return { user: row, sid };
}

function requireRole(user, roles) {
  if (!roles.includes(user.role))
    fail(403, "Your role (" + user.role + ") can't do that.");
}

async function activeAdmins(t, excludeId) {
  return (
    await t(
      "SELECT id FROM vl_users WHERE role = $1 AND disabled = 0 AND id <> $2",
      [ADMIN, excludeId || ""],
    )
  ).length;
}

/* ---------- audit (append-only, hash-chained, written only by the server) ---------- */
export function auditHash(e) {
  return sha256(
    JSON.stringify([
      e.workspace,
      e.seq,
      e.at,
      e.user_id || "",
      e.username || "",
      e.role || "",
      e.action,
      e.detail || "",
      e.ref || "",
      e.prev || "",
    ]),
  );
}

const auditLocks = new Map();

/* every action appendAudit is called with in server code (plus a few look-alikes); clients may not post these */
const SERVER_AUDIT_ACTIONS = new Set([
  "APPROVAL_CANCELLED", "APPROVAL_DECIDED", "APPROVAL_DISPATCH_FAILED", "APPROVAL_ESCALATED", "APPROVAL_EXPIRED",
  "APPROVAL_REQUESTED",
  "BACKUP", "BACKUP_RESTORE", "EVIDENCE_UPDATE", "INTEL_SYNC", "LOGIN", "LOGIN_FAILED",
  "MEMBER_ADD", "MEMBER_REMOVE", "PASSWORD_CHANGE", "REPORT_WITHDRAWN", "RESTORE",
  "RETEST_CORRELATED", "SCANS_UPLOAD", "SETTINGS", "SETUP", "STORE_SAVE", "STORE_UPDATE",
  "TRIAGE_RUN", "USER_ADD", "USER_DELETE", "USER_REMOVE", "USER_UPDATE",
  "WORKSPACE_CREATE", "WORKSPACE_DELETE", "WORKSPACE_OPEN",
]);
async function appendAudit(workspace, user, action, detail, ref) {
  const prev = auditLocks.get(workspace) || Promise.resolve();
  let release;
  const current = new Promise((r) => {
    release = r;
  });
  const chained = prev.then(
    () => current,
    () => current,
  );
  auditLocks.set(workspace, chained);
  await prev.catch(() => {});

  try {
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        return await tx(async (t) => {
          const last = (
            await t(
              "SELECT seq, hash FROM vl_audit WHERE workspace = $1 ORDER BY seq DESC LIMIT 1",
              [workspace],
            )
          )[0];
          const e = {
            workspace,
            seq: last ? +last.seq + 1 : 1,
            at: now(),
            user_id: user ? user.id : null,
            username: user ? user.username : null,
            role: user ? user.role : null,
            action,
            detail: detail == null ? null : String(detail),
            ref:
              ref == null
                ? null
                : typeof ref === "string"
                  ? ref
                  : JSON.stringify(ref),
            prev: last ? last.hash : "",
          };
          e.hash = auditHash(e);
          await t(
            "INSERT INTO vl_audit (workspace, seq, at, user_id, username, role, action, detail, ref, prev, hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
            [
              e.workspace,
              e.seq,
              e.at,
              e.user_id,
              e.username,
              e.role,
              e.action,
              e.detail,
              e.ref,
              e.prev,
              e.hash,
            ],
          );
          return e;
        });
      } catch (e) {
        /* two writers raced for the same seq: retry */
        if (attempt === 4 || !/unique|duplicate|constraint/i.test(e.message))
          throw e;
        await new Promise((r) =>
          setTimeout(r, 10 + Math.random() * 20 * (attempt + 1)),
        );
      }
    }
  } finally {
    release();
    if (auditLocks.get(workspace) === chained) {
      auditLocks.delete(workspace);
    }
  }
}

function clientAuditEntry(r) {
  let ref = r.ref;
  if (ref && ref[0] === "[") {
    try {
      ref = JSON.parse(ref);
    } catch (e) {}
  }
  const o = {
    seq: +r.seq,
    at: r.at,
    user: r.username,
    role: r.role,
    action: r.action,
    detail: r.detail,
    hash: r.hash,
    prev: r.prev,
  };
  if (ref) o.ref = ref;
  return o;
}

function safeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

export async function verifyAuditChain(workspace, expectedMinSeq) {
  const rows = await q(
    "SELECT * FROM vl_audit WHERE workspace = $1 ORDER BY seq ASC",
    [workspace],
  );
  let prev = "";
  for (let i = 0; i < rows.length; i++) {
    const r = Object.assign({}, rows[i], { seq: +rows[i].seq });
    if (r.seq !== i + 1)
      return {
        ok: false,
        n: rows.length,
        at: r.seq,
        reason: "entries missing before #" + r.seq,
      };
    if (!safeEq(r.prev || "", prev))
      return {
        ok: false,
        n: rows.length,
        at: r.seq,
        reason: "link broken at #" + r.seq,
      };
    if (!safeEq(auditHash(r), r.hash))
      return {
        ok: false,
        n: rows.length,
        at: r.seq,
        reason: "entry #" + r.seq + " changed",
      };
    prev = r.hash;
  }
  if (expectedMinSeq != null && rows.length < expectedMinSeq) {
    return {
      ok: false,
      n: rows.length,
      at: rows.length + 1,
      reason: "tail truncated; expected at least sequence #" + expectedMinSeq,
    };
  }
  return { ok: true, n: rows.length, head: prev };
}

/* ---------- workspaces / stores / evidence ---------- */
async function requireWorkspace(name, user) {
  if (!isValidName(name) || name === SYSTEM_WS) fail(404, "No such workspace");
  const r = (
    await q("SELECT name, is_restricted FROM vl_workspaces WHERE name = $1", [
      name,
    ])
  )[0];
  if (!r) fail(404, "No such workspace");
  if (!user) fail(401, "Sign in to continue.", { code: "signed_out" });
  if (user.role === ADMIN) return;
  const members = await q(
    "SELECT user_id FROM vl_workspace_members WHERE workspace = $1",
    [name],
  );
  const isRestricted = !!r.is_restricted || members.length > 0;
  if (isRestricted && !members.some((m) => m.user_id === user.id)) {
    fail(403, "You do not have access to this workspace.", {
      code: "workspace_forbidden",
    });
  }
}

/* prefs are per user: the client sends/receives { [username]: prefs } but only ever sees and writes its own */
const prefsRow = (user) => "prefs@" + user.id;

function canWriteStore(user, name) {
  if (name === "prefs") return true;
  if (user.role === AUDITOR) return false;
  if (ADMIN_ONLY_STORES.has(name)) return user.role === ADMIN;
  return true;
}

async function putVersioned(
  table,
  keyCol,
  workspace,
  key,
  value,
  version,
  user,
) {
  const json = JSON.stringify(value === undefined ? null : value);
  const t = now();
  if (version === 0) {
    const ins = await q(
      `INSERT INTO ${table} (workspace, ${keyCol}, value, version, updated_at, updated_by) VALUES ($1, $2, $3, 1, $4, $5)
       ON CONFLICT (workspace, ${keyCol}) DO NOTHING RETURNING version`,
      [workspace, key, json, t, user.username],
    );
    if (ins.length) return 1;
  } else {
    const up = await q(
      `UPDATE ${table} SET value = $1, version = version + 1, updated_at = $2, updated_by = $3
       WHERE workspace = $4 AND ${keyCol} = $5 AND version = $6 RETURNING version`,
      [json, t, user.username, workspace, key, version],
    );
    if (up.length) return +up[0].version;
  }
  const cur = (
    await q(
      `SELECT value, version, updated_by FROM ${table} WHERE workspace = $1 AND ${keyCol} = $2`,
      [workspace, key],
    )
  )[0];
  fail(409, "Someone else changed this since you loaded it.", {
    code: "conflict",
    version: cur ? +cur.version : 0,
    data: cur ? JSON.parse(cur.value) : null,
    by: cur ? cur.updated_by : null,
  });
}

function parseVersion(v) {
  if (!Number.isInteger(v) || v < 0 || v > 2147483647)
    fail(400, "Send the version you loaded (an integer, 0 for new).");
  return v;
}

/* ---------- governance rules (the server's copy of separation of duties and the two-person rule) ----------
   The client mirrors these for a friendly UI; these are the ones that count. They run on every PUT of
   the remediation and engagement stores, comparing the stored value with the new one. */
const KEV = JSON.parse(
  readFileSync(new URL("./kev-bundled.json", import.meta.url), "utf8"),
);
const KEV_IDS = new Set(KEV.ids);
const KEV_NAMES = new RegExp(KEV.namesPattern, "i");
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export const POLICY_DEFAULTS = {
  sod: true,
  twoPerson: false,
  maxDays: { critical: 30, high: 90, medium: 180, low: 365, info: 365 },
};

/* worst severity and KEV status per finding key, from the stored scans (same rule as isKev in src/lib/data.ts,
   plus the synced CISA feed: the UI marks KEV from it, so the server must not miss entries newer than the bundle) */
export function findingFacts(scans) {
  const out = new Map();
  for (const r of (scans && scans.data) || []) {
    if (!r || !r.key) continue;
    const cves = (r.cves || []).map((c) => String(c).toUpperCase());
    const kev = cves.length
      ? cves.some((c) => KEV_IDS.has(c) || intel.kevState(c) === "listed")
      : KEV_NAMES.test((r.name || "") + " " + (r.desc || "")) &&
        !/end[- ]of[- ]life|unsupported version|\beol\b|detection|version info|installed/i.test(
          r.name || "",
        );
    const cur = out.get(r.key);
    const sev = String(r.sev || "info").toLowerCase();
    if (!cur) out.set(r.key, { sev, kev, cves });
    else
      out.set(r.key, {
        sev: (SEV_RANK[sev] || 0) > (SEV_RANK[cur.sev] || 0) ? sev : cur.sev,
        kev: cur.kev || kev,
        cves: Array.from(new Set(cur.cves.concat(cves))),
      });
  }
  return out;
}

const decided = (s) => s === "accepted" || s === "fp";
/* key-order-independent equality for stored JSON values */
const canon = (v) =>
  Array.isArray(v)
    ? "[" + v.map(canon).join(",") + "]"
    : v && typeof v === "object"
      ? "{" +
        Object.keys(v)
          .filter((k) => v[k] !== undefined)
          .sort()
          .map((k) => JSON.stringify(k) + ":" + canon(v[k]))
          .join(",") +
        "}"
      : JSON.stringify(v === undefined ? null : v);
const same = (a, b) => (a == null ? null : a) === (b == null ? null : b);
function addDaysIso(day, n) {
  const d = new Date(day + "T00:00:00Z");
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}

/* throws 403/400 with a human reason; returns nothing when the change is allowed */
export function checkRemediation(
  oldGov,
  newGov,
  actor,
  policy,
  facts,
  today,
  vexList,
) {
  oldGov = oldGov || {};
  const vexStatements = Array.isArray(vexList) ? vexList : [];
  newGov = newGov || {};
  const pol = Object.assign({}, POLICY_DEFAULTS, policy || {});
  const sod = pol.sod !== false;
  const admin = actor.role === ADMIN;
  const me = actor.username;
  const keys = new Set(Object.keys(oldGov).concat(Object.keys(newGov)));
  for (const k of keys) {
    const o = oldGov[k] || {};
    const n = newGov[k] || {};
    /* an entry this save doesn't change is not this user's doing (someone else's pending renewal, BUG-P05-01) */
    if (canon(o) === canon(n)) continue;
    const fact = facts.get(k);
    const critOrKev =
      !fact ||
      fact.sev === "critical" ||
      fact.kev; /* unknown finding: treat as sensitive */

    /* requests are always made in your own name (or put back by whoever approved them, when undoing) */
    if (
      (n.state === "requested" ||
        (n.pendingRenewal && o.state === "accepted")) &&
      (o.state !== "requested" ||
        !same(o.requestedBy, n.requestedBy) ||
        !same(o.requestedState, n.requestedState))
    ) {
      /* undo puts back exactly the request that was approved: same kind, reason and end date */
      const undoOwnApproval =
        decided(o.state) &&
        o.approvedBy === me &&
        same(n.requestedBy, o.requestedBy) &&
        (n.requestedState || "accepted") === o.state &&
        same(n.reason, o.reason) &&
        (o.state !== "accepted" ||
          same(n.requestedUntil || n.until, o.until));
      if (n.requestedBy !== me && !undoOwnApproval)
        fail(403, "A request has to be made in your own name.", {
          code: "governance",
          key: k,
        });
    }

    /* a renewal needs its own reason, not just the old one carried over (N-05; the UI asks, the server insists) */
    const renewing =
      (n.pendingRenewal && !o.pendingRenewal) || (n.requestedRenewal && !o.requestedRenewal);
    if (renewing && (!n.reason || String(n.reason).trim() === String(o.reason || "").trim()))
      fail(400, "Give a reason for the renewal.", { code: "governance", key: k });

    /* someone else's pending request isn't yours to replace (BUG-P05-02); administrators decide it instead */
    if (
      o.state === "requested" &&
      n.state === "requested" &&
      o.requestedBy &&
      o.requestedBy !== me &&
      !same(o.requestedBy, n.requestedBy) &&
      !admin
    )
      fail(403, "Someone else's request is pending here; an administrator has to decide it first.", {
        code: "governance",
        key: k,
      });

    /* revoking, clearing, or deleting an approved exception or false positive requires an administrator */
    /* …except asking to renew an expired exception (it no longer suppresses anything), BUG-P05-08 */
    const renewExpired =
      o.state === "accepted" &&
      o.until &&
      o.until < today &&
      n.state === "requested" &&
      (n.requestedState || "accepted") === "accepted" &&
      n.requestedBy === me &&
      !n.approvedBy;
    if (decided(o.state) && !decided(n.state) && !admin && !renewExpired)
      fail(
        403,
        "Only an administrator can revoke or clear an approved exception or false positive.",
        { code: "governance", key: k },
      );

    /* accepting risk or marking false positive (new, renewed, re-dated or re-approved) */
    const isRequestOnly =
      (n.state === "requested" && !n.approvedBy) ||
      (n.pendingRenewal &&
        n.state === o.state &&
        same(o.approvedBy, n.approvedBy) &&
        same(o.until, n.until));
    if (
      decided(n.state) &&
      !isRequestOnly &&
      (o.state !== n.state ||
        !same(o.until, n.until) ||
        !same(o.approvedBy, n.approvedBy))
    ) {
      const factCves = fact && Array.isArray(fact.cves) ? fact.cves : [];
      const isVexCandidate =
        n.state === "fp" &&
        n.by === "VEX" &&
        typeof n.vexId === "string" &&
        n.vexId.trim().length > 0 &&
        !n.approvedBy;
      /* the VEX path needs a stored not_affected/false_positive statement for one of this finding's CVEs */
      const vex =
        isVexCandidate &&
        vexStatements.some(
          (v) =>
            v &&
            typeof v.cve === "string" &&
            /not_affected|false_positive/.test(String(v.status || "")) &&
            v.cve + "|" + (v.product || "") === n.vexId &&
            factCves.includes(v.cve.toUpperCase()),
        );
      if (!admin)
        fail(
          403,
          "Only an administrator can accept risk or mark a false positive. Request it instead.",
          { code: "governance", key: k },
        );
      if (!vex) {
        if (n.approvedBy !== me)
          fail(400, "An approval has to be recorded in your own name.", {
            code: "governance",
            key: k,
          });
        const fromOthersRequest =
          (o.state === "requested" ||
            (o.state === "accepted" && o.pendingRenewal)) &&
          (o.requestedState === n.state ||
            (!o.requestedState && n.state === "accepted")) &&
          o.requestedBy &&
          String(o.requestedBy).toLowerCase() !== String(me).toLowerCase();
        if (sod && !fromOthersRequest)
          fail(
            403,
            "Separation of duties: someone else has to request this, and nobody approves their own request.",
            { code: "governance", key: k },
          );
        if (!sod && pol.twoPerson && critOrKev && !fromOthersRequest)
          fail(
            403,
            "Two-person rule: critical and KEV decisions need a request from a second person.",
            { code: "governance", key: k },
          );
      }
      if (n.state === "accepted") {
        const max =
          (pol.maxDays || {})[fact && fact.sev] ||
          Math.min(...Object.values(pol.maxDays || { x: 365 }).map(Number));
        if (n.until && n.until < today)
          fail(400, "That end date has already passed. Pick today or a later date.", {
            code: "governance",
            key: k,
          });
        if (!n.until || n.until > addDaysIso(today, max))
          fail(
            400,
            "Exceptions for this finding can last at most " +
              max +
              " days under your policy.",
            { code: "governance", key: k },
          );
      }
    }

    /* deciding someone else's pending request or renewal without approving it (reject) is for administrators; withdrawing your own is fine */
    if (
      ((o.state === "requested" && n.state !== "requested" && !decided(n.state)) ||
        (o.pendingRenewal && !n.pendingRenewal && same(o.until, n.until))) &&
      o.requestedBy !== me &&
      !admin
    )
      fail(403, "Only an administrator can reject someone else's request.", {
        code: "governance",
        key: k,
      });

    /* re-scoring changes severity, SLA and who must approve: administrators only */
    if (!same(o.cvssVector, n.cvssVector) && !admin)
      fail(403, "Only an administrator can re-score a finding.", {
        code: "governance",
        key: k,
      });
  }
}

const REPORT_META = ["status", "approvedAt", "approvedBy", "editedBy"];
const strip = (x) =>
  JSON.stringify(
    Object.keys(x)
      .sort()
      .filter((k) => !REPORT_META.includes(k))
      .map((k) => [k, x[k]]),
  );
const stripReport = (x) => {
  const o = x && typeof x === "object" ? x : {};
  return JSON.stringify(
    Object.keys(o)
      .sort()
      .filter((k) => {
        if (k === "theme") return false;
        if (
          k === "hidden" &&
          o[k] &&
          typeof o[k] === "object" &&
          !Object.keys(o[k]).length
        )
          return false;
        return true;
      })
      .map((k) => [k, o[k]]),
  );
};
export function checkEngagement(oldE, newE, actor, policy, lastEditor) {
  const pol = Object.assign({}, POLICY_DEFAULTS, policy || {});
  const o = oldE || {};
  const n = newE || {};
  if (n.status !== "Approved") return;
  if (o.status !== "Approved") {
    if (actor.role !== ADMIN)
      fail(403, "Only an administrator can approve the report.", {
        code: "governance",
      });
    if (n.approvedBy !== actor.username)
      fail(400, "An approval has to be recorded in your own name.", {
        code: "governance",
      });
    const editors = [].concat(lastEditor || []);
    if (
      pol.sod !== false &&
      (editors.includes(actor.username) || strip(o) !== strip(n))
    )
      fail(
        403,
        "Separation of duties: whoever edits the report can't also approve it.",
        { code: "governance" },
      );
    return;
  }
  if (strip(o) !== strip(n) || !same(o.approvedBy, n.approvedBy))
    fail(
      403,
      "The report changed after approval; save it as In review so it can be approved again.",
      { code: "governance" },
    );
}

/* ---------- routing ---------- */
const routes = [];
function route(method, pattern, opts, fn) {
  const keys = [];
  const re = new RegExp(
    "^" +
      pattern.replace(/:(\w+)/g, (_, k) => {
        keys.push(k);
        return "([^/]+)";
      }) +
      "$",
  );
  routes.push({ method, pattern, re, keys, opts, fn });
}

/* auth */
route("GET", "/api/auth/state", { auth: false }, async (req) => {
  const users = +(await q("SELECT COUNT(*) AS n FROM vl_users"))[0].n;
  if (!users) return { body: { setupNeeded: true } };
  try {
    const s = await requireSession(req);
    return {
      body: {
        user: publicUser(s.user),
        mustChange: !!s.user.must_change,
        idleMinutes: await idleMinutes(),
      },
    };
  } catch (e) {
    if (e.status === 401)
      return {
        body: {
          signedOut: e.extra && e.extra.code === "idle" ? e.message : "",
        },
      };
    throw e;
  }
});

route(
  "POST",
  "/api/auth/setup",
  { auth: false, limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    if (+(await q("SELECT COUNT(*) AS n FROM vl_users"))[0].n)
      fail(409, "Setup is already done. Sign in instead.");
    const b = ctx.body;
    const username = String(b.username || "")
      .trim()
      .toLowerCase();
    if (!/^[a-z0-9._-]{3,32}$/.test(username))
      fail(
        400,
        "Usernames are 3–32 characters: letters, numbers, dot, dash, underscore.",
      );
    const issues = passwordIssues(b.password, username);
    if (issues.length) fail(400, "Password needs " + issues.join(", ") + ".");
    const hash = await hashPassword(b.password);
    const u = {
      id: randomUUID(),
      username,
      name: cleanDisplayName(b.name, username),
      role: ADMIN,
    };
    await tx(async (t) => {
      if (+(await t("SELECT COUNT(*) AS n FROM vl_users"))[0].n)
        fail(409, "Setup is already done. Sign in instead.");
      const ts = now();
      await t(
        "INSERT INTO vl_users (id, username, name, role, pw_hash, created_at, last_login, pw_changed_at) VALUES ($1,$2,$3,$4,$5,$6,$6,$6)",
        [u.id, u.username, u.name, u.role, hash, ts],
      );
      await t(
        "INSERT INTO vl_workspaces (name, created_at, created_by) VALUES ('Default', $1, $2) ON CONFLICT (name) DO NOTHING",
        [ts, username],
      );
    });
    await appendAudit(
      SYSTEM_WS,
      u,
      "SETUP",
      u.username + " created the first administrator",
    );
    return {
      body: { user: publicUser(u), mustChange: false, first: true },
      headers: { "Set-Cookie": await createSession(req, u.id) },
    };
  },
);

route(
  "POST",
  "/api/auth/login",
  { auth: false, limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    const ip = clientIp(req);
    if (rateLimited(ip))
      fail(
        429,
        "Too many sign-in attempts from this address. Wait a few minutes.",
      );
    noteAttempt(ip);
    const username = String(ctx.body.username || "")
      .trim()
      .toLowerCase();
    const pw = String(ctx.body.password || "");
    const u = (
      await q("SELECT * FROM vl_users WHERE username = $1", [username])
    )[0];
    /* scrypt runs on every path first, so a locked account answers as slowly as any other (B-08) */
    const ok = await verifyPassword(pw, u ? u.pw_hash : DUMMY_HASH);
    const lockedMsg = "Too many failed attempts. Try again in a few minutes.";
    if (u && u.locked_until && u.locked_until > now()) {
      /* attempts against a locked account are part of the story too (BUG-P03-12); the per-IP rate limit bounds them */
      await appendAudit(SYSTEM_WS, u, "LOGIN_FAILED", "Sign-in attempt while locked: " + u.username);
      fail(423, lockedMsg, { code: "locked" });
    }
    const bad = () => fail(401, "Wrong username or password.", { code: "bad" });
    if (!u) {
      /* unknown names lock like real ones, so 423 doesn't reveal which accounts exist (B-08) */
      const g = ghostFails.get(username) || { n: 0, until: 0 };
      if (g.until > Date.now()) fail(423, lockedMsg, { code: "locked" });
      g.n = g.until && g.until <= Date.now() ? 1 : g.n + 1;
      g.until = g.n >= LOCK_AFTER ? Date.now() + LOCK_MINUTES * 60000 : 0;
      if (ghostFails.size > 10000) ghostFails.clear(); /* ponytail: crude cap, the per-IP limit bounds growth anyway */
      ghostFails.set(username, g);
      await appendAudit(
        SYSTEM_WS,
        { id: null, username: username.slice(0, 64), role: "unknown" },
        "LOGIN_FAILED",
        "Failed sign-in attempt for unknown username: " + username.slice(0, 64),
      );
      if (g.until)
        fail(423, "Too many failed attempts. Locked for " + LOCK_MINUTES + " minutes.", { code: "locked" });
      bad();
    }
    if (!ok) {
      let isLocked = false;
      await tx(async (t) => {
        const cur = (
          await t(
            `SELECT failed, locked_until, last_failed_at FROM vl_users WHERE id = $1${isPostgres ? " FOR UPDATE" : ""}`,
            [u.id],
          )
        )[0];
        if (!cur) return;
        const isExpired =
          cur.last_failed_at &&
          Date.now() - Date.parse(cur.last_failed_at) > 15 * 60000;
        const failed =
          (cur.locked_until && cur.locked_until <= now()) || isExpired
            ? 1
            : +cur.failed + 1;
        const lock =
          failed >= LOCK_AFTER
            ? new Date(Date.now() + LOCK_MINUTES * 60000).toISOString()
            : null;
        if (lock) isLocked = true;
        await t(
          "UPDATE vl_users SET failed = $1, locked_until = $2, last_failed_at = $3 WHERE id = $4",
          [failed, lock, now(), u.id],
        );
      });
      await appendAudit(
        SYSTEM_WS,
        u,
        "LOGIN_FAILED",
        u.username +
          " failed to sign in" +
          (isLocked ? "; account locked " + LOCK_MINUTES + " min" : ""),
      );
      if (isLocked)
        fail(
          423,
          "Too many failed attempts. Locked for " + LOCK_MINUTES + " minutes.",
          { code: "locked" },
        );
      bad();
    }
    if (u.disabled)
      fail(403, "This account is disabled. Ask an administrator.", {
        code: "disabled",
      });
    const hadFails = +u.failed;
    await q(
      "UPDATE vl_users SET failed = 0, locked_until = NULL, prev_login = last_login, last_login = $1 WHERE id = $2",
      [now(), u.id],
    );
    await appendAudit(
      SYSTEM_WS,
      u,
      "LOGIN",
      u.username +
        " signed in" +
        (hadFails ? " after " + hadFails + " failed attempt(s)" : ""),
    );
    return {
      body: {
        user: publicUser(u),
        mustChange: !!u.must_change,
        hadFails,
        prevLogin: u.last_login,
        idleMinutes: await idleMinutes(),
      },
      headers: { "Set-Cookie": await createSession(req, u.id) },
    };
  },
);

route("POST", "/api/auth/logout", { auth: false }, async (req) => {
  const token = readSid(req);
  if (token) {
    const sid = sha256(token);
    const row = (
      await q(
        "SELECT u.* FROM vl_sessions s JOIN vl_users u ON u.id = s.user_id WHERE s.id = $1",
        [sid],
      )
    )[0];
    await q("DELETE FROM vl_sessions WHERE id = $1", [sid]);
    if (row)
      await appendAudit(SYSTEM_WS, row, "LOGOUT", row.username + " signed out");
  }
  return {
    body: { ok: true },
    headers: { "Set-Cookie": sessionCookie(req, "", 0) },
  };
});

route(
  "POST",
  "/api/auth/password",
  { mustChangeOk: true, limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    const me = ctx.user;
    if (!(await verifyPassword(ctx.body.current, me.pw_hash)))
      fail(400, "Your current password is wrong.");
    const issues = passwordIssues(ctx.body.next, me.username);
    if (issues.length) fail(400, "Password needs " + issues.join(", ") + ".");
    if (ctx.body.next === ctx.body.current)
      fail(400, "Choose a password you haven't just used.");
    await q(
      "UPDATE vl_users SET pw_hash = $1, must_change = 0, pw_changed_at = $2 WHERE id = $3",
      [await hashPassword(ctx.body.next), now(), me.id],
    );
    /* every other session of this user ends; this one carries on */
    await q("DELETE FROM vl_sessions WHERE user_id = $1 AND id <> $2", [
      me.id,
      ctx.sid,
    ]);
    await appendAudit(
      SYSTEM_WS,
      me,
      "PASSWORD_CHANGE",
      me.username + " changed their password",
    );
    return { body: { ok: true } };
  },
);

/* users */
route("GET", "/api/users/directory", {}, async () => ({
  body: (
    await q("SELECT * FROM vl_users WHERE disabled = 0 ORDER BY username")
  ).map(publicUser),
}));

route("GET", "/api/users", { roles: [ADMIN] }, async () => ({
  body: (await q("SELECT * FROM vl_users ORDER BY username")).map(adminView),
}));

route(
  "POST",
  "/api/users",
  { roles: [ADMIN], limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    const b = ctx.body;
    const username = String(b.username || "")
      .trim()
      .toLowerCase();
    if (!/^[a-z0-9._-]{3,32}$/.test(username))
      fail(
        400,
        "Usernames are 3–32 characters: letters, numbers, dot, dash, underscore.",
      );
    if (!ROLES.includes(b.role)) fail(400, "Pick a role.");
    const issues = passwordIssues(b.password, username);
    if (issues.length) fail(400, "Password needs " + issues.join(", ") + ".");
    const u = {
      id: randomUUID(),
      username,
      name: cleanDisplayName(b.name, username),
      role: b.role,
    };
    try {
      await q(
        "INSERT INTO vl_users (id, username, name, role, pw_hash, must_change, created_at, created_by, pw_changed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$7)",
        [
          u.id,
          u.username,
          u.name,
          u.role,
          await hashPassword(b.password),
          b.mustChange === false ? 0 : 1,
          now(),
          ctx.user.username,
        ],
      );
    } catch (e) {
      if (/unique|duplicate|constraint/i.test(e.message))
        fail(409, "That username is taken.");
      throw e;
    }
    await appendAudit(
      SYSTEM_WS,
      ctx.user,
      "USER_ADD",
      ctx.user.username + " added " + u.username + " (" + u.role + ")",
    );
    return {
      status: 201,
      body: adminView(
        (await q("SELECT * FROM vl_users WHERE id = $1", [u.id]))[0],
      ),
    };
  },
);

route(
  "PATCH",
  "/api/users/:id",
  { roles: [ADMIN], limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    const b = ctx.body;
    const what = [];
    let temp = null;
    await tx(async (t) => {
      const u = (
        await t("SELECT * FROM vl_users WHERE id = $1", [ctx.params.id])
      )[0];
      if (!u) fail(404, "No such user");
      const role = b.role !== undefined ? b.role : u.role;
      const disabled =
        b.disabled !== undefined ? (b.disabled ? 1 : 0) : +u.disabled;
      if (!ROLES.includes(role)) fail(400, "Pick a role.");
      if (
        (role !== ADMIN || disabled) &&
        u.role === ADMIN &&
        !(await activeAdmins(t, u.id))
      )
        fail(409, "Keep at least one active administrator.");
      const name = b.name !== undefined ? cleanDisplayName(b.name, u.username) : u.name;
      await t(
        "UPDATE vl_users SET name = $1, role = $2, disabled = $3 WHERE id = $4",
        [name, role, disabled, u.id],
      );
      if (role !== u.role) what.push("role " + u.role + " → " + role);
      if (disabled !== +u.disabled)
        what.push(disabled ? "disabled" : "enabled");
      if (b.resetPassword) {
        temp = tempPassword();
        await t(
          "UPDATE vl_users SET pw_hash = $1, must_change = 1, failed = 0, locked_until = NULL, pw_changed_at = $2 WHERE id = $3",
          [await hashPassword(temp), now(), u.id],
        );
        what.push("password reset");
      }
      if (b.unlock) {
        await t(
          "UPDATE vl_users SET failed = 0, locked_until = NULL WHERE id = $1",
          [u.id],
        );
        what.push("unlocked");
      }
      /* any change to who someone is or can do ends their sessions so it applies immediately */
      if (role !== u.role || disabled || b.resetPassword)
        await t("DELETE FROM vl_sessions WHERE user_id = $1", [u.id]);
      ctx.target = u;
    });
    if (what.length)
      await appendAudit(
        SYSTEM_WS,
        ctx.user,
        "USER_UPDATE",
        ctx.user.username +
          " changed " +
          ctx.target.username +
          ": " +
          what.join(", "),
      );
    const body = adminView(
      (await q("SELECT * FROM vl_users WHERE id = $1", [ctx.params.id]))[0],
    );
    if (temp) body.tempPassword = temp;
    return { body };
  },
);

route("DELETE", "/api/users/:id", { roles: [ADMIN] }, async (req, ctx) => {
  if (ctx.params.id === ctx.user.id)
    fail(409, "You can't delete your own account.");
  let gone;
  await tx(async (t) => {
    gone = (
      await t("SELECT * FROM vl_users WHERE id = $1", [ctx.params.id])
    )[0];
    if (!gone) fail(404, "No such user");
    if (gone.role === ADMIN && !(await activeAdmins(t, gone.id)))
      fail(409, "Keep at least one active administrator.");
    await t("DELETE FROM vl_users WHERE id = $1", [gone.id]);
    await t("DELETE FROM vl_sessions WHERE user_id = $1", [gone.id]);
    await t("DELETE FROM vl_stores WHERE name = $1", ["prefs@" + gone.id]);
  });
  await appendAudit(
    SYSTEM_WS,
    ctx.user,
    "USER_REMOVE",
    ctx.user.username + " removed " + gone.username,
  );
  return { body: { ok: true } };
});

/* settings */
route("GET", "/api/settings", {}, async () => ({
  body: { idleMinutes: await idleMinutes() },
}));
route(
  "PUT",
  "/api/settings",
  { roles: [ADMIN], limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    const m = ctx.body.idleMinutes;
    if (!Number.isInteger(m) || m < 5 || m > 720)
      fail(400, "Idle sign-out is 5–720 minutes.");
    await putSetting("idleMinutes", m);
    await appendAudit(
      SYSTEM_WS,
      ctx.user,
      "SETTINGS",
      ctx.user.username + " set idle sign-out to " + m + " min",
    );
    return { body: { idleMinutes: m } };
  },
);

/* workspaces */
route("GET", "/api/workspaces", {}, async (req, ctx) => {
  let rows;
  if (ctx.user.role === ADMIN) {
    rows = await q(
      "SELECT name, created_at, created_by, is_restricted FROM vl_workspaces ORDER BY name",
    );
  } else {
    rows = await q(
      `SELECT w.name, w.created_at, w.created_by, w.is_restricted FROM vl_workspaces w
       WHERE (w.is_restricted = 0 AND NOT EXISTS (SELECT 1 FROM vl_workspace_members m WHERE m.workspace = w.name))
          OR EXISTS (SELECT 1 FROM vl_workspace_members m WHERE m.workspace = w.name AND m.user_id = $1)
       ORDER BY w.name`,
      [ctx.user.id],
    );
  }
  return {
    body: rows.map((r) => ({
      name: r.name,
      createdAt: r.created_at,
      createdBy: r.created_by,
      restricted: !!r.is_restricted,
    })),
  };
});

route(
  "POST",
  "/api/workspaces",
  { roles: [ADMIN, LEAD], limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    const name = String(ctx.body.name || "").trim();
    if (!isValidName(name) || name === SYSTEM_WS)
      fail(
        400,
        "Workspace names are 1–128 letters, numbers, spaces and . @ # - _",
      );
    /* a non-admin's workspace is private to its creator until an administrator adds members */
    const restricted = ctx.body.restricted || ctx.user.role !== ADMIN ? 1 : 0;
    /* a deleted workspace's audit chain stays (it includes the name), so the name can't be handed to a new owner */
    if (
      (await q("SELECT 1 AS x FROM vl_audit WHERE workspace = $1 LIMIT 1", [name]))
        .length
    )
      fail(
        409,
        "That name belonged to a deleted workspace and its audit history is kept. Choose another name.",
      );
    const ins = await q(
      "INSERT INTO vl_workspaces (name, created_at, created_by, is_restricted) VALUES ($1, $2, $3, $4) ON CONFLICT (name) DO NOTHING RETURNING name",
      [name, now(), ctx.user.username, restricted],
    );
    if (!ins.length) fail(409, "A workspace with that name already exists.");
    if (restricted && ctx.user && ctx.user.id) {
      await q(
        "INSERT INTO vl_workspace_members (workspace, user_id, added_at, added_by) VALUES ($1, $2, $3, $4) ON CONFLICT (workspace, user_id) DO NOTHING",
        [name, ctx.user.id, now(), ctx.user.username],
      );
    }
    await appendAudit(
      name,
      ctx.user,
      "WORKSPACE_CREATE",
      ctx.user.username + " created workspace " + name,
    );
    await appendAudit(
      SYSTEM_WS,
      ctx.user,
      "WORKSPACE_CREATE",
      ctx.user.username + " created workspace " + name,
      { workspace: name },
    );
    return { status: 201, body: { name, restricted: !!restricted } };
  },
);

route("DELETE", "/api/workspaces/:ws", { roles: [ADMIN] }, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  /* rows without a foreign key to vl_workspaces go too (children first); the audit chain is kept on purpose */
  await tx(async (t) => {
    for (const table of [
      "vl_tickets",
      "vl_retests",
      "vl_workflow_executions",
      "vl_approvals",
      "vl_agent_runs",
      "vl_triage_results",
      "vl_triage_runs",
      "vl_redacted_findings",
      "vl_scans",
      "vl_stores",
      "vl_evidence",
      "vl_workspace_members",
    ])
      await t(`DELETE FROM ${table} WHERE workspace = $1`, [ctx.params.ws]);
    await t("DELETE FROM vl_workspaces WHERE name = $1", [ctx.params.ws]);
  });
  await appendAudit(
    ctx.params.ws,
    ctx.user,
    "WORKSPACE_DELETE",
    ctx.user.username + " deleted workspace " + ctx.params.ws,
  );
  await appendAudit(
    SYSTEM_WS,
    ctx.user,
    "WORKSPACE_DELETE",
    ctx.user.username + " deleted workspace " + ctx.params.ws,
    { workspace: ctx.params.ws },
  );
  return { body: { ok: true } };
});

route("GET", "/api/workspaces/:ws/members", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  const rows = await q(
    `SELECT m.user_id AS "userId", u.username, u.name, u.role, m.added_at AS "addedAt", m.added_by AS "addedBy"
     FROM vl_workspace_members m
     JOIN vl_users u ON u.id = m.user_id
     WHERE m.workspace = $1
     ORDER BY u.username`,
    [ctx.params.ws],
  );
  return { body: rows };
});

route(
  "POST",
  "/api/workspaces/:ws/members",
  { roles: [ADMIN], limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    await requireWorkspace(ctx.params.ws, ctx.user);
    const userId = ctx.body.userId;
    const username = ctx.body.username
      ? String(ctx.body.username).trim().toLowerCase()
      : "";
    if (userId && /\x00/.test(String(userId)))
      fail(400, "Invalid characters in userId.");
    if (username && /\x00/.test(username))
      fail(400, "Invalid characters in username.");
    const target = (
      await q(
        "SELECT id, username FROM vl_users WHERE id = $1 OR username = $2",
        [userId || "", username || ""],
      )
    )[0];
    if (!target) fail(404, "No such user");
    try {
      await q(
        "INSERT INTO vl_workspace_members (workspace, user_id, added_at, added_by) VALUES ($1, $2, $3, $4)",
        [ctx.params.ws, target.id, now(), ctx.user.username],
      );
      await q("UPDATE vl_workspaces SET is_restricted = 1 WHERE name = $1", [
        ctx.params.ws,
      ]);
    } catch (e) {
      if (/unique|duplicate|constraint/i.test(e.message)) {
        fail(409, "User is already a member of this workspace.");
      }
      throw e;
    }
    await appendAudit(
      ctx.params.ws,
      ctx.user,
      "MEMBER_ADD",
      ctx.user.username +
        " added " +
        target.username +
        " to workspace " +
        ctx.params.ws,
      { userId: target.id, username: target.username },
    );
    return {
      status: 201,
      body: { ok: true, userId: target.id, username: target.username },
    };
  },
);

/* a restricted workspace whose last member was removed is open only to administrators; this opens it to everyone
   signed in again. Refused while it still has members (remove them first), so it can't open one by accident. */
route(
  "POST",
  "/api/workspaces/:ws/open",
  { roles: [ADMIN], limit: MAX_AUTH_BYTES },
  async (req, ctx) => {
    await requireWorkspace(ctx.params.ws, ctx.user);
    const n = await q("SELECT 1 FROM vl_workspace_members WHERE workspace = $1 LIMIT 1", [ctx.params.ws]);
    if (n.length) fail(409, "Remove the members first: a workspace with members is open only to them.");
    await q("UPDATE vl_workspaces SET is_restricted = 0 WHERE name = $1", [ctx.params.ws]);
    await appendAudit(ctx.params.ws, ctx.user, "WORKSPACE_OPEN", "Opened workspace " + ctx.params.ws + " to everyone signed in", ctx.params.ws);
    return { body: { ok: true, restricted: false } };
  },
);

route(
  "DELETE",
  "/api/workspaces/:ws/members/:id",
  { roles: [ADMIN] },
  async (req, ctx) => {
    await requireWorkspace(ctx.params.ws, ctx.user);
    const idVal = String(ctx.params.id || "").trim();
    const target = (
      await q(
        "SELECT id, username FROM vl_users WHERE id = $1 OR username = $2",
        [idVal, idVal.toLowerCase()],
      )
    )[0];
    if (!target) fail(404, "No such user");
    await q(
      "DELETE FROM vl_workspace_members WHERE workspace = $1 AND user_id = $2",
      [ctx.params.ws, target.id],
    );
    await appendAudit(
      ctx.params.ws,
      ctx.user,
      "MEMBER_REMOVE",
      ctx.user.username +
        " removed " +
        target.username +
        " from workspace " +
        ctx.params.ws,
      { userId: target.id, username: target.username },
    );
    return { body: { ok: true } };
  },
);

/* stores: whole-document, optimistic versions */
route("GET", "/api/stores/:ws", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  const rows = await q(
    "SELECT name, value, version FROM vl_stores WHERE workspace = $1 AND (name NOT LIKE 'prefs@%' OR name = $2)",
    [ctx.params.ws, prefsRow(ctx.user)],
  );
  const out = {};
  for (const r of rows) {
    if (r.name.startsWith("prefs@"))
      out.prefs = {
        data: { [ctx.user.username]: JSON.parse(r.value) },
        version: +r.version,
      };
    else out[r.name] = { data: JSON.parse(r.value), version: +r.version };
  }
  return { body: out };
});

route("PUT", "/api/stores/:ws/:name", {}, async (req, ctx) => {
  const { ws, name } = ctx.params;
  if (!STORE_NAMES.includes(name)) fail(404, "Unknown store");
  if (!canWriteStore(ctx.user, name))
    fail(403, "Your role (" + ctx.user.role + ") can't change " + name + ".");
  await requireWorkspace(ws, ctx.user);
  const b = ctx.body;
  if (name === "prefs") {
    /* only the caller's own slice is stored; last write wins (it's one person's view settings) */
    const mine =
      b.data && typeof b.data === "object" ? b.data[ctx.user.username] : null;
    const json = JSON.stringify(mine === undefined ? null : mine);
    /* last write wins, but a version is still required, and an edit made against a row that is gone
       (the workspace was deleted and recreated) is refused instead of landing in the new one (BUG-P03-08) */
    const want = parseVersion(b.version);
    if (want > 0) {
      const had = await q("SELECT 1 FROM vl_stores WHERE workspace = $1 AND name = $2", [ws, prefsRow(ctx.user)]);
      if (!had.length) fail(409, "Your view settings for this workspace were reset. Reload to continue.", { current: 0 });
    }
    const r = await q(
      `INSERT INTO vl_stores (workspace, name, value, version, updated_at, updated_by) VALUES ($1, $2, $3, 1, $4, $5)
       ON CONFLICT (workspace, name) DO UPDATE SET value = $3, version = vl_stores.version + 1, updated_at = $4 RETURNING version`,
      [ws, prefsRow(ctx.user), json, now(), ctx.user.username],
    );
    return { body: { version: +r[0].version } };
  }
  const want = parseVersion(b.version);
  /* the logo is embedded in reports: an uploaded image only, never a remote URL (a tracking beacon in the HTML export) */
  if (
    name === "engagement" &&
    b.data &&
    b.data.logo &&
    !/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(String(b.data.logo))
  )
    fail(400, "The client logo has to be an uploaded PNG, JPEG, WebP or GIF image.");
  let wasApproved = false;
  if (name === "remediation" || name === "engagement") {
    const cur = (
      await q(
        "SELECT value, version, updated_by FROM vl_stores WHERE workspace = $1 AND name = $2",
        [ws, name],
      )
    )[0];
    /* only validate against the version the client is replacing; a stale version gets the normal 409 below */
    if ((cur ? +cur.version : 0) === want) {
      const old = cur ? JSON.parse(cur.value) : null;
      wasApproved = name === "engagement" && !!old && old.status === "Approved";
      const pRow = (
        await q(
          "SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'policy'",
          [ws],
        )
      )[0];
      const policy = pRow ? JSON.parse(pRow.value) : null;
      if (name === "remediation") {
        const sRow = (
          await q(
            "SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'scans'",
            [ws],
          )
        )[0];
        const vRow = (
          await q(
            "SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'vex'",
            [ws],
          )
        )[0];
        checkRemediation(
          old,
          b.data,
          ctx.user,
          policy,
          findingFacts(sRow ? JSON.parse(sRow.value) : null),
          now().slice(0, 10),
          vRow ? JSON.parse(vRow.value) : null,
        );
      } else {
        /* whoever last edited the engagement or the report (executive summary…) can't approve it */
        const rRow = (
          await q(
            "SELECT updated_by FROM vl_stores WHERE workspace = $1 AND name = 'report'",
            [ws],
          )
        )[0];
        checkEngagement(old, b.data, ctx.user, policy, [
          cur ? cur.updated_by : null,
          rRow ? rRow.updated_by : null,
        ]);
      }
    }
  }
  let oldReport = null;
  if (name === "report") {
    const rRow = (
      await q(
        "SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'report'",
        [ws],
      )
    )[0];
    oldReport = rRow ? JSON.parse(rRow.value) : null;
  }
  const version = await putVersioned(
    "vl_stores",
    "name",
    ws,
    name,
    b.data,
    want,
    ctx.user,
  );
  let engagementVersion = null;
  if (name === "report" && stripReport(oldReport) !== stripReport(b.data)) {
    const engRow = (
      await q(
        "SELECT value, version FROM vl_stores WHERE workspace = $1 AND name = 'engagement'",
        [ws],
      )
    )[0];
    if (engRow) {
      const eng = JSON.parse(engRow.value);
      if (eng && eng.status === "Approved") {
        eng.status = "In review";
        eng.approvedAt = "";
        eng.approvedBy = "";
        const engUp = await q(
          "UPDATE vl_stores SET value = $1, version = vl_stores.version + 1, updated_at = $2, updated_by = $3 WHERE workspace = $4 AND name = 'engagement' AND version = $5 RETURNING version",
          [JSON.stringify(eng), now(), ctx.user.username, ws, +engRow.version],
        );
        if (engUp && engUp[0]) {
          engagementVersion = +engUp[0].version;
          await appendAudit(
            ws,
            ctx.user,
            "REPORT_WITHDRAWN",
            "Report edited after approval; status reset to In review",
          );
        }
      }
    }
  }
  /* taking an approved report back out of Approved is its own event, not a generic store update (N-07, BUG-P05-05) */
  if (wasApproved && !(b.data && b.data.status === "Approved"))
    await appendAudit(
      ws,
      ctx.user,
      "REPORT_WITHDRAWN",
      "Approved report set back to " + String((b.data && b.data.status) || "Draft").slice(0, 40),
    );
  if (name !== "prefs") {
    await appendAudit(
      ws,
      ctx.user,
      "STORE_UPDATE",
      "Updated store " + name + " (v" + version + ")",
      { store: name, version },
    );
  }
  return {
    body:
      engagementVersion != null
        ? { version, engagementVersion }
        : { version },
  };
});

/* evidence: one list of images per finding key */
route("GET", "/api/evidence/:ws", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  return {
    body: (
      await q("SELECT key FROM vl_evidence WHERE workspace = $1 ORDER BY key", [
        ctx.params.ws,
      ])
    ).map((r) => r.key),
  };
});

route("GET", "/api/evidence/:ws/:key", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  if (!isValidKey(ctx.params.key)) fail(400, "Bad evidence key");
  const r = (
    await q(
      "SELECT value, version FROM vl_evidence WHERE workspace = $1 AND key = $2",
      [ctx.params.ws, ctx.params.key],
    )
  )[0];
  return {
    body: r
      ? { data: JSON.parse(r.value), version: +r.version }
      : { data: [], version: 0 },
  };
});

route(
  "PUT",
  "/api/evidence/:ws/:key",
  { roles: [ADMIN, LEAD], limit: 8 * 1024 * 1024 },
  async (req, ctx) => {
    await requireWorkspace(ctx.params.ws, ctx.user);
    if (!isValidKey(ctx.params.key)) fail(400, "Bad evidence key");
    if (!Array.isArray(ctx.body.data)) fail(400, "Evidence is a list.");
    if (ctx.body.data.length > 50)
      fail(400, "Evidence list too long (max 50 items).");
    const DATA_IMAGE_RE =
      /^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/;
    for (const item of ctx.body.data) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        fail(400, "Invalid evidence item format.");
      }
      if (typeof item.url !== "string" || !DATA_IMAGE_RE.test(item.url)) {
        fail(
          400,
          "Invalid evidence image: must be a base64 JPEG, PNG, WebP or GIF data URL.",
        );
      }
      if (item.url.length > 4 * 1024 * 1024) {
        fail(400, "Evidence item exceeds 4MB limit.");
      }
      if (
        typeof item.name !== "string" ||
        !item.name.trim() ||
        item.name.length > 256 ||
        item.name.includes("..") ||
        /[\x00-\x1f]/.test(item.name)
      ) {
        fail(400, "Invalid evidence item name.");
      }
      if (
        item.id !== undefined &&
        (typeof item.id !== "string" || item.id.length > 64)
      ) {
        fail(400, "Invalid evidence item id.");
      }
    }
    const version = await putVersioned(
      "vl_evidence",
      "key",
      ctx.params.ws,
      ctx.params.key,
      ctx.body.data,
      parseVersion(ctx.body.version),
      ctx.user,
    );
    await appendAudit(
      ctx.params.ws,
      ctx.user,
      "EVIDENCE_UPDATE",
      "Updated evidence for " + ctx.params.key + " (v" + version + ")",
      { key: ctx.params.key, version },
    );
    return { body: { version } };
  },
);

/* audit */
route("GET", "/api/audit/:ws", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  if (ws === SYSTEM_WS) requireRole(ctx.user, [ADMIN]);
  else await requireWorkspace(ws, ctx.user);
  const limit = Math.min(
    5000,
    Math.max(1, +(ctx.url.searchParams.get("limit") || 2000) || 2000),
  );
  const rows = await q(
    "SELECT * FROM vl_audit WHERE workspace = $1 ORDER BY seq DESC LIMIT $2",
    [ws, limit],
  );
  const total = +(
    await q("SELECT COUNT(*) AS n FROM vl_audit WHERE workspace = $1", [ws])
  )[0].n;
  return { body: { entries: rows.map(clientAuditEntry), total } };
});

route("POST", "/api/audit/:ws", { limit: 256 * 1024 }, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  const b = ctx.body;
  if (typeof b.action !== "string" || !/^[A-Z0-9_-]{1,64}$/.test(b.action))
    fail(400, "Bad audit action");
  if (ctx.user.role === AUDITOR) {
    const AUDITOR_ALLOWED_ACTIONS = ["EXPORT", "REPORT", "VIEW", "VERIFY"];
    if (!AUDITOR_ALLOWED_ACTIONS.includes(b.action)) {
      fail(403, "Security Auditors can only log read/export audit events.");
    }
  }
  /* actions the server writes itself (approvals, restores, triage runs, store saves…) can't come from a client,
     whatever its role: otherwise the trail could show a decision nobody made */
  if (SERVER_AUDIT_ACTIONS.has(b.action))
    fail(403, "Client audit events cannot forge system actions.");
  if (
    b.detail != null &&
    (typeof b.detail !== "string" ||
      b.detail.length > 4000 ||
      /\x00/.test(b.detail))
  )
    fail(400, "Audit detail is text up to 4000 characters without null bytes.");
  const ref = b.ref;
  const refOk =
    ref == null ||
    (typeof ref === "string" && ref.length <= 512 && !/\x00/.test(ref)) ||
    (Array.isArray(ref) &&
      ref.length <= 50 &&
      ref.every(
        (x) => typeof x === "string" && x.length <= 512 && !/\x00/.test(x),
      ));
  if (!refOk) fail(400, "Bad audit ref");
  const e = await appendAudit(ctx.params.ws, ctx.user, b.action, b.detail, ref);
  return { status: 201, body: clientAuditEntry(e) };
});

route("GET", "/api/audit/:ws/verify", {}, async (req, ctx) => {
  if (ctx.params.ws === SYSTEM_WS) requireRole(ctx.user, [ADMIN]);
  else await requireWorkspace(ctx.params.ws, ctx.user);
  const minSeq = req.url.includes("minSeq=")
    ? +new URL(req.url, "http://localhost").searchParams.get("minSeq")
    : null;
  return { body: await verifyAuditChain(ctx.params.ws, minSeq) };
});

/* full workspace backup / restore (admin) */
route(
  "GET",
  "/api/workspaces/:ws/export",
  { roles: [ADMIN] },
  async (req, ctx) => {
    const ws = ctx.params.ws;
    await requireWorkspace(ws, ctx.user);
    const stores = {};
    for (const r of await q(
      "SELECT name, value FROM vl_stores WHERE workspace = $1 AND name NOT LIKE 'prefs@%'",
      [ws],
    ))
      stores[r.name] = JSON.parse(r.value);
    const evidence = {};
    for (const r of await q(
      "SELECT key, value FROM vl_evidence WHERE workspace = $1",
      [ws],
    ))
      evidence[r.key] = JSON.parse(r.value);
    await appendAudit(
      ws,
      ctx.user,
      "BACKUP",
      ctx.user.username + " exported a full backup",
    );
    return {
      body: {
        app: "VAPTLens",
        format: 2,
        workspace: ws,
        exportedAt: now(),
        stores,
        evidence,
      },
    };
  },
);

route(
  "POST",
  "/api/workspaces/:ws/import",
  { roles: [ADMIN] },
  async (req, ctx) => {
    const ws = ctx.params.ws;
    await requireWorkspace(ws, ctx.user);
    const b = ctx.body;
    if (
      b.app !== "VAPTLens" ||
      b.format !== 2 ||
      typeof b.stores !== "object" ||
      !b.stores
    )
      fail(400, "This isn't a VAPTLens backup (format 2).");
    const names = Object.keys(b.stores).filter(
      (n) => STORE_NAMES.includes(n) && n !== "prefs",
    );
    const ev = b.evidence && typeof b.evidence === "object" ? b.evidence : {};
    const evKeys = Object.keys(ev).filter(
      (k) => isValidKey(k) && Array.isArray(ev[k]),
    );
    const DATA_IMAGE_RE =
      /^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/;
    for (const k of evKeys) {
      if (ev[k].length > 50)
        fail(400, "Imported evidence list too long (max 50 items).");
      for (const item of ev[k]) {
        if (!item || typeof item !== "object" || Array.isArray(item)) {
          fail(400, "Invalid imported evidence item format.");
        }
        if (typeof item.url !== "string" || !DATA_IMAGE_RE.test(item.url)) {
          fail(400, "Invalid imported evidence image URL.");
        }
      }
    }
    /* a backup file is not proof of anyone's approval: every imported decision comes back as a request
       that an administrator decides again (separation of duties applies as usual) */
    let demoted = 0;
    if (b.stores.engagement && typeof b.stores.engagement === "object") {
      const eng = b.stores.engagement;
      if (eng.status === "Approved") {
        eng.status = "In review";
        eng.approvedAt = null;
        eng.approvedBy = null;
        demoted++;
      }
    }
    if (b.stores.remediation && typeof b.stores.remediation === "object") {
      const rem = b.stores.remediation;
      for (const k of Object.keys(rem)) {
        const item = rem[k];
        if (item && typeof item === "object" && item.by === "VEX") {
          /* VEX suppressions are re-derived from the restored vex store (and re-checked against it) */
          for (const f of ["state", "by", "vexId", "requestedState", "requestedBy", "approvedBy", "approvedAt"])
            delete item[f];
          demoted++;
        } else if (item && typeof item === "object" && decided(item.state)) {
          item.requestedState = item.state;
          item.requestedBy = item.requestedBy || item.by || null;
          if (item.state === "accepted" && item.until && !item.requestedUntil)
            item.requestedUntil = item.until;
          item.state = "requested";
          item.approvedBy = null;
          item.approvedAt = null;
          demoted++;
        }
      }
    }
    const t0 = now();
    await tx(async (t) => {
      await t(
        "DELETE FROM vl_stores WHERE workspace = $1 AND name NOT LIKE 'prefs@%'",
        [ws],
      );
      await t("DELETE FROM vl_evidence WHERE workspace = $1", [ws]);
      for (const n of names)
        await t(
          "INSERT INTO vl_stores (workspace, name, value, version, updated_at, updated_by) VALUES ($1,$2,$3,1,$4,$5)",
          [ws, n, JSON.stringify(b.stores[n]), t0, ctx.user.username],
        );
      for (const k of evKeys)
        await t(
          "INSERT INTO vl_evidence (workspace, key, value, version, updated_at, updated_by) VALUES ($1,$2,$3,1,$4,$5)",
          [ws, k, JSON.stringify(ev[k]), t0, ctx.user.username],
        );
    });
    await appendAudit(
      ws,
      ctx.user,
      "RESTORE",
      ctx.user.username +
        " restored a backup from " +
        (b.exportedAt || "?") +
        " (" +
        names.length +
        " stores, " +
        evKeys.length +
        " evidence sets" +
        (demoted ? ", " + demoted + " approvals reopened as requests" : "") +
        ")",
    );
    return {
      body: demoted
        ? { ok: true, stores: names.length, evidence: evKeys.length, demoted }
        : { ok: true, stores: names.length, evidence: evKeys.length },
    };
  },
);

/* ---------- threat intelligence routes ---------- */
route("GET", "/api/intel/status", {}, async () => ({
  body: await intel.getStatus(),
}));

route("POST", "/api/intel/sync", { roles: [ADMIN] }, async (req, ctx) => {
  requireRole(ctx.user, [ADMIN]);
  const feed = ctx.body?.feed || "all";
  const fileContent = ctx.body?.fileContent || ctx.body?.data;
  await appendAudit(SYSTEM_WS, ctx.user, "INTEL_SYNC", feed, {
    customCsv: !!fileContent,
  });
  if (fileContent && feed === "exploitdb") {
    const count = await intel.parseAndIngestExploitsCsv(fileContent);
    return {
      body: {
        ok: true,
        count,
        message: `Parsed ${count} exploits from uploaded CSV`,
      },
    };
  }
  intel.triggerSync(feed).catch((err) => {
    log({
      level: "error",
      msg: "intel sync failed",
      err: err?.message || String(err),
    });
  });
  return { body: { ok: true, message: "Sync started in background" } };
});

const cveRefreshAt = new Map();
route("GET", "/api/intel/cve/:cve", {}, async (req, ctx) => {
  const cve = ctx.params.cve;
  if (!/^CVE-\d{4}-\d{4,}$/i.test(cve)) {
    fail(400, "Invalid CVE format. Expected CVE-YYYY-NNNN");
  }
  const refresh = ctx.url.searchParams.get("refresh") === "1";
  if (refresh && ctx.user.role === AUDITOR) fail(403, "Your role can't refresh intelligence.");
  /* each refresh is an NVD call (rate-limited per server key): one per user every 10 s (BUG-P06-16) */
  if (refresh) {
    const last = cveRefreshAt.get(ctx.user.id) || 0;
    if (Date.now() - last < 10000) fail(429, "Refreshed a moment ago. Try again in a few seconds.");
    cveRefreshAt.set(ctx.user.id, Date.now());
  }
  const data = await intel.getCveIntel(cve, { refresh });
  if (!data) fail(404, "CVE not found");
  return { body: data };
});

route("POST", "/api/intel/lookup", {}, async (req, ctx) => {
  spendBudget(ctx.user, "intel", 60, 60000);
  const cves = Array.isArray(ctx.body?.cves) ? ctx.body.cves : [];
  if (cves.length > 200) {
    fail(400, "Maximum 200 CVEs per lookup request");
  }
  const results = await intel.lookupCves(cves);
  return { body: results };
});

/* ---------- module 1: redacted scan ingestion routes ---------- */
const RAW_IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const RAW_EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/;

route("POST", "/api/scans", { roles: [ADMIN, LEAD] }, async (req, ctx) => {
  requireRole(ctx.user, [ADMIN, LEAD]);
  const ws = String(ctx.body?.workspace || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);

  const rawFindings = ctx.body?.findings;
  if (!Array.isArray(rawFindings) || rawFindings.length === 0) {
    fail(400, "findings must be a non-empty array");
  }
  if (rawFindings.length > 5000) {
    fail(400, "Maximum 5000 findings per scan upload");
  }

  const scanner = String(ctx.body?.scanner || "Unknown").slice(0, 120);
  const label = ctx.body?.label ? String(ctx.body.label).slice(0, 200) : null;
  const scanDate = ctx.body?.scanDate
    ? String(ctx.body.scanDate).slice(0, 32)
    : null;
  const duplicateCount = Math.max(0, Number(ctx.body?.duplicateCount) || 0);
  const redactionStats = JSON.stringify(ctx.body?.redactionStats || {});

  const normalized = [];
  for (let i = 0; i < rawFindings.length; i++) {
    const f = rawFindings[i];
    if (!f || typeof f !== "object") fail(400, `Invalid finding at index ${i}`);
    const assetRef = String(f.host || f.asset_ref || "HOST-?").trim();
    if (RAW_IPV4_RE.test(assetRef) || RAW_EMAIL_RE.test(assetRef)) {
      fail(
        400,
        `Unredacted asset identifier at index ${i}; redact before uploading`,
      );
    }
    const title = String(f.name || f.title || "")
      .trim()
      .slice(0, 500);
    if (!title) fail(400, `Missing title at index ${i}`);
    const severity = String(f.sev || f.severity || "info")
      .toLowerCase()
      .slice(0, 24);
    const cvssRaw = Number(f.cvss);
    const cvss = Number.isFinite(cvssRaw)
      ? Math.min(10, Math.max(0, cvssRaw))
      : 0;
    const cveList = Array.isArray(f.cves)
      ? f.cves
          .map((c) => String(c).toUpperCase())
          .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
      : [];
    const portNum = f.port != null && f.port !== "" ? Number(f.port) : null;
    const port =
      portNum !== null &&
      Number.isInteger(portNum) &&
      portNum >= 0 &&
      portNum <= 65535
        ? portNum
        : null;
    normalized.push({
      id: randomBytes(12).toString("hex"),
      title,
      severity,
      cvss,
      cveIds: JSON.stringify(cveList),
      cvssVector: /^(CVSS:\d\.\d\/)?AV:[NALP]\/[A-Za-z:/]+$/.test(String(f.vector || "")) ? String(f.vector).slice(0, 200) : null,
      assetRef: assetRef.slice(0, 120),
      port,
      service: f.service ? String(f.service).slice(0, 80) : null,
      description:
        f.desc || f.description
          ? String(f.desc || f.description).slice(0, 8000)
          : null,
      solution:
        f.fix || f.solution ? String(f.fix || f.solution).slice(0, 8000) : null,
      scanner: String(f.tool || f.scanner || scanner).slice(0, 120),
      timestamp:
        f.date || f.timestamp
          ? String(f.date || f.timestamp).slice(0, 40)
          : scanDate,
    });
  }

  const scanId = randomBytes(12).toString("hex");
  const uploadedAt = now();
  await tx(async (t) => {
    await t(
      "INSERT INTO vl_scans (id, workspace, user_id, scanner, label, scan_date, finding_count, duplicate_count, redaction_stats, uploaded_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
      [
        scanId,
        ws,
        ctx.user.id,
        scanner,
        label,
        scanDate,
        normalized.length,
        duplicateCount,
        redactionStats,
        uploadedAt,
      ],
    );
    for (const item of normalized) {
      await t(
        "INSERT INTO vl_redacted_findings (id, scan_id, workspace, title, severity, cvss, cve_ids, asset_ref, port, service, description, solution, scanner, timestamp, status, created_at, cvss_vector) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        [
          item.id,
          scanId,
          ws,
          item.title,
          item.severity,
          item.cvss,
          item.cveIds,
          item.assetRef,
          item.port,
          item.service,
          item.description,
          item.solution,
          item.scanner,
          item.timestamp,
          "new",
          uploadedAt,
          item.cvssVector,
        ],
      );
    }
  });

  await appendAudit(ws, ctx.user, "SCANS_UPLOAD", scanId, {
    scanner,
    findingCount: normalized.length,
    duplicateCount,
  });

  const retestSummary = await reconcileRetestsForScan(
    ws,
    scanId,
    normalized.map((item) => ({
      ...item,
      asset_ref: item.assetRef,
      cve_ids: item.cveIds,
    })),
    ctx.user,
  );

  return {
    status: 201,
    body: {
      ok: true,
      scanId,
      workspace: ws,
      findingCount: normalized.length,
      duplicateCount,
      uploadedAt,
      retestCorrelated: retestSummary,
    },
  };
});

route("GET", "/api/scans", {}, async (req, ctx) => {
  const sp = ctx.url.searchParams;
  const ws = String(sp.get("workspace") || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);
  const rows = await q(
    "SELECT id, workspace, user_id, scanner, label, scan_date, finding_count, duplicate_count, redaction_stats, uploaded_at FROM vl_scans WHERE workspace = $1 ORDER BY uploaded_at DESC LIMIT 100",
    [ws],
  );
  return { body: rows };
});

route("GET", "/api/findings", {}, async (req, ctx) => {
  const sp = ctx.url.searchParams;
  const ws = String(sp.get("workspace") || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);

  const clauses = ["workspace = $1"];
  const params = [ws];
  const scanId = sp.get("scanId");
  const severity = sp.get("severity");
  const asset = sp.get("asset");
  const cve = sp.get("cve");
  if (scanId) {
    params.push(String(scanId));
    clauses.push(`scan_id = $${params.length}`);
  }
  if (severity) {
    params.push(String(severity).toLowerCase());
    clauses.push(`severity = $${params.length}`);
  }
  if (asset) {
    params.push(String(asset));
    clauses.push(`asset_ref = $${params.length}`);
  }
  if (cve) {
    params.push(`%${String(cve).toUpperCase()}%`);
    clauses.push(`cve_ids LIKE $${params.length}`);
  }
  const lim = Math.min(500, Math.max(1, Number(sp.get("limit")) || 200));
  params.push(lim);
  const rows = await q(
    `SELECT id, scan_id, workspace, title, severity, cvss, cve_ids, asset_ref, port, service, description, solution, scanner, timestamp, status, created_at FROM vl_redacted_findings WHERE ${clauses.join(" AND ")} ORDER BY cvss DESC, created_at DESC LIMIT $${params.length}`,
    params,
  );
  return { body: rows };
});

/* ---------- module 2: multi-agent AI triage routes ---------- */
route("POST", "/api/triage/run", { roles: [ADMIN, LEAD] }, async (req, ctx) => {
  requireRole(ctx.user, [ADMIN, LEAD]);
  spendBudget(ctx.user, "triage", 10, 10 * 60000);
  const ws = String(ctx.body?.workspace || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);

  const scanId = ctx.body?.scanId ? String(ctx.body.scanId).trim() : null;
  let findings = [];
  if (scanId) {
    const dbRows = await q(
      "SELECT id, title, severity, cvss, cvss_vector, cve_ids, asset_ref, port, service, description, solution, scanner, timestamp FROM vl_redacted_findings WHERE scan_id = $1 AND workspace = $2 ORDER BY cvss DESC LIMIT 500",
      [scanId, ws],
    );
    if (!dbRows.length)
      fail(404, "No findings found for scanId in this workspace");
    findings = dbRows.map((r) => {
      let cves = [];
      try {
        cves = JSON.parse(r.cve_ids || "[]");
      } catch (_) {}
      return {
        id: r.id,
        title: r.title,
        name: r.title,
        severity: r.severity,
        sev: r.severity,
        cvss: r.cvss,
        vector: r.cvss_vector || null,
        cves,
        host: r.asset_ref,
        asset_ref: r.asset_ref,
        port: r.port,
        service: r.service,
        desc: r.description,
        description: r.description,
        fix: r.solution,
        solution: r.solution,
        tool: r.scanner,
        scanner: r.scanner,
        date: r.timestamp,
      };
    });
  } else if (
    Array.isArray(ctx.body?.findings) &&
    ctx.body.findings.length > 0
  ) {
    if (ctx.body.findings.length > 500) {
      fail(400, "Maximum 500 findings per triage batch");
    }
    findings = ctx.body.findings.map((f, idx) => {
      if (!f || typeof f !== "object")
        fail(400, `Invalid finding at index ${idx}`);
      const assetRef = String(f.host || f.asset_ref || "HOST-?").trim();
      if (RAW_IPV4_RE.test(assetRef) || RAW_EMAIL_RE.test(assetRef)) {
        fail(
          400,
          `Unredacted asset identifier at index ${idx}; redact before triage`,
        );
      }
      return Object.assign({}, f, {
        id: String(f.id || f.key || randomBytes(8).toString("hex")),
        host: assetRef,
        asset_ref: assetRef,
      });
    });
  } else {
    fail(400, "Provide scanId or a non-empty findings array");
  }

  /* a non-number would make every "score < threshold" false and switch the cost gate off (BUG-P06-07) */
  const rawThreshold = Number(ctx.body?.threshold ?? 40);
  if (!Number.isFinite(rawThreshold)) fail(400, "threshold must be a number from 0 to 100");
  const threshold = Math.min(100, Math.max(0, rawThreshold));
  const maxRetries = Math.min(
    2,
    Math.max(0, Number(ctx.body?.maxRetries ?? 2)),
  );
  const strategy = String(ctx.body?.strategy || "full").slice(0, 40);
  const assetContext =
    ctx.body?.assetContext && typeof ctx.body.assetContext === "object"
      ? ctx.body.assetContext
      : {};
  const runAsync = ctx.body?.async === true;

  const runId = randomBytes(12).toString("hex");
  const startedAt = now();
  await q(
    "INSERT INTO vl_triage_runs (id, workspace, scan_id, user_id, status, strategy, finding_count, completed_count, needs_review_count, started_at) VALUES ($1,$2,$3,$4,$5,$6,$7,0,0,$8)",
    [
      runId,
      ws,
      scanId,
      ctx.user.id,
      "running",
      strategy,
      findings.length,
      startedAt,
    ],
  );

  const executePipeline = async () => {
    try {
      const batch = await runTriageBatch(findings, {
        runId,
        intel,
        threshold,
        maxRetries,
        strategy,
        assetContext,
        onTrace: async (trace) => {
          await q(
            "INSERT INTO vl_agent_runs (id, run_id, finding_id, workspace, agent, provider, model, input_hash, output_json, passed, attempt, latency_ms, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
            [
              randomBytes(12).toString("hex"),
              runId,
              String(trace.findingId || ""),
              ws,
              String(trace.agent || "unknown"),
              String(trace.provider || "local"),
              String(trace.model || "unknown"),
              String(trace.inputHash || ""),
              JSON.stringify(trace.output || {}),
              trace.passed ? 1 : 0,
              Number(trace.attempt || 1),
              Number(trace.latencyMs || 0),
              now(),
            ],
          );
        },
        onResult: async (res) => {
          await q(
            "INSERT INTO vl_triage_results (id, run_id, finding_id, workspace, risk_score, priority_tier, ssvc_decision, justification, enrichment_json, remediation_json, verified, needs_review, retries, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
            [
              randomBytes(12).toString("hex"),
              runId,
              String(res.findingId || ""),
              ws,
              Number(res.risk_score || 1),
              String(res.priority_tier || "P3"),
              String(res.ssvc_decision || "Track"),
              String(res.justification || ""),
              JSON.stringify(res.enrichment || {}),
              JSON.stringify(res.remediation || {}),
              res.verified ? 1 : 0,
              res.needs_review ? 1 : 0,
              Number(res.retries || 0),
              now(),
            ],
          );
        },
      });
      await q(
        "UPDATE vl_triage_runs SET status = $1, completed_count = $2, needs_review_count = $3, completed_at = $4 WHERE id = $5",
        [
          "completed",
          batch.completedCount,
          batch.needsReviewCount,
          now(),
          runId,
        ],
      );
      await appendAudit(ws, ctx.user, "TRIAGE_RUN", runId, {
        scanId,
        findingCount: batch.findingCount,
        needsReviewCount: batch.needsReviewCount,
        strategy,
      });
      return batch;
    } catch (err) {
      await q(
        "UPDATE vl_triage_runs SET status = $1, error = $2, completed_at = $3 WHERE id = $4",
        ["failed", String(err?.message || err).slice(0, 500), now(), runId],
      );
      throw err;
    }
  };

  if (runAsync) {
    executePipeline().catch((err) => {
      log({
        level: "error",
        msg: "triage run failed",
        runId,
        err: String(err?.message || err),
      });
    });
    return {
      status: 202,
      body: {
        ok: true,
        runId,
        status: "running",
        findingCount: findings.length,
      },
    };
  }

  const batch = await executePipeline();
  return {
    status: 200,
    body: {
      ok: true,
      runId,
      status: "completed",
      findingCount: batch.findingCount,
      completedCount: batch.completedCount,
      needsReviewCount: batch.needsReviewCount,
      results: batch.results,
      traces: batch.traces,
    },
  };
});

route("GET", "/api/triage", {}, async (req, ctx) => {
  const sp = ctx.url.searchParams;
  const ws = String(sp.get("workspace") || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);
  const rows = await q(
    "SELECT id, workspace, scan_id, user_id, status, strategy, finding_count, completed_count, needs_review_count, started_at, completed_at, error FROM vl_triage_runs WHERE workspace = $1 ORDER BY started_at DESC LIMIT 50",
    [ws],
  );
  return { body: rows };
});

// Latest saved triage for one finding. Results are keyed by the id given at upload, which the browser doesn't know,
// so match on what it can compute: the redacted title, host alias and port. Registered before /:runId.
route("GET", "/api/triage/finding", {}, async (req, ctx) => {
  const sp = ctx.url.searchParams;
  const ws = String(sp.get("workspace") || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);
  const title = String(sp.get("title") || "").slice(0, 500);
  const asset = String(sp.get("asset") || "").slice(0, 200);
  if (!title || !asset) fail(400, "title and asset are required");
  const port = sp.get("port");
  const r = (
    await q(
      "SELECT r.* FROM vl_triage_results r JOIN vl_redacted_findings f ON f.id = r.finding_id WHERE r.workspace = $1 AND f.title = $2 AND f.asset_ref = $3" +
        (port ? " AND CAST(f.port AS TEXT) = $4" : "") +
        " ORDER BY r.created_at DESC LIMIT 1",
      port ? [ws, title, asset, String(port)] : [ws, title, asset],
    )
  )[0];
  if (!r) return { body: { results: [], traces: [] } };
  const traces = await q(
    "SELECT * FROM vl_agent_runs WHERE run_id = $1 AND finding_id = $2 ORDER BY created_at ASC, attempt ASC",
    [r.run_id, r.finding_id],
  );
  return {
    body: {
      results: [
        {
          ...r,
          verified: !!r.verified,
          needs_review: !!r.needs_review,
          enrichment: JSON.parse(r.enrichment_json || "{}"),
          remediation: JSON.parse(r.remediation_json || "{}"),
        },
      ],
      traces: traces.map((t) => ({ ...t, passed: !!t.passed, output: JSON.parse(t.output_json || "{}") })),
    },
  };
});

route("GET", "/api/triage/:runId", {}, async (req, ctx) => {
  const runId = String(ctx.params.runId || "").trim();
  const run = (
    await q("SELECT * FROM vl_triage_runs WHERE id = $1", [runId])
  )[0];
  if (!run) fail(404, "Triage run not found");
  /* a run in a workspace you can't open answers like a missing one, so run ids don't leak (existence oracle) */
  await requireWorkspace(run.workspace, ctx.user).catch((e) => {
    if (e && e.status === 403) fail(404, "Triage run not found");
    throw e;
  });

  const results = await q(
    "SELECT * FROM vl_triage_results WHERE run_id = $1 ORDER BY risk_score DESC",
    [runId],
  );
  const traces = await q(
    "SELECT * FROM vl_agent_runs WHERE run_id = $1 ORDER BY created_at ASC, attempt ASC",
    [runId],
  );
  return {
    body: {
      run,
      results: results.map((r) => ({
        ...r,
        verified: !!r.verified,
        needs_review: !!r.needs_review,
        enrichment: JSON.parse(r.enrichment_json || "{}"),
        remediation: JSON.parse(r.remediation_json || "{}"),
      })),
      traces: traces.map((t) => ({
        ...t,
        passed: !!t.passed,
        output: JSON.parse(t.output_json || "{}"),
      })),
    },
  };
});

route(
  "POST",
  "/api/triage/evaluate-prompts",
  { roles: [ADMIN, LEAD] },
  async (req, ctx) => {
    requireRole(ctx.user, [ADMIN, LEAD]);
    spendBudget(ctx.user, "triage", 10, 10 * 60000);
    const dataset = ctx.body?.dataset;
    if (!Array.isArray(dataset) || !dataset.length || dataset.length > 100) {
      fail(400, "dataset must be an array of 1 to 100 labeled findings");
    }
    /* an unknown name would come back as an all-zero row for an evaluation that never ran (BUG-P06-08) */
    if (ctx.body?.strategies !== undefined) {
      const bad = !Array.isArray(ctx.body.strategies) || !ctx.body.strategies.length
        ? ["(not a list)"]
        : ctx.body.strategies.filter((x) => !PROMPT_STRATEGIES.includes(x));
      if (bad.length)
        fail(400, "Unknown prompt strategy: " + bad.map(String).join(", ").slice(0, 200) + ". Use: " + PROMPT_STRATEGIES.join(", "));
    }
    const strategies = Array.isArray(ctx.body?.strategies)
      ? ctx.body.strategies
      : [
          "direct",
          "few_shot",
          "role_based",
          "retrieved_context",
          "structured_output",
          "explicit_abstention",
          "full",
        ];
    const report = await evaluatePromptStrategies(dataset, strategies, {
      intel,
    });
    return { body: { ok: true, report } };
  },
);

/* ---------- interactive AI assistant routes ---------- */
const ASSISTANT_IPV4_GLOBAL_RE = /\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g;
const ASSISTANT_EMAIL_GLOBAL_RE =
  /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;

/* hostnames with a TLD (api.prod-corp.com, db01.acme.local): masked like IPs; the browser masks known hosts,
   this catches the ones typed by hand (BUG-P06-05) */
const ASSISTANT_FQDN_RE =
  /\b(?=[a-z0-9-]*[a-z])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|local|corp|internal|lan|intranet|home|co|in|uk|de|fr|au|ca|gov|edu|biz|info|cloud|dev|app|tech|site)\b/gi;
function scrubAssistantContent(text) {
  return scrubPii(
    String(text ?? "")
      .replace(ASSISTANT_IPV4_GLOBAL_RE, "IP-x")
      .replace(ASSISTANT_EMAIL_GLOBAL_RE, "EMAIL-x"),
  ).replace(ASSISTANT_FQDN_RE, "HOST-x");
}

route("GET", "/api/assistant/status", {}, async (req, ctx) => {
  const force = ctx.url.searchParams.get("refresh") === "1";
  const status = await getAssistantStatus({ force });
  return { body: status };
});

route("POST", "/api/assistant/ask", {}, async (req, ctx) => {
  spendBudget(ctx.user, "assistant", 30, 60000);
  const messages = ctx.body?.messages;
  if (!Array.isArray(messages) || messages.length === 0) {
    fail(400, "messages must be a non-empty array");
  }
  if (messages.length > 30) {
    fail(400, "Too many messages in conversation (max 30)");
  }

  const maskEnabled = ctx.body?.mask !== false;
  let totalChars = 0;
  const normalized = [];
  for (let i = 0; i < messages.length; i++) {
    const m = messages[i];
    if (!m || typeof m !== "object") {
      fail(400, `Invalid message at index ${i}`);
    }
    const role =
      m.role === "assistant" ? "assistant" : m.role === "user" ? "user" : null;
    if (!role) {
      fail(400, `Unsupported message role at index ${i}`);
    }
    const rawContent = typeof m.content === "string" ? m.content : "";
    if (!rawContent.trim()) continue;
    totalChars += rawContent.length;
    if (totalChars > 200_000) {
      fail(413, "Conversation payload too large");
    }
    normalized.push({
      role,
      content: maskEnabled ? scrubAssistantContent(rawContent) : rawContent,
    });
  }
  if (normalized.length === 0) {
    fail(400, "messages must contain at least one non-empty message");
  }

  const ws = ctx.body?.workspace ? String(ctx.body.workspace).trim() : null;
  if (ws) {
    if (!isValidName(ws)) fail(400, "Invalid workspace name");
    await requireWorkspace(ws, ctx.user);
  }

  const preferredProvider =
    typeof ctx.body?.provider === "string" && ctx.body.provider.trim()
      ? ctx.body.provider.trim().toLowerCase()
      : undefined;

  const abortCtl = new AbortController();
  const sock = req.socket;
  const onSockClose = () => abortCtl.abort();
  if (sock && typeof sock.on === "function") {
    sock.on("close", onSockClose);
  }

  try {
    const out = await generateText({
      messages: normalized,
      provider: preferredProvider,
      signal: abortCtl.signal,
      timeoutMs: 30000,
      allowLocalFallback: true,
    });
    return {
      status: 200,
      body: {
        ok: true,
        text: out.text,
        provider: out.provider,
        model: out.model,
        mode: out.mode,
        truncated: !!out.truncated,
        fallbackFrom: out.fallbackFrom || null,
        latencyMs: out.latencyMs,
      },
    };
  } catch (err) {
    if (abortCtl.signal.aborted || err?.name === "AbortError") {
      return {
        status: 499,
        body: { ok: false, code: "cancelled", error: "Request cancelled" },
      };
    }
    throw err;
  } finally {
    if (sock && typeof sock.off === "function") {
      sock.off("close", onSockClose);
    }
  }
});

/* ---------- module 3: approval workflow automation (n8n) ---------- */
async function recordWorkflowExecution({
  workspace,
  workflowName,
  approvalId = null,
  executionId = null,
  direction = "outbound",
  status = "completed",
  payload = {},
  response = {},
}) {
  const id = randomBytes(12).toString("hex");
  const createdAt = now();
  await q(
    "INSERT INTO vl_workflow_executions (id, workspace, workflow_name, approval_id, execution_id, direction, status, payload_json, response_json, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    [
      id,
      workspace,
      workflowName,
      approvalId,
      executionId,
      direction,
      status,
      JSON.stringify(payload),
      JSON.stringify(response),
      createdAt,
    ],
  );
  return id;
}

async function applyApprovalDecision({
  approval,
  decision,
  reason = null,
  disposition = null,
  decidedBy = "manager",
  actorUser = null,
  retestDays = 7,
}) {
  if (approval.status !== "pending" && approval.status !== "escalated") {
    fail(409, `Approval already decided (${approval.status})`);
  }
  const decidedAt = now();
  const cleanDisposition =
    decision === "rejected"
      ? disposition === "false_positive"
        ? "false_positive"
        : "accepted_risk"
      : null;

  let ticket = null;
  let retest = null;

  await tx(async (t) => {
    /* only one decision wins: a parallel click (approve + reject, or the same link twice) finds no pending row */
    const won = await t(
      "UPDATE vl_approvals SET status = $1, decision_reason = $2, rejection_disposition = $3, decided_by = $4, decided_at = $5 WHERE id = $6 AND status IN ('pending', 'escalated') RETURNING id",
      [decision, reason, cleanDisposition, decidedBy, decidedAt, approval.id],
    );
    if (!won.length) fail(409, "Approval already decided");
    if (decision === "approved") {
      const built = buildTicketPayload({
        approval,
        finding: {
          title: approval.title,
          severity: approval.severity,
          asset_ref: approval.asset_ref,
        },
        remediation: { summary: approval.ai_reasoning },
      });
      const ticketId = randomBytes(12).toString("hex");
      await t(
        "INSERT INTO vl_tickets (id, workspace, approval_id, finding_id, external_ref, title, body_markdown, status, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        [
          ticketId,
          approval.workspace,
          approval.id,
          approval.finding_id,
          built.externalRef,
          built.title,
          built.bodyMarkdown,
          "open",
          decidedAt,
        ],
      );
      ticket = {
        id: ticketId,
        external_ref: built.externalRef,
        title: built.title,
        status: "open",
      };

      const retestId = randomBytes(12).toString("hex");
      const dueAt = new Date(
        Date.now() + Math.min(365, Math.max(1, Number(retestDays) || 7)) * 86400000,
      ).toISOString();
      let cveIds = "[]";
      const rfRow = (
        await t("SELECT cve_ids FROM vl_redacted_findings WHERE id = $1", [
          approval.finding_id,
        ])
      )[0];
      if (rfRow && rfRow.cve_ids) cveIds = rfRow.cve_ids;
      await t(
        "INSERT INTO vl_retests (id, workspace, approval_id, finding_id, asset_ref, cve_ids, title, due_at, status, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        [
          retestId,
          approval.workspace,
          approval.id,
          approval.finding_id,
          approval.asset_ref,
          cveIds,
          approval.title,
          dueAt,
          "scheduled",
          decidedAt,
        ],
      );
      retest = {
        id: retestId,
        due_at: dueAt,
        status: "scheduled",
      };
    }
  });

  await appendAudit(
    approval.workspace,
    actorUser,
    "APPROVAL_DECIDED",
    approval.id,
    {
      decision,
      disposition: cleanDisposition,
      reason,
      decidedBy,
      ticketRef: ticket ? ticket.external_ref : null,
      retestId: retest ? retest.id : null,
    },
  );

  return {
    ok: true,
    approvalId: approval.id,
    status: decision,
    disposition: cleanDisposition,
    reason,
    decidedBy,
    decidedAt,
    ticket,
    retest,
  };
}

async function reconcileRetestsForScan(workspace, scanId, scanFindings, actorUser = null) {
  const openRetests = await q(
    "SELECT * FROM vl_retests WHERE workspace = $1 AND status IN ('scheduled', 'due', 'still_open')",
    [workspace],
  );
  if (!openRetests.length) return { checked: 0, fixed: 0, stillOpen: 0 };

  let fixed = 0;
  let stillOpen = 0;
  const checkedAt = now();
  for (const rt of openRetests) {
    let parsedCves = [];
    try {
      parsedCves = JSON.parse(rt.cve_ids || "[]");
    } catch (_) {}
    const nextStatus = correlateRetestFindings(
      { ...rt, cve_ids: parsedCves },
      scanFindings,
    );
    if (nextStatus === "fixed") fixed++;
    else stillOpen++;
    await q(
      "UPDATE vl_retests SET status = $1, result_scan_id = $2, checked_at = $3 WHERE id = $4",
      [nextStatus, scanId, checkedAt, rt.id],
    );
    await recordWorkflowExecution({
      workspace,
      workflowName: "retest_scheduler",
      approvalId: rt.approval_id,
      direction: "internal",
      status: "completed",
      payload: { retestId: rt.id, scanId, asset_ref: rt.asset_ref },
      response: { result: nextStatus },
    });
  }
  await appendAudit(workspace, actorUser, "RETEST_CORRELATED", scanId, {
    checked: openRetests.length,
    fixed,
    stillOpen,
  });
  return { checked: openRetests.length, fixed, stillOpen };
}

async function requireSessionOrWebhook(req, roles = [ADMIN, LEAD]) {
  const sig = req.headers["x-vaptlens-signature"];
  const sec = req.headers["x-vaptlens-webhook-secret"];
  if (sig || sec) {
    const ts = req.headers["x-vaptlens-timestamp"];
    const sigOk = sig && verifyWebhookSignature(ctxRaw(req), String(sig), ts ? String(ts) : undefined);
    const ok = sigOk || (sec && verifyWebhookSecretHeader(String(sec)));
    if (!ok) fail(401, "Invalid webhook signature");
    if (sigOk && isReplayedSignature(sig)) fail(409, "This signed request was already received (replay).");
    return { mode: "webhook", user: null };
  }
  const s = await requireSession(req);
  if (s.user.must_change) fail(403, "Change your temporary password first.", { code: "must_change" });
  requireRole(s.user, roles);
  return { mode: "session", user: s.user };
}

/* the shared webhook secret proves the request came from n8n, not who decided: the decision can only be recorded as the
   approval's own approver (or second approver), never a name the caller makes up */
function webhookDecider(claimed, approval) {
  const allowed = [approval.approver_email, approval.secondary_approver_email].filter(Boolean);
  if (claimed === undefined || claimed === null || claimed === "") return approval.approver_email;
  const c = String(claimed).trim().toLowerCase();
  const hit = allowed.find((a) => String(a).toLowerCase() === c);
  if (!hit) fail(400, "decidedBy must be this approval's approver.");
  return hit;
}

function ctxRaw(req) {
  return req._rawBody !== undefined ? req._rawBody : "";
}

/* Sends the approval mail through n8n with these signed links and records the attempt. */
async function mailApproval(req, ap, appTok, rejTok) {
  /* links in the mail: only a plain http/https scheme and an allowed host, never whatever a header says */
  const fwdProto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
  const proto = TRUST_PROXY && /^https?$/.test(fwdProto) ? fwdProto : "http";
  const fwdHost = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim();
  const hostHdr =
    (TRUST_PROXY && fwdHost && /^[\w.\-:\[\]]+$/.test(fwdHost) && hostAllowed({ headers: { host: fwdHost } })
      ? fwdHost
      : req.headers.host) || "localhost:8080";
  const baseUrl = `${proto}://${hostHdr}`;
  const webhookPayload = {
    approvalId: ap.id,
    workspace: ap.workspace,
    findingId: ap.finding_id,
    title: ap.title,
    severity: String(ap.severity || "").toUpperCase(),
    riskScore: ap.risk_score,
    ssvcDecision: ap.ssvc_decision,
    asset: ap.asset_ref,
    assetRef: ap.asset_ref,
    aiReasoning: ap.ai_reasoning,
    managerEmail: ap.approver_email,
    secondaryApproverEmail: ap.secondary_approver_email,
    approveUrl: `${baseUrl}/approve.html?token=${encodeURIComponent(appTok.token)}`,
    rejectUrl: `${baseUrl}/approve.html?token=${encodeURIComponent(rejTok.token)}`,
    expiresAt: appTok.expiresAt,
  };
  const dispatch = await dispatchToN8n({
    workflowName: "critical_approval",
    webhookUrl: process.env.N8N_WEBHOOK_URL,
    payload: webhookPayload,
  });
  await recordWorkflowExecution({
    workspace: ap.workspace,
    workflowName: "critical_approval",
    approvalId: ap.id,
    executionId: dispatch.executionId,
    direction: "outbound",
    status: dispatch.status,
    payload: { ...webhookPayload, approveUrl: "[signed]", rejectUrl: "[signed]" },
    response: dispatch.response,
  });
  return dispatch;
}

/* The mail didn't go out (n8n or SMTP down): send it again with fresh links; the old links stop working (BUG-P07-06). */
route("POST", "/api/approvals/:id/resend", { roles: [ADMIN, LEAD] }, async (req, ctx) => {
  requireRole(ctx.user, [ADMIN, LEAD]);
  const ap = (await q("SELECT * FROM vl_approvals WHERE id = $1", [ctx.params.id]))[0];
  if (!ap) fail(404, "Approval request not found");
  await requireWorkspace(ap.workspace, ctx.user);
  /* an expired request (its links ran out) can be sent again: that reopens it */
  if (ap.status !== "pending" && ap.status !== "escalated" && ap.status !== "expired")
    fail(409, "This request was already decided or cancelled; there is nothing to resend.");
  const ttlMs = 72 * 3600 * 1000;
  const appTok = mintDecisionToken({ approvalId: ap.id, decision: "approved", ttlMs });
  const rejTok = mintDecisionToken({ approvalId: ap.id, decision: "rejected", ttlMs });
  const upd = await q(
    "UPDATE vl_approvals SET approve_token_hash = $1, reject_token_hash = $2, token_expires_at = $3, status = CASE WHEN status = 'expired' THEN 'pending' ELSE status END WHERE id = $4 AND status IN ('pending','escalated','expired') RETURNING id",
    [appTok.tokenHash, rejTok.tokenHash, appTok.expiresAt, ap.id],
  );
  if (!upd.length) fail(409, "This request was decided meanwhile; there is nothing to resend.");
  const dispatch = await mailApproval(req, ap, appTok, rejTok);
  await appendAudit(ap.workspace, ctx.user, "APPROVAL_REQUESTED", ap.id, {
    resend: true,
    approverEmail: ap.approver_email,
    dispatchStatus: dispatch.status,
  });
  return { body: { ok: true, approvalId: ap.id, dispatchStatus: dispatch.status, expiresAt: appTok.expiresAt } };
});

/* withdraw a request nobody has decided yet: an Administrator, or the Lead who asked. Its links stop working. */
route("POST", "/api/approvals/:id/cancel", { roles: [ADMIN, LEAD], limit: MAX_AUTH_BYTES }, async (req, ctx) => {
  requireRole(ctx.user, [ADMIN, LEAD]);
  const ap = (await q("SELECT * FROM vl_approvals WHERE id = $1", [ctx.params.id]))[0];
  if (!ap) fail(404, "Approval request not found");
  await requireWorkspace(ap.workspace, ctx.user);
  if (ctx.user.role !== ADMIN && ap.requested_by !== ctx.user.username)
    fail(403, "Only the person who asked, or an administrator, can cancel this request.");
  const reason = String(ctx.body?.reason || "").trim().slice(0, 1000) || null;
  const upd = await q(
    "UPDATE vl_approvals SET status = 'cancelled', approve_token_hash = '', reject_token_hash = '', decision_reason = $1, decided_by = $2, decided_at = $3 WHERE id = $4 AND status IN ('pending','escalated','expired') RETURNING id",
    [reason, ctx.user.username, now(), ap.id],
  );
  if (!upd.length) fail(409, "This request was already decided or cancelled.");
  await appendAudit(ap.workspace, ctx.user, "APPROVAL_CANCELLED", "Cancelled approval request: " + ap.title + (reason ? " (" + reason + ")" : ""), ap.id);
  return { body: { ok: true, approvalId: ap.id, status: "cancelled" } };
});

/* requests whose decision links ran out are "expired", not left looking pending (they can be sent again) */
async function expireApprovals(ws) {
  const gone = await q(
    "UPDATE vl_approvals SET status = 'expired' WHERE workspace = $1 AND status IN ('pending','escalated') AND token_expires_at IS NOT NULL AND token_expires_at < $2 RETURNING id, title",
    [ws, now()],
  );
  for (const g of gone) await appendAudit(ws, null, "APPROVAL_EXPIRED", "Approval links expired: " + g.title, g.id);
}

route("POST", "/api/approvals/request", { roles: [ADMIN, LEAD] }, async (req, ctx) => {
  requireRole(ctx.user, [ADMIN, LEAD]);
  const ws = String(ctx.body?.workspace || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);

  const findingId = String(ctx.body?.findingId || randomBytes(8).toString("hex")).trim();
  /* title and reasoning go out by mail (n8n, SMTP): no raw IPs, emails or secrets in them */
  const title = scrubPii(String(ctx.body?.title || "").trim().slice(0, 500));
  if (!title) fail(400, "title is required");
  /* the address n8n will accept: one mailbox, no CR/LF header tricks, a dotted domain (BUG-P07-14) */
  const EMAIL_OK = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
  const approverEmail = String(ctx.body?.approverEmail || "").trim().slice(0, 200);
  if (!EMAIL_OK.test(approverEmail)) fail(400, "Valid approverEmail is required");
  const secondaryEmail = ctx.body?.secondaryApproverEmail
    ? String(ctx.body.secondaryApproverEmail).trim().slice(0, 200)
    : null;
  if (secondaryEmail && !EMAIL_OK.test(secondaryEmail))
    fail(400, "The secondary approver's email isn't valid.");
  if (secondaryEmail && secondaryEmail.toLowerCase() === approverEmail.toLowerCase())
    fail(400, "The secondary approver has to be a different person.");
  const severity = String(ctx.body?.severity || "critical").toLowerCase().slice(0, 24);
  const riskScore = Math.min(100, Math.max(0, Number(ctx.body?.riskScore ?? 85) || 0));
  const ssvcDecision = String(ctx.body?.ssvcDecision || "Act").slice(0, 24);
  const assetRef = String(ctx.body?.assetRef || "HOST-?").trim().slice(0, 120);
  /* it goes out by mail: a pseudonym (HOST-1A2B), never a real address or host name (BUG-P07-15) */
  if (
    RAW_IPV4_RE.test(assetRef) ||
    RAW_EMAIL_RE.test(assetRef) ||
    assetRef.split(/[\s,;|]+/).some((t) => isIP(t.replace(/^\[|\](:\d+)?$/g, "")) === 6) ||
    /(?:^|[^A-Za-z0-9-])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}(?![A-Za-z0-9-])/.test(assetRef)
  ) {
    fail(400, "Unredacted assetRef is not allowed");
  }
  const aiReasoning = scrubPii(
    String(ctx.body?.aiReasoning || "High contextual risk requiring manager approval.").slice(0, 4000),
  );
  const triageRunId = ctx.body?.triageRunId ? String(ctx.body.triageRunId).trim() : null;
  const ttlHours = Math.min(168, Math.max(1, Number(ctx.body?.ttlHours ?? 72) || 72));

  const approvalId = randomBytes(12).toString("hex");
  const appTok = mintDecisionToken({
    approvalId,
    decision: "approved",
    ttlMs: ttlHours * 3600 * 1000,
  });
  const rejTok = mintDecisionToken({
    approvalId,
    decision: "rejected",
    ttlMs: ttlHours * 3600 * 1000,
  });

  const createdAt = now();
  await q(
    "INSERT INTO vl_approvals (id, workspace, finding_id, triage_run_id, title, severity, risk_score, ssvc_decision, asset_ref, ai_reasoning, approver_email, secondary_approver_email, requested_by, status, approve_token_hash, reject_token_hash, token_expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)",
    [
      approvalId,
      ws,
      findingId,
      triageRunId,
      title,
      severity,
      riskScore,
      ssvcDecision,
      assetRef,
      aiReasoning,
      approverEmail,
      secondaryEmail,
      ctx.user.username,
      "pending",
      appTok.tokenHash,
      rejTok.tokenHash,
      appTok.expiresAt,
      createdAt,
    ],
  );

  const dispatch = await mailApproval(req, {
    id: approvalId,
    workspace: ws,
    finding_id: findingId,
    title,
    severity,
    risk_score: riskScore,
    ssvc_decision: ssvcDecision,
    asset_ref: assetRef,
    ai_reasoning: aiReasoning,
    approver_email: approverEmail,
    secondary_approver_email: secondaryEmail,
  }, appTok, rejTok);

  await appendAudit(ws, ctx.user, "APPROVAL_REQUESTED", approvalId, {
    findingId,
    approverEmail,
    riskScore,
    dispatchStatus: dispatch.status,
  });

  return {
    status: 201,
    body: {
      ok: true,
      approvalId,
      status: "pending",
      expiresAt: appTok.expiresAt,
      /* the signed links go only to the approver's mailbox, never back to the requester */
      dispatchStatus: dispatch.status,
      executionId: dispatch.executionId,
    },
  };
});

/* A signed link only identifies the request. GET never decides (mail scanners and prefetchers follow links):
   it sends a browser to the confirm page (/approve.html, works from any mail client) or, as JSON, describes
   the request. The decision is a same-origin JSON POST from that page. */
async function approvalForToken(token) {
  const verified = verifyDecisionToken(String(token || "").trim());
  if (!verified.ok)
    fail(verified.reason === "expired" ? 410 : 400, `Approval link is ${verified.reason}`);
  const approval = (
    await q("SELECT * FROM vl_approvals WHERE id = $1", [verified.approvalId])
  )[0];
  if (!approval) fail(404, "Approval request not found");
  const expectedHash =
    verified.decision === "approved"
      ? approval.approve_token_hash
      : approval.reject_token_hash;
  if (verified.tokenHash !== expectedHash) fail(400, "Invalid token for decision");
  return { approval, decision: verified.decision };
}

route("GET", "/api/approvals/decide", { auth: false }, async (req, ctx) => {
  const sp = ctx.url.searchParams;
  const token = String(sp.get("token") || "").trim();
  const accept = req.headers.accept || "";
  if (accept.includes("text/html") && !accept.includes("application/json") && sp.get("format") !== "json")
    return {
      status: 303,
      body: {},
      headers: { Location: "/approve.html?token=" + encodeURIComponent(token) },
    };
  const { approval, decision } = await approvalForToken(token);
  return {
    body: {
      approvalId: approval.id,
      decision,
      status: approval.status,
      title: approval.title,
      severity: approval.severity,
      riskScore: approval.risk_score,
      assetRef: approval.asset_ref,
      requestedBy: approval.requested_by,
      expiresAt: approval.token_expires_at,
    },
  };
});

route("POST", "/api/approvals/decide", { auth: false, limit: MAX_AUTH_BYTES }, async (req, ctx) => {
  const b = ctx.body || {};
  const { approval, decision } = await approvalForToken(b.token);
  const retestDays = b.retestDays != null ? Number(b.retestDays) : 7;
  if (!Number.isFinite(retestDays) || retestDays < 1 || retestDays > 365)
    fail(400, "retestDays is a number of days from 1 to 365.");
  const result = await applyApprovalDecision({
    approval,
    decision,
    reason: b.reason ? String(b.reason).slice(0, 1000) : null,
    disposition: b.disposition ? String(b.disposition).trim() : null,
    decidedBy: approval.approver_email,
    retestDays,
  });
  await recordWorkflowExecution({
    workspace: approval.workspace,
    workflowName: "critical_approval",
    approvalId: approval.id,
    direction: "inbound",
    status: "completed",
    payload: { via: "signed_link", decision, disposition: result.disposition },
    response: { ticket: result.ticket, retest: result.retest },
  });
  return { status: 200, body: result };
});

route("POST", "/api/approvals/webhook", { auth: false }, async (req, ctx) => {
  const sig = req.headers["x-vaptlens-signature"];
  const sec = req.headers["x-vaptlens-webhook-secret"];
  const ts = req.headers["x-vaptlens-timestamp"];
  const sigOk = sig && verifyWebhookSignature(ctxRaw(req), String(sig), ts ? String(ts) : undefined);
  const authOk = sigOk || (sec && verifyWebhookSecretHeader(String(sec)));
  if (!authOk) {
    fail(401, "Invalid or missing X-VAPTLens-Signature");
  }
  if (sigOk && isReplayedSignature(sig)) fail(409, "This signed request was already received (replay).");

  const approvalId = String(ctx.body?.approvalId || "").trim();
  const failedEvent = ctx.body?.event;
  if ((failedEvent === "reminder_email_sent" || failedEvent === "escalation_email_sent") && approvalId) {
    // n8n calls this once the email is out: an approval is only marked reminded or escalated when someone was told
    const approval = (
      await q("SELECT workspace, id FROM vl_approvals WHERE id = $1", [approvalId])
    )[0];
    if (!approval) fail(404, "Approval request not found");
    const reminder = failedEvent === "reminder_email_sent";
    const at = now();
    const changed = reminder
      ? await q(
          "UPDATE vl_approvals SET reminder_sent_at = $1 WHERE id = $2 AND reminder_sent_at IS NULL AND status IN ('pending', 'escalated') RETURNING id",
          [at, approval.id],
        )
      : await q(
          "UPDATE vl_approvals SET status = 'escalated', escalated_at = $1, escalation_count = escalation_count + 1 WHERE id = $2 AND status = 'pending' RETURNING id",
          [at, approval.id],
        );
    /* nothing changed (already decided, already reminded or escalated): no trail entry for a step that didn't happen (BUG-P07-13) */
    if (!changed.length) {
      const cur = (await q("SELECT status FROM vl_approvals WHERE id = $1", [approval.id]))[0];
      if (cur && cur.status !== "pending" && cur.status !== "escalated")
        fail(409, "This request was already decided.");
      return { status: 200, body: { ok: true, approvalId: approval.id, event: failedEvent, changed: false } };
    }
    const action = reminder ? "send_reminder" : "escalate_secondary";
    await recordWorkflowExecution({
      workspace: approval.workspace,
      workflowName: "escalation",
      approvalId: approval.id,
      executionId: ctx.body?.executionId ? String(ctx.body.executionId) : null,
      direction: "inbound",
      status: "dispatched",
      payload: { via: "n8n_email_callback", action },
      response: { ok: true, at },
    });
    await appendAudit(approval.workspace, null, "APPROVAL_ESCALATED", approval.id, { action });
    return { status: 200, body: { ok: true, approvalId: approval.id, event: failedEvent } };
  }
  const failedWorkflow = {
    approval_email_failed: "critical_approval",
    reminder_email_failed: "escalation",
    escalation_email_failed: "escalation",
  }[failedEvent];
  if (failedWorkflow && approvalId) {
    // n8n already answered 202 (approval email), or the approval stays unmarked and the next escalation run
    // tries again (reminder, escalation): either way this is how the trail learns the email never went out.
    const approval = (
      await q("SELECT workspace, id FROM vl_approvals WHERE id = $1", [approvalId])
    )[0];
    if (!approval) fail(404, "Approval request not found");
    const reason = String(ctx.body?.error || "unknown error").slice(0, 300);
    const failedStep = String(ctx.body?.failedStep || "unknown").slice(0, 100);
    await recordWorkflowExecution({
      workspace: approval.workspace,
      workflowName: failedWorkflow,
      approvalId: approval.id,
      executionId: ctx.body?.executionId ? String(ctx.body.executionId) : null,
      direction: "inbound",
      status: "failed",
      payload: { via: "n8n_failure_callback", failedStep },
      response: { error: reason },
    });
    await appendAudit(approval.workspace, null, "APPROVAL_DISPATCH_FAILED", approval.id, {
      event: failedEvent,
      failedStep,
      error: reason,
    });
    return { status: 200, body: { ok: true, approvalId: approval.id, event: failedEvent, failedStep } };
  }
  if (ctx.body?.event === "approval_email_dispatched" && approvalId) {
    const approval = (
      await q("SELECT workspace, id FROM vl_approvals WHERE id = $1", [approvalId])
    )[0];
    if (!approval) fail(404, "Approval request not found");
    await recordWorkflowExecution({
      workspace: approval.workspace,
      workflowName: "critical_approval",
      approvalId: approval.id,
      executionId: ctx.body?.executionId ? String(ctx.body.executionId) : null,
      direction: "inbound",
      status: "dispatched",
      payload: { via: "n8n_email_callback", managerEmail: ctx.body?.managerEmail || null },
      response: { ok: true },
    });
    return { status: 200, body: { ok: true, approvalId: approval.id, event: "approval_email_dispatched" } };
  }

  const decision = String(ctx.body?.decision || "").toLowerCase().trim();
  if (!approvalId || (decision !== "approved" && decision !== "rejected")) {
    fail(400, "approvalId and decision ('approved' | 'rejected') are required");
  }

  const approval = (
    await q("SELECT * FROM vl_approvals WHERE id = $1", [approvalId])
  )[0];
  if (!approval) fail(404, "Approval request not found");

  const result = await applyApprovalDecision({
    approval,
    decision,
    reason: ctx.body?.reason ? String(ctx.body.reason).slice(0, 1000) : null,
    disposition: ctx.body?.disposition ? String(ctx.body.disposition) : null,
    decidedBy: webhookDecider(ctx.body?.decidedBy, approval),
    retestDays: ctx.body?.retestDays || 7,
  });

  await recordWorkflowExecution({
    workspace: approval.workspace,
    workflowName: "critical_approval",
    approvalId: approval.id,
    executionId: ctx.body?.executionId ? String(ctx.body.executionId) : null,
    direction: "inbound",
    status: "completed",
    payload: { via: "n8n_webhook", decision, disposition: result.disposition },
    response: { ticket: result.ticket, retest: result.retest },
  });

  return { status: 200, body: result };
});

route("POST", "/api/approvals/escalate", { auth: false }, async (req, ctx) => {
  const auth = await requireSessionOrWebhook(req, [ADMIN, LEAD]);
  const ws = String(ctx.body?.workspace || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  if (auth.user) await requireWorkspace(ws, auth.user);

  const reminderHours = Math.max(0, Number(ctx.body?.reminderHours ?? 12));
  const slaHours = Math.max(0, Number(ctx.body?.slaHours ?? 24));
  const force = ctx.body?.force === true;
  const nowMs = Date.now();
  // n8n's scheduled run names no workspace: check them all (a signed-in user only ever gets their own).
  const allWs = auth.mode === "webhook" && !ctx.body?.workspace;
  // This only lists what is due. n8n marks each approval once its email is out (reminder_email_sent /
  // escalation_email_sent on /api/approvals/webhook), so an email that never went out is tried again on the next
  // run, and a signed-in user's check (the Priority page button), which sends nothing, changes nothing.
  const pending = allWs
    ? await q("SELECT * FROM vl_approvals WHERE status IN ('pending', 'escalated')", [])
    : await q(
        "SELECT * FROM vl_approvals WHERE workspace = $1 AND status IN ('pending', 'escalated')",
        [ws],
      );

  const reminded = [];
  const escalated = [];
  for (const a of pending) {
    const ageHours = (nowMs - Date.parse(a.created_at)) / 3600000;
    if (force || ageHours >= slaHours) {
      if (a.status !== "escalated")
        escalated.push({
          workspace: a.workspace,
          approvalId: a.id,
          title: a.title,
          severity: a.severity,
          riskScore: a.risk_score,
          approverEmail: a.approver_email,
          secondaryApproverEmail: a.secondary_approver_email || a.approver_email,
        });
    } else if (!a.reminder_sent_at && ageHours >= reminderHours) {
      reminded.push({
        workspace: a.workspace,
        approvalId: a.id,
        title: a.title,
        severity: a.severity,
        approverEmail: a.approver_email,
      });
    }
  }

  return {
    status: 200,
    body: {
      ok: true,
      workspace: allWs ? null : ws,
      checked: pending.length,
      remindedCount: reminded.length,
      escalatedCount: escalated.length,
      reminded,
      escalated,
    },
  };
});

route("POST", "/api/retests/check", { auth: false }, async (req, ctx) => {
  const auth = await requireSessionOrWebhook(req, [ADMIN, LEAD]);
  const ws = String(ctx.body?.workspace || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  if (auth.user) await requireWorkspace(ws, auth.user);

  const forceDue = ctx.body?.forceDue === true;
  const scanId = ctx.body?.scanId ? String(ctx.body.scanId).trim() : null;
  const nowIso = now();

  const dueRows = [];
  // n8n's scheduled run names no workspace: check them all (a signed-in user only ever gets their own).
  const allWs = auth.mode === "webhook" && !ctx.body?.workspace;
  const scheduled = allWs
    ? await q("SELECT * FROM vl_retests WHERE status = 'scheduled'", [])
    : await q("SELECT * FROM vl_retests WHERE workspace = $1 AND status = 'scheduled'", [ws]);
  for (const rt of scheduled) {
    if (forceDue || rt.due_at <= nowIso) {
      await q("UPDATE vl_retests SET status = 'due' WHERE id = $1", [rt.id]);
      dueRows.push({ ...rt, status: "due" });
      await recordWorkflowExecution({
        workspace: rt.workspace,
        workflowName: "retest_scheduler",
        approvalId: rt.approval_id,
        direction: "outbound",
        status: "completed",
        payload: { action: "notify_analyst_rescan", retestId: rt.id, dueAt: rt.due_at },
        response: { status: "due" },
      });
    }
  }

  let correlated = null;
  if (scanId && !allWs) {
    const dbFindings = await q(
      "SELECT id, title, cve_ids, asset_ref FROM vl_redacted_findings WHERE scan_id = $1 AND workspace = $2",
      [scanId, ws],
    );
    const parsed = dbFindings.map((r) => {
      let cves = [];
      try {
        cves = JSON.parse(r.cve_ids || "[]");
      } catch (_) {}
      return { ...r, cves };
    });
    correlated = await reconcileRetestsForScan(ws, scanId, parsed, auth.user);
  }

  // The retest-scheduler workflow mails each of `dueFindings` to its analystEmail: give it that shape and a
  // recipient (RETEST_NOTIFY_EMAIL, else the approver who asked for the retest), or no mail is ever sent (BUG-P07-07).
  const notify = String(process.env.RETEST_NOTIFY_EMAIL || "").trim();
  const dueFindings = [];
  for (const rt of dueRows) {
    const ap = (await q("SELECT approver_email, severity FROM vl_approvals WHERE id = $1", [rt.approval_id]))[0];
    dueFindings.push({
      retestId: rt.id,
      findingId: rt.finding_id,
      title: rt.title,
      severity: ap?.severity || null,
      status: rt.status,
      dueDate: rt.due_at,
      asset: rt.asset_ref,
      workspace: rt.workspace,
      analystEmail: notify || ap?.approver_email || null,
    });
  }

  return {
    status: 200,
    body: {
      ok: true,
      workspace: allWs ? null : ws,
      dueCount: dueRows.length,
      dueRetests: dueRows,
      dueFindings,
      correlated,
    },
  };
});

route("GET", "/api/approvals", {}, async (req, ctx) => {
  const sp = ctx.url.searchParams;
  const ws = String(sp.get("workspace") || "Default").trim() || "Default";
  if (!isValidName(ws)) fail(400, "Invalid workspace name");
  await requireWorkspace(ws, ctx.user);
  await expireApprovals(ws);

  const approvals = await q(
    "SELECT id, workspace, finding_id, triage_run_id, title, severity, risk_score, ssvc_decision, asset_ref, ai_reasoning, approver_email, secondary_approver_email, requested_by, status, decision_reason, rejection_disposition, decided_by, decided_at, token_expires_at, reminder_sent_at, escalated_at, escalation_count, created_at FROM vl_approvals WHERE workspace = $1 ORDER BY created_at DESC LIMIT 100",
    [ws],
  );
  const tickets = await q(
    "SELECT * FROM vl_tickets WHERE workspace = $1 ORDER BY created_at DESC LIMIT 100",
    [ws],
  );
  const retests = await q(
    "SELECT * FROM vl_retests WHERE workspace = $1 ORDER BY created_at DESC LIMIT 100",
    [ws],
  );
  const executions = await q(
    "SELECT * FROM vl_workflow_executions WHERE workspace = $1 ORDER BY created_at DESC LIMIT 200",
    [ws],
  );
  return {
    body: {
      approvals,
      tickets,
      retests,
      executions: executions.map((e) => ({
        ...e,
        payload: JSON.parse(e.payload_json || "{}"),
        response: JSON.parse(e.response_json || "{}"),
      })),
    },
  };
});

/* ---------- request handler ---------- */
export async function handler(req, res) {
  const started = Date.now();
  const ctx = { route: "?", user: null };
  try {
    if (req.method === "OPTIONS") {
      res.writeHead(405, { Allow: "GET, POST, PUT, PATCH, DELETE" });
      return res.end();
    }
    if (!hostAllowed(req))
      return send(res, 421, {
        error: "Unknown host. Add it to ALLOWED_HOSTS on the server.",
      });
    /* the one exception: opening a mailed approval link (a GET that only redirects or describes, never decides) */
    if (
      crossSiteBlocked(req) &&
      !(req.method === "GET" && /^\/api\/approvals\/decide(\?|$)/.test(req.url || ""))
    )
      return send(res, 403, { error: "Cross-site requests are not allowed" });
    /* writes must be JSON: a plain HTML form or text/plain beacon can't reach a mutating route */
    if (
      /^(POST|PUT|PATCH)$/.test(req.method) &&
      !/^application\/json\b/i.test(req.headers["content-type"] || "")
    )
      return send(res, 415, {
        error: "Send JSON (Content-Type: application/json)",
      });

    const url = new URL(req.url || "/", "http://localhost");
    ctx.url = url;
    if (url.pathname === "/api/health") {
      ctx.route = "/api/health";
      if (req.method !== "GET")
        return send(res, 405, { error: "Method not allowed" });
      try {
        await q("SELECT 1 AS ok");
        return send(res, 200, { ok: true });
      } catch (e) {
        return send(res, 503, { ok: false, error: "database unavailable" });
      }
    }

    let match = null;
    let pathMatched = false;
    for (const r of routes) {
      const m = r.re.exec(url.pathname);
      if (!m) continue;
      pathMatched = true;
      if (r.method !== req.method) continue;
      match = r;
      ctx.params = {};
      r.keys.forEach((k, i) => {
        try {
          ctx.params[k] = decodeURIComponent(m[i + 1]);
        } catch (e) {
          fail(400, "Bad URL");
        }
      });
      break;
    }
    if (!match)
      return send(res, pathMatched ? 405 : 404, {
        error: pathMatched ? "Method not allowed" : "Not found",
      });
    ctx.route = match.method + " " + match.pattern;

    if (match.opts.auth !== false) {
      const s = await requireSession(req);
      ctx.user = s.user;
      ctx.sid = s.sid;
      if (s.user.must_change && !match.opts.mustChangeOk)
        fail(403, "Change your temporary password first.", {
          code: "must_change",
        });
      if (match.opts.roles) requireRole(s.user, match.opts.roles);
    }
    if (/^(POST|PUT|PATCH)$/.test(req.method)) {
      const raw = await readBody(req, match.opts.limit);
      req._rawBody = raw;
      ctx.rawBody = raw;
      if (!raw) ctx.body = {};
      else {
        try {
          ctx.body = JSON.parse(raw);
        } catch (e) {
          fail(400, "Body isn't valid JSON");
        }
      }
    }

    const out = await match.fn(req, ctx);
    if (out.html !== undefined) {
      res.writeHead(
        out.status || 200,
        Object.assign(
          {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
          },
          out.headers || {},
        ),
      );
      return res.end(out.html);
    }
    send(res, out.status || 200, out.body, out.headers);
  } catch (e) {
    if (e instanceof HttpError) {
      send(
        res,
        e.status,
        Object.assign({ error: e.message }, e.extra || {}),
        e.status === 401 && readSid(req)
          ? { "Set-Cookie": sessionCookie(req, "", 0) }
          : undefined,
      );
    } else if (e instanceof RangeError && /call stack/i.test(e.message)) {
      /* a value nested thousands deep (JSON.stringify / walkers recurse): the request is bad, not the server (BUG-P08-02);
         logged, so a real recursion bug in the server still shows up */
      log({ level: "warn", msg: "stack overflow answered 400", route: req.method + " " + String(req.url || "").split("?")[0] });
      send(res, 400, { error: "That data is nested too deeply to store." });
    } else if (pool && e && /timeout exceeded when trying to connect/i.test(String(e.message))) {
      /* every pooled connection is busy: say so and let the client retry, and log the pool's state (BUG-P01-01) */
      log({ level: "error", msg: "postgres pool exhausted", route: ctx.route, total: pool.totalCount, idle: pool.idleCount, waiting: pool.waitingCount });
      if (!res.headersSent)
        send(res, 503, { error: "The server is busy. Try again in a moment.", code: "busy" }, { "Retry-After": "2" });
      else res.end();
    } else {
      log({
        level: "error",
        msg: "unhandled",
        route: ctx.route,
        err: e && e.stack ? e.stack : String(e),
      });
      if (!res.headersSent)
        send(res, 500, { error: "Something went wrong on the server." });
      else res.end();
    }
  } finally {
    /* the route pattern is logged, never the raw path: workspace names and evidence keys stay out of the logs */
    log({
      method: req.method,
      route: ctx.route,
      status: res.statusCode,
      ms: Date.now() - started,
      ip: clientIp(req),
      user: ctx.user ? ctx.user.username : undefined,
    });
  }
}

/* ---------- admin CLI + startup ---------- */
async function cliResetPassword(username) {
  const u = (
    await q("SELECT * FROM vl_users WHERE username = $1", [
      String(username || "").toLowerCase(),
    ])
  )[0];
  if (!u) {
    console.error("No user named " + username);
    process.exit(1);
  }
  const temp = tempPassword();
  await q(
    "UPDATE vl_users SET pw_hash = $1, must_change = 1, failed = 0, locked_until = NULL, disabled = 0 WHERE id = $2",
    [await hashPassword(temp), u.id],
  );
  await q("DELETE FROM vl_sessions WHERE user_id = $1", [u.id]);
  await appendAudit(
    SYSTEM_WS,
    null,
    "USER_UPDATE",
    "Password for " + u.username + " reset from the server console",
  );
  console.log(
    "Temporary password for " +
      u.username +
      ": " +
      temp +
      "\nThey must change it at next sign-in.",
  );
}

async function shutdown(server) {
  log({ msg: "shutting down" });
  if (server) await new Promise((r) => server.close(r));
  if (pool) await pool.end().catch(() => {});
  if (sqlite) sqlite.close();
  process.exit(0);
}

const isMain =
  process.argv[1] &&
  import.meta.url.endsWith(
    process.argv[1].replace(/\\/g, "/").split("/").pop(),
  );
if (isMain) {
  if (process.argv[2] === "reset-password") {
    await cliResetPassword(process.argv[3]);
    await shutdown(null);
  } else {
    const server = createServer((req, res) => {
      handler(req, res).catch((e) =>
        log({ level: "error", msg: "handler crashed", err: String(e) }),
      );
    });
    server.on("error", (e) =>
      startupFail("can't listen on " + HOST + ":" + PORT + " (" + (e.code || e.message) + ")."),
    );
    server.listen(PORT, HOST, () =>
      log({
        msg: "listening",
        host: HOST,
        port: PORT,
        db: isPostgres ? "postgres" : "sqlite",
        allowedHosts: ALLOWED_HOSTS,
      }),
    );
    process.on("SIGTERM", () => shutdown(server));
    process.on("SIGINT", () => shutdown(server));
  }
  process.on("unhandledRejection", (e) =>
    log({
      level: "error",
      msg: "unhandledRejection",
      err: String(e && e.stack ? e.stack : e),
    }),
  );
}

export { q, tx, pool, migrate, intel };

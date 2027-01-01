/* VAPTLens API server — accounts, sessions, roles, workspaces, stores, evidence and an append-only audit log.
   PostgreSQL only: DATABASE_URL (or POSTGRES_HOST with POSTGRES_USER/POSTGRES_PASSWORD/POSTGRES_DB).
   The server is the source of truth: every request is authenticated with a session cookie and authorised by role.

   Admin recovery:  node server/server.mjs reset-password <username>   (prints a temporary password)
*/
import { LIST_STORES, OBJECT_STORES, ENTRY_LISTS, itemOk, cleanStore, cleanStores } from "./shapes.mjs";
import { createServer } from "node:http";
import {
  createHash,
  randomBytes,
  randomUUID,
  scrypt as scryptCb,
  timingSafeEqual,
} from "node:crypto";
import { readFileSync } from "node:fs";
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
/* a workspace backup being restored: one document, bigger than any save (R-1); keep in step with docker/nginx.conf */
const MAX_RESTORE_BYTES = 256 * 1024 * 1024; /* a restore's largest line: a whole format-2 backup (read into one string and parsed), or one line (one scan part) of a format-3 file, which has no overall limit; well under V8's ~512 MB string limit */
const TRUST_PROXY = process.env.TRUST_PROXY === "1";
const COOKIE_SECURE = process.env.COOKIE_SECURE === "1";
/* Host allowlist (stops DNS rebinding). Comma-separated hostnames; default is loopback only. */
/* VL_HOSTNAME: the name the HTTPS proxy serves (docker compose --profile https), accepted too */
const ALLOWED_HOSTS = ((process.env.ALLOWED_HOSTS || "localhost,127.0.0.1,::1") + "," + (process.env.VL_HOSTNAME || ""))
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
if (!/^postgres(ql)?:\/\//.test(rawDbUrl) && !process.env.POSTGRES_HOST) {
  console.error(
    "VAPTLens: PostgreSQL is required and no database is configured. Set DATABASE_URL=postgres://user:password@host:5432/dbname " +
      "(or POSTGRES_HOST with POSTGRES_USER/POSTGRES_PASSWORD/POSTGRES_DB) and start again; docker compose sets it for you.",
  );
  process.exit(1);
}

/* ---------- database adapter ($1 params, TEXT/INTEGER columns) ---------- */
let pool = null;
let q; /* (sql, params) -> rows */
let tx; /* (async (q) => …) -> result, run inside one transaction */

{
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
  /* Postgres text can't hold a NUL character (a scanner field or an uploaded value with one was a 500); drop it here, once for every query */
  const noNul = (v) => (typeof v === "string" && v.indexOf("\u0000") >= 0 ? v.replace(/\u0000/g, "") : v);
  const run = async (client, sql, params = []) =>
    (await client.query(sql, params.map(noNul))).rows;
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
  /* D9: a restored backup's audit chain, kept as read-only history (never mixed into the live chain) */
  [
    `CREATE TABLE IF NOT EXISTS vl_audit_archive (
      id TEXT PRIMARY KEY, workspace TEXT NOT NULL, source_workspace TEXT NOT NULL, exported_at TEXT,
      restored_at TEXT NOT NULL, restored_by TEXT, verified INTEGER NOT NULL DEFAULT 0, head TEXT, entries TEXT NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_audit_archive_ws ON vl_audit_archive (workspace, restored_at)`,
  ],
  /* D10: what a workspace held just before a restore replaced it (a full backup file, newest kept) */
  [
    `CREATE TABLE IF NOT EXISTS vl_restore_safety (
      id TEXT PRIMARY KEY, workspace TEXT NOT NULL, taken_at TEXT NOT NULL, taken_by TEXT, summary TEXT NOT NULL, backup TEXT NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_restore_safety_ws ON vl_restore_safety (workspace, taken_at)`,
  ],
  /* R-1/N9: the scans store's rows, one part per scan (see saveScans); the head stays in vl_stores */
  [
    `CREATE TABLE IF NOT EXISTS vl_scan_parts (
      workspace TEXT NOT NULL REFERENCES vl_workspaces(name) ON DELETE CASCADE, part TEXT NOT NULL,
      value TEXT NOT NULL, PRIMARY KEY (workspace, part))`,
  ],
  /* scale design stage 2: each finding's current state worked out on the server (derive.mjs); rebuilt from the stores,
     never edited, so dropping these loses nothing */
  [
    `CREATE TABLE IF NOT EXISTS vl_findings (
      workspace TEXT NOT NULL REFERENCES vl_workspaces(name) ON DELETE CASCADE, key TEXT NOT NULL,
      batch TEXT, lifecycle TEXT, unverified INTEGER NOT NULL DEFAULT 0, sev TEXT, sev_rank INTEGER NOT NULL DEFAULT 0,
      risk REAL, host TEXT, name TEXT, tool TEXT, first_seen TEXT, last_seen TEXT, sla_start TEXT,
      breached INTEGER NOT NULL DEFAULT 0, kev INTEGER NOT NULL DEFAULT 0, epss REAL, gov_state TEXT,
      in_latest INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 0, parked INTEGER NOT NULL DEFAULT 0,
      search TEXT, row TEXT NOT NULL, base TEXT NOT NULL, text TEXT, meta TEXT NOT NULL,
      /* finding keys have no length limit (Nmap's list every CVE); an index entry can't pass 2,704 bytes, so the
         indexes use a hash of the key: one over-long key would otherwise fail every build of its workspace */
      kh TEXT GENERATED ALWAYS AS (md5(key)) STORED,
      PRIMARY KEY (workspace, kh))`,
    /* row = the finding as screens list it, base = the same before enrichment (a decision redoes only that), text = its
       long fields (links, description, evidence, solution) for its own page. Rows are past the 2 KB toast threshold, so
       Postgres compresses the largest of these first and leaves the short columns plain (a 256-byte target compressed
       name and key too, and a sort by name decompressed them on every comparison: 45 s) */
    `DO $$ BEGIN
       ALTER TABLE vl_findings ALTER COLUMN row SET COMPRESSION lz4, ALTER COLUMN base SET COMPRESSION lz4,
         ALTER COLUMN text SET COMPRESSION lz4, ALTER COLUMN meta SET COMPRESSION lz4;
     EXCEPTION WHEN others THEN NULL; END $$`,
    /* one per sort the lists offer, so a page deep in the list is found in the index */
    `CREATE INDEX IF NOT EXISTS idx_vl_findings_risk ON vl_findings (workspace, active, risk DESC NULLS LAST, kh)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_findings_sev ON vl_findings (workspace, active, sev_rank DESC, risk DESC NULLS LAST, kh)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_findings_host ON vl_findings (workspace, md5(host))`,
    `CREATE TABLE IF NOT EXISTS vl_finding_facts (
      workspace TEXT NOT NULL REFERENCES vl_workspaces(name) ON DELETE CASCADE, key TEXT NOT NULL, facts TEXT NOT NULL,
      kh TEXT GENERATED ALWAYS AS (md5(key)) STORED,
      PRIMARY KEY (workspace, kh))`,
    `CREATE TABLE IF NOT EXISTS vl_derived (
      workspace TEXT PRIMARY KEY REFERENCES vl_workspaces(name) ON DELETE CASCADE, built_from TEXT NOT NULL,
      built_at TEXT NOT NULL, as_of TEXT, latest TEXT, scan_order TEXT, scope TEXT, findings INTEGER, raw_rows INTEGER,
      ms INTEGER, error TEXT)`,
  ],
  /* P6a: the two foreign keys that had no index (a delete of an approval scanned every ticket and re-test), and four
     indexes that only repeated the start of a primary key */
  [
    `CREATE INDEX IF NOT EXISTS idx_vl_tickets_approval ON vl_tickets (approval_id)`,
    `CREATE INDEX IF NOT EXISTS idx_vl_retests_approval ON vl_retests (approval_id)`,
    `DROP INDEX IF EXISTS idx_vl_audit_ws_seq`,
    `DROP INDEX IF EXISTS idx_vl_stores_ws`,
    `DROP INDEX IF EXISTS idx_vl_evidence_ws`,
    `DROP INDEX IF EXISTS idx_vl_ws_members_ws`,
  ],
  /* scale design stage 4: an upload into a workspace shown from the server, sent in pieces and saved all or nothing
     at commit; staged pieces of an upload never committed expire */
  [
    `CREATE TABLE IF NOT EXISTS vl_uploads (
      id TEXT PRIMARY KEY, workspace TEXT NOT NULL REFERENCES vl_workspaces(name) ON DELETE CASCADE,
      user_id TEXT NOT NULL, created_at TEXT NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS vl_upload_rows (
      upload_id TEXT NOT NULL REFERENCES vl_uploads(id) ON DELETE CASCADE, step INTEGER NOT NULL, seq INTEGER NOT NULL,
      rows TEXT NOT NULL, PRIMARY KEY (upload_id, step, seq))`,
  ],
  /* scale design stage 6: backups that stream. A restore's scan parts and evidence are staged here as they arrive
     (an upload of kind 'restore', its header in meta) and moved in one transaction; a safety copy keeps the replaced
     parts and evidence in rows of their own instead of one text holding the whole workspace */
  [
    `ALTER TABLE vl_uploads ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'import'`,
    `ALTER TABLE vl_uploads ADD COLUMN IF NOT EXISTS meta TEXT`,
    `CREATE TABLE IF NOT EXISTS vl_restore_staging (
      upload_id TEXT NOT NULL REFERENCES vl_uploads(id) ON DELETE CASCADE, kind TEXT NOT NULL, key TEXT NOT NULL,
      value TEXT NOT NULL, PRIMARY KEY (upload_id, kind, key))`,
    `ALTER TABLE vl_restore_safety ADD COLUMN IF NOT EXISTS format INTEGER NOT NULL DEFAULT 2`,
    `CREATE TABLE IF NOT EXISTS vl_restore_safety_parts (
      safety_id TEXT NOT NULL REFERENCES vl_restore_safety(id) ON DELETE CASCADE, kind TEXT NOT NULL, key TEXT NOT NULL,
      value TEXT NOT NULL, PRIMARY KEY (safety_id, kind, key))`,
  ],
  /* the screens in server mode (Assets, SLA & RACI, Report) count and group on these: a column each, read without
     opening the row's JSON. runs = the finding's history as runs (meta has it too, compressed) for the SLA trend */
  [
    `ALTER TABLE vl_findings ADD COLUMN IF NOT EXISTS eol INTEGER NOT NULL DEFAULT 0, ADD COLUMN IF NOT EXISTS zeroday INTEGER NOT NULL DEFAULT 0,
       ADD COLUMN IF NOT EXISTS ransomware INTEGER NOT NULL DEFAULT 0, ADD COLUMN IF NOT EXISTS exploitable INTEGER NOT NULL DEFAULT 0,
       ADD COLUMN IF NOT EXISTS at_risk INTEGER NOT NULL DEFAULT 0, ADD COLUMN IF NOT EXISTS days_left REAL, ADD COLUMN IF NOT EXISTS sla_days REAL,
       ADD COLUMN IF NOT EXISTS kev_due TEXT, ADD COLUMN IF NOT EXISTS team TEXT, ADD COLUMN IF NOT EXISTS raci TEXT,
       ADD COLUMN IF NOT EXISTS assigned INTEGER NOT NULL DEFAULT 0, ADD COLUMN IF NOT EXISTS man_fixed INTEGER NOT NULL DEFAULT 0,
       ADD COLUMN IF NOT EXISTS runs TEXT, ADD COLUMN IF NOT EXISTS ssvc TEXT, ADD COLUMN IF NOT EXISTS owasp TEXT, ADD COLUMN IF NOT EXISTS port TEXT,
       ADD COLUMN IF NOT EXISTS gov_fixed INTEGER NOT NULL DEFAULT 0, ADD COLUMN IF NOT EXISTS reopen_count INTEGER NOT NULL DEFAULT 0,
       ADD COLUMN IF NOT EXISTS ever_fixed INTEGER NOT NULL DEFAULT 0`,
  ],
  [
    /* the Report's fixes table grouped on the fix text read out of each finding's text JSON: 5 s on 163k findings */
    `ALTER TABLE vl_findings ADD COLUMN IF NOT EXISTS sol TEXT`,
  ],
  [
    /* the Remediation Board's column (status someone saved, else To Do) */
    `ALTER TABLE vl_findings ADD COLUMN IF NOT EXISTS status TEXT`,
  ],
  [
    /* the second approver's own decision links (minted when the request is escalated) and the address the links
       point at: n8n asks for the escalation from inside Docker, so the request's own host can't be used then */
    `ALTER TABLE vl_approvals ADD COLUMN IF NOT EXISTS secondary_approve_token_hash TEXT,
       ADD COLUMN IF NOT EXISTS secondary_reject_token_hash TEXT, ADD COLUMN IF NOT EXISTS link_base TEXT`,
  ],
  /* which hosts, ports and scanners each scan re-tested (Re-test on a large workspace) */
  [`ALTER TABLE vl_derived ADD COLUMN IF NOT EXISTS fscope TEXT`],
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
     a role that can't read pg_roles just skips the notice */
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
      "PostgreSQL is running and DATABASE_URL / POSTGRES_* are right" +
      ".",
  );
}
await intel.initIntel({ q, tx });
initDerive({ lookupCves: (c) => intel.lookupCves(c), log });
/* the stores the derived findings are built from (derive-worker.mjs) */
const DERIVED_FROM = ["scans", "remediation", "policy", "assets"];
/* new KEV/EPSS/Exploit-DB data changes scores: every workspace is built again after a sync */
intel.onSyncDone(() =>
  q("SELECT name FROM vl_workspaces WHERE name <> $1", ["_system"]).then(
    (ws) => ws.forEach((w) => scheduleDerive(w.name)),
    () => {},
  ),
);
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
    /* LB3: an Nmap finding's key lists every CVE (up to ~1,700 characters seen); 512 refused its evidence and dropped
       it from restored backups */
    /* and fits the evidence table's index (an entry can't pass 2,704 bytes; 2,048 leaves room for the workspace name) */
    key.length <= 4096 &&
    Buffer.byteLength(key) <= 2048 &&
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

export { passwordIssues } from "./passwords.mjs";
import { findingFacts as factsOf, withKev, addFacts } from "./facts.mjs";
import { initDerive, scheduleDerive, deriveIdle, deriveState, cancelDerive } from "./derive.mjs";
import { scanPartKey, isSplitScans, packPart, unpackRows, splitScans, scanParts, joinScans, scanDoc, packScansDoc, scanLegacyValue, scanWireText, DERIVE_VERSION } from "./scans.mjs";
import { passwordIssues } from "./passwords.mjs";
import { approverWhy } from "./approvers.mjs";

export async function hashPassword(pw) {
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
/* decisions on findings and policy are written by the server from what a save changed (S1/S2): the browser may not
   write these names, not even with a true description, so the trail can't show a decision nobody made. The older
   names the app used for the same changes are refused too. */
const DECISION_ACTIONS = new Set([
  "ACCEPT-REQUEST", "ACCEPT-APPROVE", "ACCEPT-REJECT", "ACCEPT-RENEW", "FP-REQUEST", "FP-APPROVE", "FP-REJECT", "FP-VEX",
  "FP-LIFTED", "REQUEST-WITHDRAWN", "REVOKE", "PATCH", "POLICY", "UNDO", "FALSE-POSITIVE", "TICKET", "SLA-PAUSE",
  "SLA-RESUME", "CVSS", "ACCEPT", "APPROVE", "REJECT",
]);
/* one writer per workspace at a time, so the hash chain never forks (single server process) */
async function withAuditLock(workspace, fn) {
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
    return await fn();
  } finally {
    release();
    if (auditLocks.get(workspace) === chained) {
      auditLocks.delete(workspace);
    }
  }
}

/* append one entry inside the caller's transaction t (call it under withAuditLock) */
async function auditInsert(t, workspace, user, action, detail, ref) {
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
}

async function appendAudit(workspace, user, action, detail, ref) {
  return withAuditLock(workspace, async () => {
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        return await tx((t) => auditInsert(t, workspace, user, action, detail, ref));
      } catch (e) {
        /* two writers raced for the same seq: retry */
        if (attempt === 4 || !/unique|duplicate|constraint/i.test(e.message))
          throw e;
        await new Promise((r) =>
          setTimeout(r, 10 + Math.random() * 20 * (attempt + 1)),
        );
      }
    }
  });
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
  return verifyChainRows(rows, expectedMinSeq);
}
/* the same check on rows from anywhere (a backup's audit chain, D9) */
export function verifyChainRows(rows, expectedMinSeq) {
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

/* D9: workspace tables a backup carries, parents first. Columns are fixed here and never read from the file;
   the workspace column is always the target's. References to other rows are rewritten to the new ids. */
const WS_TABLES = [
  ["vl_scans", ["id", "user_id", "scanner", "label", "scan_date", "finding_count", "duplicate_count", "redaction_stats", "uploaded_at"]],
  ["vl_redacted_findings", ["id", "scan_id", "title", "severity", "cvss", "cve_ids", "asset_ref", "port", "service", "description", "solution", "scanner", "timestamp", "status", "created_at", "cvss_vector"]],
  ["vl_triage_runs", ["id", "scan_id", "user_id", "status", "strategy", "finding_count", "completed_count", "needs_review_count", "started_at", "completed_at", "error"]],
  ["vl_triage_results", ["id", "run_id", "finding_id", "risk_score", "priority_tier", "ssvc_decision", "justification", "enrichment_json", "remediation_json", "verified", "needs_review", "retries", "created_at"]],
  ["vl_agent_runs", ["id", "run_id", "finding_id", "agent", "provider", "model", "input_hash", "output_json", "passed", "attempt", "latency_ms", "created_at"]],
  ["vl_approvals", ["id", "finding_id", "triage_run_id", "title", "severity", "risk_score", "ssvc_decision", "asset_ref", "ai_reasoning", "approver_email", "secondary_approver_email", "requested_by", "status", "decision_reason", "rejection_disposition", "decided_by", "decided_at", "token_expires_at", "reminder_sent_at", "escalated_at", "escalation_count", "created_at"]],
  ["vl_tickets", ["id", "approval_id", "finding_id", "external_ref", "title", "body_markdown", "status", "created_at"]],
  ["vl_retests", ["id", "approval_id", "finding_id", "asset_ref", "cve_ids", "title", "due_at", "status", "result_scan_id", "checked_at", "created_at"]],
  ["vl_workflow_executions", ["id", "workflow_name", "approval_id", "execution_id", "direction", "status", "payload_json", "response_json", "created_at"]],
];
const WS_REFS = { scan_id: "vl_scans", result_scan_id: "vl_scans", run_id: "vl_triage_runs", triage_run_id: "vl_triage_runs", approval_id: "vl_approvals" };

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
  qq = q,
) {
  const json = JSON.stringify(value === undefined ? null : value);
  const t = now();
  if (version === 0) {
    const ins = await qq(
      `INSERT INTO ${table} (workspace, ${keyCol}, value, version, updated_at, updated_by) VALUES ($1, $2, $3, 1, $4, $5)
       ON CONFLICT (workspace, ${keyCol}) DO NOTHING RETURNING version`,
      [workspace, key, json, t, user.username],
    );
    if (ins.length) return 1;
  } else {
    const up = await qq(
      `UPDATE ${table} SET value = $1, version = version + 1, updated_at = $2, updated_by = $3
       WHERE workspace = $4 AND ${keyCol} = $5 AND version = $6 RETURNING version`,
      [json, t, user.username, workspace, key, version],
    );
    if (up.length) return +up[0].version;
  }
  const cur = (
    await qq(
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
export const POLICY_DEFAULTS = {
  sod: true,
  twoPerson: false,
  maxDays: { critical: 30, high: 90, medium: 180, low: 365, info: 365 },
};

/* worst severity and KEV status per finding key, from the stored scans (server/facts.mjs), with the synced CISA feed */
const kevListed = (c) => intel.kevState(c) === "listed";
export function findingFacts(scans) {
  return factsOf(scans, kevListed);
}
/* the facts of these keys: from the last build when it was made from the scans stored now (vl_finding_facts), else
   from the stored scans (a save inside an import's transaction, or before the first build) */
async function factsFor(qq, ws, keys) {
  const d = (await qq("SELECT built_from FROM vl_derived WHERE workspace = $1", [ws]))[0];
  const sv = (await qq("SELECT version FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [ws]))[0];
  if (d && (JSON.parse(d.built_from).scans || 0) === (sv ? +sv.version : 0)) {
    const out = new Map();
    for (const r of await qq("SELECT key, facts FROM vl_finding_facts WHERE workspace = $1 AND kh = ANY(ARRAY(SELECT md5(x) FROM unnest($2::text[]) x))", [ws, keys]))
      out.set(r.key, withKev(JSON.parse(r.facts), kevListed));
    return out;
  }
  /* the stored scans, one part at a time, only the rows of these keys (a big workspace's rows are never assembled) */
  const row = (await qq("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [ws]))[0];
  const head = row ? JSON.parse(row.value) : null;
  if (!isSplitScans(head)) return findingFacts(await scanDoc(qq, ws, row));
  const want = new Set(keys),
    acc = new Map(),
    done = new Set();
  /* ponytail: parts in order of first appearance in runs, each read whole; exact unless one scan's rows were
     interleaved with another's (then only which row names the finding's label can differ) */
  for (const [k] of head.runs) {
    if (done.has(k)) continue;
    done.add(k);
    const p = (await qq("SELECT value FROM vl_scan_parts WHERE workspace = $1 AND part = $2", [ws, k]))[0];
    if (p) for (const r of JSON.parse(p.value).data || []) if (r && want.has(r.key)) addFacts(acc, r);
  }
  const out = new Map();
  for (const [k, f] of acc) out.set(k, withKev(f, kevListed));
  return out;
}

/* a scans store too big to send as one document (V8 caps a string near 512 MB; a parsed and re-written one needs
   several times its size): such a workspace is read as a head (?parts=1&maxRows=) and shown from the server */
const SCANS_WHOLE_MAX_BYTES = 256 * 1024 * 1024;
async function scansTooBig(qq, ws, row, max) {
  const d = JSON.parse(row.value);
  if (!isSplitScans(d) || d.runs.reduce((a, r) => a + r[1], 0) <= 50000) return false;
  return +(await qq("SELECT coalesce(sum(length(value)), 0) AS n FROM vl_scan_parts WHERE workspace = $1", [ws]))[0].n > max;
}
async function scansWholeText(qq, ws, row, parts) {
  if (await scansTooBig(qq, ws, row, parts ? SCANS_WHOLE_MAX_BYTES : FORMAT2_MAX_BYTES))
    fail(413, "This workspace is too large to load whole. Reload the page: the app then shows it from the server.", { code: "too_big" });
  return parts ? scanWireText(qq, ws, row) : JSON.stringify(await scanLegacyValue(qq, ws, row));
}

/* the client's vexMatches test for the statement's id: one of the finding's CVEs, or (its id or an alias) a whole
   token of the finding's rule or title (N17) */
function vexCovers(v, factCves, rt) {
  const ids = (Array.isArray(v.ids) && v.ids.length ? v.ids : [v.cve]).map((x) => String(x || "").toUpperCase());
  return ids.some(
    (id) =>
      id &&
      (factCves.includes(id) ||
        new RegExp("(^|[^A-Z0-9-])" + id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(?![A-Z0-9-])").test(rt || "")),
  );
}
const decided = (s) => s === "accepted" || s === "fp";
const FINDING_STATUSES = ["To Do", "In Progress", "In Review", "Remediated"];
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
/* S1/S2: the audit entries for a remediation save, written by the server from what changed (the browser can't
   write these names): one entry per kind of decision, naming each finding and the change. [action, detail, ref][] */
const GOV_QUIET = new Set(["requestedAt", "approvedAt", "rejectedAt", "regressedAt", "assignedAt", "updatedAt", "notes", "oldKeys", "vexLiftedAt", "pendingRenewal", "requestedRenewal"]);
const govVal = (v) => (v == null || v === "" ? "—" : Array.isArray(v) ? v.join(", ") || "—" : typeof v === "object" ? JSON.stringify(v) : String(v)).slice(0, 60);
export function govDecisionOf(o, n) {
  const req = (x) => (x.requestedState === "fp" ? "FP" : "ACCEPT");
  if (n.state === "requested" && (o.state !== "requested" || !same(o.requestedBy, n.requestedBy) || !same(o.requestedState, n.requestedState)))
    return req(n) + "-REQUEST";
  if (decided(n.state) && (o.state !== n.state || !same(o.approvedBy, n.approvedBy) || !same(o.until, n.until)))
    return n.by === "VEX" && !n.approvedBy ? "FP-VEX" : (n.state === "fp" ? "FP" : "ACCEPT") + "-APPROVE";
  if (n.pendingRenewal && !o.pendingRenewal) return "ACCEPT-RENEW";
  if (o.pendingRenewal && !n.pendingRenewal && same(o.until, n.until)) return "ACCEPT-REJECT";
  if (o.state === "requested" && n.state !== "requested") return n.rejectedBy && !same(o.rejectedBy, n.rejectedBy) ? req(o) + "-REJECT" : "REQUEST-WITHDRAWN";
  if (decided(o.state) && !decided(n.state)) return o.state === "fp" && o.by === "VEX" && n.vexLiftedAt ? "FP-LIFTED" : "REVOKE";
  return "PATCH";
}
const GOV_HEAD = {
  "ACCEPT-REQUEST": "Risk acceptance requested", "FP-REQUEST": "False positive requested", "ACCEPT-RENEW": "Exception renewal requested",
  "ACCEPT-APPROVE": "Risk accepted", "FP-APPROVE": "Marked false positive", "FP-VEX": "Marked not affected by a VEX statement",
  "ACCEPT-REJECT": "Request rejected", "FP-REJECT": "False positive request rejected", "REQUEST-WITHDRAWN": "Request withdrawn",
  "REVOKE": "Exception or false positive revoked", "FP-LIFTED": "VEX dismissal lifted (reported again)", PATCH: "Finding updated",
};
export const GOV_ACTIONS = Object.keys(GOV_HEAD);
export function remediationAudit(oldGov, newGov, facts) {
  oldGov = oldGov && typeof oldGov === "object" ? oldGov : {};
  newGov = newGov && typeof newGov === "object" ? newGov : {};
  const groups = new Map();
  for (const k of new Set(Object.keys(oldGov).concat(Object.keys(newGov)))) {
    const o = oldGov[k] || {}, n = newGov[k] || {};
    if (canon(o) === canon(n)) continue;
    const changes = [];
    for (const f of new Set(Object.keys(o).concat(Object.keys(n))))
      if (!GOV_QUIET.has(f) && canon(o[f] == null ? null : o[f]) !== canon(n[f] == null ? null : n[f])) changes.push(f + " " + govVal(o[f]) + " → " + govVal(n[f]));
    if (!changes.length) continue; /* only timestamps, notes (logged as NOTE) or moved keys */
    const a = govDecisionOf(o, n);
    if (!groups.has(a)) groups.set(a, []);
    const fact = facts && facts.get(k);
    groups.get(a).push({ k, text: (fact ? fact.label : k) + " (" + changes.slice(0, 8).join("; ") + (changes.length > 8 ? "; +" + (changes.length - 8) + " more" : "") + ")" });
  }
  const out = [];
  for (const [a, items] of groups)
    for (let i = 0; i < items.length; i += 50) {
      const part = items.slice(i, i + 50);
      let d = part.length === 1 ? part[0].text : GOV_HEAD[a] + " · " + part.length + " findings: " + part.map((x) => x.text).join("; ");
      if (part.length === 1) d = GOV_HEAD[a] + ": " + d;
      if (d.length > 3990) d = d.slice(0, 3989) + "…";
      out.push([a, d, part.length === 1 ? part[0].k : part.map((x) => x.k)]);
    }
  return out;
}
/* the policy's own entry: which settings changed, from what to what */
export function policyAudit(oldP, newP) {
  oldP = oldP && typeof oldP === "object" ? oldP : {};
  newP = newP && typeof newP === "object" ? newP : {};
  const ch = [];
  for (const f of new Set(Object.keys(oldP).concat(Object.keys(newP))))
    if (canon(oldP[f] == null ? null : oldP[f]) !== canon(newP[f] == null ? null : newP[f])) ch.push(f + " " + govVal(oldP[f]) + " → " + govVal(newP[f]));
  return ch.length ? [["POLICY", ("Policy changed: " + ch.join("; ")).slice(0, 3990)]] : [];
}
function addDaysIso(day, n) {
  const d = new Date(day + "T00:00:00Z");
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}

/* throws 403/400 with a human reason; returns nothing when the change is allowed */
/* D5: only an administrator deletes or rewrites saved findings and scans. Everyone else (who may write the store at all)
   can add scans, merge into one, and move a finding to another host or key (host aliases, a named project, re-keying);
   a scan's date and label stay, and a scan marked partial stays partial. Returns a short summary for the audit log. */
const MOVABLE_ROW_FIELDS = new Set(["host", "key", "pluginId"]);
/* the client stores each reference link once (`links`) and rows' `refs` as indexes into it (RC6); older documents
   keep the links in the rows. Compare and read rows with their links written out, whichever form either side uses */
export function scanRows(x) {
  const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const rows = isObj(x) && Array.isArray(x.data) ? x.data.filter(isObj) : [];
  if (!isObj(x) || !Array.isArray(x.links)) return rows;
  return rows.map((r) =>
    Array.isArray(r.refs) ? Object.assign({}, r, { refs: r.refs.map((i) => (typeof i === "number" ? x.links[i] : i)) }) : r,
  );
}
export function checkScans(oldS, newS, actor) {
  const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  const rows = scanRows;
  const bats = (x) => (isObj(x) && Array.isArray(x.batches) ? x.batches.filter(isObj) : []);
  const content = (r) => canon(Object.fromEntries(Object.entries(r).filter(([k]) => !MOVABLE_ROW_FIELDS.has(k))));
  /* rows without an id (hand-made or very old data) are identified by their content */
  const rid = (r) => (r.id != null ? "i:" + r.id : "c:" + content(r));
  const newRows = new Map(rows(newS).map((r) => [rid(r), r]));
  const newBats = new Map(bats(newS).map((b) => [String(b.id), b]));
  let gone = 0, changed = 0, moved = 0, bGone = 0, bChanged = 0;
  for (const r of rows(oldS)) {
    const n = newRows.get(rid(r));
    if (!n) gone++;
    else if (content(n) !== content(r)) changed++;
    else if (n.host !== r.host || n.key !== r.key || n.pluginId !== r.pluginId) moved++;
  }
  for (const b of bats(oldS)) {
    const n = newBats.get(String(b.id));
    if (!n) bGone++;
    else if (n.date !== b.date || n.label !== b.label || (b.partial && !n.partial)) bChanged++;
  }
  const added = Math.max(0, newRows.size - (rows(oldS).length - gone));
  if (actor.role !== ADMIN && (gone || changed || bGone || bChanged))
    fail(
      403,
      "Only an administrator can delete or change saved findings and scans (" +
        [gone && gone + " findings removed", changed && changed + " findings changed", bGone && bGone + " scans removed", bChanged && bChanged + " scans changed"]
          .filter(Boolean)
          .join(", ") +
        "). You can import new scans and merge into the latest one.",
    );
  return [added && added + " findings added", moved && moved + " moved", gone && gone + " removed", changed && changed + " changed", bGone && bGone + " scans removed", bChanged && bChanged + " scans changed"]
    .filter(Boolean)
    .join(", ");
}
/* D5: notes are history. Others may add notes and move them with their finding, never drop or edit one */
export function checkNotes(oldGov, newGov, actor) {
  if (actor.role === ADMIN) return;
  /* as the app reads them (cleanStore): a note kept from before shapes were checked, sent back as a list, is not lost */
  const all = (g) => {
    const m = new Map();
    g = cleanStore("remediation", g);
    for (const v of Object.values(g && typeof g === "object" ? g : {}))
      for (const n of (v && Array.isArray(v.notes) ? v.notes : [])) {
        const k = canon(n);
        m.set(k, (m.get(k) || 0) + 1);
      }
    return m;
  };
  const after = all(newGov);
  let lost = 0;
  for (const [k, c] of all(oldGov)) lost += Math.max(0, c - (after.get(k) || 0));
  if (lost) fail(403, "Notes can't be removed or edited (" + lost + " would be lost); add a new note instead. An administrator can remove one.");
}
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
    /* S3: a status the board doesn't have (closed, fixed, resolved…) would sit outside every queue and count; only
       a changed value is checked, so older stored data never blocks a save */
    if (!same(o.status, n.status) && n.status != null && n.status !== "" && !FINDING_STATUSES.includes(n.status))
      fail(400, "Unknown status \u201c" + String(n.status).slice(0, 40) + "\u201d: use " + FINDING_STATUSES.join(", ") + ".", { code: "governance", key: k });
    /* "fixed" takes a finding out of every open count until a re-scan finds it again: only as Remediated, a true/false */
    if (!same(o.fixed, n.fixed) && n.fixed != null && typeof n.fixed !== "boolean")
      fail(400, "fixed is true or false.", { code: "governance", key: k });
    if (n.fixed === true && o.fixed !== true && n.status !== "Remediated")
      fail(400, "A finding is marked fixed only by moving it to Remediated.", { code: "governance", key: k });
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
    /* a dismissal a VEX statement made (no one approved it) may be lifted by the import that finds the result live
       again: reopening hides nothing */
    const vexLift = o.state === "fp" && o.by === "VEX" && !o.approvedBy && !n.state && !!n.vexLiftedAt;
    if (decided(o.state) && !decided(n.state) && !admin && !renewExpired && !vexLift)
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
      /* the VEX path needs a stored not_affected/false_positive statement for one of this finding's CVEs, or
         one made for this finding alone, accepted only when the scanner marked it false positive in its newest scan */
      const vex =
        isVexCandidate &&
        vexStatements.some(
          (v) =>
            v &&
            typeof v.cve === "string" &&
            /not_affected|false_positive/.test(String(v.status || "")) &&
            v.cve + "|" + (v.product || "") === n.vexId &&
            (v.key ? v.key === k && !!fact && fact.scanFp === true : vexCovers(v, factCves, fact ? fact.rt : "")),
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
            `SELECT failed, locked_until, last_failed_at FROM vl_users WHERE id = $1 FOR UPDATE`,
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
  await cancelDerive(ctx.params.ws);
  /* rows without a foreign key to vl_workspaces go too (children first); the audit chain and the archived chains
     of restored backups (vl_audit_archive) are kept on purpose */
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
      "vl_restore_safety",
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
  /* stored values are JSON text already: sent as they are (a big workspace's scans are never parsed here); a tab
     that asks for ?parts=1 gets the scans store's parts, any other the whole document as before R-1 */
  const parts = ctx.url.searchParams.get("parts") === "1",
    out = [];
  for (const r of rows) {
    let name = r.name,
      text = r.value;
    if (name.startsWith("prefs@")) {
      name = "prefs";
      text = "{" + JSON.stringify(ctx.user.username) + ":" + text + "}";
    } else if (name === "scans")
      text =
        (parts && (await scanHeadText(q, ctx.params.ws, r, +ctx.url.searchParams.get("maxRows") || 0))) ||
        (await scansWholeText(q, ctx.params.ws, r, parts));
    out.push(JSON.stringify(name) + ':{"data":' + text + ',"version":' + +r.version + "}");
  }
  return { json: "{" + out.join(",") + "}" };
});

/* store versions only, so an open tab can notice someone else's save cheaply and fetch just that store (D1) */
route("GET", "/api/store-versions/:ws", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  const rows = await q(
    "SELECT name, version, updated_by FROM vl_stores WHERE workspace = $1 AND name NOT LIKE 'prefs@%'",
    [ctx.params.ws],
  );
  const out = {};
  for (const r of rows) out[r.name] = { version: +r.version, by: r.updated_by };
  return { body: out };
});
route("GET", "/api/stores/:ws/:name", {}, async (req, ctx) => {
  const { ws, name } = ctx.params;
  if (!STORE_NAMES.includes(name) || name === "prefs") fail(404, "Unknown store");
  await requireWorkspace(ws, ctx.user);
  const r = (
    await q("SELECT value, version, updated_by FROM vl_stores WHERE workspace = $1 AND name = $2", [ws, name])
  )[0];
  if (!r) return { body: { data: null, version: 0 } };
  const text =
    name !== "scans"
      ? r.value
      : ctx.url.searchParams.get("parts") === "1"
        ? (await scanHeadText(q, ws, r, +ctx.url.searchParams.get("maxRows") || 0)) || (await scansWholeText(q, ws, r, true))
        : await scansWholeText(q, ws, r, false);
  return { json: '{"data":' + text + ',"version":' + +r.version + ',"by":' + JSON.stringify(r.updated_by) + "}" };
});
/* one store write (not prefs) with every check: qq runs the queries (inside a transaction when several stores are
   saved together). Returns the new version and the audit entries to append, in order. */
async function saveStore(qq, ws, name, b, user) {
  const audits = [];
  const want = parseVersion(b.version);
  /* the logo is embedded in reports: an uploaded image only, never a remote URL (a tracking beacon in the HTML export) */
  if (
    name === "engagement" &&
    b.data &&
    b.data.logo &&
    !/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(String(b.data.logo))
  )
    fail(400, "The client logo has to be an uploaded PNG, JPEG, WebP or GIF image.");
  /* one null finding or scan used to crash the app for everyone in the workspace (D6): checked in saveScans */
  if (name === "scans") {
    const r = await saveScans(qq, ws, b, user, want);
    return { version: r.version, engagementVersion: null, audits: [["STORE_UPDATE", "Updated store scans (v" + r.version + ")" + (r.summary ? ": " + r.summary : ""), { store: "scans", version: r.version }]] };
  }
  let wasApproved = false,
    decisions = [],
    derivedKeys = null;
  if (name === "policy") {
    const pRow = (await qq("SELECT value, version FROM vl_stores WHERE workspace = $1 AND name = 'policy'", [ws]))[0];
    if ((pRow ? +pRow.version : 0) === want) decisions = policyAudit(pRow ? JSON.parse(pRow.value) : null, b.data);
  }
  const cur =
    name === "remediation" || name === "engagement" || ENTRY_LISTS[name] || LIST_STORES.includes(name)
      ? (await qq("SELECT value, version, updated_by FROM vl_stores WHERE workspace = $1 AND name = $2", [ws, name]))[0]
      : null;
  /* only validate against the version the client is replacing; a stale version gets the normal 409 below */
  const current = (cur ? +cur.version : 0) === want;
  const curValue = current && cur ? JSON.parse(cur.value) : null;
  if (current || !cur) checkStoreShape(name, b.data, curValue);
  if (name === "remediation" || name === "engagement") {
    if (current) {
      const old = curValue;
      wasApproved = name === "engagement" && !!old && old.status === "Approved";
      const pRow = (
        await qq(
          "SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'policy'",
          [ws],
        )
      )[0];
      const policy = pRow ? JSON.parse(pRow.value) : null;
      if (name === "remediation") {
        const vRow = (
          await qq(
            "SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'vex'",
            [ws],
          )
        )[0];
        checkNotes(old, b.data, user);
        /* both as the app reads them (cleanStore): a value stored before shapes were checked, sent back as a list, is
           not a change by this user (no decision check, no audit entry) */
        const o0 = cleanStore(name, old) || {},
          n0 = cleanStore(name, b.data) || {};
        /* only the findings whose decisions change are checked: only their facts are read */
        derivedKeys = [...new Set(Object.keys(o0).concat(Object.keys(n0)))].filter((k) => canon(o0[k]) !== canon(n0[k]));
        const facts = await factsFor(qq, ws, derivedKeys);
        checkRemediation(o0, n0, user, policy, facts, now().slice(0, 10), vRow ? cleanStore("vex", JSON.parse(vRow.value)) : null);
        decisions = remediationAudit(o0, n0, facts);
      } else {
        /* whoever last edited the engagement or the report (executive summary…) can't approve it */
        const rRow = (
          await qq(
            "SELECT updated_by FROM vl_stores WHERE workspace = $1 AND name = 'report'",
            [ws],
          )
        )[0];
        checkEngagement(old, b.data, user, policy, [
          cur ? cur.updated_by : null,
          rRow ? rRow.updated_by : null,
        ]);
      }
    }
  }
  let oldReport = null;
  if (name === "report") {
    const rRow = (
      await qq(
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
    user,
    qq,
  );
  let engagementVersion = null;
  if (name === "report" && stripReport(oldReport) !== stripReport(b.data)) {
    const engRow = (
      await qq(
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
        const engUp = await qq(
          "UPDATE vl_stores SET value = $1, version = vl_stores.version + 1, updated_at = $2, updated_by = $3 WHERE workspace = $4 AND name = 'engagement' AND version = $5 RETURNING version",
          [JSON.stringify(eng), now(), user.username, ws, +engRow.version],
        );
        if (engUp && engUp[0]) {
          engagementVersion = +engUp[0].version;
          audits.push(["REPORT_WITHDRAWN", "Report edited after approval; status reset to In review"]);
        }
      }
    }
  }
  /* taking an approved report back out of Approved is its own event, not a generic store update (N-07, BUG-P05-05) */
  if (wasApproved && !(b.data && b.data.status === "Approved"))
    audits.push(["REPORT_WITHDRAWN", "Approved report set back to " + String((b.data && b.data.status) || "Draft").slice(0, 40)]);
  audits.push(...decisions);
  audits.push(["STORE_UPDATE", "Updated store " + name + " (v" + version + ")" + "", { store: name, version }]);
  return { version, engagementVersion, audits, derivedKeys };
}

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
  /* the scans head and its parts are written together (R-1) */
  const r = name === "scans" ? await tx((t) => saveStore(t, ws, name, b, ctx.user)) : await saveStore(q, ws, name, b, ctx.user);
  for (const a of r.audits) await appendAudit(ws, ctx.user, a[0], a[1], a[2]);
  if (DERIVED_FROM.includes(name)) scheduleDerive(ws, name === "remediation" && r.derivedKeys ? r.derivedKeys : null);
  return {
    body:
      r.engagementVersion != null
        ? { version: r.version, engagementVersion: r.engagementVersion }
        : { version: r.version },
  };
});

/* several stores (an import: scans with its VEX, governance, aliases…) and the audit entries describing it, in one
   transaction: all of it is saved or none of it (PERF1). Remediation goes last: its checks read the scans and VEX
   saved before it. A stale version answers 409 for the whole request, naming the store. */
const TOGETHER_LAST = ["engagement", "report", "remediation"];
route("PUT", "/api/stores/:ws", {}, async (req, ctx) => {
  const { ws } = ctx.params;
  await requireWorkspace(ws, ctx.user);
  const b = ctx.body || {},
    st = b.stores;
  if (!st || typeof st !== "object" || Array.isArray(st) || !Object.keys(st).length)
    fail(400, "Send the stores to save, by name.");
  const names = Object.keys(st);
  for (const n of names) {
    if (!STORE_NAMES.includes(n) || n === "prefs") fail(404, "Unknown store " + String(n).slice(0, 40));
    if (!canWriteStore(ctx.user, n)) fail(403, "Your role (" + ctx.user.role + ") can't change " + n + ".");
    if (!st[n] || typeof st[n] !== "object") fail(400, "Send data and version for " + n + ".");
  }
  const audit = b.audit == null ? [] : b.audit;
  if (!Array.isArray(audit) || audit.length > 2000) fail(400, "Audit entries are a list of at most 2000.");
  audit.forEach((a) => checkClientAudit(a, ctx.user));
  const order = names.slice().sort((x, y) => TOGETHER_LAST.indexOf(x) - TOGETHER_LAST.indexOf(y) || STORE_NAMES.indexOf(x) - STORE_NAMES.indexOf(y));
  return withAuditLock(ws, () =>
    tx(async (t) => {
      const versions = {},
        entries = [];
      for (const n of order) {
        let r;
        try {
          r = await saveStore(t, ws, n, st[n], ctx.user);
        } catch (e) {
          if (e instanceof HttpError) e.extra = Object.assign({}, e.extra || {}, { store: n });
          throw e;
        }
        versions[n] = r.version;
        if (r.engagementVersion != null) versions.engagement = r.engagementVersion;
        for (const a of r.audits) await auditInsert(t, ws, ctx.user, a[0], a[1], a[2]);
      }
      for (const a of audit) entries.push(clientAuditEntry(await auditInsert(t, ws, ctx.user, a.action, a.detail, a.ref)));
      return { body: { versions, entries } };
    }),
  ).then((out) => {
    if (names.some((n) => DERIVED_FROM.includes(n))) scheduleDerive(ws);
    return out;
  });
});

/* evidence: one list of images per finding key */
route("GET", "/api/evidence/:ws", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  return {
    body: (
      await q("SELECT key FROM vl_evidence WHERE workspace = $1 AND value <> '[]' ORDER BY key", [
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
/* history that came with restored backups (D9): read-only, same access as the live log */
route("GET", "/api/audit/:ws/archive", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  const rows = await q(
    "SELECT source_workspace, exported_at, restored_at, restored_by, verified, head, entries FROM vl_audit_archive WHERE workspace = $1 ORDER BY restored_at",
    [ctx.params.ws],
  );
  return { body: rows.map((r) => Object.assign({}, r, { verified: !!+r.verified, entries: JSON.parse(r.entries) })) };
});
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

/* an audit entry a client may write (action, detail, ref), whatever route it comes in on */
function checkClientAudit(b, user) {
  if (!b || typeof b !== "object") fail(400, "Bad audit entry");
  if (typeof b.action !== "string" || !/^[A-Z0-9_-]{1,64}$/.test(b.action))
    fail(400, "Bad audit action");
  if (user.role === AUDITOR) {
    const AUDITOR_ALLOWED_ACTIONS = ["EXPORT", "REPORT", "VIEW", "VERIFY"];
    if (!AUDITOR_ALLOWED_ACTIONS.includes(b.action)) {
      fail(403, "Security Auditors can only log read/export audit events.");
    }
  }
  /* actions the server writes itself (approvals, restores, triage runs, store saves…) can't come from a client,
     whatever its role: otherwise the trail could show a decision nobody made */
  if (SERVER_AUDIT_ACTIONS.has(b.action) || DECISION_ACTIONS.has(b.action))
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
}

route("POST", "/api/audit/:ws", { limit: 256 * 1024 }, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  const b = ctx.body;
  checkClientAudit(b, ctx.user);
  const ref = b.ref;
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

/* stores in the shape the app reads them (server/shapes.mjs): a non-list where it expects a list (notes: "keep me")
   crashed every view of the workspace for everyone. A save is checked only on the entries, fields and items it
   changes, compared with what is stored and with that as the app reads it (cleanStore), so a value stored before
   this check never blocks a save; a restore (old = null) checks everything */
const LIST_OF = { note: "notes, each an object with a text and a time (at)", text: "texts", object: "objects" };
export function checkStoreShape(name, d, old) {
  if (d == null) return;
  const fixed = cleanStore(name, old);
  const bad = (msg, key) => fail(400, msg, key == null ? { code: "shape", store: name } : { code: "shape", store: name, key: String(key) });
  const same = (e, a, b) => (a !== undefined && canon(a) === canon(e)) || (b !== undefined && canon(b) === canon(e));
  const itemsOf = (...ls) => new Set(ls.filter(Array.isArray).flat().map(canon));
  const entry = (e, o, fo, label, key) => {
    if (e === null && name === "remediation") return; /* the app reads a missing record and null alike */
    if (!isPlainObj(e)) bad(label + " has to be an object.", key);
    for (const [f, kind] of Object.entries(ENTRY_LISTS[name] || {})) {
      const v = e[f],
        ov = isPlainObj(o) ? o[f] : undefined,
        fv = isPlainObj(fo) ? fo[f] : undefined;
      if ((v == null && !(name === "campaigns" && f === "keys")) || same(v, ov, fv)) continue;
      const had = itemsOf(ov, fv);
      if (!Array.isArray(v) || !v.every((x) => itemOk(kind, x) || had.has(canon(x))))
        bad(label + ": " + f + " has to be a list of " + LIST_OF[kind] + ".", key);
    }
  };
  if (LIST_STORES.includes(name)) {
    if (!Array.isArray(d)) bad("The " + name + " store has to be a list.");
    const had = itemsOf(old, fixed);
    d.forEach((e, i) => had.has(canon(e)) || entry(e, null, null, "Entry " + (i + 1) + " of " + name));
  } else if (OBJECT_STORES.includes(name)) {
    if (!isPlainObj(d)) bad("The " + name + " store has to be an object.");
    if (ENTRY_LISTS[name])
      for (const [k, e] of Object.entries(d)) {
        const o = isPlainObj(old) ? old[k] : undefined,
          fo = isPlainObj(fixed) ? fixed[k] : undefined;
        if (!same(e, o, fo)) entry(e, o, fo, (name === "remediation" ? "Finding " : "Host ") + String(k).slice(0, 80), k);
      }
  }
}

function checkScansShape(d) {
  const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  if (!isObj(d) || !Array.isArray(d.data || []) || !Array.isArray(d.batches || []))
    fail(400, "The scan data has to be an object with data and batches lists.");
  if ((d.data || []).some((x) => !isObj(x)) || (d.batches || []).some((x) => !isObj(x)))
    fail(400, "Every finding and every scan has to be an object; empty or broken entries are refused.");
  /* reference links stored once: a list of strings, and every index a row names must be in it (no link lost) */
  if (d.links !== undefined) {
    if (!Array.isArray(d.links) || d.links.some((u) => typeof u !== "string"))
      fail(400, "The scan data's link list has to be a list of links.");
    const n = d.links.length;
    if ((d.data || []).some((r) => Array.isArray(r.refs) && r.refs.some((i) => typeof i === "number" && !(Number.isInteger(i) && i >= 0 && i < n))))
      fail(400, "A finding refers to a link that isn't in the scan data's link list.");
  }
}

/* a split save: runs, parts and batches well formed, each part's rows its own scan's and as many as runs say */
function checkScanDelta(d) {
  const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  const broken = "Every finding and every scan has to be an object; empty or broken entries are refused.";
  if (!Array.isArray(d.batches || []) || (d.batches || []).some((x) => !isObj(x))) fail(400, broken);
  if (d.runs.some((x) => !Array.isArray(x) || x.length !== 2 || typeof x[0] !== "string" || !Number.isInteger(x[1]) || x[1] < 1))
    fail(400, "The scan data's order (runs) has to be a list of [scan, rows].");
  if (!isObj(d.parts || {})) fail(400, "The scan data's parts have to be an object, one entry per scan.");
  const total = new Map();
  for (const [k, n] of d.runs) total.set(k, (total.get(k) || 0) + n);
  for (const [k, p] of Object.entries(d.parts || {})) {
    if (!isObj(p) || !Array.isArray(p.data)) fail(400, "A scan's part has to be an object with a data list.");
    if (p.data.some((x) => !isObj(x))) fail(400, broken);
    if (p.data.some((r) => scanPartKey(r) !== k)) fail(400, "A finding was sent in another scan's part.");
    if (p.data.length !== (total.get(k) || 0)) fail(400, "A scan's part doesn't hold as many findings as the order says.");
    if (p.links !== undefined) {
      if (!Array.isArray(p.links) || p.links.some((u) => typeof u !== "string")) fail(400, "The scan data's link list has to be a list of links.");
      const n = p.links.length;
      if (p.data.some((r) => Array.isArray(r.refs) && r.refs.some((i) => typeof i === "number" && !(Number.isInteger(i) && i >= 0 && i < n))))
        fail(400, "A finding refers to a link that isn't in the scan data's link list.");
    }
  }
  return total;
}
/* the scans store's write (inside a transaction: the head row is locked first): checks against the version
   replaced, then the head and only the parts that changed. A 409 carries the stored document in the form sent */
async function saveScans(qq, ws, b, user, want) {
  const d = b.data,
    split = isSplitScans(d);
  if (d != null && !split) checkScansShape(d);
  const total = split ? checkScanDelta(d) : null;
  const cur = (await qq("SELECT value, version, updated_by FROM vl_stores WHERE workspace = $1 AND name = 'scans' FOR UPDATE", [ws]))[0];
  const conflict = async () =>
    fail(409, "Someone else changed this since you loaded it.", {
      code: "conflict",
      version: cur ? +cur.version : 0,
      /* a workspace too big to send whole gets its head (scan list and order, big: true), as a server-mode tab reads it */
      data: !cur
        ? null
        : (await scansTooBig(qq, ws, cur, split ? SCANS_WHOLE_MAX_BYTES : FORMAT2_MAX_BYTES))
          ? JSON.parse(await scanHeadText(qq, ws, cur, 1))
          : split
            ? JSON.parse(await scanWireText(qq, ws, cur))
            : await scanLegacyValue(qq, ws, cur),
      by: cur ? cur.updated_by : null,
    });
  if ((cur ? +cur.version : 0) !== want) await conflict();
  /* what is stored now: part keys with their row counts (and every part's text when it was saved whole) */
  const curD = cur ? JSON.parse(cur.value) : null,
    curSplit = isSplitScans(curD),
    old = curSplit
      ? { head: curD, parts: null }
      : curD && typeof curD === "object" && !Array.isArray(curD)
        ? splitScans(curD)
        : { head: { runs: [] }, parts: new Map() };
  const oldTotal = new Map();
  for (const [k, n] of old.head.runs) oldTotal.set(k, (oldTotal.get(k) || 0) + n);
  /* what this save stores: the head, and the parts it sends (texts) */
  let head = null,
    sent = new Map();
  if (split) {
    head = Object.assign({}, d);
    delete head.parts;
    for (const [k, p] of Object.entries(d.parts || {})) sent.set(k, JSON.stringify(p));
    /* a scan it didn't send has to be what's stored, or the tab's copy is out of step: reload and merge */
    for (const [k, n] of total) if (!sent.has(k) && oldTotal.get(k) !== n) await conflict();
  } else if (d != null) {
    const sp = splitScans(d);
    head = sp.head;
    sent = sp.parts;
  }
  const keep = new Set(head ? head.runs.map((r) => r[0]) : []);
  const removed = [...oldTotal.keys()].filter((k) => !keep.has(k));
  /* who may remove or change saved findings: compared over the parts this save replaces or drops (the others stay
     exactly as stored) */
  const touched = [...new Set([...sent.keys(), ...removed])].filter((k) => oldTotal.has(k));
  const oldTexts = old.parts ? new Map(touched.map((k) => [k, old.parts.get(k)])) : await scanParts(qq, ws, touched);
  const rowsOf = (texts) => [].concat(...[...texts.values()].map((t) => unpackRows(JSON.parse(t))));
  const summary = checkScans(
    { batches: curD && Array.isArray(curD.batches) ? curD.batches : [], data: rowsOf(oldTexts) },
    { batches: head && Array.isArray(head.batches) ? head.batches : [], data: rowsOf(sent) },
    user,
  );
  let version;
  try {
    version = await putVersioned("vl_stores", "name", ws, "scans", head, want, user, qq);
  } catch (e) {
    if (e instanceof HttpError && e.status === 409) await conflict();
    throw e;
  }
  if (!curSplit) {
    /* first write since the store was saved whole (or never): every part, the kept ones from the old document */
    await qq("DELETE FROM vl_scan_parts WHERE workspace = $1", [ws]);
    for (const k of keep) if (!sent.has(k)) sent.set(k, old.parts.get(k));
  } else if (removed.length) await qq("DELETE FROM vl_scan_parts WHERE workspace = $1 AND part = ANY($2::text[])", [ws, removed]);
  if (sent.size)
    await qq(
      `INSERT INTO vl_scan_parts (workspace, part, value) SELECT $1, k, v FROM unnest($2::text[], $3::text[]) AS x(k, v)
       ON CONFLICT (workspace, part) DO UPDATE SET value = EXCLUDED.value`,
      [ws, [...sent.keys()], [...sent.values()]],
    );
  return { version, summary };
}
/* does any stored finding use one of these hosts (lower case)? From vl_findings when it was built from the scans as they
   are (fresh), else from the stored parts' text (Postgres, ~2 s per 250 MB) */
async function storedHostsAmong(t, ws, hosts, fresh, head) {
  if (!hosts.length) return false;
  if ((await t("SELECT 1 FROM vl_findings WHERE workspace = $1 AND lower(host) = ANY($2::text[]) LIMIT 1", [ws, hosts])).length) return true;
  if (fresh) return false;
  /* rows committed since the last build: the scans it didn't have, and the latest scan (a merge adds to it) */
  const d = (await t("SELECT scan_order FROM vl_derived WHERE workspace = $1", [ws]))[0];
  const seen = new Set((d && d.scan_order ? JSON.parse(d.scan_order) : []).map(String));
  const order = (head.batches || []).slice().sort((x, y) => (x.date < y.date ? -1 : x.date > y.date ? 1 : x.id - y.id));
  const latest = order.length ? String(order[order.length - 1].id) : "";
  const parts = (head.runs || []).map((r) => String(r[0])).filter((pk) => !seen.has(pk.split("#")[0]) || pk.split("#")[0] === latest);
  if (!parts.length) return false;
  const like = (h) => "%" + ('"host":' + JSON.stringify(h)).replace(/[\\%_]/g, (c) => "\\" + c) + "%";
  return (await t("SELECT 1 FROM vl_scan_parts WHERE workspace = $1 AND part = ANY($2::text[]) AND lower(value) LIKE ANY($3::text[]) LIMIT 1", [ws, parts, hosts.map(like)])).length > 0;
}
/* decisions the server itself writes (VEX, decisions following moved findings) get what a decision saved from a page
   gets on PUT /api/stores: the same checks (notes, separation of duties, policy limits) and one audit entry per decision
   change. Returns the entries to write; throws (refusing the whole commit) when a check fails */
async function checkedGov(t, ws, user, oldGov, newGov, vexList) {
  oldGov = oldGov || {};
  const pRow = (await t("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'policy'", [ws]))[0];
  checkNotes(oldGov, newGov, user);
  const keys = [...new Set(Object.keys(oldGov).concat(Object.keys(newGov)))].filter((k) => canon(oldGov[k]) !== canon(newGov[k]));
  const facts = await factsFor(t, ws, keys);
  checkRemediation(oldGov, newGov, user, pRow ? JSON.parse(pRow.value) : null, facts, now().slice(0, 10), vexList || null);
  return remediationAudit(oldGov, newGov, facts);
}
/* stored findings move to new hosts or names (server/fold.mjs), after a safety copy: rows, then decisions, campaigns,
   asset records and evidence. Returns the new head and the stores to save; log(action, detail) writes the audit */
async function foldWorkspace(t, ws, user, E, F, head, val, aliases, marked, at, reason, log) {
  let safety = null;
  const copy = async () => {
    if (!safety) safety = await takeSafety(t, ws, user, { reason });
  };
  const f = await F.foldStored(t, ws, E, head, aliases, marked, copy);
  const fk = F.followKeys(E, { remediation: val("remediation"), campaigns: val("campaigns"), assets: val("assets") }, f.map, aliases);
  /* asset records move with an alias even when no finding does: copied first too (the stores are saved by the caller) */
  if (Object.keys(fk.stores).length) await copy();
  if (!safety) return { head, stores: {}, moved: null, map: {} };
  const ev = Object.keys(f.map).length ? await F.moveEvidence(t, ws, f.map, user.username, at) : 0;
  const moved = { rows: f.rows, findings: Object.keys(f.map).length, decisions: fk.decisions, met: fk.met, evidence: ev, safety };
  await log(
    "IMPORT",
    f.rows + " stored finding rows moved (" + moved.findings + " findings), " + fk.decisions + " decisions followed" +
      (fk.met ? " (" + fk.met + " met a decision already on the new name: that one was kept, the old one is in the safety copy)" : "") +
      (ev ? ", evidence of " + ev + " findings" : "") + ". Safety copy taken first: " + safety,
  );
  return { head: Object.assign({}, head, { batches: f.batches }), stores: fk.stores, moved, map: f.map };
}
/* server mode: a host alias set by hand (Assets → a host → aliases). Normal mode folds the rows in the page; here the
   server does it in one transaction, the same way an import does */
route("POST", "/api/ws/:ws/aliases", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  if (!canWriteStore(ctx.user, "aliases")) fail(403, "Your role (" + ctx.user.role + ") can't change host aliases.");
  const pairs = ctx.body && Array.isArray(ctx.body.pairs) ? ctx.body.pairs : [];
  if (!pairs.length || pairs.length > 1000 || pairs.some((p) => !Array.isArray(p) || typeof p[0] !== "string" || typeof p[1] !== "string"))
    fail(400, "Send pairs: [[alias, host], …] (at most 1000).");
  const E = await import("./engine.bundle.mjs");
  const F = await import("./fold.mjs");
  const at = now();
  const out = await withAuditLock(ws, () =>
    tx(async (t) => {
      await t("SET LOCAL statement_timeout = '15min'");
      const cur = (await t("SELECT value, version FROM vl_stores WHERE workspace = $1 AND name = 'scans' FOR UPDATE", [ws]))[0];
      let head = cur ? JSON.parse(cur.value) : null;
      if (!head || !isSplitScans(head)) fail(409, "This workspace isn't shown from the server; set the alias in the page.", { code: "not_big" });
      const st0 = {};
      for (const r of await t("SELECT name, value, version FROM vl_stores WHERE workspace = $1 AND name IN ('aliases', 'remediation', 'campaigns', 'assets') FOR UPDATE", [ws]))
        st0[r.name] = { value: cleanStore(r.name, JSON.parse(r.value)), version: +r.version };
      const val = (n) => (st0[n] ? st0[n].value : undefined);
      const aliases = Object.assign({}, val("aliases") || {}),
        added = [];
      for (const [a0, c0] of pairs) {
        const a = a0.toLowerCase().trim(),
          c = c0.toLowerCase().trim();
        if (!a || !c || a === c || aliases[a] === c || E.canonHost(c, aliases) === a) continue;
        aliases[a] = c;
        added.push(a + " → " + c);
      }
      if (!added.length) return { body: { added: 0, versions: {} } };
      const entries = [];
      const log = async (action, detail, ref) => entries.push(clientAuditEntry(await auditInsert(t, ws, ctx.user, action, detail, ref)));
      await log("ALIAS", "Set by hand: " + added.join(", "));
      const fw = await foldWorkspace(t, ws, ctx.user, E, F, head, val, aliases, [], at, "before moving findings to new host names", log);
      const versions = { scans: await putVersioned("vl_stores", "name", ws, "scans", fw.head, +cur.version, ctx.user, t) };
      const stores = Object.assign({ aliases }, fw.stores);
      for (const n of Object.keys(stores)) if (!canWriteStore(ctx.user, n)) fail(403, "Your role (" + ctx.user.role + ") can't change " + n + ", which this alias would change. Nothing was changed.");
      const vRow = (await t("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'vex'", [ws]))[0];
      const govAudit = stores.remediation ? await checkedGov(t, ws, ctx.user, val("remediation"), stores.remediation, vRow ? JSON.parse(vRow.value) : null) : [];
      for (const [n, v] of Object.entries(stores)) versions[n] = await putVersioned("vl_stores", "name", ws, n, v, st0[n] ? st0[n].version : 0, ctx.user, t);
      for (const a of govAudit) await log(a[0], a[1], a[2]);
      return { body: { added: added.length, versions, entries, head: fw.head, moved: fw.moved } };
    }),
  );
  if (out.body.added) scheduleDerive(ws);
  return out;
});
/* ---------- Nessus (optional, server/nessus.mjs): finished scans that aren't in the workspace yet ----------
   Only for the workspace NESSUS_WORKSPACE names, so a scan never lands in another one. The server downloads; the page
   imports the file as an upload does. "Already imported" = a scan of the workspace lists the downloaded file's name. */
async function nessusFor(ctx) {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  const N = await import("./nessus.mjs");
  const c = N.config();
  return c && c.workspace === ws && canWriteStore(ctx.user, "scans") ? { N, c, ws } : null;
}
route("GET", "/api/ws/:ws/nessus", {}, async (req, ctx) => {
  const on = await nessusFor(ctx);
  if (!on) return { body: { scans: [] } };
  try {
    const row = (await q("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [on.ws]))[0];
    const names = ((row && JSON.parse(row.value).batches) || []).flatMap((b) => [].concat(b.files || [], b.file || []));
    const scans = (await on.N.finishedScans(on.c)).filter((s) => !names.some((n) => String(n).startsWith(on.N.fileName(s))));
    return { body: { scans: scans.map((s) => ({ id: s.id, name: s.name, file: on.N.fileName(s) })) } };
  } catch (e) {
    log({ level: "error", msg: "nessus list failed", err: e.message });
    return { body: { scans: [], error: e.message } };
  }
});
route("GET", "/api/ws/:ws/nessus/:id", {}, async (req, ctx) => {
  const on = await nessusFor(ctx);
  if (!on || !/^\d{1,12}$/.test(ctx.params.id)) fail(404, "No such Nessus scan.");
  try {
    return { body: { text: await on.N.exportScan(on.c, ctx.params.id) } };
  } catch (e) {
    log({ level: "error", msg: "nessus export failed", err: e.message });
    fail(502, "Nessus: " + e.message);
  }
});
/* ---------- scale design stage 4: imports into a workspace shown from the server ----------
   The browser has no rows to fold an import into, so it sends each new scan's rows in pieces (staged here), then
   commits: one transaction adds the scans, one stored part per piece (the API thread parses one piece at a time),
   with the same version check as a save. What this doesn't do yet (the browser says so before sending): merging into
   the latest scan (refused), rewriting older rows for aliases a file teaches (they apply to the new rows), applying
   VEX statements to decisions (they are saved), import rules. */
const UPLOAD_TTL_MS = 2 * 3600 * 1000;
async function upload(id, ws, user) {
  const u = (await q("SELECT id, workspace, user_id, created_at, kind FROM vl_uploads WHERE id = $1", [String(id)]))[0];
  if (!u || u.kind !== "import" || u.workspace !== ws || u.user_id !== user.id) fail(404, "No such upload (it may have expired). Upload the files again.");
  return u;
}
route("POST", "/api/ws/:ws/uploads", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  if (!canWriteStore(ctx.user, "scans")) fail(403, "Your role (" + ctx.user.role + ") can't import scans.");
  await q("DELETE FROM vl_uploads WHERE created_at < $1", [new Date(Date.now() - UPLOAD_TTL_MS).toISOString()]);
  const id = randomUUID();
  await q("INSERT INTO vl_uploads (id, workspace, user_id, created_at) VALUES ($1, $2, $3, $4)", [id, ws, ctx.user.id, now()]);
  return { status: 201, body: { id } };
});
route("POST", "/api/ws/:ws/uploads/:id/rows", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  await upload(ctx.params.id, ws, ctx.user);
  const b = ctx.body || {};
  if (!Number.isInteger(b.step) || b.step < 0 || b.step > 999 || !Number.isInteger(b.seq) || b.seq < 0 || b.seq > 99999)
    fail(400, "Send step and seq (whole numbers).");
  if (!Array.isArray(b.rows) || !b.rows.length) fail(400, "Send the rows of this piece.");
  if (b.rows.some((x) => x === null || typeof x !== "object" || Array.isArray(x)))
    fail(400, "Every finding has to be an object; empty or broken entries are refused.");
  await q(
    "INSERT INTO vl_upload_rows (upload_id, step, seq, rows) VALUES ($1, $2, $3, $4) ON CONFLICT (upload_id, step, seq) DO UPDATE SET rows = EXCLUDED.rows",
    [ctx.params.id, b.step, b.seq, JSON.stringify(b.rows)],
  );
  return { body: { ok: true } };
});
const BATCH_FIELDS = ["label", "date", "tool", "file", "files", "digests", "scope", "scopeBy", "full", "partial", "notes"];
route("POST", "/api/ws/:ws/uploads/:id/commit", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  await upload(ctx.params.id, ws, ctx.user);
  const b = ctx.body || {},
    want = parseVersion(b.version),
    steps = Array.isArray(b.steps) ? b.steps : [];
  if (!steps.length || steps.length > 999) fail(400, "Send the scans of this upload.");
  if (steps.some((s) => !s || typeof s !== "object" || !s.batch || typeof s.batch !== "object" || !/^\d{4}-\d{2}-\d{2}$/.test(String(s.batch.date || ""))))
    fail(400, "Every scan needs a date (YYYY-MM-DD).");
  const audit = b.audit == null ? [] : b.audit;
  if (!Array.isArray(audit) || audit.length > 2000) fail(400, "Audit entries are a list of at most 2000.");
  audit.forEach((a) => checkClientAudit(a, ctx.user));
  const E = await import("./engine.bundle.mjs");
  const F = await import("./fold.mjs");
  const isAdmin = ctx.user.role === ADMIN,
    at = now();
  const out = await withAuditLock(ws, () =>
    tx(async (t) => {
      /* moving stored rows and taking the safety copy of a big workspace take longer than an ordinary statement */
      await t("SET LOCAL statement_timeout = '15min'");
      const cur = (await t("SELECT value, version FROM vl_stores WHERE workspace = $1 AND name = 'scans' FOR UPDATE", [ws]))[0];
      if ((cur ? +cur.version : 0) !== want) fail(409, "Someone else changed this workspace's scans since you loaded it. Reload, then import again.", { code: "conflict" });
      let head = cur ? JSON.parse(cur.value) : null;
      if (head && !isSplitScans(head)) {
        /* still stored whole (a smaller workspace): split once, as its next save would */
        const sp = splitScans(head);
        await t("DELETE FROM vl_scan_parts WHERE workspace = $1", [ws]);
        for (const [k, v] of sp.parts) await t("INSERT INTO vl_scan_parts (workspace, part, value) VALUES ($1, $2, $3)", [ws, k, v]);
        head = sp.head;
      }
      head = head || { v: 2, keyV: 2, seq: 0, batches: [], runs: [] };
      const st0 = {};
      for (const r of await t("SELECT name, value, version FROM vl_stores WHERE workspace = $1 AND name IN ('aliases', 'remediation', 'campaigns', 'assets', 'vex', 'library', 'engagement') FOR UPDATE", [ws]))
        st0[r.name] = { value: cleanStore(r.name, JSON.parse(r.value)), version: +r.version };
      const val = (n) => (st0[n] ? st0[n].value : undefined);
      const aliases = Object.assign({}, val("aliases") || {});
      const added = [],
        addedFrom = [];
      const addAlias = (a, c, why) => {
        a = String(a || "").toLowerCase().trim();
        c = String(c || "").toLowerCase().trim();
        if (!a || !c || a === c || aliases[a] === c || E.canonHost(c, aliases) === a) return;
        if (aliases[a] && why === "scan") return; /* an alias someone set by hand wins over a scanner's */
        aliases[a] = c;
        added.push(a + " → " + c);
        addedFrom.push(a);
      };
      /* first look at what was sent: a Windows folder written with \ (L3) and rows renamed in the dialog (T1). Only
         the pieces that can hold either are read whole here */
      const marked = [],
        pathHosts = new Set();
      for (const c of await t(`SELECT rows FROM vl_upload_rows WHERE upload_id = $1 AND (rows ~ '"(prevHost|prevPluginId|prevName)":' OR rows ~ '"host":"[^"]*\\\\')`, [ctx.params.id]))
        for (const x of JSON.parse(c.rows)) {
          if (String(x.host || "").includes("\\")) pathHosts.add(String(x.host));
          if (F.hasRenames([x])) marked.push(x);
        }
      /* stored hosts written with \ */
      const dv = (await t("SELECT built_from FROM vl_derived WHERE workspace = $1", [ws]))[0];
      const dFrom = dv ? JSON.parse(dv.built_from) : {};
      const fresh = !!cur && dFrom.derive === DERIVE_VERSION && +dFrom.scans === +cur.version;
      /* every commit folds its new rows' \ hosts, so stored ones can only be in rows a build has already seen:
         vl_findings, stale or not; the parts are read only when there has never been a build */
      if (dv)
        for (const r of await t("SELECT DISTINCT host FROM vl_findings WHERE workspace = $1 AND strpos(host, '\\') > 0", [ws])) pathHosts.add(r.host);
      else
        for (const r of await t(`SELECT DISTINCT m[1] h FROM vl_scan_parts, regexp_matches(value, '"host":"((?:[^"\\\\]|\\\\.)*\\\\\\\\(?:[^"\\\\]|\\\\.)*)"', 'g') m WHERE workspace = $1`, [ws]))
          pathHosts.add(JSON.parse('"' + r.h + '"'));
      for (const h of pathHosts) addAlias(h, h.replace(/\\/g, "/"), "path");
      const nPath = added.length;
      for (const st of steps) for (const pr of Array.isArray(st.aliases) ? st.aliases : []) addAlias(pr && pr[0], pr && pr[1], "scan");
      const entries = [];
      const log = async (action, detail, ref) => entries.push(clientAuditEntry(await auditInsert(t, ws, ctx.user, action, detail, ref)));
      const stores = {};
      let moved = null,
        foldMap = {};
      const markedC = marked.map((x) => Object.assign({}, x, { host: E.canonHost(x.host, aliases) || x.host }));
      /* stored findings move only when some use an old name: a scanner's alias for a host never stored, or an SBOM that
         always names its old spelling (prevHost), is applied to the new rows alone, with no safety copy of the workspace */
      const byRule = markedC.some((x) => x.prevPluginId !== undefined || x.prevName !== undefined);
      const oldHosts = [...new Set(addedFrom.concat(markedC.map((x) => String(x.prevHost || "").toLowerCase()).filter(Boolean)))];
      const used = byRule || (await storedHostsAmong(t, ws, oldHosts, fresh, head));
      if (added.length && !used) {
        await log("ALIAS", "Learned from scan: " + E.aliasText(added) + " (no stored finding used the old names)");
        /* as addAliasesTo: older scans' scopes name the new host, and an asset record under an old name moves (no row
           changes, so no safety copy; the record's old name is in the audit entry) */
        const canonL = (l) => (Array.isArray(l) ? [...new Set(l.map((h) => E.canonHost(String(h), aliases) || String(h).toLowerCase()))] : l);
        head = Object.assign({}, head, {
          batches: head.batches.map((b0) =>
            !b0.scope && !b0.scopeBy
              ? b0
              : Object.assign({}, b0, Array.isArray(b0.scope) ? { scope: canonL(b0.scope) } : {}, b0.scopeBy && typeof b0.scopeBy === "object" ? { scopeBy: Object.fromEntries(Object.entries(b0.scopeBy).map(([k, l]) => [k, canonL(l)])) } : {}),
          ),
        });
        const A0 = val("assets") || {};
        const movedA = Object.keys(aliases).filter((a) => A0[a]);
        if (movedA.length) {
          Object.assign(stores, F.followKeys(E, { assets: A0 }, {}, aliases).stores);
          await log("ALIAS", "Asset records moved to the canonical host: " + movedA.map((a) => a + " → " + E.canonHost(a, aliases)).join(", "));
        }
      }
      if ((added.length || markedC.length) && used) {
        if (nPath) await log("ALIAS", "Same Windows folder written with \\ and /: " + added.slice(0, nPath).join(", "));
        if (added.length > nPath) await log("ALIAS", "Learned from scan: " + E.aliasText(added.slice(nPath)));
        const fw = await foldWorkspace(t, ws, ctx.user, E, F, head, val, aliases, markedC, at, added.length ? "before moving findings to new host names" : "before moving findings to renamed projects", log);
        head = fw.head;
        Object.assign(stores, fw.stores);
        moved = fw.moved;
        foldMap = fw.map;
      }
      let seq = Math.max(+head.seq || 0, ...head.batches.map((x) => +x.id || 0), 0);
      const batches = head.batches.slice(),
        runs = head.runs.slice(),
        vexIn = [],
        newKeys = new Map(),
        newFirsts = [],
        notMerged = [];
      let rowsTotal = 0,
        scans = 0;
      const library = Array.isArray(val("library")) ? val("library") : [];
      const libOf = (name) => {
        const n = String(name || "").toLowerCase();
        return library.find((e) => e && e.match && n.indexOf(String(e.match).toLowerCase()) >= 0) || null;
      };
      const latestOf = () => batches.slice().sort((x, y) => (x.date < y.date ? -1 : x.date > y.date ? 1 : x.id - y.id)).pop();
      const canonList = (l) => (Array.isArray(l) ? [...new Set(l.map((h) => E.canonHost(String(h), aliases) || String(h).toLowerCase()))] : l);
      for (let i = 0; i < steps.length; i++) {
        const st = steps[i];
        if (Array.isArray(st.vex)) vexIn.push(...st.vex.filter((v) => v && typeof v === "object"));
        const chunks = await t("SELECT seq, rows FROM vl_upload_rows WHERE upload_id = $1 AND step = $2 ORDER BY seq", [ctx.params.id, i]);
        /* VEX alone: stored and applied, no scan (as in normal mode) */
        if (!chunks.length && Array.isArray(st.vex) && st.vex.length) continue;
        const batch = {};
        for (const f of BATCH_FIELDS) if (st.batch[f] !== undefined) batch[f] = st.batch[f];
        batch.tools = batch.tool;
        delete batch.tool;
        /* the scope names hosts as the rows are filed (aliases applied) */
        if (Array.isArray(batch.scope)) batch.scope = canonList(batch.scope);
        if (batch.scopeBy && typeof batch.scopeBy === "object")
          batch.scopeBy = Object.fromEntries(Object.entries(batch.scopeBy).map(([k, l]) => [k, canonList(l)]));
        /* merging keeps the target scan's date; a file from another day becomes its own scan so ages and SLAs stay honest */
        const lb = st.mode === "merge" ? latestOf() : null;
        if (st.mode === "merge" && lb && batch.date !== lb.date) notMerged.push(batch.file || "a file");
        const merge = !!(lb && batch.date === lb.date);
        const id = merge ? lb.id : ++seq;
        let partN = merge ? runs.filter(([pk]) => String(pk).split("#")[0] === String(id)).length : 0;
        let n = merge ? runs.filter(([pk]) => String(pk).split("#")[0] === String(id)).reduce((s, r) => s + (+r[1] || 0), 0) : 0;
        for (let j = 0; j < chunks.length; j++) {
          const rows = JSON.parse(chunks[j].rows).map((x) => {
            const r = Object.assign({}, x);
            delete r.prevHost;
            delete r.prevPluginId;
            delete r.prevName;
            const h = E.canonHost(r.host, aliases);
            if (h && h !== String(r.host || "").toLowerCase()) r.host = h;
            /* the workspace's finding library (as importFold's libraryMatch): its text and severity for matching names */
            const lib = libOf(r.name);
            if (lib) {
              r.lib = lib.id;
              if (lib.desc) r.desc = lib.desc;
              if (lib.sol) r.sol = lib.sol;
              if (lib.sev) r.sev = lib.sev;
            }
            r.batch = id;
            r.key = r.key || E.fingerprint(r);
            r.id = r.id || "u" + id + "-" + n++;
            if (!newKeys.has(r.key)) newKeys.set(r.key, r.scanFp || false), newFirsts.push(r);
            else if (newKeys.get(r.key) !== false) newKeys.set(r.key, r.scanFp || false);
            return r;
          });
          /* one stored part per piece: a scan's first piece is part "<id>", the next "<id>#2"… (merged pieces go on) */
          const pk = partN ? id + "#" + (partN + 1) : String(id);
          partN++;
          await t("INSERT INTO vl_scan_parts (workspace, part, value) VALUES ($1, $2, $3)", [ws, pk, JSON.stringify(packPart(rows, null))]);
          runs.push([pk, rows.length]);
          rowsTotal += rows.length;
          await new Promise((ok) => setImmediate(ok));
        }
        batch.importedAt = at;
        if (merge) {
          const x = batches.find((y) => y.id === id);
          const u = (a, b2) => [...new Set((a || []).concat(b2 || []))];
          const sb = Object.assign({}, x.scopeBy || {});
          if (x.scopeBy || batch.scopeBy) for (const [k, l] of Object.entries(batch.scopeBy || {})) sb[k] = u(sb[k], l);
          Object.assign(x, {
            importedAt: at,
            tools: u(String(x.tools || "").split(" + ").filter(Boolean), String(batch.tools || "").split(" + ").filter(Boolean)).join(" + "),
            scope: u(x.scope, batch.scope),
            scopeBy: x.scopeBy || batch.scopeBy ? sb : undefined,
            full: x.full || batch.full,
            /* one partial file makes the merged scan partial: it can't prove fixes for the rest (D4) */
            partial: x.partial || batch.partial || undefined,
            notes: [x.notes, batch.notes].filter(Boolean).join(" · ") || undefined,
            files: u(x.files || (x.file ? [x.file] : []), batch.files),
            digests: u(x.digests, batch.digests),
            merged: true,
          });
          batches[batches.indexOf(x)] = Object.assign({}, x);
        } else {
          batch.id = id;
          batch.importedBy = ctx.user.username;
          batches.push(batch);
          scans++;
        }
      }
      const newHead = Object.assign({}, head, { seq, batches, runs });
      const version = await putVersioned("vl_stores", "name", ws, "scans", newHead, want, ctx.user, t);
      const versions = { scans: version };
      if (added.length) stores.aliases = aliases;
      /* new scan data after the report was approved sends it back to review (as in normal mode) */
      const eng = val("engagement");
      let engBack = false;
      if (rowsTotal && eng && eng.status === "Approved") {
        stores.engagement = Object.assign({}, eng, { status: "In review", approvedAt: "", approvedBy: "" });
        engBack = true;
      }
      /* VEX: statements sent, plus results the scanner marked false positive (one per finding), stored; then the stored
         list is applied to the new findings, and to every stored one when the list changed */
      const vex0 = val("vex") || [];
      const fpv = E.scanFpStatements([...newKeys].map(([key, scanFp]) => ({ key, scanFp })), vex0);
      const vexNew = vexIn.concat(fpv);
      const vexList = vexNew.length ? E.mergeVex(vex0, vexNew, at, "import") : vex0;
      let vexRes = null;
      if (vexList.length) {
        const govNow = stores.remediation || val("remediation") || {};
        const patch = E.applyVex(vexList, newFirsts, govNow);
        if (vexNew.length) {
          let after = "";
          for (;;) {
            const page = await t("SELECT key, row, text, kh FROM vl_findings WHERE workspace = $1 AND kh > $2 ORDER BY kh LIMIT 5000", [ws, after]);
            if (!page.length) break;
            /* keys and hosts as they are after this commit's move (vl_findings is rebuilt after it) */
            const fs = page.map((p) => {
              const r = Object.assign(JSON.parse(p.row), p.text ? { desc: JSON.parse(p.text).desc } : {});
              r.key = foldMap[r.key] || r.key;
              r.host = E.canonHost(r.host, aliases) || r.host;
              return r;
            });
            Object.assign(patch, Object.fromEntries(Object.entries(E.applyVex(vexList, fs, govNow)).filter(([k]) => !(k in patch))));
            after = page[page.length - 1].kh;
          }
        }
        if (Object.keys(patch).length) {
          stores.remediation = E.vexPatchGov(govNow, patch, isAdmin, ctx.user.username, at);
          vexRes = E.vexCounts(patch);
        }
      }
      if (vexNew.length) stores.vex = vexList;
      for (const n of Object.keys(stores)) if (!canWriteStore(ctx.user, n)) fail(403, "Your role (" + ctx.user.role + ") can't change " + n + ", which this import would change. Nothing was imported.");
      const govAudit = stores.remediation ? await checkedGov(t, ws, ctx.user, val("remediation"), stores.remediation, vexList) : [];
      for (const [n, v] of Object.entries(stores)) versions[n] = await putVersioned("vl_stores", "name", ws, n, v, st0[n] ? st0[n].version : 0, ctx.user, t);
      for (const a of govAudit) await log(a[0], a[1], a[2]);
      if (engBack) await log("REPORT", "New scan data after approval — report back to In review");
      await log("STORE_UPDATE", "Updated store scans (v" + version + "): " + scans + " scans, " + rowsTotal + " findings added");
      if (vexNew.length) await log("VEX", vexNew.length + " statements stored");
      if (vexRes) await log("VEX", vexRes.set + " findings marked not affected" + (isAdmin ? "" : " (sent for approval)") + " · " + vexRes.lifted + " lifted");
      for (const a of audit) await log(a.action, a.detail, a.ref);
      await t("DELETE FROM vl_uploads WHERE id = $1", [ctx.params.id]);
      return { body: { versions, entries, head: newHead, findings: rowsTotal, moved, vex: vexRes, notMerged } };
    }),
  );
  scheduleDerive(ws);
  return out;
});
/* what a backup (or the workspace now) holds, to catch a restore that would throw work away (D10); the scans store is
   counted from its head (runs) when it's stored in parts, so no rows are read */
function backupCounts(stores, evidenceSets, tables) {
  const sc = stores && stores.scans && typeof stores.scans === "object" ? stores.scans : {};
  const rem = stores && stores.remediation && typeof stores.remediation === "object" ? stores.remediation : {};
  const o = {
    findings: Array.isArray(sc.data) ? sc.data.length : Array.isArray(sc.runs) ? sc.runs.reduce((n, r) => n + (+(r && r[1]) || 0), 0) : 0,
    scans: Array.isArray(sc.batches) ? sc.batches.length : 0,
    decisions: Object.keys(rem).length,
    evidence: evidenceSets,
    "data sets": Object.keys(stores || {}).length,
  };
  if (tables) o.records = Object.values(tables).reduce((n, r) => n + (Array.isArray(r) ? r.length : 0), 0);
  return o;
}

/* a copy of the workspace as it is now (Data → Safety copies, newest 5 kept), the way back from a restore and from
   stored findings moved to new hosts or names (server/fold.mjs). Inside the caller's transaction, scans head locked.
   counts: what the list shows ({findings, decisions, …, reason?}); computed when not given */
async function takeSafety(t, ws, user, counts, id, at) {
  const sh = await workspaceHeader(t, ws);
  if (!counts || !("findings" in counts))
    counts = Object.assign(backupCounts(sh.stores, +(await t("SELECT count(*) AS n FROM vl_evidence WHERE workspace = $1", [ws]))[0].n), counts || {});
  id = id || randomUUID();
  await t("INSERT INTO vl_restore_safety (id, workspace, taken_at, taken_by, summary, backup, format) VALUES ($1,$2,$3,$4,$5,$6,3)", [
    id, ws, at || now(), user.username, JSON.stringify(counts), JSON.stringify(sh),
  ]);
  await t("INSERT INTO vl_restore_safety_parts (safety_id, kind, key, value) SELECT $1, 'part', part, value FROM vl_scan_parts WHERE workspace = $2", [id, ws]);
  await t("INSERT INTO vl_restore_safety_parts (safety_id, kind, key, value) SELECT $1, 'evidence', key, value FROM vl_evidence WHERE workspace = $2", [id, ws]);
  /* ponytail: newest 5 per workspace, enough to step back over a few bad restores or moves */
  await t("DELETE FROM vl_restore_safety WHERE workspace = $1 AND id NOT IN (SELECT id FROM vl_restore_safety WHERE workspace = $1 ORDER BY taken_at DESC, id LIMIT 5)", [ws]);
  return id;
}

/* a workspace backup without its scan rows and evidence: the scans store as stored (a head with runs, or an older
   whole document), triage/approval records, audit and access. qq: q, or a transaction's query for one snapshot */
async function workspaceHeader(qq, ws) {
  const stores = {};
  /* as the app reads them (cleanStore): a value stored before shapes were checked would make the backup unrestorable */
  for (const r of await qq("SELECT name, value FROM vl_stores WHERE workspace = $1 AND name NOT LIKE 'prefs@%'", [ws])) stores[r.name] = cleanStore(r.name, JSON.parse(r.value));
  /* who may open it, so a restore doesn't open a private workspace to everyone (D8) */
  const wsRow = (await qq("SELECT is_restricted FROM vl_workspaces WHERE name = $1", [ws]))[0];
  const members = (
    await qq("SELECT u.username FROM vl_workspace_members m JOIN vl_users u ON u.id = m.user_id WHERE m.workspace = $1 ORDER BY u.username", [ws])
  ).map((r) => r.username);
  /* triage, approvals, tickets, re-tests, scan records (D9); approval link hashes stay out */
  const tables = {};
  for (const [t, cols] of WS_TABLES) tables[t] = await qq(`SELECT ${cols.join(", ")} FROM ${t} WHERE workspace = $1 ORDER BY id`, [ws]);
  const auditEntries = await qq("SELECT * FROM vl_audit WHERE workspace = $1 ORDER BY seq ASC", [ws]);
  const archives = (
    await qq("SELECT source_workspace, exported_at, restored_at, restored_by, verified, head, entries FROM vl_audit_archive WHERE workspace = $1 ORDER BY restored_at", [ws])
  ).map((r) => Object.assign({}, r, { verified: !!+r.verified, entries: JSON.parse(r.entries) }));
  return {
    app: "VAPTLens",
    format: 3,
    workspace: ws,
    exportedAt: now(),
    access: { restricted: !!(wsRow && +wsRow.is_restricted) || members.length > 0, members },
    stores,
    tables,
    audit: { workspace: ws, entries: auditEntries.map((e) => Object.assign({}, e, { seq: +e.seq })) },
    auditArchives: archives,
    /* accounts and server settings are instance-wide: scripts/backup.mjs backs them up */
  };
}

/* the older backup form (format 2: one JSON document, scans as one document, evidence inline). Only for workspaces
   small enough to hold in memory: GET …/export?format=2 (older tools and the checks) */
const FORMAT2_MAX_BYTES = 128 * 1024 * 1024;
async function workspaceBackup(ws) {
  const big = (await q("SELECT coalesce(sum(length(value)), 0) AS n FROM vl_scan_parts WHERE workspace = $1", [ws]))[0];
  if (+big.n > FORMAT2_MAX_BYTES) fail(413, "This workspace is too big for the older one-document backup. Download the normal backup instead.");
  const b = await workspaceHeader(q, ws);
  b.format = 2;
  const sRow = (await q("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [ws]))[0];
  if (sRow) b.stores.scans = await scanLegacyValue(q, ws, sRow);
  const evidence = {};
  for (const r of await q("SELECT key, value FROM vl_evidence WHERE workspace = $1", [ws])) evidence[r.key] = JSON.parse(r.value);
  b.evidence = evidence;
  const out = { app: b.app, format: 2, workspace: b.workspace, exportedAt: b.exportedAt, access: b.access, stores: b.stores, evidence };
  return Object.assign(out, { tables: b.tables, audit: b.audit, auditArchives: b.auditArchives });
}

/* scale design stage 6, backup format 3 (newline-delimited JSON): line 1 is workspaceHeader; then one line per scan
   part {"part": key, "value": part} and per evidence set {"evidence": key, "value": items}; then
   {"end": true, "parts": n, "evidence": m, "sha256": h}. One line holds at most one part, so neither the server nor the
   browser ever holds the whole workspace, and a file cut short has no end line and is refused. sha256 (run-4 S3): of
   every line before the end line, each followed by "\n" (lineHash), so a file edited by hand is refused; older files
   without it are still read */
function lineHash() {
  const h = createHash("sha256");
  return {
    add(line) {
      const t = line.endsWith("\r") ? line.slice(0, -1) : line; /* a file saved with CRLF is the same file */
      if (t.trim()) h.update(t + "\n");
      return line;
    },
    hex: () => h.digest("hex"),
  };
}
function writeOut(res, s) {
  if (res.destroyed) throw new Error("the client went away");
  if (res.write(s)) return;
  return new Promise((ok, no) => {
    const gone = () => no(new Error("the client went away"));
    res.once("close", gone);
    res.once("drain", () => {
      res.off("close", gone);
      ok();
    });
  });
}
/* a stored JSON text on one line (they are written by JSON.stringify, which never breaks lines; checked anyway) */
const oneLine = (v) => (v.indexOf("\n") < 0 ? v : JSON.stringify(JSON.parse(v)));
/* src: { parts: [keys], part(k), evidence: [keys], ev(k) } → the backup's lines */
async function streamBackup(res, header, src, filename) {
  res.writeHead(200, {
    "Content-Type": "application/x-ndjson; charset=utf-8",
    "Content-Disposition": 'attachment; filename="' + filename + '"',
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  const lh = lineHash(),
    line = (s) => writeOut(res, lh.add(s) + "\n");
  await line(JSON.stringify(Object.assign({}, header, { format: 3, counts: { parts: src.parts.length, evidence: src.evidence.length } })));
  for (const k of src.parts) await line('{"part":' + JSON.stringify(k) + ',"value":' + oneLine(await src.part(k)) + "}");
  for (const k of src.evidence) await line('{"evidence":' + JSON.stringify(k) + ',"value":' + oneLine(await src.ev(k)) + "}");
  await writeOut(res, JSON.stringify({ end: true, parts: src.parts.length, evidence: src.evidence.length, sha256: lh.hex() }) + "\n");
}
/* a read-only snapshot for as long as the backup takes to send (a save meanwhile can't mix two versions in one file) */
function snapshot(fn) {
  return tx(async (t) => {
    await t("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
    await t("SET LOCAL idle_in_transaction_session_timeout = '30min'");
    await t("SET LOCAL statement_timeout = '10min'");
    return fn(t);
  });
}
const backupName = (ws, what) => "vaptlens-" + String(ws).replace(/[^A-Za-z0-9._-]+/g, "_") + "-" + what + "-" + now().slice(0, 10) + ".json";

route(
  "GET",
  "/api/workspaces/:ws/export",
  { roles: [ADMIN] },
  async (req, ctx) => {
    const ws = ctx.params.ws;
    await requireWorkspace(ws, ctx.user);
    const old = ctx.url.searchParams.get("format") === "2";
    const body = old ? await workspaceBackup(ws) : null;
    await appendAudit(ws, ctx.user, "BACKUP", ctx.user.username + " exported a full backup");
    if (old) return { body };
    return {
      stream: (res) =>
        snapshot(async (t) => {
          const header = await workspaceHeader(t, ws);
          const parts = (await t("SELECT part FROM vl_scan_parts WHERE workspace = $1 ORDER BY part", [ws])).map((r) => r.part);
          const evidence = (await t("SELECT key FROM vl_evidence WHERE workspace = $1 ORDER BY key", [ws])).map((r) => r.key);
          await streamBackup(res, header, {
            parts,
            evidence,
            part: async (k) => (await t("SELECT value FROM vl_scan_parts WHERE workspace = $1 AND part = $2", [ws, k]))[0].value,
            ev: async (k) => (await t("SELECT value FROM vl_evidence WHERE workspace = $1 AND key = $2", [ws, k]))[0].value,
          }, backupName(ws, "backup"));
        }),
    };
  },
);

/* server mode: the Executive Report's Findings ledger, every open finding riskiest first, streamed from one snapshot in
   pages of 2,000 (the page never holds the rows; the CSV cells are the browser's own, server/csv.mjs) */
route("GET", "/api/ws/:ws/export/ledger", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  const E = await import("./engine.bundle.mjs");
  const C = await import("./csv.mjs");
  return {
    stream: (res) =>
      snapshot(async (t) => {
        res.writeHead(200, {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="' + backupName(ws, "findings").replace(/\.json$/, ".csv") + '"',
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        });
        await writeOut(res, C.csvLine(C.LEDGER_HEAD));
        let i = 0,
          after = null;
        for (;;) {
          const page = await t(
            `SELECT row, text, team, coalesce(risk, -1)::float8 r, kh FROM vl_findings WHERE workspace = $1 AND active = 1
             ${after ? "AND (coalesce(risk, -1)::float8, kh) < ($2::float8, $3)" : ""} ORDER BY coalesce(risk, -1)::float8 DESC, kh DESC LIMIT 2000`,
            after ? [ws, after.r, after.kh] : [ws],
          );
          if (!page.length) break;
          let out = "";
          for (const p of page) {
            const x = Object.assign(JSON.parse(p.row), p.text ? JSON.parse(p.text) : {});
            out += C.csvLine(C.ledgerRow(x, i++, p.team, x.compliance || E.complianceOf(x)));
          }
          await writeOut(res, out);
          after = page[page.length - 1];
        }
      }),
  };
});

/* server mode: the evidence pack for auditors as a ZIP written while it is sent (server/zip.mjs), with the files and cells
   the browser's pack has (server/csv.mjs). Two steps: the page posts the weekly digest it wrote and gets a one-time id,
   then downloads GET …/:id by a link, so the file streams to disk and never sits in the page. ponytail: the ids live in
   this process's memory for 10 minutes; a second API process would need them in the database */
const evidenceJobs = new Map();
route("POST", "/api/ws/:ws/export/evidence", { limit: 2 * 1024 * 1024 }, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  for (const [k, v] of evidenceJobs) if (Date.now() - v.at > 600000) evidenceJobs.delete(k);
  const id = randomUUID();
  evidenceJobs.set(id, { ws, userId: ctx.user.id, digest: String((ctx.body && ctx.body.digest) || ""), at: Date.now() });
  return { body: { id } };
});
route("GET", "/api/ws/:ws/export/evidence/:id", {}, async (req, ctx) => {
  const { ws, id } = ctx.params;
  await requireWorkspace(ws, ctx.user);
  const job = evidenceJobs.get(id);
  if (!job || job.ws !== ws || job.userId !== ctx.user.id || Date.now() - job.at > 600000) fail(404, "That download link has expired. Start the evidence pack again.");
  evidenceJobs.delete(id);
  const E = await import("./engine.bundle.mjs");
  const C = await import("./csv.mjs");
  const S = await import("./screens.mjs");
  const { zipWriter } = await import("./zip.mjs");
  const st = {};
  for (const r of await q("SELECT name, value FROM vl_stores WHERE workspace = $1 AND name IN ('remediation', 'assets')", [ws])) st[r.name] = JSON.parse(r.value);
  const gov = st.remediation || {};
  const rd = await screenData(ws, "report", () => S.reportData(q, ws, E.days, E.localDay(), gov, st.assets || {}));
  const chain = await verifyAuditChain(ws);
  const today = E.localDay();
  E.setAS_OF(today);
  return {
    stream: (res) =>
      snapshot(async (t) => {
        const head = await t("SELECT value::jsonb -> 'batches' b FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [ws]);
        const batches = head[0] && Array.isArray(head[0].b) ? head[0].b : [];
        const d = (await t("SELECT latest, scan_order, scope FROM vl_derived WHERE workspace = $1", [ws]))[0] || {};
        const scope = d.scope ? JSON.parse(d.scope) : {},
          order = d.scan_order ? JSON.parse(d.scan_order) : [];
        res.writeHead(200, {
          "Content-Type": "application/zip",
          "Content-Disposition": 'attachment; filename="' + backupName(ws, "evidence-pack").replace(/\.json$/, ".zip") + '"',
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        });
        const z = zipWriter((b) => writeOut(res, b));
        await z.file(
          "README.txt",
          [
            "VAPTLens evidence pack",
            "Generated " + new Date().toISOString() + " by " + ctx.user.username + " (" + ctx.user.role + ")",
            "Workspace: " + ws,
            "As of: " + today,
            "Scans: " + batches.map((b) => b.label + " (" + b.date + ", " + b.tools + ")").join("; "),
            "Audit chain: " + (chain.ok ? "intact (" + chain.n + " entries)" : "BROKEN at entry " + chain.at + " — " + chain.reason),
            "",
            "Files:",
          ]
            .concat(C.PACK_FILES)
            .join("\r\n"),
        );
        await z.file(
          "findings-active.csv",
          (async function* () {
            yield C.csvLine(C.PACK_ACTIVE_HEAD);
            let after = null;
            for (;;) {
              const page = await t(
                `SELECT row, team, coalesce(risk, -1)::float8 r, kh FROM vl_findings WHERE workspace = $1 AND active = 1
                 ${after ? "AND (coalesce(risk, -1)::float8, kh) < ($2::float8, $3)" : ""} ORDER BY coalesce(risk, -1)::float8 DESC, kh DESC LIMIT 2000`,
                after ? [ws, after.r, after.kh] : [ws],
              );
              if (!page.length) return;
              let out = "";
              for (const p of page) {
                const x = JSON.parse(p.row),
                  g0 = gov[x.key] || {};
                out += C.csvLine(C.packActiveRow(x, { team: p.team, ticket: g0.ticket || null, status: g0.status || "To Do" }, x.compliance || E.complianceOf(x), C.openLife(x)));
              }
              yield out;
              after = page[page.length - 1];
            }
          })(),
        );
        /* each finding's history: its runs of [first scan, lifecycle, how many] back to one entry per scan */
        const historyOf = (meta) => {
          const h = [];
          for (const [b, lc, n] of meta.runs || []) {
            const i = order.findIndex((x) => String(x) === String(b));
            for (let j = 0; j < n && i >= 0 && i + j < order.length; j++) h.push([order[i + j], lc]);
          }
          return h;
        };
        await z.file(
          "findings-history.csv",
          (async function* () {
            yield C.csvLine(C.PACK_HISTORY_HEAD);
            let after = "";
            for (;;) {
              const page = await t("SELECT key, meta, kh FROM vl_findings WHERE workspace = $1 AND kh > $2 ORDER BY kh LIMIT 2000", [ws, after]);
              if (!page.length) return;
              let out = "";
              for (const p of page) {
                const m = JSON.parse(p.meta);
                m.history = historyOf(m);
                out += C.csvLine(C.packHistoryRow(p.key, m));
              }
              yield out;
              after = page[page.length - 1].kh;
            }
          })(),
        );
        const excKeys = Object.keys(gov).filter((k) => C.isException(gov[k]));
        const metaOf = {};
        for (let i = 0; i < excKeys.length; i += 2000)
          for (const r of await t("SELECT key, meta FROM vl_findings WHERE workspace = $1 AND kh = ANY(ARRAY(SELECT md5(x) FROM unnest($2::text[]) x))", [ws, excKeys.slice(i, i + 2000)]))
            metaOf[r.key] = JSON.parse(r.meta);
        await z.file(
          "exceptions.csv",
          C.csvLine(C.PACK_EXC_HEAD) +
            excKeys
              .map((k) => {
                const f = metaOf[k] || {};
                return C.csvLine(C.packExcRow(k, gov[k], f, E.govState(gov, k), f.lastBatch != null && String(f.lastBatch) === String(d.latest)));
              })
              .join(""),
        );
        await z.file("scans.csv", C.csvLine(C.PACK_SCANS_HEAD) + batches.map((b) => C.csvLine(C.packScanRow(b, (scope[String(b.id)] || []).length))).join(""));
        await z.file(
          "audit-log.csv",
          (async function* () {
            yield C.csvLine(C.PACK_AUDIT_HEAD);
            let after = 0;
            for (;;) {
              const page = await t("SELECT * FROM vl_audit WHERE workspace = $1 AND seq > $2 ORDER BY seq LIMIT 2000", [ws, after]);
              if (!page.length) return;
              yield page.map((r) => C.csvLine(C.packAuditRow(clientAuditEntry(r)))).join("");
              after = +page[page.length - 1].seq;
            }
          })(),
        );
        const risks = rd.top.slice(0, 10).map((x) => (typeof x.risk === "number" && isFinite(x.risk) ? x.risk : 0));
        await z.file("kpis.csv", C.packKpis(rd.metrics, Math.round(100 * (1 - risks.reduce((p, r) => p * (1 - (0.35 * r) / 100), 1)))).map(C.csvLine).join(""));
        await z.file("digest.md", job.digest);
        let evAfter = "";
        for (;;) {
          const ev = await t("SELECT key, value FROM vl_evidence WHERE workspace = $1 AND key > $2 ORDER BY key LIMIT 20", [ws, evAfter]);
          if (!ev.length) break;
          for (const r of ev) {
            const list = JSON.parse(r.value);
            for (const [i, e] of (Array.isArray(list) ? list : []).entries()) {
              const b64 = String((e && e.url) || "").split(",")[1];
              if (b64) await z.file(C.packEvidenceName(r.key, i), Buffer.from(b64, "base64"));
            }
          }
          evAfter = ev[ev.length - 1].key;
        }
        await z.end();
      }),
  };
});

/* safety copies taken before restores (D10): listed and downloaded like a backup, restored the normal way */
route("GET", "/api/workspaces/:ws/safety", { roles: [ADMIN] }, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  const rows = await q("SELECT id, taken_at, taken_by, summary FROM vl_restore_safety WHERE workspace = $1 ORDER BY taken_at DESC", [ctx.params.ws]);
  return { body: rows.map((r) => { const c = JSON.parse(r.summary); return { id: r.id, takenAt: r.taken_at, takenBy: r.taken_by, counts: c, reason: c.reason || "before a restore" }; }) };
});
route("GET", "/api/workspaces/:ws/safety/:id", { roles: [ADMIN] }, async (req, ctx) => {
  const ws = ctx.params.ws,
    id = ctx.params.id;
  await requireWorkspace(ws, ctx.user);
  const r = (await q("SELECT format FROM vl_restore_safety WHERE workspace = $1 AND id = $2", [ws, id]))[0];
  if (!r) fail(404, "That safety copy is gone.");
  await appendAudit(ws, ctx.user, "BACKUP", ctx.user.username + " downloaded the safety copy taken before a restore (" + id + ")");
  /* one taken before stage 6 is a whole format-2 backup in one text, sent as stored */
  if (+r.format === 2) {
    const b2 = JSON.parse((await q("SELECT backup FROM vl_restore_safety WHERE id = $1", [id]))[0].backup);
    if (b2 && b2.stores) cleanStores(b2.stores); /* a copy taken before shapes were checked restores too */
    return { body: b2 };
  }
  return {
    stream: (res) =>
      snapshot(async (t) => {
        const row = (await t("SELECT backup FROM vl_restore_safety WHERE id = $1", [id]))[0];
        if (!row) throw new HttpError(404, "That safety copy is gone.");
        const keys = async (kind) => (await t("SELECT key FROM vl_restore_safety_parts WHERE safety_id = $1 AND kind = $2 ORDER BY key", [id, kind])).map((x) => x.key);
        const one = async (kind, k) => (await t("SELECT value FROM vl_restore_safety_parts WHERE safety_id = $1 AND kind = $2 AND key = $3", [id, kind, k]))[0].value;
        const hd = JSON.parse(row.backup);
        if (hd && hd.stores) cleanStores(hd.stores); /* a copy taken before shapes were checked restores too */
        await streamBackup(res, hd, {
          parts: await keys("part"),
          evidence: await keys("evidence"),
          part: (k) => one("part", k),
          ev: (k) => one("evidence", k),
        }, backupName(ws, "safety-copy"));
      }),
  };
});

/* a request body's lines, one at a time (each at most max bytes); reading stops when the caller stops, and the
   rest can still be drained with req.resume() so an error answer reaches the client */
async function* bodyLines(req, max) {
  let parts = [],
    size = 0;
  const tooBig = () => new HttpError(413, "A line of this file is too large: the server accepts up to " + Math.round(max / 1048576) + " MB per line.");
  for (;;) {
    const c = req.read();
    if (c === null) {
      if (req.readableEnded) break;
      await new Promise((ok, no) => {
        const done = (e) => {
          req.off("readable", done);
          req.off("end", done);
          req.off("error", bad);
          req.off("close", closed);
          ok();
        };
        const bad = (e) => {
          done();
          no(e);
        };
        const closed = () => (req.readableEnded ? done() : bad(new HttpError(400, "The upload stopped before the end of the file.")));
        req.on("readable", done);
        req.on("end", done);
        req.on("error", bad);
        req.on("close", closed);
      });
      continue;
    }
    let start = 0,
      i;
    while ((i = c.indexOf(10, start)) >= 0) {
      size += i - start;
      if (size > max) throw tooBig();
      parts.push(c.subarray(start, i));
      yield Buffer.concat(parts).toString("utf8");
      parts = [];
      size = 0;
      start = i + 1;
    }
    if (start < c.length) {
      size += c.length - start;
      if (size > max) throw tooBig();
      parts.push(c.subarray(start));
    }
  }
  if (size) yield Buffer.concat(parts).toString("utf8");
}

const isPlainObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const EVIDENCE_IMAGE_RE = /^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/;
function checkEvidenceItems(items) {
  if (items.length > 50) fail(400, "Imported evidence list too long (max 50 items).");
  for (const item of items) {
    if (!isPlainObj(item)) fail(400, "Invalid imported evidence item format.");
    if (typeof item.url !== "string" || !EVIDENCE_IMAGE_RE.test(item.url)) fail(400, "Invalid imported evidence image URL.");
  }
}
/* one scan part of a backup: rows of the scan its key names (a scan's later pieces are "<id>#2"…), links well formed */
function checkPartValue(k, p) {
  const broken = "Every finding and every scan has to be an object; empty or broken entries are refused.";
  if (!isPlainObj(p) || !Array.isArray(p.data)) fail(400, "A scan's part has to be an object with a data list.");
  const scan = k.split("#")[0];
  for (const r of p.data) {
    if (!isPlainObj(r)) fail(400, broken);
    if (scanPartKey(r) !== scan) fail(400, "A finding was sent in another scan's part.");
  }
  if (p.links !== undefined) {
    if (!Array.isArray(p.links) || p.links.some((u) => typeof u !== "string")) fail(400, "The scan data's link list has to be a list of links.");
    const n = p.links.length;
    if (p.data.some((r) => Array.isArray(r.refs) && r.refs.some((i) => typeof i === "number" && !(Number.isInteger(i) && i >= 0 && i < n))))
      fail(400, "A finding refers to a link that isn't in the scan data's link list.");
  }
}

/* a restore's first step: the backup checked and staged (any format; format 3 read line by line, never whole). The
   header (everything but scan rows and evidence) is kept in the staging upload's meta; returns its id */
async function stageRestore(ws, user, b, lines, lh = null) {
  if (!isPlainObj(b) || b.app !== "VAPTLens" || (b.format !== 2 && b.format !== 3) || !isPlainObj(b.stores))
    fail(400, "This isn't a VAPTLens backup (format 2 or 3).");
  for (const n of Object.keys(b.stores))
    if (STORE_NAMES.includes(n) && n !== "scans" && n !== "prefs")
      try {
        checkStoreShape(n, b.stores[n], null);
      } catch (e) {
        if (e instanceof HttpError) e.message = "The backup's " + n + " store isn't in the shape VAPTLens reads, so nothing was restored. " + e.message;
        throw e;
      }
  await q("DELETE FROM vl_uploads WHERE created_at < $1", [new Date(Date.now() - UPLOAD_TTL_MS).toISOString()]);
  const id = randomUUID();
  await q("INSERT INTO vl_uploads (id, workspace, user_id, created_at, kind) VALUES ($1, $2, $3, $4, 'restore')", [id, ws, user.id, now()]);
  try {
    const put = async (kind, key, value) => {
      const r = await q("INSERT INTO vl_restore_staging (upload_id, kind, key, value) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING 1", [id, kind, key, value]);
      if (!r.length) fail(400, "The backup holds the same " + (kind === "part" ? "scan part" : "evidence set") + " twice: the file may be damaged.");
    };
    const rowsIn = new Map();
    let evidenceIn = 0;
    if (b.stores.scans != null && !isSplitScans(b.stores.scans)) {
      /* a whole scans document (format 2, or a head stored whole before R-1): split into parts here */
      const sc = b.stores.scans;
      checkScansShape(sc);
      const sp = splitScans(sc);
      for (const [k, v] of sp.parts) await put("part", k, v);
      for (const [k, n] of sp.head.runs) rowsIn.set(k, (rowsIn.get(k) || 0) + n);
      b.stores.scans = sp.head;
    } else if (b.stores.scans != null) {
      const sc = b.stores.scans;
      if (!Array.isArray(sc.batches || []) || (sc.batches || []).some((x) => !isPlainObj(x)))
        fail(400, "Every finding and every scan has to be an object; empty or broken entries are refused.");
      if (sc.runs.some((x) => !Array.isArray(x) || x.length !== 2 || typeof x[0] !== "string" || !Number.isInteger(x[1]) || x[1] < 1))
        fail(400, "The scan data's order (runs) has to be a list of [scan, rows].");
    }
    const ev = isPlainObj(b.evidence) ? b.evidence : {};
    for (const k of Object.keys(ev))
      if (isValidKey(k) && Array.isArray(ev[k])) {
        checkEvidenceItems(ev[k]);
        await put("evidence", k, JSON.stringify(ev[k]));
        evidenceIn++;
      }
    delete b.evidence;
    if (b.format === 3) {
      let end = null,
        partLines = 0;
      for await (const line of lines) {
        if (!line.trim()) continue;
        if (end) fail(400, "The backup has data after its end line: the file may be damaged.");
        if (lh && !/^\s*\{\s*"end"\s*:/.test(line)) lh.add(line);
        let o;
        try {
          o = JSON.parse(line);
        } catch (e) {
          fail(400, "A line of the backup isn't valid JSON: the file may be damaged or cut short. Nothing was restored.");
        }
        if (!isPlainObj(o)) fail(400, "A line of the backup isn't a scan part, an evidence set or its end.");
        if (typeof o.part === "string") {
          /* "" is the part of rows that name no scan */
          checkPartValue(o.part, o.value);
          await put("part", o.part, JSON.stringify(o.value));
          rowsIn.set(o.part, o.value.data.length);
          partLines++;
        } else if (typeof o.evidence === "string") {
          if (!isValidKey(o.evidence) || !Array.isArray(o.value)) fail(400, "Invalid imported evidence set.");
          checkEvidenceItems(o.value);
          await put("evidence", o.evidence, JSON.stringify(o.value));
          evidenceIn++;
        } else if (o.end === true) end = o;
        else fail(400, "A line of the backup isn't a scan part, an evidence set or its end.");
      }
      if (!end || end.parts !== partLines || end.evidence !== evidenceIn)
        fail(400, "The backup file is cut short or damaged (its end line is missing or doesn't match what came before). Nothing was restored.");
      /* a backup from before S3 has no checksum: read as before */
      if (end.sha256 !== undefined && (!lh || typeof end.sha256 !== "string" || end.sha256 !== lh.hex()))
        fail(400, "The backup file was changed after it was written (its checksum doesn't match). Nothing was restored.");
    }
    /* the scan order and the parts must agree exactly: no row dropped, none made up */
    const head = b.stores.scans;
    const total = new Map();
    for (const [k, n] of head && isSplitScans(head) ? head.runs : []) total.set(k, (total.get(k) || 0) + n);
    for (const k of new Set([...total.keys(), ...rowsIn.keys()]))
      if ((total.get(k) || 0) !== (rowsIn.get(k) || 0))
        fail(400, "The backup's scan order doesn't match its scan parts (part " + k + "): the file may be damaged. Nothing was restored.");
    await q("UPDATE vl_uploads SET meta = $2 WHERE id = $1", [id, JSON.stringify(b)]);
    return id;
  } catch (e) {
    await q("DELETE FROM vl_uploads WHERE id = $1", [id]);
    throw e;
  }
}

/* restore (admin). Body: a backup file of any format, sent as it is (format 3 is read line by line); or, after a 409
   restore_shrinks, {"staged": id, "allowShrink": true} to restore the file already sent without sending it again */
route(
  "POST",
  "/api/workspaces/:ws/import",
  { roles: [ADMIN], rawBody: true },
  async (req, ctx) => {
    const ws = ctx.params.ws;
    try {
      await requireWorkspace(ws, ctx.user);
      const lines = bodyLines(req, MAX_RESTORE_BYTES);
      const first = await lines.next();
      if (first.done) fail(400, "This isn't a VAPTLens backup (format 2 or 3).");
      const lh = lineHash();
      lh.add(first.value);
      let b;
      try {
        b = JSON.parse(first.value);
        first.value = null; /* a format-2 file's text isn't kept while its rows are staged */
      } catch (e) {
        /* a format-2 file written over several lines (pretty-printed): read whole, within the older size limit */
        let text = first.value,
          size = Buffer.byteLength(text);
        for await (const l of lines) {
          size += Buffer.byteLength(l) + 1;
          if (size > MAX_RESTORE_BYTES) fail(413, "Too large to send: the server accepts up to " + Math.round(MAX_RESTORE_BYTES / 1024) + " KB here.");
          text += "\n" + l;
        }
        try {
          b = JSON.parse(text);
        } catch (e2) {
          fail(400, "Body isn't valid JSON");
        }
      }
      let id;
      if (isPlainObj(b) && typeof b.staged === "string" && b.app === undefined) {
        const u = (await q("SELECT workspace, user_id, kind FROM vl_uploads WHERE id = $1", [b.staged]))[0];
        if (!u || u.kind !== "restore" || u.workspace !== ws || u.user_id !== ctx.user.id)
          fail(404, "The backup sent before has expired. Choose the file again.");
        id = b.staged;
      } else id = await stageRestore(ws, ctx.user, b, lines, lh);
      return { body: await applyRestore(ws, id, isPlainObj(b) && b.allowShrink === true, ctx) };
    } catch (e) {
      /* the rest of the body is read and dropped, so the error answer reaches the client */
      req.resume();
      throw e;
    }
  },
);

/* a staged restore applied: the backup's decisions reopened as requests, access never widened, the D10 check, a
   safety copy of the workspace as it is, then everything replaced in one transaction */
async function applyRestore(ws, id, allowShrink, ctx) {
  const up = (await q("SELECT meta FROM vl_uploads WHERE id = $1", [id]))[0];
  if (!up || !up.meta) fail(404, "The backup sent before has expired. Choose the file again.");
  const b = JSON.parse(up.meta);
  const names = Object.keys(b.stores).filter((n) => STORE_NAMES.includes(n) && n !== "prefs");
  const evCount = +(await q("SELECT count(*) AS n FROM vl_restore_staging WHERE upload_id = $1 AND kind = 'evidence'", [id]))[0].n;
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
    /* access (D8): a restore never opens a workspace wider than it is. The backup's members who still have an
       account are added back; a backup without a member list makes an open workspace administrators-only */
    const acc = b.access && typeof b.access === "object" ? b.access : null;
    const wantNames = acc && Array.isArray(acc.members) ? acc.members.filter((x) => typeof x === "string").slice(0, 1000) : [];
    const found = wantNames.length
      ? await q("SELECT id, username FROM vl_users WHERE username = ANY($1::text[])", [wantNames])
      : [];
    const curAccess = (await q("SELECT is_restricted FROM vl_workspaces WHERE name = $1", [ws]))[0];
    const curMembers = await q("SELECT 1 FROM vl_workspace_members WHERE workspace = $1 LIMIT 1", [ws]);
    const wasOpen = !(curAccess && +curAccess.is_restricted) && !curMembers.length;
    const restrict = acc ? !!acc.restricted || wantNames.length > 0 : wasOpen;
    const missing = wantNames.filter((n) => !found.some((u) => u.username === n));
    let accessNote = "";
    if (!acc && wasOpen) accessNote = "The backup has no member list, so this workspace is now open only to administrators. Add members, or open it to everyone, under Workspaces.";
    else if (missing.length) accessNote = missing.length + " member" + (missing.length === 1 ? "" : "s") + " from the backup have no account here (" + missing.slice(0, 5).join(", ") + (missing.length > 5 ? ", …" : "") + "); add them under Workspaces once they do.";
    /* D9: workspace tables. An older backup without them leaves the target's rows as they are */
    const clean = (v) => (v === undefined ? null : v); /* NUL characters are dropped by the query adapter */
    const tablesIn = b.tables && typeof b.tables === "object" && !Array.isArray(b.tables) ? b.tables : null;
    const idMap = {};
    const plan = [];
    const nowIso = now();
    if (tablesIn) {
      for (const [t, cols] of WS_TABLES) {
        idMap[t] = new Map();
        for (const r of Array.isArray(tablesIn[t]) ? tablesIn[t] : [])
          if (r && typeof r === "object" && r.id != null) idMap[t].set(String(r.id), randomUUID());
      }
      for (const [t, cols] of WS_TABLES) {
        const rows = [];
        for (const r of Array.isArray(tablesIn[t]) ? tablesIn[t] : []) {
          if (!r || typeof r !== "object" || r.id == null) continue;
          const o = {};
          for (const c of cols) o[c] = clean(r[c]);
          o.id = idMap[t].get(String(r.id));
          for (const [c, ref] of Object.entries(WS_REFS))
            if (c in o && o[c] != null) o[c] = idMap[ref].get(String(o[c])) || (ref === "vl_scans" && c === "result_scan_id" ? o[c] : null);
          if (t === "vl_approvals") {
            /* links mailed by the old system must not work here: pending ones come back expired, to be re-sent */
            o.approve_token_hash = randomBytes(32).toString("hex");
            o.reject_token_hash = randomBytes(32).toString("hex");
            o.secondary_approve_token_hash = null;
            o.secondary_reject_token_hash = null;
            o.token_expires_at = "1970-01-01T00:00:00.000Z";
            if (o.status === "pending" || o.status === "escalated") o.status = "expired";
          }
          /* a re-test already past due doesn't mail anyone by itself; it waits as due */
          if (t === "vl_retests" && o.status === "scheduled" && o.due_at && String(o.due_at) < nowIso) o.status = "due";
          /* a child whose parent isn't in the backup is skipped instead of failing the whole restore */
          if (["vl_redacted_findings"].includes(t) && !o.scan_id) continue;
          if (["vl_triage_results", "vl_agent_runs"].includes(t) && !o.run_id) continue;
          if (["vl_tickets", "vl_retests"].includes(t) && !o.approval_id) continue;
          rows.push(o);
        }
        plan.push([t, rows]);
      }
    }
    /* the backup's audit chain is checked and kept as history; the live chain only records the restore */
    const archivesIn = [];
    if (b.audit && typeof b.audit === "object" && Array.isArray(b.audit.entries) && b.audit.entries.length) {
      const entries = b.audit.entries.filter((e) => e && typeof e === "object").map((e) => Object.assign({}, e, { seq: +e.seq }));
      const v = verifyChainRows(entries);
      archivesIn.push({ source_workspace: String(b.audit.workspace || entries[0].workspace || "?"), exported_at: b.exportedAt || null, verified: v.ok, head: v.ok ? v.head : null, entries, fresh: true });
    }
    for (const a of Array.isArray(b.auditArchives) ? b.auditArchives : [])
      if (a && typeof a === "object" && Array.isArray(a.entries))
        archivesIn.push({ source_workspace: String(a.source_workspace || "?"), exported_at: a.exported_at || null, verified: !!a.verified && verifyChainRows(a.entries.map((e) => Object.assign({}, e, { seq: +e.seq }))).ok, head: a.head || null, entries: a.entries });
    /* D10: a backup holding less than the workspace (empty, cut down, or simply older) is restored only once
       the user has seen what would go; either way the workspace as it is now is kept as a safety copy */
    const nowHead = await workspaceHeader(q, ws);
    const nowEv = +(await q("SELECT count(*) AS n FROM vl_evidence WHERE workspace = $1", [ws]))[0].n;
    const nowCounts = backupCounts(nowHead.stores, nowEv, tablesIn ? nowHead.tables : null);
    const bkStores = {};
    for (const n of names) bkStores[n] = b.stores[n];
    const bkCounts = backupCounts(bkStores, evCount, tablesIn ? Object.fromEntries(plan) : null);
    const loses = Object.keys(bkCounts).filter((k) => bkCounts[k] < nowCounts[k]);
    if (loses.length && !allowShrink)
      fail(409, "This backup holds less than the workspace has now (" + loses.map((k) => k + " " + bkCounts[k] + " instead of " + nowCounts[k]).join(", ") + "). Check the numbers and confirm to restore it anyway.", {
        code: "restore_shrinks",
        current: nowCounts,
        backup: bkCounts,
        staged: id,
      });
    const hasContent = nowCounts.findings || nowCounts.decisions || nowCounts.evidence || nowCounts.records || nowCounts["data sets"];
    const safetyId = hasContent ? randomUUID() : null;
    const t0 = now();
    await tx(async (t) => {
      /* moving a big workspace's rows takes longer than an ordinary request's statements */
      await t("SET LOCAL statement_timeout = '15min'");
      if (safetyId) {
        /* the scans head locked first (as a save does), so the copied head and parts are one version */
        await t("SELECT 1 FROM vl_stores WHERE workspace = $1 AND name = 'scans' FOR UPDATE", [ws]);
        await takeSafety(t, ws, ctx.user, nowCounts, safetyId, t0);
      }
      if (restrict) await t("UPDATE vl_workspaces SET is_restricted = 1 WHERE name = $1", [ws]);
      if (tablesIn) {
        for (const [tn] of WS_TABLES.slice().reverse()) await t(`DELETE FROM ${tn} WHERE workspace = $1`, [ws]);
        for (const [tn, rows] of plan)
          for (const o of rows) {
            const cols = Object.keys(o);
            await t(
              `INSERT INTO ${tn} (workspace, ${cols.join(", ")}) VALUES ($1, ${cols.map((_, i) => "$" + (i + 2)).join(", ")})`,
              [ws, ...cols.map((c) => o[c])],
            );
          }
      }
      for (const a of archivesIn)
        await t(
          "INSERT INTO vl_audit_archive (id, workspace, source_workspace, exported_at, restored_at, restored_by, verified, head, entries) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
          [randomUUID(), ws, a.source_workspace, a.exported_at, t0, ctx.user.username, a.verified ? 1 : 0, a.head, JSON.stringify(a.entries)],
        );
      for (const u of found)
        await t(
          "INSERT INTO vl_workspace_members (workspace, user_id, added_at, added_by) VALUES ($1, $2, $3, $4) ON CONFLICT (workspace, user_id) DO NOTHING",
          [ws, u.id, t0, ctx.user.username],
        );
      await t("DELETE FROM vl_stores WHERE workspace = $1 AND name NOT LIKE 'prefs@%'", [ws]);
      await t("DELETE FROM vl_evidence WHERE workspace = $1", [ws]);
      await t("DELETE FROM vl_scan_parts WHERE workspace = $1", [ws]);
      for (const n of names) {
        await t("INSERT INTO vl_stores (workspace, name, value, version, updated_at, updated_by) VALUES ($1,$2,$3,1,$4,$5)", [
          ws, n, JSON.stringify(b.stores[n] === undefined ? null : b.stores[n]), t0, ctx.user.username,
        ]);
        if (n === "scans")
          await t("INSERT INTO vl_scan_parts (workspace, part, value) SELECT $1, key, value FROM vl_restore_staging WHERE upload_id = $2 AND kind = 'part'", [ws, id]);
      }
      await t(
        "INSERT INTO vl_evidence (workspace, key, value, version, updated_at, updated_by) SELECT $1, key, value, 1, $3, $4 FROM vl_restore_staging WHERE upload_id = $2 AND kind = 'evidence'",
        [ws, id, t0, ctx.user.username],
      );
      await t("DELETE FROM vl_uploads WHERE id = $1", [id]);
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
        evCount +
        " evidence sets" +
        (demoted ? ", " + demoted + " approvals reopened as requests" : "") +
        (found.length ? ", " + found.length + " members restored" : "") +
        (tablesIn ? ", " + plan.reduce((n, [, rows]) => n + rows.length, 0) + " triage, approval, ticket, re-test and scan records" : ", no triage or approval records in this backup (kept what was here)") +
        archivesIn
          .filter((a) => a.fresh)
          .map((a) => "; audit history of " + a.source_workspace + ": " + a.entries.length + " entries, " + (a.verified ? "chain verified, head " + String(a.head).slice(0, 12) : "chain NOT verified") + ", kept as archive")
          .join("") +
        ")" +
        (loses.length ? ". Confirmed although it holds less: " + loses.map((k) => k + " " + bkCounts[k] + " instead of " + nowCounts[k]).join(", ") : "") +
        (safetyId ? ". Safety copy of the workspace before the restore: " + safetyId : "") +
        (accessNote ? ". " + accessNote : ""),
    );
    const out = { ok: true, stores: names.length, evidence: evCount };
    if (safetyId) out.safetyId = safetyId;
    if (tablesIn) out.records = Object.fromEntries(plan.map(([tn, rows]) => [tn.replace(/^vl_/, ""), rows.length]));
    else out.recordsKept = true;
    if (archivesIn.length) out.auditArchived = archivesIn.map((a) => ({ from: a.source_workspace, entries: a.entries.length, verified: a.verified }));
    if (demoted) out.demoted = demoted;
    if (accessNote) out.accessNote = accessNote;
    scheduleDerive(ws);
    return out;
}

/* scale design stage 5: a workspace past maxRows stored findings is shown from the server: the browser gets the scans
   head (scan list, row order) and no rows. The head (with runs) lets it rename or delete a scan without sending rows */
async function scanHeadText(qq, ws, row, maxRows) {
  if (!maxRows) return null;
  const d = JSON.parse(row.value);
  if (!d || typeof d !== "object" || Array.isArray(d)) return null;
  if (isSplitScans(d)) {
    const n = d.runs.reduce((a, r) => a + r[1], 0);
    return n > maxRows ? row.value.slice(0, -1) + ',"big":true,"rows":' + n + "}" : null;
  }
  const n = Array.isArray(d.data) ? d.data.length : 0;
  if (n <= maxRows) return null;
  return JSON.stringify(Object.assign(splitScans(d).head, { big: true, rows: n }));
}
/* scale design: is the server's view of this workspace's findings built from what's stored now? */
async function derivedStatus(ws) {
  const d = (await q("SELECT built_from, built_at, as_of, findings, raw_rows, ms, error FROM vl_derived WHERE workspace = $1", [ws]))[0];
  const now = {};
  for (const r of await q("SELECT name, version FROM vl_stores WHERE workspace = $1 AND name = ANY($2::text[])", [ws, DERIVED_FROM])) now[r.name] = +r.version;
  const from = d ? JSON.parse(d.built_from) : null;
  /* SLA ages and expiring acceptances move with the date: a build is current for the day it was made */
  const t = new Date(),
    today = t.getFullYear() + "-" + String(t.getMonth() + 1).padStart(2, "0") + "-" + String(t.getDate()).padStart(2, "0");
  const current = !!from && from.derive === DERIVE_VERSION && d.as_of === today && DERIVED_FROM.every((n) => (from[n] || 0) === (now[n] || 0));
  const st = deriveState();
  return {
    built: !!d,
    current,
    building: st.running === ws || st.queued.includes(ws),
    builtAt: d ? d.built_at : null,
    asOf: d ? d.as_of : null,
    findings: d ? d.findings : 0,
    rawRows: d ? d.raw_rows : 0,
    ms: d ? d.ms : null,
  };
}
route("GET", "/api/ws/:ws/derived", {}, async (req, ctx) => {
  await requireWorkspace(ctx.params.ws, ctx.user);
  /* ?wait=1: answer once the builds queued for it are done (tests; a screen that must not show the previous build) */
  if (ctx.url.searchParams.get("wait") === "1") await deriveIdle(ctx.params.ws);
  return { body: await derivedStatus(ctx.params.ws) };
});
/* ---------- scale design stage 3: the findings, counted, filtered and paged on the server ---------- */
const SEV_NAMES = ["critical", "high", "medium", "low", "info"];
/* the finding states screens list: active (App's open list), parked (fp/accepted), fixed (neither), all */
const STATE_SQL = { active: "active = 1", parked: "parked = 1", fixed: "active = 0 AND parked = 0", all: "TRUE" };
/* sort keys: a column (and a tie-break that keeps pages stable) */
const SORT_SQL = {
  risk: "risk DESC NULLS LAST, kh",
  sev: "sev_rank DESC, risk DESC NULLS LAST, kh",
  first_seen: "first_seen, kh",
  last_seen: "last_seen DESC, kh",
  name: "name, kh",
  host: "host, kh",
  /* SLA & RACI's breached list: severity first, then most days late */
  sla: "sev_rank DESC, days_left NULLS LAST, kh",
  /* the SLA calendar: soonest due first */
  due: "days_left NULLS LAST, kh",
};
/* filters from the query string → SQL with $ params after the workspace ($1) */
function findingFilters(sp) {
  const where = ["workspace = $1"],
    params = [];
  const add = (sql, v) => {
    params.push(v);
    where.push(sql.replace("?", "$" + (params.length + 1)));
  };
  const state = sp.get("state") || "active";
  if (!STATE_SQL[state]) fail(400, "state is one of " + Object.keys(STATE_SQL).join(", ") + ".");
  where.push(STATE_SQL[state]);
  const sev = (sp.get("sev") || "").split(",").filter(Boolean);
  if (sev.some((x) => !SEV_NAMES.includes(x))) fail(400, "sev is a list of " + SEV_NAMES.join(", ") + ".");
  if (sev.length) add("sev = ANY(?::text[])", sev);
  if (sp.get("host")) add("md5(host) = md5(?)", sp.get("host"));
  if (sp.get("tool")) add("tool = ?", sp.get("tool"));
  if (sp.get("kev") === "1") where.push("kev = 1");
  if (sp.get("breached") === "1") where.push("breached = 1");
  for (const f of ["eol", "zeroday", "at_risk"]) if (sp.get(f) === "1") where.push(f + " = 1");
  if (sp.get("unassigned") === "1") where.push("assigned = 0");
  /* SLA calendar weeks: days left from today */
  if (sp.get("dl_min") != null && isFinite(+sp.get("dl_min"))) add("days_left >= ?::real", +sp.get("dl_min"));
  if (sp.get("dl_max") != null && isFinite(+sp.get("dl_max"))) add("days_left <= ?::real", +sp.get("dl_max"));
  const text = (sp.get("q") || "").trim().slice(0, 200);
  /* search: name, host and key, lowercased once at build time */
  if (text) add("search LIKE ?", "%" + text.toLowerCase().replace(/[\\%_]/g, (c) => "\\" + c) + "%");
  return { where: where.join(" AND "), params };
}
route("GET", "/api/ws/:ws/findings", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  const sp = ctx.url.searchParams;
  const { where, params } = findingFilters(sp);
  const sort = SORT_SQL[sp.get("sort") || "risk"];
  if (!sort) fail(400, "sort is one of " + Object.keys(SORT_SQL).join(", ") + ".");
  const limit = Math.min(500, Math.max(1, +sp.get("limit") || 50)),
    offset = Math.max(0, +sp.get("offset") || 0);
  /* ?light=1: key, name, severity, host and team of every match (up to 50,000), for an action over all of them (SLA &
     RACI's dispatch of unassigned criticals) without their rows */
  if (sp.get("light") === "1") {
    const lr = await q(`SELECT key, name, sev, host, port, team, risk, days_left "daysLeft", sla_days "slaDays" FROM vl_findings WHERE ${where} ORDER BY ${sort} LIMIT 50001`, [ws, ...params]);
    return { body: { rows: lr.slice(0, 50000), more: lr.length > 50000 } };
  }
  /* the page's keys first (small columns, in index order), then only those rows: sorting 200,000 rows with their JSON to
     skip them took 30 s */
  const [rows, total] = await Promise.all([
    q(
      `WITH page AS (SELECT kh, row_number() OVER () n FROM (SELECT kh FROM vl_findings WHERE ${where} ORDER BY ${sort} LIMIT ${limit} OFFSET ${offset}) k)
       SELECT f.row FROM page JOIN vl_findings f ON f.workspace = $1 AND f.kh = page.kh ORDER BY page.n`,
      [ws, ...params],
    ),
    q(`SELECT count(*)::int n FROM vl_findings WHERE ${where}`, [ws, ...params]),
  ]);
  return { json: '{"total":' + total[0].n + ',"offset":' + offset + ',"rows":[' + rows.map((r) => r.row).join(",") + '],"status":' + JSON.stringify(await derivedStatus(ws)) + "}" };
});
/* one finding: its row with the long fields, and its history scan by scan */
route("GET", "/api/ws/:ws/findings/:key", {}, async (req, ctx) => {
  const { ws, key } = ctx.params;
  await requireWorkspace(ws, ctx.user);
  const r = (await q("SELECT row, text, meta FROM vl_findings WHERE workspace = $1 AND kh = md5($2)", [ws, key]))[0];
  if (!r) fail(404, "No such finding in this workspace (or it isn't worked out yet).");
  const row = Object.assign(JSON.parse(r.row), r.text ? JSON.parse(r.text) : {}),
    meta = JSON.parse(r.meta);
  /* runs of [first scan, lifecycle, how many] back to one entry per scan, in scan order */
  const d = (await q("SELECT scan_order FROM vl_derived WHERE workspace = $1", [ws]))[0];
  const order = d ? JSON.parse(d.scan_order) : [];
  const history = [];
  for (const [b, lc, n] of meta.runs || []) {
    const i = order.findIndex((x) => String(x) === String(b));
    for (let j = 0; j < n && i + j < order.length; j++) history.push([order[i + j], lc]);
  }
  delete meta.runs;
  meta.history = history;
  return { body: { row, finding: meta } };
});
/* what the header and the dashboard count: the open list's size, severities, breaches, KEV, the threat index (App's
   threatIndex over the top 10 risks), the top risks, and the busiest hosts and tools */
/* the summary changes only with the derived rows: kept per workspace until the next build or decision update */
const summaryCache = new Map();
route("GET", "/api/ws/:ws/summary", {}, async (req, ctx) => {
  const ws = ctx.params.ws;
  await requireWorkspace(ws, ctx.user);
  const stamp = (await q("SELECT built_at || '|' || built_from s FROM vl_derived WHERE workspace = $1", [ws]))[0];
  const hit = stamp && summaryCache.get(ws);
  if (hit && hit.stamp === stamp.s) return { body: Object.assign({}, hit.body, { status: await derivedStatus(ws) }) };
  const [counts, top, hosts, tools, status] = await Promise.all([
    q(
      `SELECT count(*) FILTER (WHERE active = 1)::int active, count(*) FILTER (WHERE parked = 1)::int parked,
         count(*) FILTER (WHERE active = 0 AND parked = 0)::int fixed, count(*)::int findings,
         count(*) FILTER (WHERE active = 1 AND breached = 1)::int breached, count(*) FILTER (WHERE active = 1 AND kev = 1)::int kev,
         count(DISTINCT host) FILTER (WHERE active = 1)::int hosts,
         ${SEV_NAMES.map((n) => `count(*) FILTER (WHERE active = 1 AND sev = '${n}')::int "${n}"`).join(", ")}
       FROM vl_findings WHERE workspace = $1`,
      [ws],
    ),
    /* equal risks in the same order (and index) as the findings list's "Risk" sort and the severity sort's tie-break */
    q("SELECT row FROM vl_findings WHERE workspace = $1 AND active = 1 ORDER BY risk DESC NULLS LAST, kh LIMIT 10", [ws]),
    q("SELECT host, count(*)::int n, max(risk) risk FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY host ORDER BY n DESC, host LIMIT 20", [ws]),
    q("SELECT tool, count(*)::int n FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY tool ORDER BY n DESC, tool LIMIT 20", [ws]),
    derivedStatus(ws),
  ]);
  const c = counts[0];
  const topRows = top.map((r) => JSON.parse(r.row));
  const risks = topRows.map((x) => (typeof x.risk === "number" && isFinite(x.risk) ? x.risk : 0));
  const threat = Math.round(100 * (1 - risks.reduce((p, r) => p * (1 - (0.35 * r) / 100), 1)));
  const body = {
      status,
      active: c.active,
      parked: c.parked,
      fixed: c.fixed,
      findings: c.findings,
      breached: c.breached,
      kev: c.kev,
      hosts: c.hosts,
      bySev: Object.fromEntries(SEV_NAMES.map((n) => [n, c[n]])),
      threat,
      top: topRows,
      byHost: hosts,
      byTool: tools,
  };
  if (stamp) summaryCache.set(ws, { stamp: stamp.s, body });
  return { body };
});

/* server mode screens (Assets, SLA & RACI): counted from vl_findings, kept per workspace like the summary until the next
   build or decision update */
const screenCache = new Map();
async function screenData(ws, kind, fn) {
  const stamp = (await q("SELECT built_at || '|' || built_from s FROM vl_derived WHERE workspace = $1", [ws]))[0];
  const k = ws + "\n" + kind,
    hit = stamp && screenCache.get(k);
  if (hit && hit.stamp === stamp.s) return hit.body;
  const body = await fn();
  if (stamp) screenCache.set(k, { stamp: stamp.s, body });
  return body;
}
route("GET", "/api/ws/:ws/screen/:kind", {}, async (req, ctx) => {
  const { ws, kind } = ctx.params;
  await requireWorkspace(ws, ctx.user);
  /* every stored row with its history, 20,000 at a time, for the screens that work on all findings in the page */
  if (kind === "rows") {
    const rows = await q("SELECT kh, row, meta, sol FROM vl_findings WHERE workspace = $1 AND kh > $2 ORDER BY kh LIMIT 20000", [ws, ctx.url.searchParams.get("after") || ""]);
    const d = (await q("SELECT latest, scan_order, scope, fscope FROM vl_derived WHERE workspace = $1", [ws]))[0] || {};
    return {
      json:
        '{"next":' + JSON.stringify(rows.length === 20000 ? rows[rows.length - 1].kh : null) +
        ',"latest":' + JSON.stringify(d.latest || null) +
        ',"order":' + (d.scan_order || "[]") +
        ',"scope":' + (d.scope || "{}") +
        ',"fscope":' + (d.fscope || "{}") +
        ',"status":' + JSON.stringify(await derivedStatus(ws)) +
        ',"items":[' + rows.map((r) => "[" + r.row + "," + r.meta + "," + JSON.stringify(r.sol) + "]").join(",") + "]}",
    };
  }
  const S = await import("./screens.mjs");
  let body;
  if (kind === "assets") body = await screenData(ws, kind, () => S.assetsData(q, ws));
  else if (kind === "sla") {
    const E = await import("./engine.bundle.mjs");
    const pol = (await q("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'policy'", [ws]))[0];
    const sla = Object.assign({}, E.SLA_DEFAULTS, ((pol && JSON.parse(pol.value)) || {}).sla || {});
    body = await screenData(ws, kind, () => S.slaData(q, ws, E.days, sla));
  } else if (kind === "report") {
    const E = await import("./engine.bundle.mjs");
    const st = {};
    for (const r of await q("SELECT name, value FROM vl_stores WHERE workspace = $1 AND name IN ('remediation', 'assets')", [ws])) st[r.name] = JSON.parse(r.value);
    body = await screenData(ws, kind, () => S.reportData(q, ws, E.days, E.localDay(), st.remediation || {}, st.assets || {}));
  } else if (kind === "board") {
    const sp = ctx.url.searchParams;
    const gov = JSON.parse(((await q("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'remediation'", [ws]))[0] || { value: "{}" }).value) || {};
    /* filtered and paged per request (cheap: indexed, at most 1,000 cards a column), so not cached */
    body = await S.boardData(q, ws, { team: sp.get("team") || "", text: sp.get("q") || "", lim: String(sp.get("lim") || "").split(",") }, gov);
  } else fail(404, "No such screen.");
  return { body: Object.assign({}, body, { status: await derivedStatus(ws) }) };
});

/* at start: build every workspace whose derived findings are missing or older than its stores (existing workspaces
   are migrated this way; nothing stored is changed), one at a time, in the background */
async function deriveCatchUp() {
  for (const w of await q("SELECT name FROM vl_workspaces WHERE name <> $1 ORDER BY name", [SYSTEM_WS])) {
    const st = await derivedStatus(w.name);
    if (!st.current) scheduleDerive(w.name);
  }
}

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
              /* which model was asked and which really answered (a template, a fallback, a same-model check) */
              JSON.stringify(trace.engine ? Object.assign({}, trace.output || {}, { _engine: trace.engine }) : trace.output || {}),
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
  /* the outcome mail, after the decision is in: a mail that fails never undoes the decision, it is logged instead.
     Not awaited: n8n hanging (3 tries x 8 s) must not keep the approver's page waiting on a decision already saved */
  mailApprovalOutcome(approval, { decision, disposition: cleanDisposition, reason, decidedBy, decidedAt, ticket, retest });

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

/* "Request approved / rejected" mail through n8n (workflow approval-outcome). Users have no email address in VAPTLens,
   so the requester can't be mailed: it goes to the approver, the second approver once the request was escalated to them,
   and the team address (APPROVAL_NOTIFY_EMAIL, else RETEST_NOTIFY_EMAIL). The requester sees it in the app (Inbox). */
function outcomeWebhookUrl() {
  if (process.env.N8N_OUTCOME_WEBHOOK_URL) return process.env.N8N_OUTCOME_WEBHOOK_URL;
  const base = String(process.env.N8N_WEBHOOK_URL || "");
  const derived = base.replace(/\/vaptlens-approval\/?$/, "/vaptlens-approval-outcome");
  return derived !== base ? derived : "";
}
async function mailApprovalOutcome(approval, o) {
  try {
    const team = String(process.env.APPROVAL_NOTIFY_EMAIL || process.env.RETEST_NOTIFY_EMAIL || "").trim();
    const to = [approval.approver_email, approval.escalated_at || approval.status === "escalated" ? approval.secondary_approver_email : null, team]
      .filter(Boolean)
      .map((e) => String(e).trim())
      .filter((e, i, a) => a.findIndex((x) => x.toLowerCase() === e.toLowerCase()) === i);
    if (!to.length) return;
    const payload = {
      event: "approval_decided",
      approvalId: approval.id,
      workspace: approval.workspace,
      findingId: approval.finding_id,
      title: approval.title,
      severity: String(approval.severity || "").toUpperCase(),
      riskScore: approval.risk_score,
      asset: approval.asset_ref,
      requestedBy: approval.requested_by,
      decision: o.decision,
      disposition: o.disposition,
      reason: o.reason,
      decidedBy: o.decidedBy,
      decidedAt: o.decidedAt,
      ticketRef: o.ticket ? o.ticket.external_ref : null,
      retestDue: o.retest ? o.retest.due_at : null,
      notifyEmails: to.join(", "),
    };
    const dispatch = await dispatchToN8n({ workflowName: "approval_outcome", webhookUrl: outcomeWebhookUrl(), payload });
    await recordWorkflowExecution({
      workspace: approval.workspace,
      workflowName: "approval_outcome",
      approvalId: approval.id,
      executionId: dispatch.executionId,
      direction: "outbound",
      status: dispatch.status,
      payload,
      response: dispatch.response,
    });
    if (dispatch.status === "failed")
      await appendAudit(approval.workspace, null, "APPROVAL_DISPATCH_FAILED", approval.id, {
        event: "approval_outcome_failed",
        failedStep: "dispatch",
        error: String((dispatch.response && dispatch.response.error) || "n8n did not accept the outcome mail").slice(0, 300),
      });
  } catch (e) {
    console.error("approval outcome mail: " + (e && e.message));
  }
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
  /* the escalation mail's links are built later, from n8n's call inside Docker: they use this address */
  await q("UPDATE vl_approvals SET link_base = $1 WHERE id = $2", [baseUrl, ap.id]);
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
    "UPDATE vl_approvals SET status = 'cancelled', approve_token_hash = '', reject_token_hash = '', secondary_approve_token_hash = NULL, secondary_reject_token_hash = NULL, decision_reason = $1, decided_by = $2, decided_at = $3 WHERE id = $4 AND status IN ('pending','escalated','expired') RETURNING id",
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
  /* one mailbox each, and two different people (approvers.mjs, shared with the page) */
  const approverEmail = String(ctx.body?.approverEmail || "").trim().slice(0, 200);
  const secondaryEmail = ctx.body?.secondaryApproverEmail
    ? String(ctx.body.secondaryApproverEmail).trim().slice(0, 200)
    : null;
  const apWhy = approverWhy(approverEmail, secondaryEmail);
  if (apWhy.msg) fail(400, apWhy.msg);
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
  const approve = verified.decision === "approved";
  const primaryHash = approve ? approval.approve_token_hash : approval.reject_token_hash;
  const secondaryHash = approve ? approval.secondary_approve_token_hash : approval.secondary_reject_token_hash;
  /* which pair the link belongs to says who is deciding: the approver's (request mail) or the second approver's (escalation mail) */
  const role = primaryHash && verified.tokenHash === primaryHash ? "primary" : secondaryHash && verified.tokenHash === secondaryHash ? "secondary" : null;
  if (!role) fail(400, "Invalid token for decision");
  const decider = role === "secondary" ? approval.secondary_approver_email || approval.approver_email : approval.approver_email;
  return { approval, decision: verified.decision, role, decider, exp: new Date(verified.exp).toISOString() };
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
  const { approval, decision, role, decider, exp } = await approvalForToken(token);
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
      /* this link's own end (the request's may run later: the second approver's links) */
      expiresAt: exp,
      /* the reasoning the mail carried, and who this link decides as */
      aiReasoning: approval.ai_reasoning,
      role,
      decidingAs: decider,
      decidedBy: approval.decided_by || null,
      decidedAt: approval.decided_at || null,
    },
  };
});

route("POST", "/api/approvals/decide", { auth: false, limit: MAX_AUTH_BYTES }, async (req, ctx) => {
  const b = ctx.body || {};
  const { approval, decision, role, decider } = await approvalForToken(b.token);
  const retestDays = b.retestDays != null ? Number(b.retestDays) : 7;
  if (!Number.isFinite(retestDays) || retestDays < 1 || retestDays > 365)
    fail(400, "retestDays is a number of days from 1 to 365.");
  const result = await applyApprovalDecision({
    approval,
    decision,
    reason: b.reason ? String(b.reason).slice(0, 1000) : null,
    disposition: b.disposition ? String(b.disposition).trim() : null,
    /* whoever's link it is: the second approver's links (escalation mail) record the second approver */
    decidedBy: decider,
    retestDays,
  });
  await recordWorkflowExecution({
    workspace: approval.workspace,
    workflowName: "critical_approval",
    approvalId: approval.id,
    direction: "inbound",
    status: "completed",
    payload: { via: "signed_link", decision, disposition: result.disposition, role },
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
    approval_outcome_failed: "approval_outcome",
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
    /* escalated before the second approver had links of their own (or before link_base was kept: a Resend sets it):
       n8n's next run mails them their links once */
    const linkless = auth.mode === "webhook" && a.status === "escalated" && a.link_base && !a.secondary_approve_token_hash;
    if (force || ageHours >= slaHours || linkless) {
      if (a.status !== "escalated" || linkless) {
        const item = {
          workspace: a.workspace,
          approvalId: a.id,
          title: a.title,
          severity: a.severity,
          riskScore: a.risk_score,
          aiReasoning: a.ai_reasoning,
          approverEmail: a.approver_email,
          secondaryApproverEmail: a.secondary_approver_email || a.approver_email,
          hasSecondary: !!a.secondary_approver_email,
        };
        /* the second approver gets decision links of their own, only for n8n's call (it mails them). A signed-in check
           (the Priority page) sends nothing, changes nothing and never sees links: the requester must not get them.
           Each run mints a fresh pair (the earlier escalation mail didn't go out, or its callback was lost). */
        if (auth.mode === "webhook" && a.link_base) {
          const ttlMs = 72 * 3600 * 1000;
          const appTok = mintDecisionToken({ approvalId: a.id, decision: "approved", ttlMs });
          const rejTok = mintDecisionToken({ approvalId: a.id, decision: "rejected", ttlMs });
          const upd = await q(
            "UPDATE vl_approvals SET secondary_approve_token_hash = $1, secondary_reject_token_hash = $2, token_expires_at = GREATEST(token_expires_at, $3) WHERE id = $4 AND status IN ('pending', 'escalated') RETURNING id",
            [appTok.tokenHash, rejTok.tokenHash, appTok.expiresAt, a.id],
          );
          if (upd.length) {
            item.approveUrl = `${a.link_base}/approve.html?token=${encodeURIComponent(appTok.token)}`;
            item.rejectUrl = `${a.link_base}/approve.html?token=${encodeURIComponent(rejTok.token)}`;
            item.expiresAt = appTok.expiresAt;
          }
        }
        escalated.push(item);
      }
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
    if (/^(POST|PUT|PATCH)$/.test(req.method) && !match.opts.rawBody) {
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
        /* every route reads its body as an object: null, a string, a number or a list was a TypeError and a 500 */
        if (!isPlainObj(ctx.body)) fail(400, "The request body has to be a JSON object.");
      }
    }

    const out = await match.fn(req, ctx);
    /* an answer written as it's read (a backup): a failure after the first byte cuts the connection, so the file
       has no end line and is refused when restored */
    if (out.stream) {
      try {
        await out.stream(res);
        return res.end();
      } catch (e) {
        if (!res.headersSent) throw e;
        log({ level: "error", msg: "stream failed", route: ctx.route, err: e && e.message });
        return res.destroy();
      }
    }
    /* a JSON answer built as text (stored values sent without parsing them) */
    if (out.json !== undefined) {
      res.writeHead(out.status || 200, Object.assign({ "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }, out.headers || {}));
      return res.end(out.json);
    }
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
        db: "postgres",
        allowedHosts: ALLOWED_HOSTS,
      }),
    );
    process.on("SIGTERM", () => shutdown(server));
    process.on("SIGINT", () => shutdown(server));
    deriveCatchUp().catch((e) => log({ level: "error", msg: "derive catch-up failed", err: e.message }));
    /* and every hour: a new day (or a missed build) rebuilds */
    setInterval(() => deriveCatchUp().catch((e) => log({ level: "error", msg: "derive catch-up failed", err: e.message })), 3600000).unref();
  }
  process.on("unhandledRejection", (e) =>
    log({
      level: "error",
      msg: "unhandledRejection",
      err: String(e && e.stack ? e.stack : e),
    }),
  );
}

export { q, tx, pool, migrate, intel, factsFor };

#!/usr/bin/env node
/* scripts/backup.mjs — Standalone Automated Backup & Disaster Recovery CLI for VAPTLens.
   PostgreSQL only (DATABASE_URL or POSTGRES_*).
   Creates atomic, GZIP-compressed, SHA-256 checksummed and HMAC-verified archives.
   Performs pre-backup and pre-restore cryptographic audit chain validation. */

import {
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  renameSync,
  chmodSync,
  readdirSync,
  unlinkSync,
  statSync,
} from "node:fs";
import { join, dirname, basename, resolve } from "node:path";
import { createReadStream, createWriteStream } from "node:fs";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createGzip, createGunzip } from "node:zlib";
import { pipeline } from "node:stream/promises";
import { StringDecoder } from "node:string_decoder";

/* Resolve database adapter and audit helpers from server.mjs */
const serverPath = existsSync(new URL("../server/server.mjs", import.meta.url))
  ? "../server/server.mjs"
  : existsSync(new URL("../server.mjs", import.meta.url))
    ? "../server.mjs"
    : existsSync(new URL("./server.mjs", import.meta.url))
      ? "./server.mjs"
      : "./server/server.mjs";

const { q, tx, auditHash, migrate } = await import(serverPath);


function safeTimingEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

/* Internal audit chain verification for arbitrary rows */
export function verifyRowsAuditChain(rows) {
  let prev = "";
  for (let i = 0; i < rows.length; i++) {
    const r = Object.assign({}, rows[i], { seq: +rows[i].seq });
    if (r.seq !== i + 1) {
      return {
        ok: false,
        n: rows.length,
        at: r.seq,
        reason: "entries missing before #" + r.seq,
      };
    }
    if (!safeTimingEq(r.prev || "", prev)) {
      return {
        ok: false,
        n: rows.length,
        at: r.seq,
        reason: "link broken at #" + r.seq,
      };
    }
    if (!safeTimingEq(auditHash(r), r.hash)) {
      return {
        ok: false,
        n: rows.length,
        at: r.seq,
        reason: "entry #" + r.seq + " changed",
      };
    }
    prev = r.hash;
  }
  return { ok: true, n: rows.length, head: prev };
}

/* Verify live audit chains in database */
async function verifyDatabaseAuditChains() {
  const rows = await q(
    "SELECT DISTINCT workspace FROM vl_audit ORDER BY workspace",
  );
  const wsNames = rows.map((w) => w.workspace);
  if (!wsNames.includes("SYSTEM")) wsNames.push("SYSTEM");
  if (!wsNames.includes("_system")) wsNames.push("_system");

  for (const ws of wsNames) {
    const auditRows = await q(
      "SELECT * FROM vl_audit WHERE workspace = $1 ORDER BY seq ASC",
      [ws],
    );
    if (!auditRows || !auditRows.length) continue;
    const res = verifyRowsAuditChain(auditRows);
    if (!res.ok) {
      throw new Error(
        `Audit chain corrupted in workspace "${ws}": ${res.reason} (at seq #${res.at})`,
      );
    }
  }
}

/* Parse CLI flags */
function parseArgs(args) {
  const flags = { _: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
        flags[key] = args[++i];
      } else {
        flags[key] = true;
      }
    } else {
      flags._.push(a);
    }
  }
  return flags;
}

/* Command: BACKUP */
export async function createBackup(opts = {}) {
  const outDir =
    opts.out ||
    process.env.BACKUP_DIR ||
    (existsSync("/data/backups")
      ? "/data/backups"
      : existsSync("/data")
        ? "/data/backups"
        : "./backups");
  if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });

  const secret = opts.secret || process.env.BACKUP_SECRET || null;

  console.log(
    `[backup] Verifying cryptographic audit chains before snapshot...`,
  );
  await verifyDatabaseAuditChains();

  console.log("[backup] Snapshotting database tables (PostgreSQL)...");
  /* scale design stage 6, backup format 3: gzip of JSON lines, written as the rows are read (one snapshot), so no
     amount of scan data is ever held in memory at once. Line 1: the manifest with the small tables; then
     {"t": table, "row": row} for every scan part, evidence set and record; then {"end": true, "rows": {table: n}}.
     A file cut short has no end line and fails verification */
  const timestamp = new Date().toISOString();
  const fileTs = timestamp.replace(/[:.]/g, "-").replace("T", "_").replace("Z", "");
  const baseName = opts.filename ? basename(opts.filename) : `vaptlens_backup_${fileTs}.json.gz`;
  const targetPath = join(outDir, baseName);
  const tmpPath = targetPath + ".tmp";
  const sha = createHash("sha256"),
    mac = secret ? createHmac("sha256", secret) : null;
  let bytes = 0;
  let manifest;
  try {
    const out = createWriteStream(tmpPath, { mode: 0o600 });
    const gz = createGzip({ level: 6 });
    gz.on("data", (c) => {
      sha.update(c);
      if (mac) mac.update(c);
      bytes += c.length;
    });
    const done = pipeline(gz, out);
    const write = (o) => (gz.write(JSON.stringify(o) + "\n") ? null : new Promise((ok) => gz.once("drain", ok)));
    await tx(async (t) => {
      await t("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
      await t("SET LOCAL idle_in_transaction_session_timeout = '30min'");
      await t("SET LOCAL statement_timeout = '10min'");
      const data = {
        workspaces: await t("SELECT * FROM vl_workspaces ORDER BY name"),
        users: await t("SELECT * FROM vl_users ORDER BY username"),
        members: await t("SELECT * FROM vl_workspace_members ORDER BY workspace, user_id"),
        settings: await t("SELECT * FROM vl_settings ORDER BY key"),
        stores: await t("SELECT * FROM vl_stores ORDER BY workspace, name"),
        audit: await t("SELECT * FROM vl_audit ORDER BY workspace, seq ASC"),
        meta: await t("SELECT * FROM vl_meta ORDER BY key"),
      };
      const rows = {};
      for (const tn of LINE_TABLES) rows[tn] = +(await t(`SELECT count(*) AS n FROM ${tn}`))[0].n;
      manifest = {
        app: "VAPTLens",
        type: "full_instance_backup",
        format: 3,
        timestamp,
        database: "postgresql",
        counts: {
          workspaces: data.workspaces.length,
          users: data.users.length,
          members: data.members.length,
          settings: data.settings.length,
          stores: data.stores.length,
          scanParts: rows.vl_scan_parts,
          evidence: rows.vl_evidence,
          audit: data.audit.length,
          records: RECORD_TABLES.reduce((n, tn) => n + rows[tn], 0),
        },
        data,
      };
      await write(manifest);
      /* one row at a time for scan parts (each can be MBs), pages for the rest; keyset order by primary key */
      for (const [tn, pk, page] of [["vl_scan_parts", ["workspace", "part"], 1], ["vl_evidence", ["workspace", "key"], 20]].concat(RECORD_TABLES.map((tn) => [tn, ["id"], 500]))) {
        let last = null;
        for (;;) {
          const where = last ? `WHERE (${pk.join(", ")}) > (${pk.map((_, i) => "$" + (i + 1)).join(", ")})` : "";
          const got = await t(`SELECT * FROM ${tn} ${where} ORDER BY ${pk.join(", ")} LIMIT ${page}`, last || []);
          for (const r of got) await write({ t: tn, row: r });
          if (got.length < page) break;
          last = pk.map((c) => got[got.length - 1][c]);
        }
      }
      await write({ end: true, rows });
    });
    gz.end();
    await done;
    renameSync(tmpPath, targetPath);
    try {
      chmodSync(targetPath, 0o600);
    } catch (e) {}
  } catch (err) {
    if (existsSync(tmpPath)) {
      try {
        unlinkSync(tmpPath);
      } catch (_) {}
    }
    throw err;
  }
  const { workspaces, users, members, stores, audit } = manifest.data;
  const evidence = { length: manifest.counts.evidence };

  /* Companion SHA-256 checksum */
  const checksum = sha.digest("hex").toLowerCase();
  const shaPath = targetPath + ".sha256";
  writeFileSync(shaPath, `${checksum}  ${basename(targetPath)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });

  /* Companion HMAC signature if secret provided */
  let hmacPath = null;
  if (mac) {
    const hmacSig = mac.digest("hex").toLowerCase();
    hmacPath = targetPath + ".hmac";
    writeFileSync(hmacPath, `${hmacSig}  ${basename(targetPath)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
  }

  console.log(`[backup] Successfully created full instance backup:`);
  console.log(`  Archive:    ${targetPath} (${bytes} bytes)`);
  console.log(`  Checksum:   ${shaPath} [${checksum.slice(0, 16)}...]`);
  if (hmacPath) {
    console.log(`  HMAC:       ${hmacPath} (signed)`);
  }
  console.log(
    `  Inventory:  ${workspaces.length} workspaces, ${users.length} users, ${members.length} members, ${stores.length} stores, ${evidence.length} evidence sets, ${audit.length} audit entries.`,
  );

  return { targetPath, shaPath, hmacPath, checksum, counts: manifest.counts };
}

/* Command: VERIFY */
export async function verifyBackupFile(filePath, opts = {}) {
  if (!existsSync(filePath)) {
    throw new Error(`Backup file does not exist: ${filePath}`);
  }

  const secret = opts.secret || process.env.BACKUP_SECRET || null;
  /* the file's hashes, read as a stream (a backup can be far bigger than memory) */
  const fileSha = createHash("sha256"),
    fileMac = secret ? createHmac("sha256", secret) : null;
  for await (const c of createReadStream(filePath)) {
    fileSha.update(c);
    if (fileMac) fileMac.update(c);
  }
  const calcSha = fileSha.digest("hex").toLowerCase(),
    calcMac = fileMac ? fileMac.digest("hex").toLowerCase() : null;

  /* Verify SHA-256 checksum file */
  const shaPath = filePath + ".sha256";
  if (existsSync(shaPath)) {
    const content = readFileSync(shaPath, "utf8")
      .trim()
      .split(/\s+/)[0]
      .toLowerCase();
    const calc = calcSha;
    if (!safeTimingEq(content, calc)) {
      throw new Error(
        `SHA-256 checksum mismatch! Expected ${content}, got ${calc}`,
      );
    }
    console.log(`[verify] SHA-256 checksum OK (${calc})`);
  } else if (!opts.allowMissingChecksum) {
    throw new Error(
      `Mandatory checksum companion file (${shaPath}) is missing! Backup integrity cannot be verified.`,
    );
  } else {
    console.log(
      `[verify] SHA-256 checksum OK (${calcSha}) [no .sha256 file]`,
    );
  }

  /* Verify HMAC signature if present or requested */
  const hmacPath = filePath + ".hmac";
  if (existsSync(hmacPath) && !secret) {
    throw new Error(
      `Backup file has an HMAC signature (.hmac), but no --secret was provided to verify it.`,
    );
  }
  if (secret && !existsSync(hmacPath)) {
    throw new Error(
      `A --secret was provided, but no HMAC signature file (.hmac) was found for this backup archive.`,
    );
  }
  if (secret && existsSync(hmacPath)) {
    const calcHmac = calcMac;
    const content = readFileSync(hmacPath, "utf8")
      .trim()
      .split(/\s+/)[0]
      .toLowerCase();
    if (!safeTimingEq(content, calcHmac)) {
      throw new Error(
        `HMAC signature verification failed! Signature mismatch.`,
      );
    }
    console.log(`[verify] HMAC-SHA256 signature OK (authenticated)`);
  }
  if (!secret && !existsSync(hmacPath)) {
    /* a .sha256 next to the file proves nothing: whoever edits the backup recomputes it */
    if (!opts.allowUnsigned && !opts["allow-unsigned"])
      throw new Error(
        "This backup isn't signed (it was made without BACKUP_SECRET), so nothing proves it wasn't edited. " +
          "Set BACKUP_SECRET for new backups, or pass --allow-unsigned to accept a checksum-only check.",
      );
    console.log(`[verify] WARNING: unsigned backup; checksum only, not authenticated (--allow-unsigned)`);
  }

  /* Decompress and validate structure, line by line: the manifest, every row line, and the end line whose counts
     must match (a file cut short or edited is refused). A backup made before format 3 is one line */
  let manifest = null,
    end = null;
  const seen = {};
  try {
    for await (const line of backupLines(filePath)) {
      if (!line) continue;
      if (end) throw new Error("data after the end line");
      const o = JSON.parse(line);
      if (!manifest) manifest = o;
      else if (o && o.end === true) end = o;
      else if (o && LINE_TABLES.includes(o.t) && o.row && typeof o.row === "object") seen[o.t] = (seen[o.t] || 0) + 1;
      else throw new Error("a line that isn't a table row");
    }
  } catch (e) {
    throw new Error(`Corrupted backup archive: ${e.message}`);
  }
  if (!manifest) throw new Error(`Corrupted backup archive: Invalid JSON payload`);

  if (manifest.app !== "VAPTLens" || manifest.type !== "full_instance_backup") {
    throw new Error(`Unrecognized backup format or application type`);
  }
  if (manifest.format === 3) {
    if (!end) throw new Error("Corrupted backup archive: it is cut short (no end line)");
    for (const tn of LINE_TABLES)
      if ((seen[tn] || 0) !== (+(end.rows || {})[tn] || 0))
        throw new Error(`Corrupted backup archive: ${tn} has ${seen[tn] || 0} rows, the end line says ${(end.rows || {})[tn] || 0}`);
  }

  /* Verify audit hash chains in backup */
  const auditEntries = manifest.data?.audit || [];
  const byWorkspace = new Map();
  for (const e of auditEntries) {
    const ws = e.workspace;
    if (!byWorkspace.has(ws)) byWorkspace.set(ws, []);
    byWorkspace.get(ws).push(e);
  }

  for (const [ws, rows] of byWorkspace.entries()) {
    rows.sort((a, b) => +a.seq - +b.seq);
    const res = verifyRowsAuditChain(rows);
    if (!res.ok) {
      throw new Error(
        `Audit hash chain failed for workspace "${ws}": ${res.reason} (at seq #${res.at})`,
      );
    }
  }

  console.log(
    `[verify] Structure OK: VAPTLens Full Instance Backup (timestamp: ${manifest.timestamp})`,
  );
  console.log(
    `[verify] Cryptographic audit chains verified across ${byWorkspace.size} workspaces (${auditEntries.length} entries total).`,
  );
  console.log(`[verify] Result: BACKUP INTEGRITY VERIFIED.`);
  return { ok: true, manifest, sha256: calcSha };
}

/* triage, approvals, tickets, re-tests, scan records and archived audit chains (D9), parents first */
const RECORD_TABLES = [
  "vl_scans",
  "vl_redacted_findings",
  "vl_triage_runs",
  "vl_triage_results",
  "vl_agent_runs",
  "vl_approvals",
  "vl_tickets",
  "vl_retests",
  "vl_workflow_executions",
  "vl_audit_archive",
];
/* the tables a format-3 backup writes one row per line, in this order */
const LINE_TABLES = ["vl_scan_parts", "vl_evidence", ...RECORD_TABLES];
/* a backup file's lines, gunzipped as they're read. Pulled one chunk at a time, so a slow consumer (the restore's
   inserts) holds the file back instead of having it queued in memory, as readline's iterator does */
async function* backupLines(filePath, hash) {
  const dec = new StringDecoder("utf8");
  let pend = [];
  const src = createReadStream(filePath);
  /* hash: the file's bytes as this read sees them (a restore checks them against the verified ones) */
  if (hash) src.on("data", (c) => hash.update(c));
  for await (const c of src.pipe(createGunzip())) {
    const s = dec.write(c);
    let start = 0,
      i;
    while ((i = s.indexOf("\n", start)) >= 0) {
      pend.push(s.slice(start, i));
      yield pend.join("").replace(/\r$/, "");
      pend = [];
      start = i + 1;
    }
    if (start < s.length) pend.push(s.slice(start));
  }
  pend.push(dec.end());
  const last = pend.join("");
  if (last) yield last;
}

/* Command: RESTORE */
export async function restoreBackupFile(filePath, opts = {}) {
  console.log(`[restore] Validating backup archive before restore...`);
  const { manifest, sha256: verifiedSha } = await verifyBackupFile(filePath, opts);

  const {
    workspaces = [],
    users = [],
    members = [],
    settings = [],
    stores = [],
    audit = [],
    meta = [],
  } = manifest.data;
  /* format 3: the big tables' rows come as lines after the manifest; older backups hold them inline */
  const lined = manifest.format === 3;
  const scanParts = lined ? [] : manifest.data.scanParts || [];
  const evidence = lined ? [] : manifest.data.evidence || [];
  const records = lined ? {} : manifest.data.records || null;
  /* only real column names of the table are written, whatever keys the file has */
  const columnsOf = {};
  if (records)
    for (const tn of LINE_TABLES)
      columnsOf[tn] = new Set(
        (await q("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1", [tn])).map((r) => r.column_name),
      );

  console.log(`[restore] Restoring data inside atomic transaction...`);
  let lineRows = 0;
  await tx(async (t) => {
    await t("SET LOCAL statement_timeout = '15min'");
    /* 1. Purge dependent tables in order (an older backup without records keeps the ones here) */
    if (records) for (const tn of RECORD_TABLES.slice().reverse()) await t(`DELETE FROM ${tn}`);
    await t("DELETE FROM vl_scan_parts");
    await t("DELETE FROM vl_stores");
    await t("DELETE FROM vl_evidence");
    await t("DELETE FROM vl_workspace_members");
    await t("DELETE FROM vl_workspaces");
    await t("DELETE FROM vl_sessions"); // Active sessions invalidated on restore
    await t("DELETE FROM vl_audit");
    await t("DELETE FROM vl_settings");
    await t("DELETE FROM vl_users");
    await t("DELETE FROM vl_meta");

    /* 2. Restore meta */
    for (const m of meta) {
      await t("INSERT INTO vl_meta (key, value) VALUES ($1, $2)", [
        m.key,
        m.value,
      ]);
    }

    /* 3. Restore users */
    for (const u of users) {
      await t(
        `INSERT INTO vl_users (
          id, username, name, role, pw_hash, must_change, disabled, failed, locked_until,
          last_failed_at, created_at, created_by, last_login, prev_login, pw_changed_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
        [
          u.id,
          u.username,
          u.name,
          u.role,
          u.pw_hash,
          +(u.must_change || 0),
          +(u.disabled || 0),
          +(u.failed || 0),
          u.locked_until,
          u.last_failed_at,
          u.created_at,
          u.created_by,
          u.last_login,
          u.prev_login,
          u.pw_changed_at,
        ],
      );
    }

    /* 4. Restore settings */
    for (const s of settings) {
      await t("INSERT INTO vl_settings (key, value) VALUES ($1, $2)", [
        s.key,
        s.value,
      ]);
    }

    /* 5. Restore workspaces */
    for (const w of workspaces) {
      await t(
        "INSERT INTO vl_workspaces (name, created_at, created_by, is_restricted) VALUES ($1, $2, $3, $4)",
        [w.name, w.created_at, w.created_by, +(w.is_restricted || 0)],
      );
    }

    /* 6. Restore workspace members */
    for (const m of members) {
      await t(
        "INSERT INTO vl_workspace_members (workspace, user_id, added_at, added_by) VALUES ($1, $2, $3, $4)",
        [m.workspace, m.user_id, m.added_at, m.added_by],
      );
    }

    /* 7. Restore stores */
    for (const s of stores) {
      await t(
        "INSERT INTO vl_stores (workspace, name, value, version, updated_at, updated_by) VALUES ($1, $2, $3, $4, $5, $6)",
        [
          s.workspace,
          s.name,
          s.value,
          +(s.version || 1),
          s.updated_at,
          s.updated_by,
        ],
      );
    }

    for (const p of scanParts)
      await t("INSERT INTO vl_scan_parts (workspace, part, value) VALUES ($1, $2, $3)", [p.workspace, p.part, p.value]);

    /* 8. Restore evidence */
    for (const e of evidence) {
      await t(
        "INSERT INTO vl_evidence (workspace, key, value, version, updated_at, updated_by) VALUES ($1, $2, $3, $4, $5, $6)",
        [
          e.workspace,
          e.key,
          e.value,
          +(e.version || 1),
          e.updated_at,
          e.updated_by,
        ],
      );
    }

    /* 9. Restore audit log (exact sequences and hashes) */
    for (const a of audit) {
      await t(
        "INSERT INTO vl_audit (workspace, seq, at, user_id, username, role, action, detail, ref, prev, hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        [
          a.workspace,
          +(a.seq || 0),
          a.at,
          a.user_id,
          a.username,
          a.role,
          a.action,
          a.detail,
          a.ref,
          a.prev,
          a.hash,
        ],
      );
    }

    /* format 3: scan parts, evidence and records, one row per line, in the order written (parents first) */
    if (lined) {
      let first = true;
      /* the rows come from a second read of the file: its bytes must be the ones verified (and signed), or a file
         swapped between the check and the restore would be restored; a mismatch throws here and nothing is kept */
      const again = createHash("sha256");
      for await (const line of backupLines(filePath, again)) {
        if (first || !line) {
          first = false;
          continue;
        }
        const o = JSON.parse(line);
        if (o.end) continue;
        const cols = Object.keys(o.row).filter((c) => columnsOf[o.t].has(c));
        await t(
          `INSERT INTO ${o.t} (${cols.join(", ")}) VALUES (${cols.map((_, i) => "$" + (i + 1)).join(", ")})`,
          cols.map((c) => o.row[c]),
        );
        lineRows++;
      }
      if (again.digest("hex").toLowerCase() !== verifiedSha)
        throw new Error("The backup file changed between its check and the restore. Nothing was restored.");
    }

    /* 10. Restore records, ids kept (the same instance comes back) */
    if (records && !lined)
      for (const tn of RECORD_TABLES)
        for (const r of Array.isArray(records[tn]) ? records[tn] : []) {
          const cols = Object.keys(r).filter((c) => columnsOf[tn].has(c));
          await t(
            `INSERT INTO ${tn} (${cols.join(", ")}) VALUES (${cols.map((_, i) => "$" + (i + 1)).join(", ")})`,
            cols.map((c) => r[c]),
          );
        }
  });

  /* Execute forward migrations if restoring from an earlier schema version */
  if (typeof migrate === "function") {
    await migrate();
  }

  console.log(`[restore] Database restored successfully from ${filePath}.`);
  console.log(
    `[restore] Restored: ${workspaces.length} workspaces, ${users.length} users, ${members.length} members, ${stores.length} stores, ${evidence.length} evidence sets, ${audit.length} audit entries, ` +
      (lined
        ? lineRows + " scan parts, evidence sets and records."
        : records
          ? Object.values(records).reduce((n, r) => n + (Array.isArray(r) ? r.length : 0), 0) + " triage/approval/ticket/re-test/scan records."
          : "no records in this backup (kept the ones here)."),
  );
  return { ok: true };
}

/* Command: SCHEDULE */
export async function scheduleBackups(opts = {}) {
  const intervalMinutes = Math.max(1, +(opts.interval || 60));
  const keepCount = Math.max(1, +(opts.keep || 7));
  const outDir =
    opts.out ||
    process.env.BACKUP_DIR ||
    (existsSync("/data/backups")
      ? "/data/backups"
      : existsSync("/data")
        ? "/data/backups"
        : "./backups");

  console.log(`[schedule] Starting automated backup daemon.`);
  console.log(`  Interval:  every ${intervalMinutes} minute(s)`);
  console.log(`  Retention: keep latest ${keepCount} backup(s)`);
  console.log(`  Directory: ${outDir}`);

  const runOnce = async () => {
    try {
      await createBackup({ out: outDir, secret: opts.secret });

      /* Clean orphaned .tmp files */
      try {
        const tmpFiles = readdirSync(outDir).filter(
          (f) => f.startsWith("vaptlens_backup_") && f.endsWith(".tmp"),
        );
        for (const tf of tmpFiles) {
          unlinkSync(join(outDir, tf));
        }
      } catch (_) {}

      /* Prune older backups (sorted descending by timestamp in filename) */
      const files = readdirSync(outDir)
        .filter(
          (f) => f.startsWith("vaptlens_backup_") && f.endsWith(".json.gz"),
        )
        .map((f) => ({
          name: f,
          path: join(outDir, f),
          time: statSync(join(outDir, f)).mtimeMs,
        }))
        .sort((a, b) => b.name.localeCompare(a.name));

      if (files.length > keepCount) {
        const toDelete = files.slice(keepCount);
        for (const file of toDelete) {
          console.log(`[schedule] Pruning expired backup: ${file.name}`);
          unlinkSync(file.path);
          if (existsSync(file.path + ".sha256"))
            unlinkSync(file.path + ".sha256");
          if (existsSync(file.path + ".hmac")) unlinkSync(file.path + ".hmac");
        }
      }
    } catch (err) {
      console.error(`[schedule] Backup failed: ${err.message}`);
    }
  };

  await runOnce();
  const ms = Math.min(2147483647, Math.max(1000, intervalMinutes * 60 * 1000));
  const timer = setInterval(runOnce, ms);

  const cleanup = () => {
    console.log(`[schedule] Stopping backup daemon...`);
    clearInterval(timer);
    process.exit(0);
  };
  process.on("SIGINT", cleanup);
  process.on("SIGTERM", cleanup);
}

/* CLI Entry Point */
const isMain =
  process.argv[1] &&
  import.meta.url.endsWith(
    process.argv[1].replace(/\\/g, "/").split("/").pop(),
  );

if (isMain) {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];

  try {
    if (cmd === "backup") {
      await createBackup(args);
      process.exit(0);
    } else if (cmd === "verify") {
      const file = args._[1];
      if (!file) {
        console.error(
          "Usage: node scripts/backup.mjs verify <path-to-backup.json.gz> [--secret <key>]",
        );
        process.exit(1);
      }
      await verifyBackupFile(file, args);
      process.exit(0);
    } else if (cmd === "restore") {
      const file = args._[1];
      if (!file) {
        console.error(
          "Usage: node scripts/backup.mjs restore <path-to-backup.json.gz> [--secret <key>]",
        );
        process.exit(1);
      }
      await restoreBackupFile(file, args);
      process.exit(0);
    } else if (cmd === "schedule") {
      await scheduleBackups(args);
    } else {
      console.log(`
VAPTLens Disaster Recovery & Backup Utility
-------------------------------------------
Usage:
  node scripts/backup.mjs backup    [--out <dir>] [--secret <key>] [--filename <name>]
  node scripts/backup.mjs verify    <backup-file.json.gz> [--secret <key>] [--allow-unsigned]
  node scripts/backup.mjs restore   <backup-file.json.gz> [--secret <key>] [--allow-unsigned]
  node scripts/backup.mjs schedule  [--interval <minutes>] [--keep <count>] [--out <dir>]

Environment Variables:
  BACKUP_DIR      Default directory to store backups (default: ./backups or /data/backups)
  BACKUP_SECRET   Shared secret for HMAC-SHA256 signature validation
  DATABASE_URL    PostgreSQL connection string (or POSTGRES_HOST/USER/PASSWORD/DB)
`);
      process.exit(cmd ? 1 : 0);
    }
  } catch (err) {
    console.error(`[error] ${err.message}`);
    process.exit(1);
  }
}

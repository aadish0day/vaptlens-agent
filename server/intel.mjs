/* VAPTLens Vulnerability Intelligence Pipeline
   100% free, local-first intelligence: CISA KEV, FIRST EPSS, Exploit-DB, and NVD (with OSV fallback).
   Runs on the API's PostgreSQL connection (q, tx passed to initIntel).
*/
import { readFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));

let dbQ = null;
let dbTx = null;

/* In-memory caches for fast reads */
const kevCache = new Map(); // cve -> { listed: boolean, due: string|null, added: string|null, ransom: boolean }
const epssCache = new Map(); // cve -> { score: number, percentile: number, date?: string }

/* Feed metadata */
let kevMeta = { count: 0, updated_at: null, version: null };
let epssMeta = { count: 0, updated_at: null };
let exploitdbMeta = { count: 0, updated_at: null };

/* Rate-limiting queue for external APIs (e.g., NVD) */
let lastNvdRequestTime = 0;
const NVD_DELAY_MS =
  process.env.VL_TEST === "1" ? 20 : process.env.NVD_API_KEY ? 650 : 6100; // 50 req/30s with key, 5 req/30s without

const now = () => new Date().toISOString();
export const isOffline = () =>
  process.env.VL_OFFLINE === "1" ||
  process.env.OFFLINE === "1" ||
  process.env.AIRGAPPED === "1";

const KNOWN_RANSOMWARE = new Set([
  "CVE-2017-0144",
  "CVE-2017-0145",
  "CVE-2023-34362",
  "CVE-2019-19781",
  "CVE-2021-34527",
  "CVE-2021-44228",
  "CVE-2024-1709",
]);

/* Helper to log */
function log(level, msg, extra = {}) {
  if (process.env.VL_QUIET === "1" && level !== "error") return;
  process.stdout.write(
    JSON.stringify(Object.assign({ t: now(), level, msg }, extra)) + "\n",
  );
}

/* ----------------- CVSS v3.1 Base Score Calculator (Fallback) ----------------- */
export function calculateCvss3BaseScore(vector) {
  if (!vector || typeof vector !== "string") return null;
  const match = vector.match(/CVSS:3\.[01]\/([^\s]+)/i);
  if (!match) return null;
  const parts = {};
  match[1].split("/").forEach((part) => {
    const [k, v] = part.split(":");
    if (k && v) parts[k.toUpperCase()] = v.toUpperCase();
  });

  const avMap = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap = { L: 0.77, H: 0.44 };
  const prMap = {
    U: { N: 0.85, L: 0.62, H: 0.27 },
    C: { N: 0.85, L: 0.68, H: 0.5 },
  };
  const uiMap = { N: 0.85, R: 0.62 };
  const ciaMap = { N: 0.0, L: 0.22, H: 0.56 };

  const scope = parts.S || "U";
  const av = avMap[parts.AV];
  const ac = acMap[parts.AC];
  const prScope = prMap[scope] || prMap.U;
  const pr = prScope[parts.PR];
  const ui = uiMap[parts.UI];
  const c = ciaMap[parts.C];
  const i = ciaMap[parts.I];
  const a = ciaMap[parts.A];

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  let impact;
  if (scope === "U") {
    impact = 6.42 * iss;
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  }

  const exploitability = 8.22 * av * ac * pr * ui;

  if (impact <= 0) return { score: 0.0, severity: "NONE" };

  let score;
  if (scope === "U") {
    score = Math.min(impact + exploitability, 10);
  } else {
    score = Math.min(1.08 * (impact + exploitability), 10);
  }

  // Round up to 1 decimal place per CVSS spec
  const rounded = Math.ceil(score * 10) / 10;
  let severity = "NONE";
  if (rounded >= 9.0) severity = "CRITICAL";
  else if (rounded >= 7.0) severity = "HIGH";
  else if (rounded >= 4.0) severity = "MEDIUM";
  else if (rounded >= 0.1) severity = "LOW";

  return { score: rounded, severity };
}

/* ----------------- RFC 4180 CSV Parser ----------------- */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let cur = "";
  let inQuotes = false;
  let i = 0;
  const len = text.length;

  while (i < len) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (i + 1 < len && text[i + 1] === '"') {
          cur += '"';
          i += 2;
          continue;
        } else {
          inQuotes = false;
          i++;
          continue;
        }
      } else {
        cur += c;
        i++;
        continue;
      }
    } else {
      if (c === '"') {
        inQuotes = true;
        i++;
        continue;
      } else if (c === ",") {
        row.push(cur);
        cur = "";
        i++;
        continue;
      } else if (c === "\r") {
        if (i + 1 < len && text[i + 1] === "\n") i++;
        row.push(cur);
        rows.push(row);
        row = [];
        cur = "";
        i++;
        continue;
      } else if (c === "\n") {
        row.push(cur);
        rows.push(row);
        row = [];
        cur = "";
        i++;
        continue;
      } else {
        cur += c;
        i++;
        continue;
      }
    }
  }
  if (cur.length > 0 || row.length > 0) {
    row.push(cur);
    rows.push(row);
  }
  return rows;
}

/* ----------------- Initialization & Pre-seeding ----------------- */
export async function initIntel({ q, tx }) {
  dbQ = q;
  dbTx = tx;

  try {
    // 1. Initialize Exploit-DB bundled data if table is empty
    const edbCountRow = await dbQ("SELECT COUNT(*) AS n FROM vl_exploitdb");
    const edbCount = edbCountRow && edbCountRow[0] ? +edbCountRow[0].n : 0;
    if (edbCount === 0) {
      log("info", "Seeding vl_exploitdb from exploitdb-bundled.json");
      const bundledPath = resolve(__dirname, "exploitdb-bundled.json");
      if (existsSync(bundledPath)) {
        const bundled = JSON.parse(readFileSync(bundledPath, "utf8"));
        await seedExploitDb(bundled);
      }
    } else {
      exploitdbMeta.count = edbCount;
      const feedRow = (
        await dbQ(
          "SELECT updated_at FROM vl_intel_feeds WHERE feed = 'exploitdb'",
        )
      )[0];
      if (feedRow) exploitdbMeta.updated_at = feedRow.updated_at;
    }

    // 2. Initialize CISA KEV feed from DB or fallback to kev-bundled.json
    const kevFeedRow = (
      await dbQ(
        "SELECT version, count, updated_at, data FROM vl_intel_feeds WHERE feed = 'kev'",
      )
    )[0];
    if (kevFeedRow) {
      kevMeta = {
        count: +kevFeedRow.count,
        version: kevFeedRow.version,
        updated_at: kevFeedRow.updated_at,
      };
      try {
        const items = JSON.parse(kevFeedRow.data);
        for (const [cve, info] of Object.entries(items)) {
          kevCache.set(cve.toUpperCase(), info);
        }
      } catch (e) {
        log("error", "Error parsing cached KEV data", { err: e.message });
      }
    } else {
      // Seed from kev-bundled.json
      log("info", "Seeding KEV feed from kev-bundled.json");
      const bundledPath = resolve(__dirname, "kev-bundled.json");
      if (existsSync(bundledPath)) {
        const bundled = JSON.parse(readFileSync(bundledPath, "utf8"));
        const map = {};
        for (const id of bundled.ids || []) {
          const cve = id.toUpperCase();
          const info = {
            listed: true,
            due: null,
            added: null,
            ransom: KNOWN_RANSOMWARE.has(cve),
          };
          kevCache.set(cve, info);
          map[cve] = info;
        }
        const t0 = now();
        kevMeta = { count: kevCache.size, version: "bundled", updated_at: t0 };
        await dbQ(
          "INSERT INTO vl_intel_feeds (feed, version, count, updated_at, data) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (feed) DO UPDATE SET version = EXCLUDED.version, count = EXCLUDED.count, updated_at = EXCLUDED.updated_at, data = EXCLUDED.data",
          ["kev", "bundled", kevCache.size, t0, JSON.stringify(map)],
        );
      }
    }

    // 3. Load EPSS feed metadata and cache if present
    const epssFeedRow = (
      await dbQ(
        "SELECT count, updated_at, data FROM vl_intel_feeds WHERE feed = 'epss'",
      )
    )[0];
    if (epssFeedRow) {
      epssMeta = {
        count: +epssFeedRow.count,
        updated_at: epssFeedRow.updated_at,
      };
      try {
        const items = JSON.parse(epssFeedRow.data);
        for (const [cve, info] of Object.entries(items)) {
          epssCache.set(cve.toUpperCase(), info);
        }
      } catch (e) {}
    }

    log("info", "Vulnerability intelligence pipeline initialized", {
      kev: kevMeta.count,
      exploitdb: exploitdbMeta.count,
      epss: epssMeta.count,
    });
  } catch (err) {
    log("error", "Failed to initialize intel pipeline", { err: err.message });
  }
}

/* Helper to seed exploitdb from an array of records */
async function seedExploitDb(records) {
  if (!records || !records.length || !dbTx) return;
  await dbTx(async (t) => {
    for (const r of records) {
      await t(
        "INSERT INTO vl_exploitdb (edb_id, cve, title, type, platform, date, author) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (edb_id, cve) DO UPDATE SET title = EXCLUDED.title, type = EXCLUDED.type, platform = EXCLUDED.platform, date = EXCLUDED.date, author = EXCLUDED.author",
        [
          String(r.edb_id),
          String(r.cve).toUpperCase(),
          r.title || "",
          r.type || "",
          r.platform || "",
          r.date || "",
          r.author || "",
        ],
      );
    }
    const t0 = now();
    await t(
      "INSERT INTO vl_intel_feeds (feed, version, count, updated_at, data) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (feed) DO UPDATE SET count = EXCLUDED.count, updated_at = EXCLUDED.updated_at, data = EXCLUDED.data",
      [
        "exploitdb",
        "bundled",
        records.length,
        t0,
        JSON.stringify({ seededAt: t0, count: records.length }),
      ],
    );
  });
  exploitdbMeta = { count: records.length, updated_at: now() };
}

/* ----------------- Exploit-DB Parser & Ingest ----------------- */
export async function parseAndIngestExploitsCsv(csvText) {
  if (!csvText || typeof csvText !== "string") return 0;
  const rows = parseCsv(csvText);
  if (!rows || rows.length < 2) return 0;

  const header = rows[0].map((h) => h.trim().toLowerCase());
  const idIdx = header.indexOf("id");
  const descIdx = header.indexOf("description");
  const dateIdx = header.indexOf("date");
  const authIdx = header.indexOf("author");
  const typeIdx = header.indexOf("type");
  const platIdx = header.indexOf("platform");
  const codesIdx = header.indexOf("codes");

  if (idIdx === -1 || descIdx === -1) {
    log("error", "Invalid Exploit-DB CSV header");
    return 0;
  }

  const cveRegex = /\bCVE-\d{4}-\d{4,7}\b/gi;
  const batch = [];
  const seenPairs = new Set();

  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const edbId = row[idIdx]?.trim();
    if (!edbId) continue;
    const desc = row[descIdx]?.trim() || "";
    const date = (dateIdx >= 0 ? row[dateIdx] : "")?.trim() || "";
    const author = (authIdx >= 0 ? row[authIdx] : "")?.trim() || "";
    const type = (typeIdx >= 0 ? row[typeIdx] : "")?.trim() || "";
    const platform = (platIdx >= 0 ? row[platIdx] : "")?.trim() || "";
    const codes = (codesIdx >= 0 ? row[codesIdx] : "")?.trim() || "";

    const matchedCves = new Set();
    let m;
    cveRegex.lastIndex = 0;
    while ((m = cveRegex.exec(codes)) !== null) {
      matchedCves.add(m[0].toUpperCase());
    }
    cveRegex.lastIndex = 0;
    while ((m = cveRegex.exec(desc)) !== null) {
      matchedCves.add(m[0].toUpperCase());
    }

    for (const cve of matchedCves) {
      const key = `${edbId}:${cve}`;
      if (!seenPairs.has(key)) {
        seenPairs.add(key);
        batch.push({
          edb_id: edbId,
          cve,
          title: desc,
          type,
          platform,
          date,
          author,
        });
      }
    }
  }

  if (batch.length === 0) return 0;

  // Insert in chunks of 200
  const chunkSize = 200;
  for (let i = 0; i < batch.length; i += chunkSize) {
    const chunk = batch.slice(i, i + chunkSize);
    await dbTx(async (t) => {
      for (const item of chunk) {
        await t(
          "INSERT INTO vl_exploitdb (edb_id, cve, title, type, platform, date, author) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (edb_id, cve) DO UPDATE SET title = EXCLUDED.title, type = EXCLUDED.type, platform = EXCLUDED.platform, date = EXCLUDED.date, author = EXCLUDED.author",
          [
            item.edb_id,
            item.cve,
            item.title,
            item.type,
            item.platform,
            item.date,
            item.author,
          ],
        );
      }
    });
  }

  const totalRow = (await dbQ("SELECT COUNT(*) AS n FROM vl_exploitdb"))[0];
  const totalCount = totalRow ? +totalRow.n : batch.length;
  const t0 = now();
  exploitdbMeta = { count: totalCount, updated_at: t0 };

  await dbQ(
    "INSERT INTO vl_intel_feeds (feed, version, count, updated_at, data) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (feed) DO UPDATE SET count = EXCLUDED.count, updated_at = EXCLUDED.updated_at, data = EXCLUDED.data",
    [
      "exploitdb",
      "csv",
      totalCount,
      t0,
      JSON.stringify({ syncedAt: t0, count: totalCount }),
    ],
  );

  return batch.length;
}

/* ----------------- CISA KEV Fetcher & Sync ----------------- */
export async function syncKev(
  url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
) {
  if (isOffline()) {
    log("info", "Offline mode active: skipping external KEV fetch");
    return { ok: true, count: kevCache.size, version: kevMeta.version || "offline" };
  }
  log("info", "Syncing CISA KEV feed from " + url);
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": "VAPTLens-ThreatIntel/1.0" },
      signal: AbortSignal.timeout(20000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);
    const data = await res.json();
    const vulns = Array.isArray(data.vulnerabilities)
      ? data.vulnerabilities
      : [];
    const version = data.catalogVersion || data.dateReleased || "latest";

    const map = {};
    for (const v of vulns) {
      if (!v || !v.cveID) continue;
      const cve = String(v.cveID).trim().toUpperCase();
      const info = {
        listed: true,
        due: v.dueDate || null,
        added: v.dateAdded || null,
        ransom: /^known$/i.test(
          String(v.knownRansomwareCampaignUse || "").trim(),
        ),
      };
      kevCache.set(cve, info);
      map[cve] = info;
    }

    const t0 = now();
    kevMeta = { count: kevCache.size, version, updated_at: t0 };

    await dbQ(
      "INSERT INTO vl_intel_feeds (feed, version, count, updated_at, data) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (feed) DO UPDATE SET version = EXCLUDED.version, count = EXCLUDED.count, updated_at = EXCLUDED.updated_at, data = EXCLUDED.data",
      ["kev", version, kevCache.size, t0, JSON.stringify(map)],
    );

    log("info", "CISA KEV feed synced successfully", {
      count: kevCache.size,
      version,
    });
    return { ok: true, count: kevCache.size, version };
  } catch (err) {
    log("error", "CISA KEV sync failed, checking fallback", {
      err: err.message,
    });
    if (kevCache.size === 0) {
      // Offline fallback
      const bundledPath = resolve(__dirname, "kev-bundled.json");
      if (existsSync(bundledPath)) {
        const bundled = JSON.parse(readFileSync(bundledPath, "utf8"));
        const map = {};
        for (const id of bundled.ids || []) {
          const cve = id.toUpperCase();
          const info = {
            listed: true,
            due: null,
            added: null,
            ransom: KNOWN_RANSOMWARE.has(cve),
          };
          kevCache.set(cve, info);
          map[cve] = info;
        }
        const t0 = now();
        kevMeta = {
          count: kevCache.size,
          version: "bundled-fallback",
          updated_at: t0,
        };
        await dbQ(
          "INSERT INTO vl_intel_feeds (feed, version, count, updated_at, data) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (feed) DO UPDATE SET version = EXCLUDED.version, count = EXCLUDED.count, updated_at = EXCLUDED.updated_at, data = EXCLUDED.data",
          ["kev", "bundled-fallback", kevCache.size, t0, JSON.stringify(map)],
        );
      }
    }
    return { ok: false, error: err.message, count: kevCache.size };
  }
}

/* ----------------- FIRST EPSS Fetcher & Sync ----------------- */
export async function queryEpss(cves, forceRefresh = false) {
  if (!cves || !cves.length) return {};
  const needed = [];
  const result = {};

  for (const c of cves) {
    const cve = String(c).trim().toUpperCase();
    if (!forceRefresh && epssCache.has(cve)) {
      result[cve] = epssCache.get(cve);
    } else {
      needed.push(cve);
    }
  }

  if (needed.length === 0 || isOffline()) return result;

  let updatedCount = 0;
  // Batch query up to 50 at a time
  for (let i = 0; i < needed.length; i += 50) {
    const batch = needed.slice(i, i + 50);
    const url = `https://api.first.org/data/v1/epss?cve=${batch.join(",")}`;
    try {
      const timeoutMs = process.env.VL_TEST === "1" ? 1500 : 10000;
      const res = await fetch(url, {
        headers: { "User-Agent": "VAPTLens-ThreatIntel/1.0" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        const data = await res.json();
        for (const item of data.data || []) {
          if (!item.cve) continue;
          const cve = item.cve.toUpperCase();
          const score = item.epss !== undefined ? parseFloat(item.epss) : null;
          const percentile =
            item.percentile !== undefined ? parseFloat(item.percentile) : null;
          const info = { score, percentile, date: item.date };
          epssCache.set(cve, info);
          result[cve] = info;
          updatedCount++;
        }
      }
    } catch (err) {
      log("error", "EPSS query failed", {
        err: err.message,
        batchCount: batch.length,
      });
    }
  }

  // Update feed record in DB only if new/refreshed data was fetched
  if (updatedCount > 0 && dbQ) {
    const t0 = now();
    epssMeta = { count: epssCache.size, updated_at: t0 };
    const cacheObj = Object.fromEntries(epssCache.entries());
    dbQ(
      "INSERT INTO vl_intel_feeds (feed, version, count, updated_at, data) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (feed) DO UPDATE SET count = EXCLUDED.count, updated_at = EXCLUDED.updated_at, data = EXCLUDED.data",
      ["epss", "api", epssCache.size, t0, JSON.stringify(cacheObj)],
    ).catch(() => {});
  }

  return result;
}

export async function syncEpss() {
  log("info", "Syncing EPSS feed");
  try {
    // If we have known CVEs in cache or exploitdb, refresh EPSS for them
    const cveRows = await dbQ(
      "SELECT DISTINCT cve FROM vl_cve_cache UNION SELECT DISTINCT cve FROM vl_exploitdb LIMIT 100",
    );
    const cves = (cveRows || []).map((r) => r.cve);
    if (cves.length > 0) {
      await queryEpss(cves, true);
    }
    const t0 = now();
    epssMeta = { count: epssCache.size, updated_at: t0 };
    return { ok: true, count: epssCache.size };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

/* ----------------- Exploit-DB Sync ----------------- */
export async function syncExploitDb(opts = {}) {
  if (!opts.csvText && isOffline()) {
    log("info", "Offline mode active: skipping external Exploit-DB download");
    return { ok: true, count: exploitdbMeta.count || 0 };
  }
  const url =
    opts.url ||
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv";
  log("info", "Syncing Exploit-DB from " + url);
  try {
    if (opts.csvText) {
      const count = await parseAndIngestExploitsCsv(opts.csvText);
      return { ok: true, count };
    }
    const res = await fetch(url, {
      headers: { "User-Agent": "VAPTLens-ThreatIntel/1.0" },
      signal: AbortSignal.timeout(30000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);
    const text = await res.text();
    const count = await parseAndIngestExploitsCsv(text);
    log("info", "Exploit-DB synced successfully", { count });
    return { ok: true, count };
  } catch (err) {
    log("error", "Exploit-DB sync failed", { err: err.message });
    // If table is still empty, seed bundled
    const cnt =
      (await dbQ("SELECT COUNT(*) AS n FROM vl_exploitdb"))[0]?.n || 0;
    if (+cnt === 0) {
      const bundledPath = resolve(__dirname, "exploitdb-bundled.json");
      if (existsSync(bundledPath)) {
        const bundled = JSON.parse(readFileSync(bundledPath, "utf8"));
        await seedExploitDb(bundled);
      }
    }
    return { ok: false, error: err.message, count: exploitdbMeta.count };
  }
}

/* ----------------- NVD API 2.0 & OSV Fallback ----------------- */
async function rateLimitNvd() {
  const elapsed = Date.now() - lastNvdRequestTime;
  if (elapsed < NVD_DELAY_MS) {
    await new Promise((r) => setTimeout(r, NVD_DELAY_MS - elapsed));
  }
  lastNvdRequestTime = Date.now();
}

let nvdKeyProblem = null; // set when NVD refuses the configured key (shown in intel status)

export async function fetchNvd(cve) {
  if (isOffline()) return null;
  const cleanCve = cve.trim().toUpperCase();
  const apiKey = process.env.NVD_API_KEY;
  const headers = { "User-Agent": "VAPTLens-ThreatIntel/1.0" };
  if (apiKey) headers.apiKey = apiKey;

  await rateLimitNvd();

  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cleanCve)}`;
  const timeoutMs = process.env.VL_TEST === "1" ? 1200 : 8000;
  let res = await fetch(url, {
    headers,
    signal: AbortSignal.timeout(timeoutMs),
  });
  /* NVD answers a bad key with 401/403/404 (an unknown CVE is a 200 with no results): say it was the key, and
     carry on without it at the keyless rate instead of silently falling back to OSV (BUG-P06-21) */
  if (apiKey && [401, 403, 404].includes(res.status)) {
    res.body?.cancel().catch(() => {});
    nvdKeyProblem = `NVD rejected NVD_API_KEY (HTTP ${res.status}); using the keyless rate limit`;
    log("warn", nvdKeyProblem);
    delete headers.apiKey;
    res = await fetch(url, { headers, signal: AbortSignal.timeout(timeoutMs) });
  } else if (apiKey && res.ok) nvdKeyProblem = null;

  if (!res.ok) {
    throw new Error(`NVD responded with ${res.status}`);
  }

  const json = await res.json();
  const vuln = json.vulnerabilities?.[0]?.cve;
  if (!vuln) return null;

  // Description
  let desc = "";
  for (const d of vuln.descriptions || []) {
    if (d.lang === "en") {
      desc = d.value;
      break;
    }
  }
  if (!desc && vuln.descriptions?.[0]) desc = vuln.descriptions[0].value;

  // CVSS metrics: 3.1 -> 4.0 -> 3.0 -> 2.0
  let cvssScore = null;
  let cvssVector = null;
  let cvssVersion = null;
  let severity = null;

  /* NVD's own score ("Primary") before a vendor's ("Secondary"), whichever is listed first */
  const pick = (list) => list?.find((x) => x.type === "Primary") || list?.[0];
  const e31 = pick(vuln.metrics?.cvssMetricV31);
  const e40 = pick(vuln.metrics?.cvssMetricV40);
  const e30 = pick(vuln.metrics?.cvssMetricV30);
  const e2 = pick(vuln.metrics?.cvssMetricV2);
  const m31 = e31?.cvssData;
  const m40 = e40?.cvssData;
  const m30 = e30?.cvssData;
  const m2 = e2?.cvssData;

  if (m31) {
    cvssScore = m31.baseScore;
    cvssVector = m31.vectorString;
    cvssVersion = m31.version || "3.1";
    severity = m31.baseSeverity || e31.baseSeverity;
  } else if (m40) {
    cvssScore = m40.baseScore;
    cvssVector = m40.vectorString;
    cvssVersion = m40.version || "4.0";
    severity = m40.baseSeverity || e40.baseSeverity;
  } else if (m30) {
    cvssScore = m30.baseScore;
    cvssVector = m30.vectorString;
    cvssVersion = m30.version || "3.0";
    severity = m30.baseSeverity || e30.baseSeverity;
  } else if (m2) {
    cvssScore = m2.baseScore;
    cvssVector = m2.vectorString;
    cvssVersion = m2.version || "2.0";
    severity = e2.baseSeverity;
  }

  // CWEs
  const cwes = [];
  for (const w of vuln.weaknesses || []) {
    for (const d of w.description || []) {
      if (/^CWE-\d+$/i.test(d.value)) {
        cwes.push(d.value.toUpperCase());
      }
    }
  }

  // References
  const references = (vuln.references || []).map((r) => r.url).filter(Boolean);

  return {
    cve: cleanCve,
    description: desc,
    cvss_score: cvssScore !== null ? Number(cvssScore) : null,
    cvss_vector: cvssVector,
    cvss_version: cvssVersion,
    severity: severity ? String(severity).toUpperCase() : null,
    cwes: JSON.stringify(cwes),
    references_json: JSON.stringify(references),
    source: "nvd",
  };
}

export async function fetchOsv(cve) {
  if (isOffline()) return null;
  const cleanCve = cve.trim().toUpperCase();
  const url = `https://api.osv.dev/v1/vulns/${encodeURIComponent(cleanCve)}`;
  const timeoutMs = process.env.VL_TEST === "1" ? 1200 : 6000;
  const res = await fetch(url, {
    headers: { "User-Agent": "VAPTLens-ThreatIntel/1.0" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`OSV responded with ${res.status}`);
  const data = await res.json();
  if (!data || !data.id) return null;

  const desc = data.details || data.summary || "";
  let cvssVector = null;
  let cvssScore = null;
  let cvssVersion = null;
  let severity = null;

  for (const s of data.severity || []) {
    if (s.type === "CVSS_V3" && s.score) {
      cvssVector = s.score;
      cvssVersion = "3.1";
      const calc = calculateCvss3BaseScore(s.score);
      if (calc) {
        cvssScore = calc.score;
        severity = calc.severity;
      }
      break;
    }
  }

  if (!severity && data.database_specific?.severity) {
    severity = String(data.database_specific.severity).toUpperCase();
  }

  const cwes = Array.isArray(data.database_specific?.cwe_ids)
    ? data.database_specific.cwe_ids
    : [];
  const refs = (data.references || []).map((r) => r.url).filter(Boolean);

  return {
    cve: cleanCve,
    description: desc,
    cvss_score: cvssScore,
    cvss_vector: cvssVector,
    cvss_version: cvssVersion,
    severity,
    cwes: JSON.stringify(cwes),
    references_json: JSON.stringify(refs),
    source: "osv",
  };
}

const nvdQueue = new Set();
let nvdQueueRunning = false;
const MAX_NVD_QUEUE = 500;

function queueNvdBackgroundFetch(cve) {
  if (isOffline() || !cve) return;
  if (nvdQueue.size >= MAX_NVD_QUEUE) return;
  nvdQueue.add(cve);
  if (!nvdQueueRunning) {
    nvdQueueRunning = true;
    (async () => {
      while (nvdQueue.size > 0) {
        const nextCve = nvdQueue.values().next().value;
        nvdQueue.delete(nextCve);
        try {
          const nvdRecord = await fetchNvd(nextCve);
          if (nvdRecord && dbQ) {
            const t0 = now();
            const prevRows = await dbQ("SELECT source FROM vl_cve_cache WHERE cve = $1", [nextCve]);
            const isOsv = prevRows && prevRows[0] && prevRows[0].source && String(prevRows[0].source).includes("osv");
            const newSource = isOsv ? "nvd+osv" : "nvd";
            await dbQ(
              "INSERT INTO vl_cve_cache (cve, description, cvss_score, cvss_vector, cvss_version, severity, cwes, references_json, source, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (cve) DO UPDATE SET description = EXCLUDED.description, cvss_score = EXCLUDED.cvss_score, cvss_vector = EXCLUDED.cvss_vector, cvss_version = EXCLUDED.cvss_version, severity = EXCLUDED.severity, cwes = EXCLUDED.cwes, references_json = EXCLUDED.references_json, source = EXCLUDED.source, updated_at = EXCLUDED.updated_at",
              [
                nvdRecord.cve,
                nvdRecord.description || "",
                nvdRecord.cvss_score !== null && nvdRecord.cvss_score !== undefined
                  ? Number(nvdRecord.cvss_score)
                  : null,
                nvdRecord.cvss_vector || null,
                nvdRecord.cvss_version || null,
                nvdRecord.severity || null,
                nvdRecord.cwes || "[]",
                nvdRecord.references_json || "[]",
                newSource,
                t0,
              ],
            );
          }
        } catch (e) {
          log("info", `Background NVD fetch failed for ${nextCve}`, {
            err: e.message,
          });
        }
      }
      nvdQueueRunning = false;
    })().catch(() => {
      nvdQueueRunning = false;
    });
  }
}

/* Fetch CVE data with fast OSV return and background NVD enrichment */
export async function getOrFetchCve(cve, opts = {}) {
  const cleanCve = cve.trim().toUpperCase();

  // 1. Check local cache table (a refresh still keeps it, in case the sources fail)
  let prior = null;
  if (dbQ) {
    const rows = await dbQ("SELECT * FROM vl_cve_cache WHERE cve = $1", [
      cleanCve,
    ]);
    if (rows && rows.length > 0 && opts.refresh) prior = rows[0];
    else if (rows && rows.length > 0) {
      if (!rows[0].source || !rows[0].source.startsWith("nvd")) {
        queueNvdBackgroundFetch(cleanCve);
      }
      return rows[0];
    }
  }

  // 2. Fetch from OSV (fast, ~100-150ms)
  let record = null;
  try {
    record = await fetchOsv(cleanCve);
  } catch (osvErr) {
    log("info", `OSV lookup failed for ${cleanCve}`, { err: osvErr.message });
  }

  // 3. Fallback to local stub if known in Exploit-DB or KEV
  if (!record) {
    const isKevListed = kevCache.has(cleanCve);
    const edbRows = dbQ
      ? await dbQ("SELECT title FROM vl_exploitdb WHERE cve = $1 LIMIT 1", [
          cleanCve,
        ])
      : [];
    if (isKevListed || (edbRows && edbRows.length > 0)) {
      record = {
        cve: cleanCve,
        description: edbRows?.[0]?.title || `Known vulnerability ${cleanCve}`,
        cvss_score: null,
        cvss_vector: null,
        cvss_version: null,
        severity: null,
        cwes: JSON.stringify([]),
        references_json: JSON.stringify([]),
        source: "local",
      };
    }
  }

  // a refresh that found nothing better (sources down, or only a local stub) keeps the cached record (BUG-P06-11)
  if (prior && (!record || record.source === "local")) {
    queueNvdBackgroundFetch(cleanCve);
    return prior;
  }

  if (record && dbQ) {
    const t0 = now();
    await dbQ(
      "INSERT INTO vl_cve_cache (cve, description, cvss_score, cvss_vector, cvss_version, severity, cwes, references_json, source, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (cve) DO UPDATE SET description = EXCLUDED.description, cvss_score = EXCLUDED.cvss_score, cvss_vector = EXCLUDED.cvss_vector, cvss_version = EXCLUDED.cvss_version, severity = EXCLUDED.severity, cwes = EXCLUDED.cwes, references_json = EXCLUDED.references_json, source = EXCLUDED.source, updated_at = EXCLUDED.updated_at",
      [
        record.cve,
        record.description || "",
        record.cvss_score !== null && record.cvss_score !== undefined
          ? Number(record.cvss_score)
          : null,
        record.cvss_vector || null,
        record.cvss_version || null,
        record.severity || null,
        record.cwes || "[]",
        record.references_json || "[]",
        record.source || "unknown",
        t0,
      ],
    );
    record.updated_at = t0;
  }

  // Queue NVD fetch in background so canonical NIST CVSS & data arrives without blocking the response
  queueNvdBackgroundFetch(cleanCve);

  return record;
}

/* ----------------- High-level API Methods ----------------- */

export async function getStatus() {
  const cveCountRow = dbQ
    ? (await dbQ("SELECT COUNT(*) AS n FROM vl_cve_cache"))[0]
    : null;
  const edbCountRow = dbQ
    ? (await dbQ("SELECT COUNT(*) AS n FROM vl_exploitdb"))[0]
    : null;

  const baseFeeds = {
    kev: {
      count: kevCache.size || kevMeta.count || 0,
      updated_at: kevMeta.updated_at,
      version: kevMeta.version,
    },
    cisaKev: {
      count: kevCache.size || kevMeta.count || 0,
      updated_at: kevMeta.updated_at,
      version: kevMeta.version,
    },
    epss: {
      count: epssCache.size || epssMeta.count || 0,
      updated_at: epssMeta.updated_at,
    },
    exploitdb: {
      count: edbCountRow ? +edbCountRow.n : exploitdbMeta.count || 0,
      updated_at: exploitdbMeta.updated_at,
    },
    nvd: {
      count: cveCountRow ? +cveCountRow.n : 0,
      updated_at: now(),
      status: nvdKeyProblem || "Local Cache Active",
    },
    mitre: {
      count: cveCountRow ? +cveCountRow.n : 0,
      status: "Upstream Canonical (Active)",
    },
    mitreCve: {
      count: cveCountRow ? +cveCountRow.n : 0,
      status: "Upstream Canonical (Active)",
    },
    osv: {
      count: cveCountRow ? +cveCountRow.n : 0,
      status: "Google OSV.dev (Live)",
    },
    osvDev: {
      count: cveCountRow ? +cveCountRow.n : 0,
      status: "Google OSV.dev (Live)",
    },
    cveCache: {
      count: cveCountRow ? +cveCountRow.n : 0,
    },
  };

  return {
    ...baseFeeds,
    feeds: baseFeeds,
  };
}

let syncRunning = null; // one sync at a time (the daily timer, the first run and the admin button share it)
export async function triggerSync(feed = "all") {
  const target = String(feed).toLowerCase();
  if (syncRunning) return { ok: true, message: `A sync (${syncRunning}) is already running` };
  const tasks = [];

  if (target === "all" || target === "kev") {
    tasks.push(syncKev());
  }
  if (target === "all" || target === "epss") {
    tasks.push(syncEpss());
  }
  if (target === "all" || target === "exploitdb") {
    tasks.push(syncExploitDb());
  }

  // Run in background without awaiting completion in route handler; failures are logged as errors, not hidden
  syncRunning = target;
  Promise.allSettled(tasks)
    .then((results) => {
      const failed = results
        .map((r) => (r.status === "rejected" ? String(r.reason?.message || r.reason) : r.value && r.value.ok === false ? String(r.value.error || "failed") : null))
        .filter(Boolean);
      log(failed.length ? "error" : "info", failed.length ? "Sync failed" : "Sync completed", {
        feed: target,
        statuses: results.map((r) => r.status),
        errors: failed,
      });
    })
    .catch((err) => {
      log("error", "Sync error", { err: err.message });
    })
    .finally(() => {
      syncRunning = null;
      for (const fn of syncDone) {
        try {
          fn(target);
        } catch (e) {}
      }
    });

  return { ok: true, message: `Sync started for ${target}` };
}
/* called after every feed sync finishes (the server rebuilds the derived findings: KEV/EPSS feed into their scores) */
const syncDone = new Set();
export function onSyncDone(fn) {
  syncDone.add(fn);
}

/* ---------- linked source records (one CVE, each source's own ID) ---------- */
/* each pattern is anchored to the vendor's own host: "https://evil.example/?u=github.com/advisories/GHSA-…" is not
   a GitHub advisory (BUG-P06-17) */
const ADVISORY_PATTERNS = [
  [/^https?:\/\/(?:www\.)?debian\.org\/security\/\d{4}\/(dsa-\d+)/i, "Debian", (m) => m[1].toUpperCase()],
  [/^https?:\/\/(?:www\.)?ubuntu\.com\/security\/notices\/(usn-[\d-]+)/i, "Ubuntu", (m) => m[1].toUpperCase()],
  [/^https?:\/\/access\.redhat\.com\/errata\/(rh[a-z]{2}-[\d:-]+)/i, "Red Hat", (m) => m[1].toUpperCase()],
  [/^https?:\/\/github\.com\/advisories\/(ghsa-[a-z0-9-]+)/i, "GitHub", (m) => m[1].toUpperCase()],
  [/^https?:\/\/(?:portal\.)?msrc\.microsoft\.com\/[^?#]*(CVE-\d{4}-\d+)/i, "Microsoft", (m) => m[1].toUpperCase()],
  [/^https?:\/\/(?:www\.)?cert-in\.org\.in\/[^#]*(CIAD-\d{4}-\d+)/i, "CERT-In", (m) => m[1].toUpperCase()],
];

/** state: listed | not_listed | unknown. An empty feed is "unknown", never "not listed". */
export function kevState(cve) {
  if (kevCache.has(cve)) return "listed";
  /* the ~45-entry bundle can say "listed", never "not listed": only a synced full catalog can (BUG-P06-03) */
  return kevCache.size > 0 && !/bundled/.test(String(kevMeta.version || "")) ? "not_listed" : "unknown";
}

export function buildLinkedRecords(cve, { exploits, references, kev, epss, cached }) {
  const out = [];
  const add = (r) => out.push(Object.assign({ verify: false }, r));
  add({
    source: "NVD", id: cve, url: `https://nvd.nist.gov/vuln/detail/${cve}`,
    link: "explicit", via: "CVE identifier", checked: cached?.updated_at || null,
    note: cached?.source ? `cached from ${cached.source}` : "no local copy yet",
  });
  add({
    source: "MITRE CVE", id: cve, url: `https://www.cve.org/CVERecord?id=${cve}`,
    link: "explicit", via: "CVE identifier", checked: null,
  });
  // Exploit-DB: dataset CVE field (explicit) merged with IDs parsed from NVD reference URLs
  const edb = new Map();
  for (const e of exploits) edb.set(e.id, { id: e.id, title: e.title, date: e.date, via: ["Exploit-DB dataset CVE field"] });
  for (const u of references) {
    const m = /exploit-db\.com\/exploits\/(\d+)/i.exec(u);
    if (!m) continue;
    const hit = edb.get(m[1]);
    if (hit) hit.via.push("NVD reference URL");
    else edb.set(m[1], { id: m[1], title: "", date: "", via: ["NVD reference URL"] });
  }
  for (const e of edb.values()) {
    add({
      source: "Exploit-DB", id: "EDB-" + e.id, url: `https://www.exploit-db.com/exploits/${e.id}`,
      link: e.via.length > 1 ? "explicit" : "parsed", via: e.via.join(" + "),
      checked: exploitdbMeta.updated_at || null, note: e.title || "", date: e.date || "",
    });
  }
  // Vendor advisories and CERT-In: ID parsed from a reference URL pattern
  const seen = new Set();
  for (const u of references) {
    // the URL becomes an href: only plain https/http links count, whatever the pattern matched inside (BUG-P12-05)
    if (!/^https?:\/\/[^\s"'<>]+$/i.test(String(u))) continue;
    for (const [re, vendor, idOf] of ADVISORY_PATTERNS) {
      const m = re.exec(u);
      if (!m) continue;
      const id = idOf(m);
      if (seen.has(vendor + id)) continue;
      seen.add(vendor + id);
      add({
        source: vendor === "CERT-In" ? "CERT-In" : "Vendor advisory", id, url: u,
        link: "parsed", via: "NVD reference URL", checked: cached?.updated_at || null,
        note: vendor === "CERT-In" ? "" : vendor,
      });
    }
  }
  add({
    source: "CISA KEV", id: cve, url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    link: "explicit", via: "KEV catalog lookup", checked: kevMeta.updated_at || null, state: kev.state,
  });
  add({
    source: "FIRST EPSS", id: cve, url: `https://api.first.org/data/v1/epss?cve=${cve}`,
    link: "explicit", via: "EPSS lookup", checked: epssMeta.updated_at || null,
    state: typeof epss.score === "number" ? "listed" : "unknown",
  });
  return out;
}

export async function getCveIntel(cve, opts = {}) {
  if (!cve || typeof cve !== "string") return null;
  const cleanCve = cve.trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(cleanCve)) return null;

  const refresh = !!(opts.refresh && dbQ && !isOffline());
  if (refresh) epssCache.delete(cleanCve);
  const cached = await getOrFetchCve(cleanCve, { refresh });

  // KEV info
  const kevInfo = kevCache.get(cleanCve) || {
    listed: false,
    due: null,
    added: null,
    ransom: false,
  };

  // EPSS info
  let epssInfo = epssCache.get(cleanCve);
  if (!epssInfo) {
    const qResult = await queryEpss([cleanCve]);
    epssInfo = qResult[cleanCve] || { score: null, percentile: null };
  }

  // Exploit-DB exploits
  const exploits = [];
  if (dbQ) {
    const rows = await dbQ(
      "SELECT edb_id, title, type, platform, date, author FROM vl_exploitdb WHERE cve = $1 ORDER BY date DESC, edb_id DESC",
      [cleanCve],
    );
    for (const r of rows || []) {
      exploits.push({
        id: String(r.edb_id),
        title: r.title || "",
        type: r.type || "",
        platform: r.platform || "",
        date: r.date || "",
        author: r.author || "",
        url: `https://www.exploit-db.com/exploits/${r.edb_id}`,
      });
    }
  }

  let cwes = [];
  let references = [];
  try {
    cwes = cached?.cwes ? JSON.parse(cached.cwes) : [];
  } catch (e) {}
  try {
    references = cached?.references_json
      ? JSON.parse(cached.references_json)
      : [];
  } catch (e) {}

  return {
    cve: cleanCve,
    description: cached?.description || "",
    cvss:
      cached?.cvss_score !== null && cached?.cvss_score !== undefined
        ? Number(cached.cvss_score)
        : null,
    vector: cached?.cvss_vector || null,
    version: cached?.cvss_version || null,
    severity: cached?.severity || null,
    cwes,
    references,
    kev: {
      listed: !!kevInfo.listed,
      state: kevState(cleanCve),
      due: kevInfo.due || null,
      added: kevInfo.added || null,
      ransom: !!kevInfo.ransom,
      checked: kevMeta.updated_at || null,
    },
    epss: {
      score: epssInfo.score !== undefined ? epssInfo.score : null,
      percentile:
        epssInfo.percentile !== undefined ? epssInfo.percentile : null,
      checked: epssMeta.updated_at || null,
    },
    exploits,
    linked: buildLinkedRecords(cleanCve, {
      exploits,
      references,
      kev: { state: kevState(cleanCve) },
      epss: epssInfo,
      cached,
    }),
    offline: isOffline(),
    sources: {
      nvd: {
        name: "NVD (NIST)",
        url: `https://nvd.nist.gov/vuln/detail/${cleanCve}`,
        score:
          cached?.cvss_score !== null && cached?.cvss_score !== undefined
            ? Number(cached.cvss_score)
            : null,
        vector: cached?.cvss_vector || null,
        version: cached?.cvss_version || null,
        severity: cached?.severity || null,
      },
      mitre: {
        name: "MITRE CVE",
        url: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cleanCve}`,
        status: "Canonical",
      },
      exploitdb: {
        name: "Exploit-DB",
        url: `https://www.exploit-db.com/search?cve=${cleanCve.replace(/^CVE-/i, "")}`,
        count: exploits.length,
      },
      cisaKev: {
        name: "CISA KEV",
        url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        listed: !!kevInfo.listed,
        ransom: !!kevInfo.ransom,
        due: kevInfo.due || null,
      },
      kev: {
        name: "CISA KEV",
        url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        listed: !!kevInfo.listed,
        ransom: !!kevInfo.ransom,
        due: kevInfo.due || null,
      },
      epss: {
        name: "FIRST EPSS",
        url: "https://www.first.org/epss/",
        score: epssInfo.score !== undefined ? epssInfo.score : null,
        percentile:
          epssInfo.percentile !== undefined ? epssInfo.percentile : null,
      },
      osv: {
        name: "OSV.dev",
        indexed: Boolean(
          cached?.source === "osv" ||
            (cached?.source && String(cached.source).includes("osv")),
        ),
        status:
          cached?.source === "osv" ||
          (cached?.source && String(cached.source).includes("osv"))
            ? "Indexed"
            : "Not in Catalog",
        url:
          cached?.source === "osv" ||
          (cached?.source && String(cached.source).includes("osv"))
            ? `https://osv.dev/vulnerability/${cleanCve}`
            : `https://osv.dev/list?q=${encodeURIComponent(cleanCve)}`,
      },
    },
    source: cached?.source || "unknown",
  };
}

/* opts.cachedOnly: what the server already holds (database, synced feeds, memory), no network call: the derived
   findings are built from this and never wait on FIRST/OSV (derive.mjs fetches the rest in the background) */
export async function lookupCves(cves, opts = {}) {
  if (!Array.isArray(cves)) return {};
  const validCves = Array.from(
    new Set(
      cves
        .map((c) => String(c).trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c)),
    ),
  );

  if (validCves.length === 0) return {};

  // 1. Batch query EPSS for CVEs not in memory cache
  const missingEpss = validCves.filter((c) => !epssCache.has(c));
  if (missingEpss.length > 0 && !opts.cachedOnly) {
    try {
      await queryEpss(missingEpss);
    } catch (e) {
      log("warn", "EPSS query failed in lookupCves", { err: e.message });
    }
  }

  // 2. Bulk fetch from vl_cve_cache in one single SQL query
  const cachedMap = new Map();
  if (dbQ && validCves.length > 0) {
    const placeholders = validCves.map((_, i) => `$${i + 1}`).join(",");
    try {
      const rows = await dbQ(
        `SELECT * FROM vl_cve_cache WHERE cve IN (${placeholders})`,
        validCves,
      );
      for (const r of rows || []) {
        cachedMap.set(r.cve, r);
      }
    } catch (e) {
      log("warn", "Bulk cve cache query error", { err: e.message });
    }
  }

  // 3. Bulk fetch from vl_exploitdb in one single SQL query
  const exploitsMap = new Map();
  if (dbQ && validCves.length > 0) {
    const placeholders = validCves.map((_, i) => `$${i + 1}`).join(",");
    try {
      const rows = await dbQ(
        `SELECT edb_id, cve, title, type, platform, date, author FROM vl_exploitdb WHERE cve IN (${placeholders}) ORDER BY date DESC, edb_id DESC`,
        validCves,
      );
      for (const r of rows || []) {
        const list = exploitsMap.get(r.cve) || [];
        list.push({
          id: String(r.edb_id),
          title: r.title || "",
          type: r.type || "",
          platform: r.platform || "",
          date: r.date || "",
          author: r.author || "",
          url: `https://www.exploit-db.com/exploits/${r.edb_id}`,
        });
        exploitsMap.set(r.cve, list);
      }
    } catch (e) {
      log("warn", "Bulk exploitdb query error", { err: e.message });
    }
  }

  // 4. Missing CVEs: fetch missing from OSV with max concurrency 4 and 1.5s timeout
  const missingCves = validCves.filter((c) => !cachedMap.has(c));
  if (missingCves.length > 0 && !opts.cachedOnly) {
    const concurrency = 4;
    for (let i = 0; i < missingCves.length; i += concurrency) {
      const batch = missingCves.slice(i, i + concurrency);
      await Promise.all(
        batch.map(async (cve) => {
          try {
            const osv = await Promise.race([
              fetchOsv(cve),
              new Promise((_, reject) =>
                setTimeout(() => reject(new Error("OSV timeout")), 1500),
              ),
            ]);
            if (osv && dbQ) {
              const t0 = now();
              await dbQ(
                "INSERT INTO vl_cve_cache (cve, description, cvss_score, cvss_vector, cvss_version, severity, cwes, references_json, source, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (cve) DO UPDATE SET description = EXCLUDED.description, cvss_score = EXCLUDED.cvss_score, cvss_vector = EXCLUDED.cvss_vector, cvss_version = EXCLUDED.cvss_version, severity = EXCLUDED.severity, cwes = EXCLUDED.cwes, references_json = EXCLUDED.references_json, source = EXCLUDED.source, updated_at = EXCLUDED.updated_at",
                [
                  osv.cve,
                  osv.description || "",
                  osv.cvss_score !== null && osv.cvss_score !== undefined
                    ? Number(osv.cvss_score)
                    : null,
                  osv.cvss_vector || null,
                  osv.cvss_version || null,
                  osv.severity || null,
                  osv.cwes || "[]",
                  osv.references_json || "[]",
                  osv.source || "osv",
                  t0,
                ],
              );
              cachedMap.set(cve, { ...osv, updated_at: t0 });
              queueNvdBackgroundFetch(cve); // OSV answers fast; NVD's own record replaces it shortly after
            }
          } catch (e) {
            const isKevListed = kevCache.has(cve);
            const edbList = exploitsMap.get(cve) || [];
            const stub = {
              cve,
              description: edbList[0]?.title || `Known vulnerability ${cve}`,
              cvss_score: null,
              cvss_vector: null,
              cvss_version: null,
              severity: isKevListed ? "HIGH" : null,
              cwes: JSON.stringify([]),
              references_json: JSON.stringify([]),
              source: "local",
            };
            cachedMap.set(cve, stub);
          }
          queueNvdBackgroundFetch(cve);
        }),
      );
    }
  }

  // 5. Build results for all CVEs
  const results = {};
  for (const cve of validCves) {
    const cached = cachedMap.get(cve);
    const kevInfo = kevCache.get(cve) || {
      listed: false,
      due: null,
      added: null,
      ransom: false,
    };
    const epssInfo = epssCache.get(cve) || { score: null, percentile: null };
    const exploits = exploitsMap.get(cve) || [];

    let cwes = [];
    let references = [];
    try {
      cwes = cached?.cwes ? JSON.parse(cached.cwes) : [];
    } catch (e) {}
    try {
      references = cached?.references_json
        ? JSON.parse(cached.references_json)
        : [];
    } catch (e) {}

    results[cve] = {
      cve,
      /* nothing held for it yet (cachedOnly): derive.mjs fetches it in the background */
      uncached: !cached || !epssCache.has(cve),
      description: cached?.description || "",
      cvss:
        cached?.cvss_score !== null && cached?.cvss_score !== undefined
          ? Number(cached.cvss_score)
          : null,
      vector: cached?.cvss_vector || null,
      version: cached?.cvss_version || null,
      severity: cached?.severity || null,
      cwes,
      references,
      kev: {
        listed: !!kevInfo.listed,
        state: kevState(cve),
        due: kevInfo.due || null,
        added: kevInfo.added || null,
        ransom: !!kevInfo.ransom,
        checked: kevMeta.updated_at || null,
      },
      epss: {
        score: epssInfo.score !== undefined ? epssInfo.score : null,
        percentile:
          epssInfo.percentile !== undefined ? epssInfo.percentile : null,
        checked: epssMeta.updated_at || null,
      },
      exploits,
      linked: buildLinkedRecords(cve, {
        exploits,
        references,
        kev: { state: kevState(cve) },
        epss: epssInfo,
        cached,
      }),
      offline: isOffline(),
      sources: {
        nvd: {
          name: "NVD (NIST)",
          url: `https://nvd.nist.gov/vuln/detail/${cve}`,
          score:
            cached?.cvss_score !== null && cached?.cvss_score !== undefined
              ? Number(cached.cvss_score)
              : null,
          vector: cached?.cvss_vector || null,
          version: cached?.cvss_version || null,
          severity: cached?.severity || null,
        },
        mitre: {
          name: "MITRE CVE",
          url: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve}`,
          status: "Canonical",
        },
        exploitdb: {
          name: "Exploit-DB",
          url: `https://www.exploit-db.com/search?cve=${cve.replace(/^CVE-/i, "")}`,
          count: exploits.length,
        },
        cisaKev: {
          name: "CISA KEV",
          url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
          listed: !!kevInfo.listed,
          ransom: !!kevInfo.ransom,
          due: kevInfo.due || null,
        },
        kev: {
          name: "CISA KEV",
          url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
          listed: !!kevInfo.listed,
          ransom: !!kevInfo.ransom,
          due: kevInfo.due || null,
        },
        epss: {
          name: "FIRST EPSS",
          url: "https://www.first.org/epss/",
          score: epssInfo.score !== undefined ? epssInfo.score : null,
          percentile:
            epssInfo.percentile !== undefined ? epssInfo.percentile : null,
        },
        osv: {
          name: "OSV.dev",
          indexed: Boolean(
            cached?.source === "osv" ||
              (cached?.source && String(cached.source).includes("osv")),
          ),
          status:
            cached?.source === "osv" ||
            (cached?.source && String(cached.source).includes("osv"))
              ? "Indexed"
              : "Not in Catalog",
          url:
            cached?.source === "osv" ||
            (cached?.source && String(cached.source).includes("osv"))
              ? `https://osv.dev/vulnerability/${cve}`
              : `https://osv.dev/list?q=${encodeURIComponent(cve)}`,
        },
      },
      source: cached?.source || "unknown",
    };
  }

  return results;
}

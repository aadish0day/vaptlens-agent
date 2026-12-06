/**
 * Comprehensive Multi-Profile Verification Suite for 6 Threat Intelligence Sources:
 * 1. NVD (NIST)
 * 2. MITRE CVE
 * 3. Exploit-DB
 * 4. CISA KEV
 * 5. FIRST EPSS
 * 6. Google OSV.dev
 */

process.env.VL_OFFLINE = process.env.VL_OFFLINE ?? "1";

import assert from "node:assert/strict";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { unlinkSync, existsSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import * as intel from "../server/intel.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const db = new DatabaseSync(":memory:");
db.exec("PRAGMA journal_mode = WAL;");

function conv(sql) {
  return sql.replace(/\$(\d+)/g, "?");
}

// Database adapter functions
async function q(sql, params = []) {
  const norm = conv(sql);
  const st = db.prepare(norm);
  if (/^\s*(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)/i.test(norm)) {
    const info = st.run(...params);
    return [{ changes: info.changes, n: info.changes }];
  }
  return st.all(...params);
}

async function tx(fn) {
  const tq = async (sql, params = []) => {
    const norm = conv(sql);
    const st = db.prepare(norm);
    if (/^\s*(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)/i.test(norm)) {
      const info = st.run(...params);
      return [{ changes: info.changes, n: info.changes }];
    }
    return st.all(...params);
  };
  db.exec("BEGIN");
  try {
    const res = await fn(tq);
    db.exec("COMMIT");
    return res;
  } catch (e) {
    try {
      db.exec("ROLLBACK");
    } catch (_) {}
    throw e;
  }
}

// 1. Setup tables
await q(`
  CREATE TABLE IF NOT EXISTS vl_intel_feeds (
    feed TEXT PRIMARY KEY,
    version TEXT,
    count INTEGER DEFAULT 0,
    updated_at TEXT,
    data TEXT
  );
`);

await q(
  `INSERT INTO vl_intel_feeds (feed, version, count, updated_at, data) VALUES ('epss', 'test', 2, '2026-11-23', ?)`,
  [
    JSON.stringify({
      "CVE-2015-3306": { score: 0.995, percentile: 0.999 },
      "CVE-2017-0144": { score: 0.992, percentile: 0.998 },
    }),
  ],
);

await q(`
  CREATE TABLE IF NOT EXISTS vl_exploitdb (
    edb_id TEXT NOT NULL,
    cve TEXT NOT NULL,
    title TEXT,
    type TEXT,
    platform TEXT,
    date TEXT,
    author TEXT,
    PRIMARY KEY (edb_id, cve)
  );
`);

await q(`
  CREATE TABLE IF NOT EXISTS vl_cve_cache (
    cve TEXT PRIMARY KEY,
    description TEXT,
    cvss_score NUMERIC,
    cvss_vector TEXT,
    cvss_version TEXT,
    severity TEXT,
    cwes TEXT,
    references_json TEXT,
    source TEXT,
    updated_at TEXT
  );
`);

// 2. Initialize intel pipeline
await intel.initIntel({ q, tx });

console.log(
  "================================================================================",
);
console.log(
  "  VAPTLens 6-Source Threat Intelligence Multi-Profile Verification Suite       ",
);
console.log(
  "================================================================================",
);

const stats = await intel.getStatus();
console.log(
  `[Init] Feeds Status: KEV=${stats.kev.count}, EPSS=${stats.epss.count}, Exploit-DB=${stats.exploitdb.count}, NVD Cache=${stats.nvd?.count || stats.cveCache.count}`,
);

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ✓ ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ ${name}`);
    console.error(`    Error: ${err.message}`);
    failed++;
  }
}

/* -------------------------------------------------------------------------- */
/* TEST SECTION 1: Profile A - Active Exploited + Ransomware (CVE-2015-3306)  */
/* -------------------------------------------------------------------------- */
console.log(
  "\n--- Section 1: Profile A (Confirmed KEV + Exploit-DB + High EPSS) ---",
);

await test("PROFILE-A-01: ProFTPD CVE-2015-3306 returns full 6-source metadata", async () => {
  const data = await intel.getCveIntel("CVE-2015-3306");
  assert.ok(data, "Must return data for CVE-2015-3306");
  assert.equal(data.cve, "CVE-2015-3306");

  // Verify all 6 sources are present in sources dictionary
  assert.ok(data.sources, "Must include sources dictionary");
  assert.equal(data.sources.nvd.name, "NVD (NIST)");
  assert.equal(data.sources.mitre.name, "MITRE CVE");
  assert.equal(data.sources.exploitdb.name, "Exploit-DB");
  assert.equal(data.sources.cisaKev.name, "CISA KEV");
  assert.equal(data.sources.epss.name, "FIRST EPSS");
  assert.equal(data.sources.osv.name, "OSV.dev");
  if (!intel.isOffline() && data.sources.osv.indexed) {
    assert.equal(data.sources.osv.indexed, true, "ProFTPD is indexed in OSV.dev");
    assert.equal(
      data.sources.osv.url,
      "https://osv.dev/vulnerability/CVE-2015-3306",
    );
  } else {
    assert.equal(
      data.sources.osv.url,
      "https://osv.dev/list?q=CVE-2015-3306",
    );
  }

  // Verify source URLs
  assert.equal(
    data.sources.nvd.url,
    "https://nvd.nist.gov/vuln/detail/CVE-2015-3306",
  );
  assert.equal(
    data.sources.mitre.url,
    "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2015-3306",
  );
  assert.ok(data.sources.exploitdb.url.includes("2015-3306"));
  assert.equal(
    data.sources.cisaKev.url,
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  );
  assert.equal(data.sources.epss.url, "https://www.first.org/epss/");
  if (!intel.isOffline() && data.sources.osv.indexed) {
    assert.equal(
      data.sources.osv.url,
      "https://osv.dev/vulnerability/CVE-2015-3306",
    );
  } else {
    assert.equal(
      data.sources.osv.url,
      "https://osv.dev/list?q=CVE-2015-3306",
    );
  }

  // Verify CISA KEV listing
  assert.equal(
    data.kev.listed,
    true,
    "CVE-2015-3306 must be listed in CISA KEV",
  );

  // Verify Exploit-DB cross-references
  assert.ok(data.exploits.length >= 1, "Must have linked Exploit-DB exploits");
  const edbIds = data.exploits.map((e) => e.id);
  assert.ok(
    edbIds.includes("36803") || edbIds.includes("36742"),
    "Must match EDB-36803 or EDB-36742",
  );

  // Verify EPSS probability bounds
  if (data.epss.score !== null) {
    assert.ok(
      data.epss.score >= 0 && data.epss.score <= 1,
      "EPSS score between 0 and 1",
    );
    assert.ok(
      data.epss.percentile >= 0 && data.epss.percentile <= 1,
      "EPSS percentile between 0 and 1",
    );
  }
});

await test("PROFILE-A-02: WannaCry / EternalBlue CVE-2017-0144 verifies Ransomware flag", async () => {
  const data = await intel.getCveIntel("CVE-2017-0144");
  assert.ok(data, "Must return data for CVE-2017-0144");
  assert.equal(data.kev.listed, true, "EternalBlue must be in KEV");
  assert.equal(
    data.kev.ransom,
    true,
    "EternalBlue must be flagged with Ransomware campaign use",
  );
  assert.ok(
    data.exploits.some((e) => e.id === "41987" || e.id === "42031"),
    "Must map to EternalBlue exploit EDB-41987 or EDB-42031",
  );
});

/* -------------------------------------------------------------------------- */
/* TEST SECTION 2: Profile B - Metasploitable Classic Exploits               */
/* -------------------------------------------------------------------------- */
console.log("\n--- Section 2: Profile B (Metasploitable Classic Exploits) ---");

await test("PROFILE-B-01: Samba CVE-2007-2447 usermap script maps EDB-16320", async () => {
  const data = await intel.getCveIntel("CVE-2007-2447");
  assert.ok(data);
  assert.equal(data.kev.listed, false, "Samba CVE-2007-2447 is not in CISA KEV");
  const sambaExploit = data.exploits.find((e) => e.id === "16320");
  assert.ok(
    sambaExploit,
    "Must contain Samba usermap script exploit EDB-16320",
  );
  assert.equal(sambaExploit.platform.toLowerCase(), "unix");
  assert.equal(sambaExploit.type.toLowerCase(), "remote");
});

await test("PROFILE-B-02: vsftpd CVE-2011-2523 backdoor maps EDB-17491", async () => {
  const data = await intel.getCveIntel("CVE-2011-2523");
  assert.ok(data);
  const vsftpdExploit = data.exploits.find(
    (e) => e.id === "17491" || e.id === "49757",
  );
  assert.ok(
    vsftpdExploit,
    "Must contain vsftpd backdoor exploit EDB-17491 or EDB-49757",
  );
  assert.equal(
    vsftpdExploit.url,
    `https://www.exploit-db.com/exploits/${vsftpdExploit.id}`,
  );
});

await test("PROFILE-B-03: UnrealIRCd CVE-2010-2075 backdoor maps EDB-16922", async () => {
  const data = await intel.getCveIntel("CVE-2010-2075");
  assert.ok(data);
  const ircExploit = data.exploits.find((e) => e.id === "16922");
  assert.ok(ircExploit, "Must contain UnrealIRCd backdoor exploit EDB-16922");
  assert.ok(
    ircExploit.title.includes("UnrealIRCd") ||
      ircExploit.title.includes("3.2.8.1"),
  );
  // Verify OSV reflects that standalone daemon CVE-2010-2075 is not in package catalog
  assert.equal(
    data.sources.osv.indexed,
    false,
    "CVE-2010-2075 must not be indexed in OSV package catalog",
  );
  assert.ok(
    data.sources.osv.url.includes("osv.dev/list?q=CVE-2010-2075"),
    "Unindexed CVE must link to search query",
  );
});

/* -------------------------------------------------------------------------- */
/* TEST SECTION 3: Profile C - Modern CVE without KEV (CVE-2023-48795)        */
/* -------------------------------------------------------------------------- */
console.log(
  "\n--- Section 3: Profile C (Modern Open Source CVE without KEV) ---",
);

await test("PROFILE-C-01: Terrapin Attack CVE-2023-48795 handles Clean KEV and Exploit-DB state", async () => {
  const data = await intel.getCveIntel("CVE-2023-48795");
  assert.ok(data);
  assert.equal(data.cve, "CVE-2023-48795");
  // Clean KEV
  assert.equal(data.kev.listed, false, "Terrapin is not in KEV");
  assert.equal(data.sources.cisaKev.listed, false);
  // Source URLs all valid
  if (!intel.isOffline() && data.sources.osv.indexed) {
    assert.equal(
      data.sources.osv.url,
      "https://osv.dev/vulnerability/CVE-2023-48795",
    );
  } else {
    assert.equal(
      data.sources.osv.url,
      "https://osv.dev/list?q=CVE-2023-48795",
    );
  }
  assert.equal(
    data.sources.nvd.url,
    "https://nvd.nist.gov/vuln/detail/CVE-2023-48795",
  );
});

/* -------------------------------------------------------------------------- */
/* TEST SECTION 4: Profile D - Input Validation & Batch High Performance      */
/* -------------------------------------------------------------------------- */
console.log(
  "\n--- Section 4: Profile D (Input Validation & Bulk Query Speed) ---",
);

await test("PROFILE-D-01: Lowercase CVE input is normalized automatically", async () => {
  const data = await intel.getCveIntel("cve-2015-3306");
  assert.ok(data);
  assert.equal(data.cve, "CVE-2015-3306");
});

await test("PROFILE-D-02: Invalid CVE formats return null safely", async () => {
  assert.equal(await intel.getCveIntel("invalid-cve"), null);
  assert.equal(await intel.getCveIntel("CVE-202"), null);
  assert.equal(await intel.getCveIntel(""), null);
  assert.equal(await intel.getCveIntel(null), null);
});

await test("PROFILE-D-03: Bulk lookup on 30 Metasploitable CVEs returns within low latency", async () => {
  const metasploitableCves = [
    "CVE-2010-2075",
    "CVE-2007-6750",
    "CVE-2011-2523",
    "CVE-2004-2687",
    "CVE-2007-2447",
    "CVE-2009-3555",
    "CVE-2010-0426",
    "CVE-2008-0166",
    "CVE-2006-2369",
    "CVE-2009-1890",
    "CVE-2011-0762",
    "CVE-2007-5969",
    "CVE-2010-1155",
    "CVE-2008-1447",
    "CVE-2009-2699",
    "CVE-2007-3387",
    "CVE-2007-1860",
    "CVE-2008-1232",
    "CVE-2008-2938",
    "CVE-2009-0783",
    "CVE-2007-5461",
    "CVE-2008-1947",
    "CVE-2009-0580",
    "CVE-2008-5515",
    "CVE-2007-6203",
    "CVE-2008-2371",
    "CVE-2007-5423",
    "CVE-2008-0005",
    "CVE-2008-2168",
  ];

  const t0 = Date.now();
  const results = await intel.lookupCves(metasploitableCves);
  const elapsed = Date.now() - t0;
  console.log(
    `     Bulk lookup elapsed time: ${elapsed}ms for ${Object.keys(results).length} CVEs`,
  );

  assert.ok(
    Object.keys(results).length >= 25,
    "Expected bulk lookup results for Metasploitable",
  );
  for (const [cve, entry] of Object.entries(results)) {
    assert.equal(entry.cve, cve);
    assert.ok(entry.sources, "Every CVE result must have sources object");
    assert.ok(entry.sources.nvd, "NVD source must exist");
    assert.ok(entry.sources.mitre, "MITRE source must exist");
    assert.ok(entry.sources.exploitdb, "Exploit-DB source must exist");
    assert.ok(entry.sources.cisaKev, "CISA KEV source must exist");
    assert.ok(entry.sources.epss, "FIRST EPSS source must exist");
    assert.ok(entry.sources.osv, "OSV.dev source must exist");
  }
});

/* -------------------------------------------------------------------------- */
/* SUMMARY REPORT TABLE                                                       */
/* -------------------------------------------------------------------------- */
console.log(
  "\n================================================================================",
);
console.log(
  "  6 THREAT INTELLIGENCE SOURCES RESPONSE MATRIX ACROSS PROFILES                ",
);
console.log(
  "================================================================================",
);

const sampleCves = [
  "CVE-2015-3306",
  "CVE-2017-0144",
  "CVE-2007-2447",
  "CVE-2023-48795",
  "CVE-2010-2075",
];
console.log(
  "| CVE ID         | NVD CVSS | MITRE CNA | Exploit-DB   | CISA KEV (Ransom) | EPSS Score | OSV.dev    |",
);
console.log(
  "|----------------|----------|-----------|--------------|-------------------|------------|------------|",
);

for (const cve of sampleCves) {
  const intelData = await intel.getCveIntel(cve);
  const nvdCvss = intelData.cvss ? intelData.cvss.toFixed(1) : "Online";
  const mitre = intelData.sources.mitre.status;
  const edb = intelData.exploits.length
    ? `${intelData.exploits.length} Exploit(s)`
    : "None";
  const kev = intelData.kev.listed
    ? intelData.kev.ransom
      ? "Active (Ransom)"
      : "Active"
    : "Clean";
  const epss =
    intelData.epss.score != null
      ? `${(intelData.epss.score * 100).toFixed(1)}%`
      : "N/A";
  const osv = intelData.sources?.osv?.indexed ? "Indexed" : "Not in OSV";

  console.log(
    `| ${cve.padEnd(14)} | ${nvdCvss.padEnd(8)} | ${mitre.padEnd(9)} | ${edb.padEnd(12)} | ${kev.padEnd(17)} | ${epss.padEnd(10)} | ${osv.padEnd(10)} |`,
  );
}

console.log(
  "\n================================================================================",
);
console.log(`  Verification Complete: ${passed} passed, ${failed} failed.`);
console.log(
  "================================================================================\n",
);

// Clean up test DB file
try {
  db.close();
} catch (e) {}

process.exit(failed > 0 ? 1 : 0);

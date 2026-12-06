/**
 * Vulnerability Enrichment Agent for VAPTLens Multi-Agent Triage Engine.
 * Extracts CVE identifiers from findings and correlates authoritative NVD, OSV,
 * CISA KEV, FIRST EPSS, and Exploit-DB threat intelligence.
 */
import { hashInput } from "./providers/adapter.mjs";

const CVE_REGEX = /CVE-\d{4}-\d{4,}/gi;

function extractNormalizedCves(finding) {
  const found = new Set();

  const addCandidate = (val) => {
    if (!val) return;
    const matches = String(val).match(CVE_REGEX);
    if (matches) {
      for (const m of matches) {
        found.add(m.toUpperCase());
      }
    }
  };

  if (Array.isArray(finding?.cves)) {
    for (const entry of finding.cves) {
      addCandidate(entry);
    }
  } else if (typeof finding?.cves === "string") {
    addCandidate(finding.cves);
  }

  addCandidate(finding?.cve);
  addCandidate(finding?.title);
  addCandidate(finding?.name);
  addCandidate(finding?.desc);
  addCandidate(finding?.description);

  return Array.from(found);
}

function isVerifiedRecord(cve, record) {
  if (!record || typeof record !== "object") return false;

  const hasCvss =
    record.cvss !== null &&
    record.cvss !== undefined &&
    Number.isFinite(Number(record.cvss));
  if (hasCvss) return true;

  if (record.kev?.listed) return true;
  if (Array.isArray(record.exploits) && record.exploits.length > 0) return true;

  const source = String(record.source || "").toLowerCase();
  if (
    source.includes("nvd") ||
    source.includes("osv") ||
    record.sources?.osv?.indexed
  ) {
    return true;
  }

  const desc = typeof record.description === "string" ? record.description.trim() : "";
  const isStubDesc =
    !desc || new RegExp(`^Known vulnerability ${cve}$`, "i").test(desc);
  if (!isStubDesc) return true;

  return false;
}

/**
 * Enriches a normalized vulnerability finding with CVE, CVSS, KEV, EPSS, and Exploit-DB data.
 */
export async function runEnrichmentAgent(finding, { intel, mockIntel } = {}) {
  const startTime = Date.now();
  const cves = extractNormalizedCves(finding);

  const inputHash = hashInput(
    JSON.stringify({
      id: finding?.id || null,
      title: finding?.title || finding?.name || "",
      cves,
    }),
  );

  let intelMap = {};
  if (cves.length > 0) {
    if (typeof mockIntel === "function") {
      intelMap = (await mockIntel(cves)) || {};
    } else if (mockIntel && typeof mockIntel.lookupCves === "function") {
      intelMap = (await mockIntel.lookupCves(cves)) || {};
    } else if (mockIntel && typeof mockIntel === "object") {
      intelMap = mockIntel;
    } else if (intel && typeof intel.lookupCves === "function") {
      intelMap = (await intel.lookupCves(cves)) || {};
    }
  }

  const verifiedCves = [];
  const unverifiedCves = [];
  const verifiedMetadata = {};
  const exploits = [];
  const exploitSeen = new Set();
  const cweSet = new Set();

  let maxCvss = null;
  let kevListed = false;
  let kevRansomware = false;
  let epssScore = null;
  let epssPercentile = null;

  for (const cve of cves) {
    const record = intelMap[cve] || intelMap[cve.toLowerCase()] || null;
    if (!isVerifiedRecord(cve, record)) {
      unverifiedCves.push(cve);
      continue;
    }

    verifiedCves.push(cve);

    const cvssVal =
      record.cvss !== null &&
      record.cvss !== undefined &&
      Number.isFinite(Number(record.cvss))
        ? Number(record.cvss)
        : null;
    if (cvssVal !== null && (maxCvss === null || cvssVal > maxCvss)) {
      maxCvss = cvssVal;
    }

    if (record.kev?.listed) kevListed = true;
    if (record.kev?.ransom || record.kev?.ransomware) kevRansomware = true;

    const scoreVal =
      record.epss?.score !== null &&
      record.epss?.score !== undefined &&
      Number.isFinite(Number(record.epss.score))
        ? Number(record.epss.score)
        : null;
    const pctVal =
      record.epss?.percentile !== null &&
      record.epss?.percentile !== undefined &&
      Number.isFinite(Number(record.epss.percentile))
        ? Number(record.epss.percentile)
        : null;

    if (scoreVal !== null && (epssScore === null || scoreVal > epssScore)) {
      epssScore = scoreVal;
      if (pctVal !== null) {
        epssPercentile = pctVal;
      }
    } else if (
      pctVal !== null &&
      (epssPercentile === null || pctVal > epssPercentile)
    ) {
      epssPercentile = pctVal;
    }

    const recordExploits = Array.isArray(record.exploits) ? record.exploits : [];
    for (const ex of recordExploits) {
      const key = `${ex?.id || ""}:${ex?.url || ex?.title || ""}`;
      if (!exploitSeen.has(key)) {
        exploitSeen.add(key);
        exploits.push({ ...ex, cve });
      }
    }

    const recordCwes = Array.isArray(record.cwes) ? record.cwes : [];
    for (const cwe of recordCwes) {
      if (cwe) cweSet.add(String(cwe));
    }

    verifiedMetadata[cve] = {
      cve,
      description: record.description || "",
      cvss: cvssVal,
      vector: record.vector || null,
      severity: record.severity || null,
      kev: {
        listed: Boolean(record.kev?.listed),
        due: record.kev?.due || null,
        added: record.kev?.added || null,
        ransom: Boolean(record.kev?.ransom || record.kev?.ransomware),
      },
      epss: {
        score: scoreVal,
        percentile: pctVal,
      },
      exploitsCount: recordExploits.length,
      cwes: recordCwes,
      source: record.source || "unknown",
    };
  }

  const cwes = Array.from(cweSet);
  const parts = [];
  if (cves.length === 0) {
    parts.push("No CVE identifiers found in finding.");
  } else {
    parts.push(
      `Extracted ${cves.length} CVE(s): ${verifiedCves.length} verified, ${unverifiedCves.length} unverified.`,
    );
    if (maxCvss !== null) parts.push(`Max CVSS: ${maxCvss.toFixed(1)}.`);
    if (kevListed) {
      parts.push(
        `CISA KEV listed${kevRansomware ? " (known ransomware campaign use)" : ""}.`,
      );
    }
    if (epssScore !== null) {
      parts.push(
        `Peak EPSS: ${(epssScore * 100).toFixed(2)}%${epssPercentile !== null ? ` (percentile ${(epssPercentile * 100).toFixed(1)}%)` : ""}.`,
      );
    }
    if (exploits.length > 0) {
      parts.push(`${exploits.length} public Exploit-DB reference(s) found.`);
    }
  }

  return {
    agent: "enrichment",
    provider: "nvd+osv+kev+epss+exploitdb",
    model: "local-intel-pipeline",
    inputHash,
    output: {
      cves,
      verifiedCves,
      unverifiedCves,
      maxCvss,
      kevListed,
      kevRansomware,
      epssScore,
      epssPercentile,
      exploits,
      cwes,
      verifiedMetadata,
      reasoning: parts.join(" "),
    },
    passed: true,
    latencyMs: Date.now() - startTime,
  };
}

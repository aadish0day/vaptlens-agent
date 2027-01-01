/**
 * Contextual Prioritizer Agent for VAPTLens Multi-Agent Triage Engine.
 * Combines vulnerability threat intelligence with asset exposure and sensitivity
 * to compute a 1-100 risk score, priority tier, and SSVC triage decision.
 */
import { hashInput } from "./providers/adapter.mjs";
import { parseVector, riskModel, ssvcOf, computeExploitable, eolText, aboutText } from "./riskcore.mjs";

const EXPOSURE_MODIFIERS = {
  internet: 12,
  dmz: 7,
  internal: 0,
  isolated: -10,
};

const SENSITIVITY_MODIFIERS = {
  critical: 8,
  high: 4,
  medium: 0,
  low: -5,
};

/**
 * Computes contextual risk score, priority tier, and SSVC decision for an enriched finding.
 */
export async function runPrioritizerAgent(
  finding,
  enrichmentOutput,
  assetContext = {},
) {
  const startTime = Date.now();
  const enrich =
    enrichmentOutput?.output && typeof enrichmentOutput.output === "object"
      ? enrichmentOutput.output
      : enrichmentOutput || {};

  const rawExposure = String(assetContext?.exposure || "internal")
    .trim()
    .toLowerCase();
  const exposure =
    EXPOSURE_MODIFIERS[rawExposure] !== undefined ? rawExposure : "internal";

  const rawSensitivity = String(assetContext?.sensitivity || "medium")
    .trim()
    .toLowerCase();
  const sensitivity =
    SENSITIVITY_MODIFIERS[rawSensitivity] !== undefined
      ? rawSensitivity
      : "medium";

  const inputHash = hashInput(
    JSON.stringify({
      id: finding?.id || null,
      severity: finding?.severity || null,
      cvss: finding?.cvss ?? null,
      maxCvss: enrich.maxCvss ?? null,
      kevListed: Boolean(enrich.kevListed),
      kevRansomware: Boolean(enrich.kevRansomware),
      exploitsCount: Array.isArray(enrich.exploits) ? enrich.exploits.length : 0,
      epssScore: enrich.epssScore ?? null,
      exposure,
      sensitivity,
    }),
  );

  // Same formula as the browser (server/agents/riskcore.mjs is shared with src/lib/engine.ts), so the AI triage
  // and the finding page agree. The server doesn't know SLA breach or age, so those modifiers stay page-only.
  const nvdVector = Object.values(enrich.verifiedMetadata || {})
    .map((m) => m && m.vector)
    .find((v) => parseVector(v));
  const sev = String(finding?.severity || "medium").trim().toLowerCase();
  const f = {
    name: String(finding?.title || finding?.name || ""),
    desc: String(finding?.description || finding?.desc || ""),
    sol: String(finding?.solution || finding?.fix || ""),
    sev: sev === "informational" || sev === "none" ? "info" : sev,
    cvss: Number(finding?.cvss) > 0 ? Number(finding.cvss) : 0,
    cves: Array.isArray(enrich.cves) ? enrich.cves : [],
    vector: finding?.vector || nvdVector || null,
    /* the scanner's own KEV and exploit flags count, as on the finding page (D7) */
    kev: Boolean(enrich.kevListed) || finding?.scanKev === true,
    ransomware: Boolean(enrich.kevRansomware),
    epss: Number.isFinite(Number(enrich.epssScore)) && enrich.epssScore !== null ? Number(enrich.epssScore) : null,
  };
  // a public exploit in Exploit-DB for one of its CVEs is direct evidence (same rule as the browser engine)
  f.exploitable =
    computeExploitable(f) || (Array.isArray(enrich.exploits) && enrich.exploits.length > 0) || finding?.scanExploit === true;
  f.eol = eolText(aboutText(f));
  const asset = {
    tier: sensitivity === "critical" || sensitivity === "high" ? 1 : sensitivity === "low" ? 3 : 2,
    exposure: exposure === "internet" || exposure === "dmz" ? "internet" : "internal",
  };
  const rm = riskModel(f, asset);
  const sv = ssvcOf(f, asset);
  const risk_score = Math.max(1, Math.min(100, rm.risk || 0));

  let priority_tier;
  if (risk_score >= 85) priority_tier = "P0";
  else if (risk_score >= 65) priority_tier = "P1";
  else if (risk_score >= 40) priority_tier = "P2";
  else priority_tier = "P3";
  const ssvc_decision = sv.decision;

  const parts = rm.parts || { severity: 0, likelihood: 0, asset: 0, base: 0, bonus: 0 };
  const justification = [
    `Severity ${(parts.severity * 10).toFixed(1)}${f.vector ? "" : " (no vector)"}`,
    `Likelihood ${parts.likelihood.toFixed(2)} (${f.kev ? "CISA KEV" : f.epss != null ? "EPSS " + (f.epss * 100).toFixed(1) + "%" : (enrich.exploits || []).length ? (enrich.exploits.length + " Exploit-DB exploit(s)") : f.exploitable ? "public exploit signals" : f.eol ? "end-of-life" : "no exploit signal"})`,
    `Asset ${parts.asset.toFixed(2)} (${exposure}, ${sensitivity})`,
    `Modifiers +${parts.bonus}`,
    `SSVC ${sv.exploitation}/${sv.automatable}/${sv.impact}/${sv.mission}`,
    `Final Risk: ${risk_score}/100 (${priority_tier}, SSVC: ${ssvc_decision})`,
  ].join("; ");

  return {
    agent: "prioritizer",
    provider: "ssvc+context-engine",
    model: "deterministic-risk-v1",
    inputHash,
    output: {
      risk_score,
      priority_tier,
      ssvc_decision,
      exposure,
      sensitivity,
      justification,
    },
    passed: true,
    latencyMs: Date.now() - startTime,
  };
}

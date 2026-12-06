/**
 * Contextual Prioritizer Agent for VAPTLens Multi-Agent Triage Engine.
 * Combines vulnerability threat intelligence with asset exposure and sensitivity
 * to compute a 1-100 risk score, priority tier, and SSVC triage decision.
 */
import { hashInput } from "./providers/adapter.mjs";

const SEVERITY_CVSS_FALLBACK = {
  critical: 9.0,
  high: 7.5,
  medium: 5.0,
  low: 2.5,
  info: 0.5,
  informational: 0.5,
  none: 0.5,
};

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

function resolveBaseCvss(finding, enrich) {
  if (
    enrich.maxCvss !== null &&
    enrich.maxCvss !== undefined &&
    Number.isFinite(Number(enrich.maxCvss))
  ) {
    return {
      cvss: Math.max(0, Math.min(10, Number(enrich.maxCvss))),
      source: "intel CVSS",
    };
  }
  if (
    finding?.cvss !== null &&
    finding?.cvss !== undefined &&
    Number.isFinite(Number(finding.cvss))
  ) {
    return {
      cvss: Math.max(0, Math.min(10, Number(finding.cvss))),
      source: "finding CVSS",
    };
  }
  const sev = String(finding?.severity || "medium")
    .trim()
    .toLowerCase();
  const mapped =
    SEVERITY_CVSS_FALLBACK[sev] !== undefined
      ? SEVERITY_CVSS_FALLBACK[sev]
      : SEVERITY_CVSS_FALLBACK.medium;
  return { cvss: mapped, source: `severity fallback (${sev})` };
}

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

  const { cvss, source: cvssSource } = resolveBaseCvss(finding, enrich);
  const baseScore = Math.min(65, cvss * 6.5);

  const kevListed = Boolean(enrich.kevListed);
  const kevRansomware = Boolean(enrich.kevRansomware);
  const kevBonus = (kevListed ? 20 : 0) + (kevRansomware ? 5 : 0);

  const exploitCount = Array.isArray(enrich.exploits)
    ? enrich.exploits.length
    : 0;
  const hasExploit = exploitCount > 0;
  const exploitBonus = hasExploit ? 10 : 0;

  const epssScore =
    enrich.epssScore !== null &&
    enrich.epssScore !== undefined &&
    Number.isFinite(Number(enrich.epssScore))
      ? Number(enrich.epssScore)
      : 0;
  const epssBonus = Math.round(epssScore * 10);

  const exposureMod = EXPOSURE_MODIFIERS[exposure];
  const sensitivityMod = SENSITIVITY_MODIFIERS[sensitivity];

  const rawScore = Math.round(
    baseScore +
      kevBonus +
      exploitBonus +
      epssBonus +
      exposureMod +
      sensitivityMod,
  );
  const risk_score = Math.max(1, Math.min(100, rawScore));

  let priority_tier;
  if (risk_score >= 85) priority_tier = "P0";
  else if (risk_score >= 65) priority_tier = "P1";
  else if (risk_score >= 40) priority_tier = "P2";
  else priority_tier = "P3";

  let ssvc_decision;
  if (kevListed || (exposure === "internet" && hasExploit && risk_score >= 75)) {
    ssvc_decision = "Act";
  } else if (risk_score >= 65 || hasExploit) {
    ssvc_decision = "Attend";
  } else if (risk_score >= 40) {
    ssvc_decision = "Track*";
  } else {
    ssvc_decision = "Track";
  }

  const fmtSigned = (n) => (n >= 0 ? `+${n}` : `${n}`);
  const justification = [
    `Base CVSS ${cvss.toFixed(1)} [${cvssSource}] -> +${baseScore.toFixed(1)}`,
    `KEV: ${kevListed ? "+20" : "+0"}${kevRansomware ? " (ransomware +5)" : ""}`,
    `Exploits (${exploitCount}): +${exploitBonus}`,
    `EPSS (${epssScore.toFixed(3)}): +${epssBonus}`,
    `Exposure (${exposure}): ${fmtSigned(exposureMod)}`,
    `Sensitivity (${sensitivity}): ${fmtSigned(sensitivityMod)}`,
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

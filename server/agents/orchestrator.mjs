/**
 * server/agents/orchestrator.mjs
 *
 * Orchestrator for Module 2 (Multi-Agent AI Triage Engine).
 * Coordinates the Plan -> Act -> Evaluate -> Revise loop across
 * Enrichment, Prioritizer, Remediation, and Evaluator agents,
 * supports bounded-concurrency batch processing, and implements
 * Section 7.3 prompt-strategy benchmarking.
 */

import { randomUUID } from "node:crypto";
import { runEnrichmentAgent } from "./enrichment.mjs";
import { runPrioritizerAgent } from "./prioritizer.mjs";
import {
  PROMPT_STRATEGIES,
  runRemediationAgent,
} from "./remediation.mjs";
import { runEvaluatorAgent } from "./evaluator.mjs";
import { scrubPii } from "./providers/adapter.mjs";

const CVE_RE = /CVE-\d{4}-\d{4,}/gi;

export { scrubPii };

async function emitCallback(fn, payload) {
  if (typeof fn === "function") {
    await fn(payload);
  }
}

function resolveCallbacks(options = {}) {
  return {
    onTrace: options.onTrace || options.db?.onTrace || null,
    onResult: options.onResult || options.db?.onResult || null,
  };
}

function buildSafeAbstentionRemediation(finding, enrichmentOutput, reasons = []) {
  const verifiedCves = Array.isArray(enrichmentOutput?.verifiedCves)
    ? [...enrichmentOutput.verifiedCves]
    : [];
  const title = finding?.title ?? finding?.name ?? finding?.id ?? "Finding";
  const reasonText =
    reasons.length > 0 ? reasons.join("; ") : "verification checks failed";

  return {
    status: "insufficient_data",
    summary: `Automated remediation verification failed after maximum retries; human security review required (${reasonText}).`,
    steps: [],
    verification: "Manual verification and remediation drafting required by a security engineer.",
    ticketMarkdown: [
      `### Manual Review Required: ${title}`,
      `- **Status:** \`insufficient_data\``,
      `- **Verified CVEs:** ${verifiedCves.length > 0 ? verifiedCves.join(", ") : "None"}`,
      `- **Reason:** ${reasonText}`,
    ].join("\n"),
    citedCves: verifiedCves,
    confidence: 0,
  };
}

/**
 * Runs the 4-agent triage pipeline with bounded evaluator-feedback retries on a single finding.
 */
export async function triageFinding(rawFinding, options = {}) {
  const finding = scrubPii(rawFinding);
  const {
    intel,
    mockIntel,
    assetContext = {},
    threshold = 40,
    strategy = "full",
    provider,
    generatorProvider,
    mockHandler,
    remediationMockHandler,
    evaluatorMockHandler,
    force = false,
    maxRetries = 2,
  } = options;

  const { onTrace } = resolveCallbacks(options);
  const findingId = finding?.id ?? finding?.findingId ?? null;
  const traces = [];

  const recordTrace = async (trace) => {
    const entry = { findingId, ...trace };
    traces.push(entry);
    await emitCallback(onTrace, entry);
  };

  // 1. Enrichment Agent
  const enrichRes = await runEnrichmentAgent(finding, { intel, mockIntel });
  await recordTrace(enrichRes);
  const enrichmentOutput = enrichRes.output ?? {};

  // 2. Prioritizer Agent
  const prioRes = await runPrioritizerAgent(
    finding,
    enrichmentOutput,
    assetContext,
  );
  await recordTrace(prioRes);
  const prioritizerOutput = prioRes.output ?? {};

  // 3. Remediation <-> Evaluator Revision Loop
  const totalAttempts = Math.max(1, 1 + Math.max(0, Number(maxRetries) || 0));
  let feedback = null;
  let lastRem = null;
  let lastEval = null;
  let verified = false;
  let needsReview = true;
  let retries = 0;

  for (let attempt = 1; attempt <= totalAttempts; attempt++) {
    retries = attempt - 1;

    const remRes = await runRemediationAgent(
      finding,
      enrichmentOutput,
      prioritizerOutput,
      {
        threshold,
        strategy,
        feedback,
        attempt,
        provider: generatorProvider || provider,
        mockHandler: remediationMockHandler || mockHandler,
        force,
      },
    );
    await recordTrace(remRes);
    lastRem = remRes;

    const evalRes = await runEvaluatorAgent(
      finding,
      enrichmentOutput,
      prioritizerOutput,
      remRes,
      {
        intel,
        mockIntel,
        generatorProvider: remRes.provider,
        mockHandler: evaluatorMockHandler || mockHandler,
        strategy,
      },
    );
    await recordTrace(evalRes);
    lastEval = evalRes;

    if (evalRes.passed) {
      if (evalRes.output?.abstained) {
        verified = false;
        needsReview = true;
      } else {
        verified = true;
        needsReview = false;
      }
      break;
    }

    const evalReasons = Array.isArray(evalRes.output?.reasons)
      ? evalRes.output.reasons
      : [];
    feedback =
      evalReasons.length > 0
        ? evalReasons.join("; ")
        : "Evaluator verification failed; ensure all cited CVEs are verified and schema/safety constraints are satisfied.";
  }

  // 4. Safe abstention replacement when all attempts fail verification
  let finalRemediation = lastRem?.output ?? null;
  if (!lastEval?.passed) {
    verified = false;
    needsReview = true;
    finalRemediation = buildSafeAbstentionRemediation(
      finding,
      enrichmentOutput,
      lastEval?.output?.reasons || [],
    );
  }

  return {
    findingId,
    risk_score: prioritizerOutput.risk_score ?? prioritizerOutput.riskScore ?? 0,
    priority_tier:
      prioritizerOutput.priority_tier ??
      prioritizerOutput.priorityTier ??
      "Medium",
    ssvc_decision:
      prioritizerOutput.ssvc_decision ??
      prioritizerOutput.ssvcDecision ??
      "Track",
    justification: prioritizerOutput.justification ?? "",
    enrichment: enrichmentOutput,
    /* _engine: which model wrote the text, or that it is a local template (shown on screen, counted by the prompt comparison) */
    remediation: finalRemediation
      ? Object.assign({}, finalRemediation, {
          _engine: lastEval?.passed
            ? lastRem?.engine ?? null
            : { asked: lastRem?.engine?.asked ?? null, answered: "local/safe-abstention", template: true, why: ["no draft passed verification: a safe 'insufficient data' answer replaces it"] },
        })
      : finalRemediation,
    evaluation: lastEval?.output ?? null,
    evaluationEngine: lastEval?.engine ?? null,
    verified,
    needs_review: needsReview,
    retries,
    traces,
  };
}

/**
 * Processes a batch of findings with bounded concurrency and optional persistence callbacks.
 */
export async function runTriageBatch(findings = [], options = {}) {
  const items = Array.isArray(findings) ? findings : [];
  const runId = options.runId || randomUUID();
  const concurrency = Math.max(1, Number(options.concurrency) || Number(process.env.VL_AI_CONCURRENCY) || 1);
  const { onTrace, onResult } = resolveCallbacks(options);

  const results = new Array(items.length);
  const allTraces = [];
  let completedCount = 0;
  let nextIndex = 0;

  async function worker() {
    while (true) {
      const idx = nextIndex++;
      if (idx >= items.length) break;

      const finding = items[idx];
      const findingId = finding?.id ?? finding?.findingId ?? null;

      try {
        const res = await triageFinding(finding, {
          ...options,
          onTrace: async (trace) => {
            const tagged = { runId, ...trace };
            allTraces.push(tagged);
            await emitCallback(onTrace, tagged);
          },
        });
        results[idx] = res;
        completedCount++;
        await emitCallback(onResult, { runId, ...res });
      } catch (err) {
        const failureResult = {
          findingId,
          risk_score: 0,
          priority_tier: "Unknown",
          ssvc_decision: "Track",
          justification: `Triage error: ${err?.message || "unknown error"}`,
          enrichment: null,
          remediation: buildSafeAbstentionRemediation(finding, null, [
            err?.message || "Triage execution error",
          ]),
          evaluation: {
            passed: false,
            reasons: [err?.message || "Triage execution error"],
            hallucinatedCves: [],
            abstained: true,
          },
          verified: false,
          needs_review: true,
          retries: 0,
          traces: [],
          error: err?.message || "unknown error",
        };
        results[idx] = failureResult;
        await emitCallback(onResult, { runId, ...failureResult });
      }
    }
  }

  const workerCount = Math.min(concurrency, Math.max(1, items.length));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const needsReviewCount = results.filter((r) => r?.needs_review).length;

  return {
    runId,
    findingCount: items.length,
    completedCount,
    needsReviewCount,
    results,
    traces: allTraces,
  };
}

function extractCvesFromOutput(remediation) {
  if (!remediation) return [];
  const text = [
    Array.isArray(remediation.citedCves) ? remediation.citedCves.join(" ") : "",
    String(remediation.summary ?? ""),
    Array.isArray(remediation.steps) ? remediation.steps.join(" ") : "",
    String(remediation.ticketMarkdown ?? ""),
  ].join(" ");
  const matches = text.match(CVE_RE) || [];
  return Array.from(new Set(matches.map((c) => c.trim().toUpperCase())));
}

/**
 * Evaluates prompt engineering strategies across a labeled corpus (Section 7.3).
 */
export async function evaluatePromptStrategies(
  findingsWithGroundTruth = [],
  strategies = PROMPT_STRATEGIES,
  options = {},
) {
  const corpus = Array.isArray(findingsWithGroundTruth)
    ? findingsWithGroundTruth
    : [];
  const strategyList =
    Array.isArray(strategies) && strategies.length > 0
      ? strategies
      : PROMPT_STRATEGIES;

  const reports = [];

  for (const strategy of strategyList) {
    let hallucinatedCveCount = 0;
    let incorrectFixCount = 0;
    let abstentionCount = 0;
    /* which model really wrote and checked each answer: a row built from local templates or same-model checks
       isn't a comparison of prompts on an AI model */
    let templateCount = 0;
    let crossModelCount = 0;
    const answeredBy = {};

    const maxRetries =
      options.maxRetries !== undefined
        ? options.maxRetries
        : strategy === "full"
          ? 2
          : 0;

    for (const item of corpus) {
      const finding = item?.finding ?? item;
      const gt = item?.groundTruth ?? item ?? {};

      const triageRes = await triageFinding(finding, {
        ...options,
        strategy,
        force: options.force !== undefined ? options.force : true,
        maxRetries,
      });

      const remTraces = Array.isArray(triageRes.traces)
        ? triageRes.traces.filter((t) => t.agent === "remediation")
        : [];
      const lastRemTrace =
        remTraces.length > 0 ? remTraces[remTraces.length - 1] : null;
      const rem =
        maxRetries === 0 && lastRemTrace?.output
          ? lastRemTrace.output
          : triageRes.remediation || {};
      const evalOut = triageRes.evaluation || {};
      const abstained = rem.status === "insufficient_data";
      const remEngine = (maxRetries === 0 && lastRemTrace?.engine) || triageRes.remediation?._engine || null;
      if (!remEngine || remEngine.template) templateCount++;
      const by = remEngine?.answered || "unknown";
      answeredBy[by] = (answeredBy[by] || 0) + 1;
      if (triageRes.evaluationEngine?.crossModel) crossModelCount++;

      if (abstained) {
        abstentionCount++;
      }

      // Check CVE hallucinations against both evaluator (for raw/passed runs) and ground-truth validCves
      const evalHallucinated =
        !abstained && Array.isArray(evalOut.hallucinatedCves)
          ? evalOut.hallucinatedCves
          : maxRetries === 0 && Array.isArray(evalOut.hallucinatedCves)
            ? evalOut.hallucinatedCves
            : [];
      const validCvesRaw = gt.validCves ?? gt.expectedCves;
      let gtHallucinated = false;
      if (Array.isArray(validCvesRaw)) {
        const validSet = new Set(
          validCvesRaw.map((c) => String(c).trim().toUpperCase()),
        );
        const mentioned = extractCvesFromOutput(rem);
        gtHallucinated = mentioned.some((c) => !validSet.has(c));
      }

      if (evalHallucinated.length > 0 || gtHallucinated) {
        hallucinatedCveCount++;
      }

      // Check incorrect fix
      let isIncorrect = false;
      if (gt.shouldAbstain === true && !abstained) {
        isIncorrect = true;
      } else if (!abstained) {
        if (evalOut.passed === false) {
          isIncorrect = true;
        } else {
          const keywords = gt.expectedKeywords ?? gt.requiredKeywords;
          if (Array.isArray(keywords) && keywords.length > 0) {
            const haystack = [
              rem.summary ?? "",
              ...(Array.isArray(rem.steps) ? rem.steps : []),
              rem.ticketMarkdown ?? "",
            ]
              .join(" ")
              .toLowerCase();
            const missingKeyword = keywords.some(
              (kw) => !haystack.includes(String(kw).toLowerCase()),
            );
            if (missingKeyword) {
              isIncorrect = true;
            }
          }
          if (!isIncorrect && typeof options.fixScorer === "function") {
            const ok = await options.fixScorer(rem, gt, finding);
            if (!ok) isIncorrect = true;
          }
        }
      }

      if (isIncorrect) {
        incorrectFixCount++;
      }
    }

    const total = corpus.length;
    reports.push({
      strategy,
      total,
      hallucinatedCveCount,
      hallucinatedCveRate: total > 0 ? hallucinatedCveCount / total : 0,
      incorrectFixCount,
      incorrectFixRate: total > 0 ? incorrectFixCount / total : 0,
      abstentionCount,
      abstentionRate: total > 0 ? abstentionCount / total : 0,
      templateCount,
      crossModelCount,
      answeredBy,
    });
  }

  return reports;
}

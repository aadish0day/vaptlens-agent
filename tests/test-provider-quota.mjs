/**
 * tests/test-provider-quota.mjs
 *
 * Free-tier quota handling in the provider adapter: short 429s are retried, a long
 * retry-after (daily quota) fails fast and marks the provider exhausted so later calls
 * skip it, and clearAdapterCache() restores it. fetch is mocked; no network.
 */

import assert from "node:assert/strict";

for (const k of ["ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY", "OLLAMA_BASE_URL", "OLLAMA_HOST", "OLLAMA_URL"]) delete process.env[k];
process.env.GROQ_API_KEY = "test";
process.env.VL_OFFLINE = "0";
process.env.OLLAMA_DISABLED = "1";
process.env.OLLAMA_AUTO_PROBE = "0";

const {
  clearAdapterCache,
  generateText,
  getConfiguredProviders,
  pickGeneratorProvider,
  pickVerifierProvider,
} = await import("../server/agents/providers/adapter.mjs");

const GROQ = "https://api.groq.com/openai/v1/chat/completions";
let calls = [];
let queue = [];
globalThis.fetch = async (url) => {
  calls.push(String(url));
  const next = queue.shift();
  if (!next) throw new Error(`unexpected fetch ${url}`);
  return next();
};
const r429 = (ra) => () => new Response("rate limited", { status: 429, headers: ra == null ? {} : { "retry-after": String(ra) } });
const ok = (text) => () => new Response(JSON.stringify({ choices: [{ message: { content: text } }] }), { status: 200 });

// (a) short retry-after: one retry, then success
clearAdapterCache();
calls = []; queue = [r429(1), ok("hello")];
let t0 = Date.now();
let res = await generateText({ prompt: "hi", provider: "groq" });
assert.equal(res.provider, "groq");
assert.equal(res.text, "hello");
assert.equal(calls.filter((u) => u === GROQ).length, 2);
assert.ok(Date.now() - t0 >= 900, "waited for retry-after");
console.log("ok (a) 429 retry-after 1 -> retried once and succeeded");

// (b) long retry-after: fail fast, mark exhausted, skip groq afterwards
calls = []; queue = [r429(3600)];
t0 = Date.now();
res = await generateText({ prompt: "hi", provider: "groq" });
assert.ok(Date.now() - t0 < 2000, "did not wait on a long retry-after");
assert.equal(res.provider, "local");
assert.equal(calls.length, 1);
assert.deepEqual(getConfiguredProviders(), []);
assert.equal(pickGeneratorProvider(null), "local");
assert.equal(pickGeneratorProvider("groq"), "local");
calls = [];
res = await generateText({ prompt: "hi again", provider: "groq" });
assert.equal(res.provider, "local");
assert.equal(calls.length, 0, "exhausted groq is not called");
console.log("ok (b) 429 retry-after 3600 -> fast fail, groq exhausted and skipped");

// (c) clearAdapterCache restores the provider
clearAdapterCache();
assert.deepEqual(getConfiguredProviders(), ["groq"]);
assert.equal(pickGeneratorProvider(null), "groq");
console.log("ok (c) clearAdapterCache() restores groq");

// (d) only one provider: a second model on it becomes the verifier
process.env.GROQ_VERIFIER_MODEL = "qwen/qwen3.8-27b";
assert.deepEqual(pickVerifierProvider("groq", ["groq"]), { provider: "groq", model: "qwen/qwen3.8-27b", crossModel: true });
assert.equal(pickVerifierProvider("groq", ["groq", "gemini"]).provider, "gemini");
delete process.env.GROQ_VERIFIER_MODEL;
assert.equal(pickVerifierProvider("groq", ["groq"]).provider, "local");
console.log("ok (d) same-provider verifier model");

// (e) BUG-P06-01: AIRGAPPED=1 or OFFLINE=1 keeps cloud providers off, like VL_OFFLINE=1
for (const k of ["AIRGAPPED", "OFFLINE"]) {
  process.env[k] = "1";
  assert.deepEqual(getConfiguredProviders(), [], k + "=1 must disable cloud AI");
  delete process.env[k];
}
assert.deepEqual(getConfiguredProviders(), ["groq"]);
console.log("ok (e) AIRGAPPED / OFFLINE disable cloud providers");

// (f) BUG-P06-19: a 503 with a long retry-after is an outage: benched for at most 5 minutes, not an hour
clearAdapterCache();
calls = []; queue = [() => new Response("down", { status: 503, headers: { "retry-after": "3600" } })];
res = await generateText({ prompt: "hi 503", provider: "groq" });
assert.equal(res.provider, "local");
assert.deepEqual(getConfiguredProviders(), [], "benched right after the 503");
{
  const realNow = Date.now;
  Date.now = () => realNow() + 6 * 60000;
  try {
    assert.deepEqual(getConfiguredProviders(), ["groq"], "back after 5 minutes");
  } finally {
    Date.now = realNow;
  }
}
clearAdapterCache();
console.log("ok (f) 503 retry-after 3600 -> benched 5 min at most");

console.log("\nprovider quota: all passed");

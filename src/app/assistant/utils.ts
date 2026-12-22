/* ---------- AI Assistant adapter (claude.ai bridge or VAPTLens server Ollama / LLM / local analyst) ---------- */
export type AssistantMeta = {
  available: boolean;
  source?: "claude.ai" | "server";
  mode: string;
  provider: string;
  model?: string | null;
  offline?: boolean;
  ollama?: {
    configured?: boolean;
    reachable?: boolean;
    model?: string | null;
  };
  configuredProviders?: string[];
};

export var sampleP: Promise<any> | null = null;

export function resetSampleNs() {
  sampleP = null;
}

export function formatAssistantMode(meta?: AssistantMeta | null) {
  if (!meta) return "";
  if (meta.source === "claude.ai" || meta.mode === "claude.ai") {
    return "Claude (claude.ai)";
  }
  var p = (meta.provider || meta.mode || "").toLowerCase();
  var model = meta.model ? " · " + meta.model : "";
  if (p === "ollama") return "Ollama (self-hosted)" + model;
  if (p === "claude") return "Anthropic Claude" + model;
  if (p === "gemini") return "Google Gemini" + model;
  if (p === "openai") return "OpenAI" + model;
  if (p === "groq") return "Groq" + model;
  if (p === "openrouter") return "OpenRouter" + model;
  if (p === "local") return "Local Analyst (offline deterministic)";
  return (meta.provider || "Assistant") + model;
}

function makeServerAdapter(statusMeta: AssistantMeta) {
  var meta = Object.assign({ source: "server" as const }, statusMeta);
  var fn = function (
    msgs: Array<{ role: string; content: string }>,
    opts?: {
      cache?: boolean;
      signal?: AbortSignal;
      onText?: (u: { text: string }) => void;
      mask?: boolean;
      workspace?: string;
      provider?: string;
    },
  ) {
    return fetch("/api/assistant/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      signal: opts && opts.signal,
      body: JSON.stringify({
        messages: msgs,
        mask: opts && opts.mask !== undefined ? opts.mask : true,
        workspace: opts && opts.workspace ? opts.workspace : undefined,
        provider: opts && opts.provider ? opts.provider : undefined,
      }),
    }).then(
      function (res) {
        return res
          .json()
          .catch(function () {
            return null;
          })
          .then(function (data) {
            if (!res.ok) {
              var code =
                res.status === 401
                  ? "session_expired"
                  : res.status === 413
                    ? "prompt_too_large"
                    : res.status === 429
                      ? "rate_limited"
                      : (data && data.code) || "server_error";
              var err: any = new Error(
                (data && data.error) || "Assistant request failed (" + res.status + ")",
              );
              err.code = code;
              err.status = res.status;
              throw err;
            }
            var text = (data && data.text) || "";
            if (opts && typeof opts.onText === "function" && text) {
              opts.onText({ text: text });
            }
            return {
              text: text,
              truncated: !!(data && data.truncated),
              provider: (data && data.provider) || meta.provider,
              model: (data && data.model) || meta.model,
              mode: (data && data.mode) || meta.mode,
              fallbackFrom: (data && data.fallbackFrom) || null,
            };
          });
      },
      function (e) {
        if (e && e.name === "AbortError") {
          var cancelErr: any = new Error("Cancelled");
          cancelErr.code = "cancelled";
          throw cancelErr;
        }
        if (e && e.code) throw e;
        var netErr: any = new Error(
          "Can't reach the VAPTLens server for AI Assistant.",
        );
        netErr.code = "network_error";
        throw netErr;
      },
    );
  };
  (fn as any).meta = meta;
  return fn;
}

function probeServerAssistant() {
  return fetch("/api/assistant/status", {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
  })
    .then(function (res) {
      if (!res.ok) return null;
      return res.json().catch(function () {
        return null;
      });
    })
    .then(function (data) {
      if (!data || !data.available) return null;
      return makeServerAdapter(data);
    })
    .catch(function () {
      return null;
    });
}

export function sampleNs() {
  if (!sampleP) {
    var claudeProbe =
      window.claude && window.claude.use
        ? window.claude.use("sample").then(
            function (fn) {
              if (fn) {
                (fn as any).meta = {
                  available: true,
                  source: "claude.ai",
                  mode: "claude.ai",
                  provider: "claude",
                  model: "claude.ai",
                };
              }
              return fn || null;
            },
            function () {
              return null;
            },
          )
        : Promise.resolve(null);

    sampleP = claudeProbe
      .then(function (claudeFn) {
        if (claudeFn) return claudeFn;
        return probeServerAssistant();
      })
      .then(function (resolved) {
        if (!resolved) sampleP = null;
        return resolved;
      });
  }
  return sampleP;
}
